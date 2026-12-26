#!/usr/bin/env python3
"""SIP/TLS client: REGISTER + INVITE + conversazione vocale SRTP/PCMU.

Media goes through a Cloudflare TURN relay over TCP/TLS 443 (aioice,
relay-only policy): no local UDP socket is opened, because raw UDP is
blocked on this VM. SIP signalling is unchanged from the version that
already rings the peer phone (REGISTER/INVITE digest over TLS 5061).

Password only from env SIP_PASS, never written to disk/log. TURN
ephemeral credentials are fetched in-process and never printed.
Usage: SIP_PASS=... sip_call.py <user> <domain> <callee_user> <wav8k_mono>
"""
import os, sys, socket, ssl, hashlib, random, string, time, wave, audioop, struct, re, base64, hmac
import asyncio, threading, queue

_HERE = os.path.dirname(os.path.abspath(__file__))
for _path in (os.path.join(_HERE, "vendor"),):
    if _path not in sys.path:
        sys.path.insert(0, _path)

USER, DOMAIN, CALLEE, WAV = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
PASS = os.environ["SIP_PASS"]
HOST, PORT = DOMAIN, 5061

def rnd(n=10): return "".join(random.choices(string.ascii_letters+string.digits, k=n))
branch = "z9hG4bK" + rnd(12)
call_id = rnd(16) + "@" + DOMAIN
from_tag = rnd(8)
cseq = 0

# No local UDP at all: LOCAL_IP (only used in Via/Contact) comes from
# the SIP TLS socket once connected, set below before REGISTER.
LOCAL_IP = "0.0.0.0"

ctx = ssl.create_default_context()
raw = socket.create_connection((HOST, PORT), timeout=15)
sock = ctx.wrap_socket(raw, server_hostname=HOST)
sock.settimeout(20)
LOCAL_IP = sock.getsockname()[0]
buf = b""

_send_lock = threading.Lock()
def send(msg):
    # Stessa connessione TLS verso il proxy per tutta la chiamata
    # (INVITE/ACK/BYE): mai una nuova verso il Contact (delta Claude).
    # Lock: main thread e reader SIP non interlacciano i byte.
    with _send_lock:
        sock.sendall(msg.encode())
    print(">>", msg.splitlines()[0], flush=True)

def recv_msg(timeout=20):
    global buf
    sock.settimeout(timeout)
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(8192)
        if not chunk: raise ConnectionError("closed")
        buf += chunk
    head, buf = buf.split(b"\r\n\r\n", 1)
    headers = head.decode(errors="replace")
    m = re.search(r"(?im)^Content-Length:\s*(\d+)", headers)
    clen = int(m.group(1)) if m else 0
    while len(buf) < clen:
        chunk = sock.recv(8192)
        if not chunk: break
        buf += chunk
    body, buf = buf[:clen].decode(errors="replace"), buf[clen:]
    print("<<", headers.splitlines()[0], flush=True)
    return headers, body

_SIP_KEEP = ("Via","CSeq","Reason","Session-Expires","Min-SE","Supported",
             "Require","User-Agent","Content-Type","Allow","Contact",
             "Route","Record-Route","To","From")
def sip_log(direction, raw):
    """Log SIP sanitizzato: mai crypto/ice/auth/push/IP/utente (Claude)."""
    import hashlib
    lines = raw.splitlines()
    if not lines: return
    hdr = {}
    for l in lines[1:]:
        if ":" in l and not l.startswith(("a=","m=","c=","o=","v=","s=","t=")):
            k, v = l.split(":", 1); hdr[k.strip()] = v.strip()
    cid = hashlib.sha256(hdr.get("Call-ID","").encode()).hexdigest()[:8]
    sdp = [l for l in lines if l.startswith(
        ("m=","a=sendrecv","a=sendonly","a=recvonly","a=inactive"))]
    if any(l.startswith("a=crypto") for l in lines):
        sdp.append("a=crypto:<present>")
    out = [lines[0]] + [f"{k}: {hdr[k]}" for k in _SIP_KEEP if k in hdr] + sdp
    txt = " | ".join(out)
    txt = re.sub(r"(sips?:)[^@;>\s]+@", r"\1<u>@", txt)
    txt = re.sub(r"\b(\d{1,3}\.\d{1,3})\.\d{1,3}\.\d{1,3}\b", r"\1.x.x", txt)
    txt = re.sub(r"pn-(prid|param|tok|provider)=[^;>\s]+", r"pn-\1=<PUSH>", txt)
    cand = sum(l.startswith("a=candidate") for l in lines)
    print(f"sip {direction} cid={cid} cand={cand} {txt}", flush=True)

def parse_auth(headers):
    m = re.search(r"(?im)^(WWW-Authenticate|Proxy-Authenticate):\s*Digest\s+(.*)$", headers)
    if not m: return None, None
    params = dict(re.findall(r'(\w+)="([^"]*)"', m.group(2)))
    params.update(dict(re.findall(r'(\w+)=([^",\s]+)', m.group(2))))
    return m.group(1), params

def auth_header(kind, p, method, uri):
    ha1 = hashlib.md5(f"{USER}:{p['realm']}:{PASS}".encode()).hexdigest()
    ha2 = hashlib.md5(f"{method}:{uri}".encode()).hexdigest()
    nc, cnonce = "00000001", rnd(8)
    if p.get("qop"):
        qop = p["qop"].split(",")[0].strip()
        resp = hashlib.md5(f"{ha1}:{p['nonce']}:{nc}:{cnonce}:{qop}:{ha2}".encode()).hexdigest()
        extra = f', qop={qop}, nc={nc}, cnonce="{cnonce}"'
    else:
        resp = hashlib.md5(f"{ha1}:{p['nonce']}:{ha2}".encode()).hexdigest()
        extra = ""
    name = "Authorization" if kind == "WWW-Authenticate" else "Proxy-Authorization"
    opaque = f', opaque="{p["opaque"]}"' if p.get("opaque") else ""
    return (f'{name}: Digest username="{USER}", realm="{p["realm"]}", nonce="{p["nonce"]}", '
            f'uri="{uri}", response="{resp}"{extra}{opaque}, algorithm=MD5')

def request(method, uri, extra_headers="", body="", auth=None, cseq_override=None, branch_override=None, to_tag=None):
    global cseq
    if cseq_override is None:
        cseq += 1; use_cseq = cseq
    else:
        # ACK (2xx e non-2xx): stesso numero CSeq dell'INVITE, mai
        # incrementato. Incrementarlo = ACK ignorato dall'UAS, 200
        # ritrasmesso, BYE Reason SIP;cause=408 "no ACK received".
        use_cseq = cseq_override
    from sip_dialog import build_request
    return build_request(
        method, uri, user=USER, domain=DOMAIN, callee=CALLEE,
        local_ip=LOCAL_IP, from_tag=from_tag, call_id=call_id,
        cseq=use_cseq,
        # branch nuovo a ogni richiesta: riusare quello dell'INVITE su
        # ACK-2xx/BYE faceva rispondere 482 Loop Detected al proxy
        # Flexisip. Solo ACK a 401/407 riusa il branch dell'INVITE.
        branch=branch_override or ("z9hG4bK" + rnd(12)),
        extra_headers=extra_headers, body=body, auth=auth, to_tag=to_tag)

# --- Cloudflare TURN/TLS media (aioice, relay-only, no local UDP) ---
class TurnIce:
    """aioice Connection on its own asyncio loop thread.

    The SIP side stays synchronous/blocking as before; this thread keeps
    the TURN allocation refreshed and answers ICE checks while the main
    thread waits for the INVITE final response.
    """

    def __init__(self):
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.conn = None
        self.candidate = None
        self.recv_packets = 0
        self.recv_bytes = 0
        self.media_closed = False
        self.peer_bye = threading.Event()
        self.recv_queue = queue.Queue(maxsize=2000)

    def _run(self):
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()

    def _call(self, coro, timeout):
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(timeout)

    def gather(self):
        from aioice import Connection, TransportPolicy
        # Credenziali TURN proprie, solo da ambiente (mai in codice/log).
        username = os.environ.get("TURN_USERNAME", "")
        credential = os.environ.get("TURN_CREDENTIAL", "")
        if not username or not credential:
            raise RuntimeError("TURN_USERNAME/TURN_CREDENTIAL non impostate")
        self.thread.start()

        async def _gather():
            self.conn = Connection(
                ice_controlling=True, components=1,
                turn_server=(os.environ.get("TURN_HOST", "turn.example.com"), int(os.environ.get("TURN_PORT", "443"))),
                turn_username=username, turn_password=credential,
                turn_ssl=True, turn_transport="tcp",
                use_ipv4=True, use_ipv6=False,
                transport_policy=TransportPolicy.RELAY,
            )
            await self.conn.gather_candidates()
            return self.conn.local_candidates

        cands = self._call(_gather(), timeout=30)
        relay = [c for c in cands if c.type == "relay" and c.component == 1]
        if not relay:
            raise RuntimeError(f"no TURN relay candidate gathered: {cands}")
        self.candidate = relay[0]
        print("TURN relay candidate:", self.candidate.host, self.candidate.port,
              "typ relay (no local UDP)", flush=True)
        return self.candidate

    @property
    def local_username(self):
        return self.conn.local_username

    @property
    def local_password(self):
        return self.conn.local_password

    def connect(self, remote_sdp, timeout=25):
        from aioice.candidate import Candidate
        remote_ufrag = (re.search(r"a=ice-ufrag:(\S+)", remote_sdp) or [None, ""])[1]
        remote_pwd = (re.search(r"a=ice-pwd:(\S+)", remote_sdp) or [None, ""])[1]
        if not remote_ufrag or not remote_pwd:
            raise RuntimeError("answer SDP without ice-ufrag/ice-pwd")
        remote_cands = []
        for line in remote_sdp.splitlines():
            line = line.strip()
            if not line.startswith("a=candidate:"):
                continue
            try:
                cand = Candidate.from_sdp(line[len("a=candidate:"):])
            except Exception as e:
                print("skip unparsable remote candidate:", line, e, flush=True)
                continue
            # component 1 (rtcp-mux), UDP, IPv4 only: our relay is IPv4
            if cand.component != 1 or cand.transport.lower() != "udp":
                continue
            if ":" in cand.host:
                continue
            remote_cands.append(cand)
        print("remote ICE candidates:", [(c.type, c.host, c.port) for c in remote_cands],
              flush=True)
        if not remote_cands:
            raise RuntimeError("no usable remote ICE candidates in answer SDP")

        async def _connect():
            self.conn.remote_username = remote_ufrag
            self.conn.remote_password = remote_pwd
            for cand in remote_cands:
                await self.conn.add_remote_candidate(cand)
            await self.conn.add_remote_candidate(None)
            await self.conn.connect()
            # start counting whatever the peer sends us (SRTP/RTCP)
            asyncio.ensure_future(self._recv_loop())

        self._call(_connect(), timeout=timeout)
        stats = [st for st in self.conn.get_statistics() if st.selected]
        for st in stats:
            print("ICE selected pair: local", st.local_candidate.type,
                  st.local_candidate.host, st.local_candidate.port,
                  "-> remote", st.remote_candidate.type,
                  st.remote_candidate.host, st.remote_candidate.port, flush=True)
        print("ICE connected via TURN relay", flush=True)

    async def _recv_loop(self):
        try:
            while True:
                data = await self.conn.recv()
                self.recv_packets += 1
                self.recv_bytes += len(data)
                try:
                    self.recv_queue.put_nowait(data)
                except queue.Full:
                    pass
        except Exception:
            self.media_closed = True

    def peer_closed(self):
        return self.peer_bye.is_set() or self.media_closed

    def send_packets(self, packets, interval=0.02):
        async def _send():
            start = self.loop.time()
            for i, pkt in enumerate(packets):
                await self.conn.send(pkt)
                wait = start + (i + 1) * interval - self.loop.time()
                if wait > 0:
                    await asyncio.sleep(wait)
            return len(packets)
        return self._call(_send(), timeout=len(packets) * interval + 30)

    def close(self):
        if self.conn is not None:
            try:
                self._call(self.conn.close(), timeout=10)
            except Exception as e:
                print("ICE close:", e, flush=True)
        self.loop.call_soon_threadsafe(self.loop.stop)


# Whisper precaricato PRIMA dello squillo in background (worker nice 10):
# greeting e' in cache file e parte a 373ms; il caricamento (~7s) si
# paga durante gather/register/squillo, non nel primo turno (12:30:
# latenza 7,98s perche' worker caricato durante il turno).
import time as _time
T_START=_time.perf_counter()
if os.environ.get("CALL_MODE", "conversation") == "conversation":
    try:
        from voice_conversation import preload_whisper as _preload_whisper
        _preload_whisper()
        print("whisper preload avviato prima dello squillo", flush=True)
        from vosk_stt import preload_vosk as _preload_vosk
        _preload_vosk()
        print("vosk preload avviato prima dello squillo", flush=True)
    except Exception as _e:
        print("whisper preload KO:", _e, flush=True)

turn = TurnIce()
try:
    relay_cand = turn.gather()
except Exception as e:
    print("TURN gather failed, not calling:", e, flush=True)
    sys.exit(5)

# REGISTER
uri = f"sip:{DOMAIN}"
send(request("REGISTER", uri, "Expires: 600"))
h, b = recv_msg()
if h.split()[1] in ("401", "407"):
    kind, p = parse_auth(h)
    send(request("REGISTER", uri, "Expires: 600", auth=auth_header(kind, p, "REGISTER", uri)))
    h, b = recv_msg()
code = h.split()[1]
print("REGISTER result:", code, flush=True)
if code != "200":
    print(h); turn.close(); sys.exit(2)

# INVITE
# SDP media = Cloudflare TURN relay (only candidate, relay-only ICE).
# raddr/rport omitted: aioice reports 0.0.0.0/9 for TURN-TCP, which can
# confuse SIP stacks. PCMU first: that is what we actually send.
SRTP_MASTER = os.urandom(16); SRTP_SALT = os.urandom(14)
SRTP_KEY_B64 = base64.b64encode(SRTP_MASTER + SRTP_SALT).decode()
want_opus = os.environ.get("CALL_CODEC", "opus") != "pcmu"
try:
    from opus_codec import available as _opus_available
    opus_ok = want_opus and _opus_available()
except Exception:
    opus_ok = False
pts_offer = "111 0 8 101" if opus_ok else "0 8 101"
print("codec offerto:", "opus>pcmu" if opus_ok else "pcmu", flush=True)
sdp = (f"v=0\r\no={USER} {random.randint(100000,999999)} 1 IN IP4 {relay_cand.host}\r\n"
       f"s=Assistant\r\nc=IN IP4 {relay_cand.host}\r\nt=0 0\r\n"
       f"m=audio {relay_cand.port} RTP/SAVP {pts_offer}\r\n"
       f"a=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\n"
       f"a=rtpmap:111 opus/48000/2\r\na=fmtp:111 minptime=10;useinbandfec=1;stereo=0;sprop-stereo=0;maxaveragebitrate=32000\r\n"
       f"a=rtpmap:101 telephone-event/8000\r\na=ptime:20\r\na=sendrecv\r\n"
       f"a=ice-ufrag:{turn.local_username}\r\na=ice-pwd:{turn.local_password}\r\n"
       f"a=candidate:{relay_cand.foundation} 1 UDP {relay_cand.priority} "
       f"{relay_cand.host} {relay_cand.port} typ relay\r\n"
       f"a=end-of-candidates\r\n"
       f"a=rtcp:{relay_cand.port}\r\na=rtcp-mux\r\n"
       f"a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:{SRTP_KEY_B64}\r\n")
invite_uri = f"sip:{CALLEE}@{DOMAIN}"
branch = "z9hG4bK" + rnd(12)
send(request("INVITE", invite_uri, "Content-Type: application/sdp", sdp,
             branch_override=branch))
invite_cseq = cseq
invite_auth = None  # Proxy-Authorization/Authorization dell'INVITE autenticato
to_tag = None; remote_sdp = ""; final = None
deadline = time.time() + 60
while time.time() < deadline:
    h, b = recv_msg(timeout=max(5, deadline - time.time()))
    code = h.split()[1]
    m = re.search(r"(?im)^To:.*tag=([^;\s]+)", h)
    if m: to_tag = m.group(1)
    if code in ("401", "407"):
        kind, p = parse_auth(h)
        # ACK non-2xx: stesso CSeq e stesso branch dell'INVITE,
        # To tag dalla risposta challenge; poi re-INVITE auth
        # (CSeq incrementato, branch nuovo, To senza tag: nuovo dialog)
        ack407 = request("ACK", invite_uri, cseq_override=invite_cseq,
                         branch_override=branch, to_tag=to_tag)
        sip_log("out", ack407); send(ack407)
        print(f"ACK {code} inviato cseq={invite_cseq} branch=invite", flush=True)
        to_tag = None
        branch = "z9hG4bK" + rnd(12)
        invite_auth = auth_header(kind, p, "INVITE", invite_uri)
        send(request("INVITE", invite_uri, "Content-Type: application/sdp", sdp,
                     auth=invite_auth,
                     branch_override=branch))
        invite_cseq = cseq
        continue
    if code.startswith("1"):
        continue
    final = (code, h, b); remote_sdp = b
    break
if not final:
    print("INVITE timeout"); turn.close(); sys.exit(3)
code, h, b = final
T_ANSWER=_time.perf_counter()
print("INVITE result:", code, flush=True)
if code != "200":
    print(h); print(b); turn.close(); sys.exit(4)

# Dialog routing: Route set = Record-Route reversed, R-URI = remote Contact
from sip_dialog import (parse_record_route_entries, route_headers_from,
                        parse_cseq, build_dialog_response, Ack2xxCache)
record_routes = parse_record_route_entries(h)
route_headers = route_headers_from(record_routes)
contact_m = (re.search(r"(?im)^Contact:\s*<([^>]+)>", h)
             or re.search(r"(?im)^Contact:\s*(\S+)", h))
remote_target = contact_m.group(1) if contact_m else invite_uri
print("dialog routes:", len(record_routes), "remote target:", remote_target, flush=True)

ack_cache = Ack2xxCache()
def send_ack_2xx(reason, auth=None):
    # ACK 2xx immediato, prima di ICE/SRTP/greeting, sulla stessa TLS
    # del proxy: CSeq = quello dell'INVITE (NON incrementato), branch
    # nuovo, R-URI = Contact remoto, Route = Record-Route invertiti,
    # To tag dal 200, stessa Proxy-Authorization/Authorization
    # dell'INVITE autenticato (delta Claude: senza, il proxy puo'
    # scartarlo). 200 ritrasmesso = stessi byte dalla cache.
    # CSeq sbagliato = BYE 408 "no ACK received".
    key = (call_id, to_tag, invite_cseq)
    if auth is not None:
        # ACK sfidato 401/407: auth ricalcolata, sostituisce la cache
        ack = request("ACK", remote_target, route_headers, auth=auth,
                      cseq_override=invite_cseq, to_tag=to_tag)
        ack_cache.replace(key, ack); resent = False
    else:
        ack, resent = ack_cache.get_or_build(key, lambda: request(
            "ACK", remote_target, route_headers, auth=invite_auth,
            cseq_override=invite_cseq, to_tag=to_tag))
    sip_log("out", ack); send(ack)
    print(f"{'ack_resent' if resent else 'ack_sent'} ACK 200 inviato "
          f"({reason}) cseq={invite_cseq} routes={len(record_routes)} "
          f"to_tag={'si' if to_tag else 'no'} "
          f"auth={'si' if (auth or invite_auth) else 'no'} tls=riuso-proxy "
          f"delay_ms={round((_time.perf_counter()-T_ANSWER)*1000)}",
          flush=True)

send_ack_2xx("primo 200")

# Lettore SIP in background: se Owner chiude (BYE in arrivo) lo
# segnaliamo alla conversazione e rispondiamo 200, invece di parlare
# nel vuoto e poi ricevere errori. Solo BYE/OPTIONS gestiti.
def _sip_reader():
    # Thread SIP separato: re-INVITE/UPDATE (ICE/session-timer SIP)
    # rispondono 200 <100ms anche mentre Whisper elabora (processo
    # separato). Ignorarli = BYE spontaneo del peer (diagnosi Claude).
    while True:
        try:
            h2, b2 = recv_msg(timeout=3600)
        except Exception:
            return
        t_req = time.perf_counter()
        first = h2.splitlines()[0] if h2.splitlines() else ""
        method = first.split()[0] if first else ""
        if method.startswith("SIP/"):
            sip_log("in", h2 + "\r\n\r\n" + b2)
            rcode = first.split()[1] if len(first.split()) > 1 else ""
            rcseq, rmethod = parse_cseq(h2)
            if (rcode == "200" and rmethod == "INVITE"
                    and rcseq == invite_cseq and not turn.peer_bye.is_set()):
                # 200 ritrasmesso: il nostro ACK non e' arrivato, rimandalo
                # (stesso CSeq INVITE, branch nuovo)
                send_ack_2xx("200 ritrasmesso")
            elif rcode in ("401", "407") and rmethod in ("ACK", "BYE"):
                kind, p = parse_auth(h2)
                if kind:
                    if rmethod == "ACK" and rcseq == invite_cseq:
                        send_ack_2xx("ACK sfidato",
                                     auth=auth_header(kind, p, "ACK",
                                                      remote_target))
                    elif rmethod == "BYE":
                        bye2 = request("BYE", remote_target, route_headers,
                                       auth=auth_header(kind, p, "BYE",
                                                        remote_target),
                                       to_tag=to_tag)
                        sip_log("out", bye2); send(bye2)
                        print("BYE sfidato: rimandato con auth", flush=True)
            continue
        sip_log("in", h2 + "\r\n\r\n" + b2)
        if method in ("BYE", "OPTIONS", "UPDATE", "INVITE", "ACK", "CANCEL"):
            print("<< richiesta peer:", method, flush=True)
            if method == "BYE":
                ack_cache.clear()  # cache ACK svuotata al BYE (Claude)
                turn.peer_bye.set()
                m = re.search(r"(?im)^Reason:\s*(.+)$", h2)
                print("BYE Reason:", m.group(1).strip() if m else "assente",
                      flush=True)
            if method in ("ACK", "CANCEL"):
                continue
            # re-INVITE/UPDATE con SDP: 200 con nostro SDP invariato
            # (stesso crypto/candidato). Echo Via/From/To(+tag nostro)/
            # Call-ID/CSeq/Record-Route: l'ACK del peer al nostro 200
            # re-INVITE usa quel route set. UPDATE/BYE/OPTIONS: no ACK.
            body = sdp if (method in ("INVITE", "UPDATE") and b2.strip()) else ""
            try:
                send(build_dialog_response(
                    h2, local_tag=from_tag,
                    contact_uri=f"sip:{USER}@{LOCAL_IP}:5061;transport=tls",
                    body=body))
                print(f"{method} -> 200 in "
                      f"{round((time.perf_counter()-t_req)*1000)}ms", flush=True)
            except Exception:
                return
            if method == "BYE":
                return
threading.Thread(target=_sip_reader, daemon=True).start()

# Media: ICE through the TURN relay, then SRTP (existing SDES crypto)
# encapsulated in aioice conn.send(); incoming peer packets are counted
# by TurnIce._recv_loop as proof of the return path.
for line in remote_sdp.splitlines():
    if line.startswith(("c=", "m=audio", "a=candidate", "a=ice-ufrag", "a=rtcp", "a=crypto")):
        # a=crypto carries the peer SRTP key: log only its presence
        print("answer SDP:", "a=crypto:<present>" if line.startswith("a=crypto") else line.strip(),
              flush=True)
m_audio = re.search(r"m=audio \d+ \S+ ([0-9 ]+)", remote_sdp)
answer_pts = m_audio.group(1).split() if m_audio else []
print("answer payload types:", answer_pts, flush=True)
negotiated = next((p for p in answer_pts if p in ("111", "0", "8")), None)
codec = "opus" if negotiated == "111" and opus_ok else "pcmu"
print("codec negoziato:", codec, "(pt", negotiated, ")", flush=True)
if negotiated is None:
    print("WARNING: nessun codec audio comune in answer", flush=True)

ice_ok = False
try:
    turn.connect(remote_sdp, timeout=25)
    ice_ok = True
except Exception as e:
    print("ICE connect failed:", e, flush=True)

if ice_ok:
    from voice_conversation import Conversation, SrtpContext, parse_answer_crypto
    out_ctx = SrtpContext(SRTP_MASTER, SRTP_SALT, auth_tag_len=10)
    in_ctx, suite = parse_answer_crypto(remote_sdp)
    print("peer SRTP suite:", suite or "assente (audio in arrivo non decifrabile)", flush=True)
    mode = os.environ.get("CALL_MODE", "conversation")
    conv = Conversation(turn, out_ctx, in_ctx,
                        max_turns=int(os.environ.get("CALL_MAX_TURNS", "20")),
                        listen_timeout=float(os.environ.get("CALL_LISTEN_TIMEOUT", "25")),
                        codec=codec, stt=os.environ.get("CALL_STT", "auto"))
    conv.answer_at=T_ANSWER
    if mode == "announce":
        w = wave.open(WAV); greeting = w.readframes(w.getnframes()); wrate = w.getframerate(); w.close()
        target = 48000 if codec == "opus" else 8000
        if wrate != target:
            greeting, _ = audioop.ratecv(greeting, 2, 1, wrate, target, None)
        # padding: 0.7s silenzio iniziale (route audio del peer) e 2.5s
        # finale, cosi' il BYE non taglia la coda nel jitter buffer
        # (segnalato da Owner 17/12/2026: chiudeva prima di finire)
        pad_head = b"\x00\x00" * int(target * 0.7)
        pad_tail = b"\x00\x00" * int(target * 0.5)
        conv.speak_pcm16(pad_head + greeting + pad_tail)
        # Owner 23/12/2026: attesa 5s dopo l'annuncio, ascolta una
        # eventuale risposta e la trascrive nel log (mai approvazioni)
        try:
            pcm, _digit = conv.listen(timeout=5.0)
            if pcm:
                from voice_conversation import transcribe_pcm16
                txt = transcribe_pcm16(pcm, rate=16000)
                print(f"owner (risposta annuncio): {txt}", flush=True)
                conv._log({"evento": "risposta_annuncio", "testo": txt})
                # Owner 24/12/2026: dopo la domanda finale aspetta
                # 5 secondi e chiudi, senza altre frasi.
            else:
                print("annuncio: nessuna risposta nei 5 secondi", flush=True)
        except Exception as e:
            print("annuncio attesa 5s KO:", type(e).__name__, flush=True)
            time.sleep(2.0)
    else:
        # conversazione: greeting = prompt TTS in cache, mai prova.wav
        conv.run()
    print(f"peer media received: {turn.recv_packets} packets, {turn.recv_bytes} bytes",
          flush=True)

if turn.peer_bye.is_set():
    print("BYE gia' ricevuto dal peer, non mando il mio", flush=True)
else:
    ack_cache.clear()
    bye = request("BYE", remote_target, route_headers, to_tag=to_tag)
    sip_log("out", bye); send(bye)
    # la risposta la legge _sip_reader; breve attesa per loggarla
    time.sleep(1.0)
turn.close()
print("DONE")
