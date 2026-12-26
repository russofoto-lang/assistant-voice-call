#!/usr/bin/env python3
"""Deepgram Nova-3 streaming via Cloudflare AI Gateway (websocket stdlib).

Credenziale SOLO da variabile d'ambiente CF_API_TOKEN, verso
gateway.ai.cloudflare.com. Mai token in file/chat/log.
Account da env CF_ACCOUNT_ID o file .cf_account_id (non segreto).
Quota prudenziale: 8 min/giorno UTC, contatore persistente
nova3-usage.json (solo secondi, nessun contenuto). Oltre: fallback whisper.
Prezzi verificati 16/12/2026 docs Cloudflare: 10.000 neurons/giorno gratis,
nova-3 websocket 836,36 neurons/min (~11,9 min teorici).
"""
import base64, contextlib, fcntl, hashlib, json, os, random, re, socket, ssl, struct, sys, threading, time
from call_config import NOVA as CFG, FLAGS
import cf_budget
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from urllib.parse import quote, unquote, urlparse

_HERE = os.path.dirname(os.path.abspath(__file__))
KEYTERMS = ["Owner", "Assistant", "Example", "App", "SIP",
            "Cloudflare", "ChatGPT", "Codex", "Gemini", "GitHub"]
DAILY_LIMIT_SECONDS = 8 * 60
USAGE_PATH = os.path.join(_HERE, "nova3-usage.json")
COOLDOWN_PATH = os.environ.get("NOVA_COOLDOWN_PATH", os.path.join(_HERE, "nova3-cooldown.json"))
# Escalation 429 consecutivi (s): 1o 60, 2o 180, 3o+ 600. Retry-After
# piu' lungo vince sempre. Quota giornaliera CF (code 3036): blocco fino
# al reset 00:00 UTC. Stato condiviso tra processi: file lock + replace
# atomico; nel file SOLO metadati sanitizzati (allowlist sotto), mai
# header/body/token/account.
COOLDOWN_STEPS_S = (60.0, 180.0, 600.0)
MIN_OPEN_INTERVAL_S = float(os.environ.get("NOVA_MIN_OPEN_INTERVAL_S", "20"))
_CD_FIELDS = ("version","last_attempt","attempts","consecutive_429","last_429",
              "next_allowed","last_success","reason","http","code",
              "retry_after_s","cf_ray")
class NovaCooldown(RuntimeError):
    def __init__(self, retry_in, reason="cooldown"):
        super().__init__(f"nova3 cooldown {retry_in:.0f}s ({reason})")
        self.http=429; self.code="cooldown"; self.reason=reason
        self.retry_after=retry_in; self.retry_in=retry_in; self.cf_ray=None
def _sanitize(d):
    if not isinstance(d, dict): return {}
    out={}
    for k in _CD_FIELDS:
        if k not in d: continue
        v=d[k]
        if k=="attempts" and isinstance(v,list):
            out[k]=[float(x) for x in v[-20:] if isinstance(x,(int,float))]
        elif k in ("last_attempt","last_429","next_allowed","last_success","retry_after_s"):
            if isinstance(v,(int,float)): out[k]=float(v)
        elif k in ("consecutive_429","http","version"):
            if isinstance(v,int): out[k]=v
        elif k=="reason" and v in ("rate_limit_429","quota_3036","min_interval"):
            out[k]=v
        elif k=="code" and isinstance(v,(int,str)) and re.fullmatch(r"[A-Za-z0-9_-]{1,32}",str(v)):
            out[k]=v
        elif k=="cf_ray" and isinstance(v,str) and re.fullmatch(r"[A-Za-z0-9-]{1,64}",v):
            out[k]=v
    return out
@contextlib.contextmanager
def _cd_lock():
    fd=os.open(COOLDOWN_PATH+".lock", os.O_CREAT|os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX); yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN); os.close(fd)
def _cd_load():
    try: return _sanitize(json.load(open(COOLDOWN_PATH)))
    except Exception: return {}
def _cd_save(d):
    tmp=f"{COOLDOWN_PATH}.tmp{os.getpid()}"
    with open(tmp,"w") as f: json.dump(_sanitize(d),f)
    os.chmod(tmp,0o600); os.replace(tmp,COOLDOWN_PATH)
def cooldown_status(now=None):
    now=now or time.time()
    with _cd_lock(): d=_cd_load()
    return {**d,"retry_in":max(0.0,float(d.get("next_allowed",0))-now)}
def _gate_open():
    """Gate globale: cooldown persistente condiviso + intervallo minimo
    tra handshake. Solleva NovaCooldown senza toccare la rete."""
    now=time.time()
    with _cd_lock():
        d=_cd_load(); nxt=float(d.get("next_allowed",0))
        if now < nxt: raise NovaCooldown(nxt-now, d.get("reason") or "cooldown")
        last=float(d.get("last_attempt",0))
        if last and now-last < MIN_OPEN_INTERVAL_S:
            raise NovaCooldown(MIN_OPEN_INTERVAL_S-(now-last), "min_interval")
        d.update({"version":2,"last_attempt":now,
                  "attempts":(d.get("attempts") or [])[-19:]+[now]})
        _cd_save(d)
def _parse_retry_after(v, now=None):
    """Secondi o HTTP-date -> secondi >=0, None se illeggibile."""
    if v is None: return None
    try: return max(0.0,float(v))
    except Exception: pass
    try:
        dt=parsedate_to_datetime(str(v))
        if dt.tzinfo is None: dt=dt.replace(tzinfo=timezone.utc)
        return max(0.0, dt.timestamp()-(now or time.time()))
    except Exception: return None
def _next_utc_midnight(now=None):
    dt=datetime.fromtimestamp(now or time.time(), timezone.utc)
    return (dt.replace(hour=0,minute=0,second=0,microsecond=0)+timedelta(days=1)).timestamp()
def _record_429(retry_after=None, code=None, cf_ray=None, http=429):
    now=time.time(); ra=_parse_retry_after(retry_after, now)
    with _cd_lock():
        d=_cd_load(); n=int(d.get("consecutive_429",0))+1
        if str(code)=="3036":
            nxt=_next_utc_midnight(now); reason="quota_3036"
            if ra: nxt=max(nxt, now+ra)
        else:
            wait=COOLDOWN_STEPS_S[min(n-1,len(COOLDOWN_STEPS_S)-1)]
            if ra: wait=max(wait,ra)
            nxt=now+wait; reason="rate_limit_429"
        d.update({"version":2,"consecutive_429":n,"last_429":now,
                  "next_allowed":nxt,"reason":reason,"http":http,
                  "code":code,"cf_ray":cf_ray})
        if ra is not None: d["retry_after_s"]=ra
        else: d.pop("retry_after_s",None)
        d=_sanitize(d); _cd_save(d); return d
def _record_success():
    with _cd_lock():
        d=_cd_load()
        d.update({"version":2,"consecutive_429":0,"last_success":time.time(),
                  "next_allowed":0})
        for k in ("reason","http","code","cf_ray","retry_after_s"): d.pop(k,None)
        _cd_save(d)

def _read_secret_file(name):
    p = os.path.join(_HERE, name)
    if not os.path.exists(p):
        return ""
    if os.stat(p).st_mode & 0o077:
        raise RuntimeError(f"{name} permessi non 600")
    return open(p, encoding="utf-8").read().strip()

def credentials():
    """(account, gateway, token) — token solo da CF_API_TOKEN."""
    account = os.environ.get("CF_ACCOUNT_ID", "") or _read_secret_file(".cf_account_id")
    gateway = os.environ.get("CF_AI_GATEWAY", "example-gateway")
    token = os.environ.get("CF_API_TOKEN", "")
    if not token:
        raise RuntimeError("CF_API_TOKEN non impostata")
    return account, gateway, token

def usage_today():
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    try:
        d = json.load(open(USAGE_PATH))
    except Exception:
        d = {}
    return today, float(d.get(today, 0))

def quota_ok(extra_seconds=0):
    _t, used = usage_today()
    return used + extra_seconds <= DAILY_LIMIT_SECONDS

def add_usage(seconds):
    today, used = usage_today()
    tmp = USAGE_PATH + ".tmp"
    with open(tmp, "w") as f:
        json.dump({today: round(used + seconds, 1)}, f)
    os.replace(tmp, USAGE_PATH)
    return used + seconds

class _WS:
    """Client websocket minimo RFC6455 (frame binari/testo, ping/pong)."""
    def __init__(self, host, path, headers, timeout=10):
        raw = self._connect_via_proxy(host, timeout)
        self._handshake(host, path, headers, timeout, raw)
    @staticmethod
    def _connect_via_proxy(host, timeout):
        """CONNECT via proxy egress, se configurato."""
        proxy = (os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY")
                 or os.environ.get("all_proxy") or "")
        if not proxy:
            return socket.create_connection((host, 443), timeout=timeout)
        p = urlparse(proxy)
        raw = socket.create_connection((p.hostname, p.port or 3128), timeout=timeout)
        raw.settimeout(timeout)
        lines = [f"CONNECT {host}:443 HTTP/1.1", f"Host: {host}:443"]
        if p.username:
            cred = f"{unquote(p.username)}:{unquote(p.password or '')}"
            lines.append("Proxy-Authorization: Basic "
                         + base64.b64encode(cred.encode()).decode())
        raw.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = raw.recv(4096)
            if not chunk: raise ConnectionError("proxy CONNECT chiuso")
            buf += chunk
        head, rest = buf.split(b"\r\n\r\n", 1)
        if b" 200" not in head.splitlines()[0]:
            raise ConnectionError("proxy CONNECT rifiutato")
        if rest: raise ConnectionError("proxy CONNECT byte extra")
        return raw
    def _handshake(self, host, path, headers, timeout, raw):
        self.sock = ssl.create_default_context().wrap_socket(raw, server_hostname=host)
        self.sock.settimeout(timeout)
        key = base64.b64encode(os.urandom(16)).decode()
        req = [f"GET {path} HTTP/1.1", f"Host: {host}", "Upgrade: websocket",
               "Connection: Upgrade", f"Sec-WebSocket-Key: {key}",
               "Sec-WebSocket-Version: 13"] + [f"{k}: {v}" for k, v in headers.items()]
        self.sock.sendall(("\r\n".join(req) + "\r\n\r\n").encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = self.sock.recv(4096)
            if not chunk: raise ConnectionError("ws handshake chiuso")
            buf += chunk
        head, self.buf = buf.split(b"\r\n\r\n", 1)
        if b" 101" not in head.splitlines()[0]:
            status=head.splitlines()[0].decode(errors="replace"); hdrs={}
            for ln in head.splitlines()[1:]:
                if b":" in ln:
                    k,v=ln.split(b":",1); hdrs[k.strip().lower().decode()]=v.strip().decode(errors="replace")
            code=None
            # corpo errore puo' seguire header: leggi breve senza bloccare a lungo
            try:
                self.sock.settimeout(0.5); body=self.buf+self.sock.recv(4096)
                d=json.loads(body); errs=d.get("errors") or d.get("error") or []
                if isinstance(errs,dict): code=errs.get("code")
                elif errs: code=errs[0].get("code")
                code=code or d.get("internalCode") or d.get("code")
            except Exception: pass
            err=ConnectionError("ws handshake http "+(status.split()[1] if len(status.split())>1 else "?"))
            err.http=int(status.split()[1]) if len(status.split())>1 and status.split()[1].isdigit() else None
            err.code=code; err.retry_after=hdrs.get("retry-after"); err.cf_ray=hdrs.get("cf-ray")
            raise err
        self.lock = threading.Lock()
    def send(self, data, opcode=2):
        if isinstance(data, str): data = data.encode(); opcode = 1
        mask = os.urandom(4)
        n = len(data)
        hdr = bytes([0x80 | opcode])
        if n < 126: hdr += bytes([0x80 | n])
        elif n < 65536: hdr += bytes([0x80 | 126]) + struct.pack("!H", n)
        else: hdr += bytes([0x80 | 127]) + struct.pack("!Q", n)
        masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
        with self.lock:
            self.sock.sendall(hdr + mask + masked)
    def recv(self):
        def need(n):
            while len(self.buf) < n:
                chunk = self.sock.recv(65536)
                if not chunk: raise ConnectionError("ws chiuso")
                self.buf += chunk
            out, self.buf = self.buf[:n], self.buf[n:]
            return out
        b0, b1 = need(2)
        opcode, masked, n = b0 & 0x0F, b1 & 0x80, b1 & 0x7F
        if n == 126: n = struct.unpack("!H", need(2))[0]
        elif n == 127: n = struct.unpack("!Q", need(8))[0]
        mask = need(4) if masked else None
        payload = need(n)
        if mask: payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        if opcode == 9: self.send(payload, opcode=10); return self.recv()
        if opcode == 8:
            err = ConnectionError("ws close frame")
            err.close_code = struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else None
            err.close_reason = payload[2:120].decode(errors="replace") if len(payload) > 2 else ""
            raise err
        return opcode, payload
    def close(self):
        try: self.send(b"", opcode=8)
        except Exception: pass
        try: self.sock.close()
        except Exception: pass

class Nova3Session:
    """Streaming: feed PCM16 16k mono, partials/finals, speech_final."""
    def __init__(self):
        account, gateway, token = credentials()
        if not (account and token):
            raise RuntimeError("credenziale Workers AI assente")
        if not quota_ok() or not cf_budget.can_afford(14):
            raise RuntimeError("quota nova3 giornaliera raggiunta")
        # keyterm ripetuti: collaudo 16/12/2026, gateway li rifiuta in
        # silenzio (nessun transcript). KEYTERMS resta lista modificabile
        # per quando Cloudflare li supporterà; non inviarli ora.
        params = ("model=@cf/deepgram/nova-3&language=it&encoding=linear16"
                  "&sample_rate=16000&channels=1&interim_results=true"
                  f"&endpointing={CFG['endpointing_ms']}&punctuate=true&smart_format=true")
        path = f"/v1/{account}/{gateway}/workers-ai?{params}"
        _gate_open()
        try:
            self.ws = _WS("gateway.ai.cloudflare.com", path,
                          {"Authorization": f"Bearer {token}",
                           "cf-aig-collect-log-payload": "false"}, timeout=CFG["handshake_timeout_s"])
        except Exception as e:
            if getattr(e,"http",None)==429 or str(getattr(e,"code",None))=="3036":
                _record_429(getattr(e,"retry_after",None), code=getattr(e,"code",None),
                            cf_ray=getattr(e,"cf_ray",None), http=getattr(e,"http",None) or 429)
            raise
        _record_success()
        self.finals, self.partial = [], ""
        self.speech_final = threading.Event()
        self.error = None
        self.sent_seconds = 0.0
        self.started = time.time()
        self._closed = False
        self._last_feed = time.time()
        threading.Thread(target=self._reader, daemon=True).start()
        threading.Thread(target=self._keepalive, daemon=True).start()
    def _keepalive(self):
        # Una sola websocket per chiamata (429 a ogni riapertura turno,
        # 16/12): KeepAlive nei silenzi tra turni, niente audio fatturato.
        while not self._closed:
            time.sleep(CFG['keepalive_s'])
            if self._closed: return
            if time.time() - self._last_feed >= CFG['keepalive_s']:
                try: self.ws.send(json.dumps({"type": "KeepAlive"}))
                except Exception: return
    def _reader(self):
        try:
            while not self._closed:
                _op, payload = self.ws.recv()
                try: msg = json.loads(payload)
                except Exception: continue
                alt = ((msg.get("channel") or {}).get("alternatives") or [{}])[0]
                text = (alt.get("transcript") or "").strip()
                if msg.get("is_final"):
                    if text: self.finals.append(text)
                    self.partial = ""
                elif text:
                    self.partial = text
                if msg.get("speech_final"):
                    self.speech_final.set()
        except Exception as e:
            if not self._closed: self.error = e
            self.speech_final.set()
    def feed(self, pcm16_16k):
        self._last_feed = time.time()
        block=CFG["block_ms"]*32
        for i in range(0,len(pcm16_16k),block): self.ws.send(pcm16_16k[i:i+block])
        self.sent_seconds += len(pcm16_16k) / 2 / 16000.0
        if not quota_ok(self.sent_seconds):
            raise RuntimeError("quota nova3 raggiunta in sessione")
    def text(self):
        return " ".join(self.finals + ([self.partial] if self.partial else [])).strip()
    def finish_turn(self, wait=0.9):
        """Fine turno SENZA chiudere websocket: Finalize, raccogli, reset.
        La stessa sessione serve tutti i turni della chiamata."""
        try:
            self.ws.send(json.dumps({"type": "Finalize"}))
        except Exception:
            pass
        self.speech_final.wait(timeout=wait)
        if self.partial:
            time.sleep(0.4)
        parts = list(self.finals)
        if self.partial and self.partial not in parts:
            parts.append(self.partial)
        self.finals, self.partial = [], ""
        self.speech_final.clear()
        return " ".join(parts).strip()
    def finish(self, wait=0.35):
        """Chiude e ritorna testo finale; contabilizza secondi inviati."""
        text = self.finish_turn(wait=max(wait, 0.6))
        self.close()
        return text
    def close(self):
        if self._closed: return
        self._closed = True
        try: self.ws.send(json.dumps({"type": "CloseStream"}))
        except Exception: pass
        add_usage(self.sent_seconds); cf_budget.add('nova_seconds',self.sent_seconds)
        self.ws.close()

def status():
    account, gateway, token = credentials()
    _t, used = usage_today()
    return {"account_presente": bool(account), "gateway": gateway,
            "token_presente": bool(token), "secondi_oggi": used,
            "limite_secondi": DAILY_LIMIT_SECONDS}
