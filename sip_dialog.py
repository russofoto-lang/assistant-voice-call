"""Pure SIP dialog helpers (testable offline, no socket/credentials).

ACK rules implemented by callers (RFC 3261 13.2.2.4 / 17.1.1.3):
- ACK to a non-2xx final response (401/407): same CSeq number AND same
  Via branch as the INVITE it acknowledges (same transaction).
- ACK to a 2xx INVITE response: same CSeq number as the INVITE, but a
  NEW Via branch (new transaction), Request-URI = remote Contact,
  Route set = Record-Route of the 200 reversed, To tag from the 200.
  Incrementing the CSeq here makes the UAS ignore the ACK, retransmit
  the 200 and eventually BYE with Reason SIP;cause=408 "no ACK received".
"""
import re, threading


class Ack2xxCache:
    """Cache ACK 2xx identico per 200 ritrasmesso (delta Claude).

    Chiave (call_id, to_tag, invite_cseq): un 200 ripetuto rimanda gli
    stessi byte (stesso branch), non un ACK ricostruito. Svuotata al BYE.
    Thread-safe: main thread (primo 200) e reader SIP (200 ritrasmesso).
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._entry = None  # (key, ack_bytes_str)

    def get_or_build(self, key, builder):
        """(ack, resent): builder chiamato solo se chiave nuova/assente."""
        with self._lock:
            if self._entry is not None and self._entry[0] == key:
                return self._entry[1], True
            ack = builder()
            self._entry = (key, ack)
            return ack, False

    def replace(self, key, ack):
        """ACK sfidato (401/407) con auth nuova: sostituisce la cache."""
        with self._lock:
            self._entry = (key, ack)

    def clear(self):
        with self._lock:
            self._entry = None

    def __len__(self):
        with self._lock:
            return 1 if self._entry is not None else 0


def build_request(method, uri, *, user, domain, callee, local_ip, from_tag,
                  call_id, cseq, branch, extra_headers="", body="",
                  auth=None, to_tag=None):
    to_uri = callee if method in ("INVITE", "ACK", "BYE") else user
    to_line = f"To: <sip:{to_uri}@{domain}>"
    if to_tag:
        to_line += f";tag={to_tag}"
    lines = [
        f"{method} {uri} SIP/2.0",
        f"Via: SIP/2.0/TLS {local_ip}:5061;branch={branch};rport",
        "Max-Forwards: 70",
        f'From: "Assistant" <sip:{user}@{domain}>;tag={from_tag}',
        to_line,
        f"Call-ID: {call_id}",
        f"CSeq: {cseq} {method}",
        f"Contact: <sip:{user}@{local_ip}:5061;transport=tls>",
        "User-Agent: AssistantVoiceCall/1.0",
    ]
    if auth:
        lines.append(auth)
    if extra_headers:
        lines += [l for l in extra_headers.splitlines() if l.strip()]
    lines.append(f"Content-Length: {len(body.encode())}")
    return "\r\n".join(lines) + "\r\n\r\n" + body


def parse_record_route_entries(headers):
    """Record-Route entries in order, splitting comma lists outside <>."""
    entries = []
    for value in re.findall(r"(?im)^Record-Route:\s*(.+)$", headers):
        depth, cur = 0, ""
        for ch in value.strip():
            if ch == "<":
                depth += 1
            elif ch == ">":
                depth = max(0, depth - 1)
            if ch == "," and depth == 0:
                if cur.strip():
                    entries.append(cur.strip())
                cur = ""
            else:
                cur += ch
        if cur.strip():
            entries.append(cur.strip())
    return entries


def route_headers_from(record_routes):
    """UAC route set: Record-Route of the 2xx, reversed (RFC 3261 12.1.2)."""
    return "\r\n".join(f"Route: {r}" for r in reversed(record_routes))


def parse_cseq(headers):
    m = re.search(r"(?im)^CSeq:\s*(\d+)\s+(\S+)", headers)
    return (int(m.group(1)), m.group(2).upper()) if m else (None, None)


def build_dialog_response(request_headers, *, local_tag, contact_uri,
                          body=""):
    """200 OK to an in-dialog request (re-INVITE/UPDATE/BYE/OPTIONS).

    Echoes Via(s), From, To (adding our local tag if absent), Call-ID,
    CSeq and Record-Route, so the peer's ACK to a re-INVITE 200 gets a
    correct route set. UPDATE/BYE/OPTIONS need no ACK.
    """
    echo = []
    for line in request_headers.splitlines()[1:]:
        low = line.lower()
        if low.startswith(("via:", "from:", "call-id:", "cseq:",
                           "record-route:")):
            echo.append(line.strip())
        elif low.startswith("to:"):
            to = line.strip()
            if "tag=" not in to:
                to += f";tag={local_tag}"
            echo.append(to)
    extra = [f"Contact: <{contact_uri}>",
             "Allow: INVITE, ACK, BYE, UPDATE, OPTIONS, CANCEL"]
    if body:
        extra.append("Content-Type: application/sdp")
    return ("SIP/2.0 200 OK\r\n" + "\r\n".join(echo + extra) +
            f"\r\nContent-Length: {len(body.encode())}\r\n\r\n" + body)
