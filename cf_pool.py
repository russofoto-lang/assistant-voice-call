"""Pool HTTP/1.1 keep-alive verso api.cloudflare.com (stdlib only).

urllib non riusa connessioni: ogni turno LLM rifaceva TCP+TLS+CONNECT
(100-300ms). Qui: 2 connessioni calde via proxy egress CONNECT + TLS,
riusate tra turni; la seconda serve alla richiesta hedge in parallelo.
Token SOLO da variabile d'ambiente CF_API_TOKEN:
mai token in codice/file/log.
"""
import base64, http.client, json, os, queue, socket, ssl, sys, threading
from urllib.parse import urlparse, unquote

HOST = "api.cloudflare.com"
_CTX = ssl.create_default_context()
_POOL = queue.LifoQueue()
_MAX = 2
_lock = threading.Lock()
_open_count = 0

def _token():
    token = os.environ.get("CF_API_TOKEN", "")
    if not token:
        raise RuntimeError("CF_API_TOKEN non impostata")
    return token

def _connect(timeout=8):
    """Socket TLS verso HOST via CONNECT del proxy egress (se presente)."""
    proxy = (os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY")
             or os.environ.get("all_proxy") or "")
    if proxy:
        p = urlparse(proxy)
        raw = socket.create_connection((p.hostname, p.port or 3128), timeout=timeout)
        raw.settimeout(timeout)
        lines = [f"CONNECT {HOST}:443 HTTP/1.1", f"Host: {HOST}:443"]
        if p.username:
            cred = f"{unquote(p.username)}:{unquote(p.password or '')}"
            lines.append("Proxy-Authorization: Basic "
                         + base64.b64encode(cred.encode()).decode())
        raw.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
        buf = b""
        while b"\r\n\r\n" not in buf:
            chunk = raw.recv(4096)
            if not chunk:
                raise ConnectionError("proxy CONNECT chiuso")
            buf += chunk
        head, rest = buf.split(b"\r\n\r\n", 1)
        if b" 200" not in head.splitlines()[0] or rest:
            raise ConnectionError("proxy CONNECT rifiutato")
    else:
        raw = socket.create_connection((HOST, 443), timeout=timeout)
    return _CTX.wrap_socket(raw, server_hostname=HOST)

def _new(timeout=8):
    global _open_count
    c = http.client.HTTPSConnection(HOST, 443, timeout=timeout, context=_CTX)
    c.sock = _connect(timeout)
    with _lock:
        _open_count += 1
    return c

def _get(timeout=8):
    try:
        return _POOL.get_nowait()
    except queue.Empty:
        return _new(timeout)

def _put(c):
    if _POOL.qsize() < _MAX:
        _POOL.put(c)
    else:
        c.close()

def pool_size():
    return _POOL.qsize()

def warm(n=2):
    """Apre n connessioni TLS e le lascia nel pool (GET verify, 0 neuroni).
    Da chiamare alla creazione chiamata, in background."""
    done = []
    def one():
        try:
            c = _new(timeout=5)
            c.request("GET", "/client/v4/user/tokens/verify",
                      headers={"Authorization": f"Bearer {_token()}",
                               "User-Agent": "curl/8.0"})
            r = c.getresponse(); r.read()
            _put(c); done.append(True)
        except Exception:
            done.append(False)
    ts = [threading.Thread(target=one, daemon=True) for _ in range(n)]
    for t in ts: t.start()
    for t in ts: t.join(6)
    return sum(done)

_STALE = (http.client.RemoteDisconnected, http.client.CannotSendRequest,
          BrokenPipeError, ConnectionResetError, ssl.SSLError,
          ConnectionError, TimeoutError, socket.timeout)

class CfHttpError(RuntimeError):
    def __init__(self, status, code=None, retry_after=None, cf_ray=None):
        super().__init__(f"cloudflare http {status} code {code}")
        self.http = status; self.code = code
        self.retry_after = retry_after; self.cf_ray = cf_ray

def stream_llm(account, model, payload, timeout=15, cancel=None):
    """Yield righe SSE (bytes). Connessione rimessa nel pool solo se
    stream finito pulito; cancellato/errore -> chiusa (non riusabile).
    Retry 1x solo su connessione stale prima della risposta."""
    body = json.dumps(payload).encode()
    path = f"/client/v4/accounts/{account}/ai/run/{model}"
    hdr = {"Authorization": f"Bearer {_token()}",
           "Content-Type": "application/json",
           "cf-aig-collect-log-payload": "false", "User-Agent": "curl/8.0"}
    c = r = None
    for attempt in (0, 1):
        c = _get(timeout)
        try:
            c.sock.settimeout(timeout)
            c.request("POST", path, body=body, headers=hdr)
            r = c.getresponse()
            break
        except _STALE:
            c.close(); c = None
            if attempt:
                raise
    if r.status != 200:
        raw = r.read(); _put(c)
        code = None
        try:
            d = json.loads(raw.decode(errors="replace"))
            code = (d.get("errors") or [{}])[0].get("code")
        except Exception:
            pass
        raise CfHttpError(r.status, code, r.getheader("Retry-After"),
                          r.getheader("CF-Ray"))
    clean = False
    try:
        while True:
            if cancel is not None and cancel.is_set():
                return  # cancellato: connessione NON riusabile
            line = r.readline()
            if not line:
                clean = True; return
            yield line
            if line.strip() == b"data: [DONE]":
                r.read(); clean = True; return
    finally:
        if clean:
            _put(c)
        else:
            c.close()
