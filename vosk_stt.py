"""Client worker Vosk persistente: fallback locale primario quando Nova
429/cooldown. Preload prima dello squillo (thread, nice 10 nel worker),
streaming feed durante l'ascolto con parziali, confidence a fine turno.
Ambiente isolato stt-bench/venv, modello small-it gia' benchmarkato."""
import base64, json, os, subprocess, threading, time
_HERE = os.path.dirname(os.path.abspath(__file__))
VOSK_PY = os.environ.get("VOSK_PY", os.path.join(_HERE, "stt-bench/venv/bin/python"))
VOSK_SCRIPT = os.path.join(_HERE, "vosk_worker.py")
# sotto questa confidence media parola -> incerta, secondo fallback whisper
CONF_MIN = float(os.environ.get("VOSK_CONF_MIN", "0.65"))
_COMMAND_WORDS = {"si", "no", "annulla", "aspetta", "confermo", "ok",
                  "procedi", "ripeti", "grazie", "chiudi"}

def vosk_uncertain(text, confidence, speech_seconds=0.0):
    """True -> non fidarsi: passa a whisper small. Guard falsi comandi:
    parola-comando singola da enunciato lungo = probabile falso comando."""
    t = (text or "").strip().lower()
    if not t:
        return True
    if confidence is not None and confidence < CONF_MIN:
        return True
    import unicodedata
    t = "".join(c for c in unicodedata.normalize("NFKD", t)
                if not unicodedata.combining(c))
    words = t.split()
    if len(words) <= 2 and speech_seconds > 2.5 and \
            any(w.strip(".,!?") in _COMMAND_WORDS for w in words):
        return True
    return False

class VoskWorker:
    def __init__(self):
        self.proc = None; self.ready = threading.Event()
        self.lock = threading.Lock(); self.load_seconds = None
        self._starting = False
    def start(self):
        with self.lock:
            if self.proc is not None or self._starting:
                return
            self._starting = True
        threading.Thread(target=self._spawn, daemon=True).start()
    def _spawn(self):
        try:
            self.proc = subprocess.Popen([VOSK_PY, VOSK_SCRIPT],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL, text=True, bufsize=1)
            info = json.loads(self.proc.stdout.readline())
            self.load_seconds = info.get("load_seconds")
            print(f"vosk worker pronto (modello caricato in "
                  f"{self.load_seconds}s, precaricato)", flush=True)
        except Exception as e:
            print("vosk worker non partito:", e, flush=True); self.proc = None
        finally:
            self._starting = False; self.ready.set()
    def _rpc(self, req, timeout=30):
        if not self.ready.wait(timeout=timeout):
            raise RuntimeError("vosk worker non pronto")
        with self.lock:
            if self.proc is None or self.proc.poll() is not None:
                raise RuntimeError("vosk worker assente")
            self.proc.stdin.write(json.dumps(req) + "\n"); self.proc.stdin.flush()
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("vosk worker chiuso")
            resp = json.loads(line)
            if "error" in resp:
                raise RuntimeError("vosk worker: " + str(resp["error"]))
            return resp
    def session(self):
        """Nuova sessione turno; None se worker assente."""
        self.start()
        try:
            self._rpc({"cmd": "start"}, timeout=15)
            return VoskSession(self)
        except Exception as e:
            print("vosk sessione KO:", e, flush=True); return None
    def transcribe_pcm16(self, pcm16):
        """One-shot (simulatore/test): feed a chunk 0,25s + finish."""
        s = self.session()
        if s is None:
            raise RuntimeError("vosk non disponibile")
        for i in range(0, len(pcm16), 8000):
            s.feed(pcm16[i:i + 8000])
        return s.finish()

class VoskSession:
    def __init__(self, worker):
        self.worker = worker; self.partial = ""; self.fed = 0
    def feed(self, pcm16):
        if not pcm16:
            return self.partial
        r = self.worker._rpc({"cmd": "feed",
            "pcm_b64": base64.b64encode(pcm16).decode()}, timeout=10)
        self.fed += len(pcm16); self.partial = r.get("partial", "")
        return self.partial
    def finish(self):
        return self.worker._rpc({"cmd": "finish"}, timeout=15)

_VOSK = VoskWorker()
def preload_vosk():
    """Da chiamare prima/durante lo squillo: non blocca il greeting."""
    _VOSK.start()
def vosk_session():
    return _VOSK.session()
def transcribe_vosk_pcm16(pcm16):
    return _VOSK.transcribe_pcm16(pcm16)
