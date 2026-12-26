#!/usr/bin/env python3
"""Conversazione vocale in chiamata per sip_call.py.

Pipeline locale, nessuna spesa nuova:
  SRTP in arrivo (SDES AES_CM_128_HMAC_SHA1_80/32) -> PCMU/PCMA -> VAD
  energia -> faster-whisper small italiano (venv proprio, modello scaricato) -> cervello semplice contestuale (o comando
  esterno CALL_BRAIN_CMD) -> TTS italiano (comando TTS_CMD) -> SRTP.

Limite dichiarato: una coda asincrona esterna risponde in minuti,
non e' un LLM in tempo reale; senza un
CALL_BRAIN_CMD collegato in sicurezza il cervello e' a regole semplici
e la trascrizione non viene salvata di default. Nessuna chiave/segreto
viene loggato: a=crypto answer mai stampata.
"""
import audioop, base64, hashlib, hmac, json, os, queue, re, struct
import subprocess, sys, tempfile, threading, time, unicodedata, wave
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
def _tz_name(): return os.environ.get("CALL_TIMEZONE","Europe/Rome")
def _tz():
    try: return ZoneInfo(_tz_name())
    except Exception: return ZoneInfo("Europe/Rome")
def _lang(): return os.environ.get("CALL_LANGUAGE","it")

_HERE = os.path.dirname(os.path.abspath(__file__))

# ---------------- SRTP (SDES, AES-CM-128, HMAC-SHA1) ----------------

def _aes_ecb(key, block):
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    e = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return e.update(block) + e.finalize()

class SrtpContext:
    """Un contesto per direzione: master key+salt da SDES inline."""

    def __init__(self, master_key, master_salt, auth_tag_len=10):
        if len(master_key) != 16 or len(master_salt) != 14:
            raise ValueError("SDES key/salt length")
        self.master, self.salt = master_key, master_salt
        self.auth_tag_len = auth_tag_len
        self.sess_key = self._derive(0x00, 16)
        self.sess_auth = self._derive(0x01, 20)
        self.sess_salt = self._derive(0x02, 14)
        self._roc = {}      # ssrc -> rollover counter stimato
        self._last_seq = {} # ssrc -> ultimo seq visto

    def _derive(self, label, length):
        x = bytearray(16); x[:14] = self.salt; x[7] ^= label
        out, ctr = b"", 0
        while len(out) < length:
            out += _aes_ecb(self.master, bytes(x[:14]) + struct.pack("!H", ctr))
            ctr += 1
        return out[:length]

    def _keystream(self, ssrc, index, length):
        iv = bytearray(16); iv[:14] = self.sess_salt
        for i, b in enumerate(struct.pack("!I", ssrc)):
            iv[4 + i] ^= b
        for i, b in enumerate(struct.pack("!Q", index << 16)):
            iv[8 + i] ^= b
        out, ctr = b"", 0
        while len(out) < length:
            out += _aes_ecb(self.sess_key, bytes(iv[:14]) + struct.pack("!H", ctr))
            ctr += 1
        return out[:length]

    def encrypt(self, header, payload, seq, ssrc, roc=0):
        index = (roc << 16) | seq
        ks = self._keystream(ssrc, index, len(payload))
        enc = bytes(a ^ b for a, b in zip(payload, ks))
        auth = hmac.new(self.sess_auth, header + enc + struct.pack("!I", roc),
                        hashlib.sha1).digest()[:self.auth_tag_len]
        return header + enc + auth

    def _estimate_roc(self, ssrc, seq):
        last = self._last_seq.get(ssrc)
        roc = self._roc.get(ssrc, 0)
        if last is not None and seq < last - 32768:
            roc += 1
        elif last is not None and seq > last + 32768 and roc > 0:
            roc -= 1
        self._roc[ssrc] = roc
        if last is None or (seq - last) % 65536 < 32768:
            self._last_seq[ssrc] = seq
        return roc

    def decrypt(self, packet):
        """-> (header_dict, payload_plain) o None se auth/formato KO."""
        if len(packet) < 12 + self.auth_tag_len:
            return None
        v = packet[0] >> 6
        if v != 2:
            return None
        pt = packet[1] & 0x7F
        seq, ts, ssrc = struct.unpack("!HII", packet[2:12])
        cc = packet[0] & 0x0F
        hdr_len = 12 + 4 * cc
        if packet[0] & 0x10:  # extension
            if len(packet) < hdr_len + 4:
                return None
            ext_words = struct.unpack("!H", packet[hdr_len + 2:hdr_len + 4])[0]
            hdr_len += 4 + 4 * ext_words
        if len(packet) < hdr_len + self.auth_tag_len:
            return None
        header = packet[:hdr_len]
        enc = packet[hdr_len:-self.auth_tag_len] if self.auth_tag_len else packet[hdr_len:]
        tag = packet[-self.auth_tag_len:] if self.auth_tag_len else b""
        roc = self._estimate_roc(ssrc, seq)
        expect = hmac.new(self.sess_auth, header + enc + struct.pack("!I", roc),
                          hashlib.sha1).digest()[:self.auth_tag_len]
        if self.auth_tag_len and not hmac.compare_digest(tag, expect):
            return None
        ks = self._keystream(ssrc, (roc << 16) | seq, len(enc))
        plain = bytes(a ^ b for a, b in zip(enc, ks))
        # padding RTP
        if packet[0] & 0x20 and plain:
            pad = plain[-1]
            if 0 < pad <= len(plain):
                plain = plain[:-pad]
        return {"pt": pt, "seq": seq, "ts": ts, "ssrc": ssrc,
                "marker": bool(packet[1] & 0x80)}, plain

def parse_answer_crypto(sdp):
    """Estrae (SrtpContext peer, suite) da a=crypto answer. Mai loggare."""
    m = re.search(r"a=crypto:\d+\s+(AES_CM_128_HMAC_SHA1_(80|32))\s+inline:([A-Za-z0-9+/=]+)", sdp)
    if not m:
        return None, None
    raw = base64.b64decode(m.group(3))
    if len(raw) < 30:
        return None, None
    tag_len = 10 if m.group(2) == "80" else 4
    return SrtpContext(raw[:16], raw[16:30], auth_tag_len=tag_len), m.group(1)

# ---------------- audio / VAD ----------------

def pcmu_to_pcm16(payload):
    return audioop.ulaw2lin(payload, 2)

def pcma_to_pcm16(payload):
    return audioop.alaw2lin(payload, 2)

def clip_pcm16(pcm16):
    """Clamp -32767..32767: picco 32768 = campione -32768 (ribaltamento
    float->int16 senza limitazione, diagnosi Claude 16/12). Stesso
    buffer clippato va a VAD/Azure/Vosk/Whisper."""
    if not pcm16 or b"\x00\x80" not in pcm16:
        return pcm16
    import array
    a = array.array("h"); a.frombytes(pcm16[:len(pcm16)//2*2])
    for i, v in enumerate(a):
        if v < -32767:
            a[i] = -32767
    return a.tobytes()

class VadUtterance:
    """Raccoglie PCM16 8kHz finche' silenzio >= end_silence dopo parlato.

    Soglie pensate per voce telefonica 8kHz a basso livello (collaudo
    16/12/2026: soglia 350 troppo alta, Owner non ascoltato): soglia
    base 160, noise floor adattivo, pre-roll 0.3s per non tagliare
    l'attacco della prima parola."""

    def __init__(self, end_silence=0.3, min_speech=0.25, max_seconds=30.0,
                 rms_threshold=160, preroll_seconds=0.3):
        self.end_silence, self.min_speech = end_silence, min_speech
        self.max_seconds, self.rms_threshold = max_seconds, rms_threshold
        self.preroll_frames = max(1, int(preroll_seconds / 0.02))
        self.frames = []
        self.preroll = []
        self.speech_seconds = 0.0
        self.silence_run = 0.0
        self.started = False
        self.noise_floor = 60.0
        self.rms_max = 0
        self.rms_sum = 0
        self.rms_count = 0
        self.last_voice_at = None  # perf_counter ultimo frame voce

    def feed(self, pcm16, seconds=0.02):
        """True quando l'enunciato e' completo."""
        rms = audioop.rms(pcm16, 2) if pcm16 else 0
        self.rms_max = max(self.rms_max, rms)
        self.rms_sum += rms; self.rms_count += 1
        threshold = max(self.rms_threshold, self.noise_floor * 2.5)
        is_speech = rms > threshold
        if not self.started:
            self.preroll.append(pcm16)
            del self.preroll[:-self.preroll_frames]
            if not is_speech:
                self.noise_floor = 0.95 * self.noise_floor + 0.05 * rms
                return False
            self.started = True
            self.last_voice_at = time.perf_counter()
            self.frames.extend(self.preroll)
            self.preroll = []
            self.speech_seconds += seconds
            return False
        self.frames.append(pcm16)
        if is_speech:
            self.speech_seconds += seconds
            self.silence_run = 0.0
            self.last_voice_at = time.perf_counter()
        elif rms > 80:
            # isteresi: pausa naturale intra-frase (frame deboli) conta
            # meta': silenzio VAD 300ms senza falsi tagli sulle pause
            # brevi tra parole (test 16/12: taglio a 1.24s senza)
            self.silence_run += seconds * 0.5
        else:
            self.silence_run += seconds
        total = len(self.frames) * seconds
        if self.speech_seconds >= self.min_speech and \
                self.silence_run >= self.end_silence:
            return True
        return total >= self.max_seconds

    def pcm16(self):
        return b"".join(self.frames)

    def stats(self):
        return {"rms_max": self.rms_max,
                "rms_mean": round(self.rms_sum / self.rms_count) if self.rms_count else 0,
                "noise_floor": round(self.noise_floor),
                "speech_seconds": round(self.speech_seconds, 2),
                "duration_seconds": round(len(self.frames) * 0.02, 2)}

DTMF_EVENTS = {0:"0",1:"1",2:"2",3:"3",4:"4",5:"5",6:"6",7:"7",8:"8",9:"9",
               10:"*",11:"#",12:"A",13:"B",14:"C",15:"D"}

def parse_dtmf(payload):
    if len(payload) < 4:
        return None, False
    event = payload[0] & 0x1F
    end = bool(payload[1] & 0x80)
    return DTMF_EVENTS.get(event), end

# ---------------- trascrizione / TTS / cervello ----------------

WHISPER_PY = os.environ.get("WHISPER_PY", sys.executable)
WHISPER_SCRIPT = os.path.join(_HERE, "transcribe_call.py")

def write_wav(path, pcm16, rate=8000):
    with wave.open(path, "wb") as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(rate)
        w.writeframes(pcm16)

HALLUCINATIONS = (
    "sottotitoli", "qtss", "grazie per aver guardato",
    "grazie per la visione", "iscriviti al canale", "amara.org",
    "sottotitoli e revisione", "revisione a cura di",
)

def filter_hallucination(text):
    """Testo vuoto se e' una nota allucinazione whisper su silenzio."""
    t = text.strip().lower()
    if not t:
        return ""
    if any(h in t for h in HALLUCINATIONS):
        print("whisper: allucinazione scartata:", text, flush=True)
        return ""
    return text.strip()

def normalize_pcm16(pcm16, target_peak=26000, max_gain=12.0):
    """Gain verso picco -2dB con tetto: voce telefonica bassa -> whisper.
    Ritorna (pcm, gain_applicato)."""
    if not pcm16:
        return pcm16, 1.0
    peak = audioop.max(pcm16, 2)
    if peak <= 0:
        return pcm16, 1.0
    gain = min(max_gain, target_peak / peak)
    if gain <= 1.05:
        return pcm16, 1.0
    return clip_pcm16(audioop.mul(pcm16, 2, gain)), round(gain, 2)


def measure_pcm16(pcm16):
    """Picco/RMS in dBFS per diagnostica volume (voce bassa 16/12)."""
    import math
    if not pcm16:
        return {"peak": 0, "rms": 0, "peak_dbfs": None, "rms_dbfs": None}
    peak, rms = audioop.max(pcm16, 2), audioop.rms(pcm16, 2)
    db = lambda v: round(20 * math.log10(v / 32768.0), 1) if v else None
    return {"peak": peak, "rms": rms, "peak_dbfs": db(peak), "rms_dbfs": db(rms)}

def normalize_output_pcm16(pcm16, target_rms=5500, max_gain_db=8.0):
    """Loudness uscita: RMS TTS misurato ~-20dBFS con picco gia' -1dBFS,
    quindi gain semplice clipperebbe. Gain verso RMS -15.5dBFS (max +8dB)
    + soft limiter tanh sopra 0.7 FS: volume percepito su, niente
    clipping duro. Ritorna (pcm, stats prima/dopo)."""
    import array, math
    before = measure_pcm16(pcm16)
    if not pcm16 or before["rms"] <= 0:
        return pcm16, {"prima": before, "dopo": before, "gain_db": 0.0}
    gain = min(10 ** (max_gain_db / 20.0), target_rms / before["rms"])
    if gain <= 1.02:
        return pcm16, {"prima": before, "dopo": before, "gain_db": 0.0}
    samples = array.array("h"); samples.frombytes(pcm16)
    knee, ceil = 0.7 * 32768, 29000.0  # headroom: decode opus overshoot clippava
    out = array.array("h")
    for v in samples:
        x = v * gain
        if abs(x) > knee:  # soft knee: comprime solo le creste
            excess = abs(x) - knee
            x = math.copysign(knee + (ceil - knee) * math.tanh(excess / (ceil - knee)), x)
        out.append(max(-32767, min(32767, int(x))))
    pcm = out.tobytes()
    return pcm, {"prima": before, "dopo": measure_pcm16(pcm),
                 "gain_db": round(20 * math.log10(gain), 1)}

class WhisperWorker:
    """Processo whisper persistente: modello precaricato una volta.

    start() e' non bloccante (thread): il caricamento avviene mentre
    il telefono squilla / durante il saluto. transcribe() aspetta il
    ready solo se serve. Se il worker muore, si ripiega sul vecchio
    subprocess singolo (lento ma funzionante)."""

    def __init__(self):
        self.proc = None
        self.ready = threading.Event()
        self.lock = threading.Lock()
        self.load_seconds = None

    def start(self):
        if self.proc is not None:
            return
        threading.Thread(target=self._spawn, daemon=True).start()

    def _spawn(self):
        try:
            self.proc = subprocess.Popen(
                [WHISPER_PY, WHISPER_SCRIPT, "--worker"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                stderr=None, text=True, bufsize=1)
            line = self.proc.stdout.readline()
            info = json.loads(line)
            self.load_seconds = info.get("load_seconds")
            print(f"whisper worker pronto (modello caricato in "
                  f"{self.load_seconds}s, precaricato)", flush=True)
        except Exception as e:
            print("whisper worker non partito, fallback subprocess:", e,
                  flush=True)
            self.proc = None
        finally:
            self.ready.set()

    def transcribe_wav(self, wav, lang="it", timeout=60):
        self.start()
        if not self.ready.wait(timeout=timeout):
            raise RuntimeError("whisper worker non pronto")
        with self.lock:
            if self.proc is None or self.proc.poll() is not None:
                raise RuntimeError("whisper worker assente")
            self.proc.stdin.write(json.dumps({"wav": wav, "lang": lang}) + "\n")
            self.proc.stdin.flush()
            line = self.proc.stdout.readline()
            if not line:
                raise RuntimeError("whisper worker chiuso")
            resp = json.loads(line)
            if "error" in resp:
                raise RuntimeError("whisper worker: " + resp["error"])
            return resp["text"]

    def close(self):
        if self.proc is not None and self.proc.poll() is None:
            try:
                self.proc.stdin.close(); self.proc.terminate()
            except Exception:
                pass
        self.proc = None

_WHISPER = WhisperWorker()

def preload_whisper():
    """Da chiamare appena possibile (prima/durante lo squillo)."""
    _WHISPER.start()

def transcribe_pcm16(pcm16, rate=8000, timeout=120):
    """faster-whisper small italiano locale, audio normalizzato.
    Via worker persistente; fallback subprocess singolo."""
    pcm16, gain = normalize_pcm16(pcm16)
    print(f"whisper: gain normalizzazione x{gain}, "
          f"durata {len(pcm16)/2/rate:.1f}s", flush=True)
    with tempfile.TemporaryDirectory() as td:
        wav = os.path.join(td, "utterance.wav")
        write_wav(wav, pcm16, rate)
        try:
            return filter_hallucination(_WHISPER.transcribe_wav(wav, _lang()))
        except Exception as e:
            print("whisper worker KO, fallback subprocess:", e, flush=True)
        out = subprocess.run([WHISPER_PY, WHISPER_SCRIPT, wav, _lang()],
                             capture_output=True, text=True, timeout=timeout)
        if out.stderr.strip():
            print(out.stderr.strip(), flush=True)
        if out.returncode != 0:
            raise RuntimeError(f"whisper failed: {out.stderr[-300:]}")
        return filter_hallucination(out.stdout.strip())

_TTS_CACHE = {}
_PCMU_CACHE = {}  # testo -> (mulaw normalizzato, stats volume)

def tts_pcm16_8k(text, timeout=90, rate=8000):
    """TTS italiano -> PCM16 mono rate Hz (cache per frase+rate)."""
    key = hashlib.sha256(f"{rate}:{text}".encode()).hexdigest()
    if key in _TTS_CACHE:
        return _TTS_CACHE[key]
    cache_dir = os.path.join(_HERE, "tts-cache")
    os.makedirs(cache_dir, exist_ok=True)
    wav_path = os.path.join(cache_dir, key + ".wav")
    if not os.path.exists(wav_path):
        mp3 = wav_path + ".mp3"
        subprocess.run([os.environ.get("TTS_CMD","tts"), "--text", text,
                        "--voice", os.environ.get("TTS_VOICE","default"), "--language", _lang(),
                        "--speed", "112", "--output", mp3],
                       check=True, capture_output=True, timeout=timeout)
        subprocess.run(["ffmpeg", "-v", "error", "-y", "-i", mp3,
                        "-ac", "1", "-ar", str(rate), "-sample_fmt", "s16", wav_path],
                       check=True, capture_output=True, timeout=60)
        os.unlink(mp3)
    with wave.open(wav_path) as w:
        pcm = w.readframes(w.getnframes())
    _TTS_CACHE[key] = pcm
    return pcm

_TTS_PROC=None;_TTS_PROC_LOCK=threading.Lock()
def tts_prespawn():
    """Pre-avvia processo TTS in attesa testo su stdin (warm a inizio
    chiamata e dopo ogni uso). Ritorna True se pronto."""
    global _TTS_PROC
    with _TTS_PROC_LOCK:
        if _TTS_PROC is not None and _TTS_PROC.poll() is None:
            return True
        try:
            _TTS_PROC=subprocess.Popen([os.environ.get("TTS_CMD","tts"),"--text-stdin",
                "--voice",os.environ.get("TTS_VOICE","default"),"--language",_lang(),"--speed","112",
                "--stream","--format","wav"],stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
            return True
        except Exception:
            _TTS_PROC=None;return False
def _tts_take_prespawn(text):
    global _TTS_PROC
    with _TTS_PROC_LOCK:
        proc,_TTS_PROC=_TTS_PROC,None
    if proc is None or proc.poll() is not None:
        return None
    try:
        proc.stdin.write(text.encode());proc.stdin.close()
        return proc
    except Exception:
        try:proc.kill()
        except Exception:pass
        return None

def tts_stream_pcm16(text,rate=48000):
    """TTS WAV streaming: primo PCM ~0.8s vs synth completa ~2.5s.
    Yield PCM16 mono al rate richiesto; assembla cache a fine stream."""
    key=hashlib.sha256(f"{rate}:{text}".encode()).hexdigest()
    if key in _TTS_CACHE:
        yield _TTS_CACHE[key];return
    proc=_tts_take_prespawn(text)
    if proc is None:
        proc=subprocess.Popen([os.environ.get("TTS_CMD","tts"),"--text",text,"--voice",os.environ.get("TTS_VOICE","default"),
            "--language",_lang(),"--speed","112","--stream","--format","wav"],
            stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    threading.Thread(target=tts_prespawn,daemon=True).start()  # prossimo caldo
    header=proc.stdout.read(44)
    if len(header)<44 or header[:4]!=b"RIFF":
        proc.kill();raise RuntimeError("tts stream header invalido")
    src_rate=struct.unpack("<I",header[24:28])[0] or 24000
    state=None;full=bytearray();buf=bytearray()
    try:
        while True:
            chunk=proc.stdout.read(9600)  # ~200ms a 24k
            if not chunk:break
            buf.extend(chunk)
            usable=len(buf)//2*2
            if usable<9600 and len(chunk)==9600:continue
            raw=bytes(buf[:usable]);del buf[:usable]
            pcm,state=audioop.ratecv(raw,2,1,src_rate,rate,state)
            pcm=clip_pcm16(audioop.mul(pcm,2,1.7))
            full.extend(pcm);yield pcm
        if buf:
            pcm,state=audioop.ratecv(bytes(buf),2,1,src_rate,rate,state)
            pcm=clip_pcm16(audioop.mul(pcm,2,1.7));full.extend(pcm);yield pcm
    finally:
        try:proc.wait(timeout=5)
        except Exception:proc.kill()
    if full:_TTS_CACHE[key]=bytes(full)

# ---------------- cervello: intent, sicurezza, memoria ----------------
# Regola dura (16/12/2026): in chiamata NON esistono approvazioni.
# "si'"/"no" valgono solo come conferma/negazione conversazionale se
# sono l'intero enunciato breve e pertinente; qualsiasi operazione
# (invia, cancella, sposta, approva...) viene bloccata dal tool layer
# e rimandata alla scheda nell'app.

def _safe_text(v):
    """Qualsiasi tipo -> str. Root cause bug str+int (12:25): chunk LLM
    e usage arrivavano come int/str/list/dict e venivano sommati o
    concatenati senza coercizione. Qui ogni confine passa da _safe_text
    / _safe_int: int, float, bool, list, tuple, set, dict, bytes, None
    e vuoti non possono piu' far crashare il cervello."""
    if v is None: return ""
    if isinstance(v,str): return v
    if isinstance(v,bool): return "si" if v else "no"
    if isinstance(v,(int,float)): return str(v)
    if isinstance(v,bytes):
        try: return v.decode("utf-8","ignore")
        except Exception: return ""
    if isinstance(v,(list,tuple,set)):
        return " ".join(x for x in (_safe_text(i) for i in v) if x)
    if isinstance(v,dict):
        for k in ("text","testo","response","content","risposta","message","oggetto","subject"):
            if k in v and _safe_text(v[k]): return _safe_text(v[k])
        return ""
    return str(v)

def _safe_int(v,default=0):
    """int da int/float/str numerica/list/dict token; None/vuoti -> default."""
    try:
        if v is None or isinstance(v,bool): return int(default)
        if isinstance(v,int): return v
        if isinstance(v,float): return int(v)
        if isinstance(v,str):
            m=re.search(r"-?\d+",v); return int(m.group()) if m else int(default)
        if isinstance(v,(list,tuple)):
            return _safe_int(v[0],default) if v else int(default)
        if isinstance(v,dict):
            for k in ("prompt_tokens","completion_tokens","total_tokens","tokens","ms","first_token_ms"):
                if k in v: return _safe_int(v[k],default)
            return int(default)
    except Exception: return int(default)
    return int(default)

def _flag(name,default=True):
    try:
        from call_config import FLAGS
        return bool(FLAGS.get(str(name),default))
    except Exception: return bool(default)

try:
    from latency import Chunker,end_silence_ms,speculation_valid,hedged_token_stream,FILLERS,match_fast_intent,route_topic
except Exception:
    Chunker=None
def _lat_cfg():
    try:
        from call_config import LATENCY;return LATENCY
    except Exception:return {"filler_ms":700,"hedge_ms":1000,"spec_silence_ms":300,"llm_max_tokens":90,"llm_temperature":0.3,"primary_model":"@cf/meta/llama-3.1-8b-instruct-fast","backup_model":"@cf/google/gemma-4-26b-a4b-it"}
def stt_engine_order():
    """Ordine motori STT auto: Azure F0 -> Vosk locale -> Whisper locale.
    Nova in cooldown 429: solo su richiesta esplicita --stt nova."""
    order=[]
    if _flag("azure",True): order.append("azure")
    if _flag("vosk",True): order.append("vosk")
    if _flag("whisper_turbo",False): order.append("whisper-turbo")
    if _flag("local_whisper",True): order.append("whisper-locale")
    return order

SIMPLE_INTENTS={"motivo","data","ora","giorno","ripeti","approfondisci",
 "email","calendario","whatsapp","attesa","chiudi"}
def _race_cfg():
    try:
        from call_config import AZURE_RACE; return AZURE_RACE
    except Exception:
        return {"deadline_ms":500,"complex_deadline_ms":900,
                "vosk_reliable":0.85,"vosk_usable":0.70}
def vosk_reliable(text,confidence):
    cfg=_race_cfg(); intent=classify_intent(text)
    conf=confidence if isinstance(confidence,(int,float)) else 0
    if conf>=cfg["vosk_reliable"] and intent in SIMPLE_INTENTS: return True,intent
    if conf>=cfg["vosk_usable"] and intent in SIMPLE_INTENTS and len(_norm(text).split())>=3:
        return True,intent
    return False,intent
def select_stt_race(azure,vosk):
    """Selezione Azure/Vosk senza confrontare confidence su scale diverse.
    -> dict engine/text/intent/discordant/reason. Discordanza intenzioni
    o negazioni -> chiarimento, mai risposta arbitraria/approvazione."""
    a=(azure or {}).get("text","").strip() if isinstance(azure,dict) else ""
    v=(vosk or {}).get("text","").strip() if isinstance(vosk,dict) else ""
    ai=classify_intent(a) if a else None
    vi=classify_intent(v) if v else None
    neg=lambda t: any(w in _norm(t).split() for w in ("no","non","annulla"))
    if a and v:
        if ai==vi or ai in ("libera","incerta") or vi in ("libera","incerta"):
            if neg(a)!=neg(v) and ai in SIMPLE_INTENTS and vi in SIMPLE_INTENTS:
                return {"engine":"chiarimento","text":"","intent":"ambigua","discordant":True,"reason":"negazioni discordanti"}
            return {"engine":"azure-f0","text":a,"intent":ai,"discordant":False,"reason":"azure entro deadline"}
        return {"engine":"chiarimento","text":"","intent":"ambigua","discordant":True,"reason":f"intenzioni discordanti azure={ai} vosk={vi}"}
    if a: return {"engine":"azure-f0","text":a,"intent":ai,"discordant":False,"reason":"solo azure"}
    if v:
        rel,_=vosk_reliable(v,(vosk or {}).get("confidence"))
        conf=(vosk or {}).get("confidence")
        if not rel and not (isinstance(conf,(int,float)) and conf>=_race_cfg()["vosk_usable"]):
            return {"engine":None,"text":"","intent":vi,"discordant":False,
                    "reason":"azure vuoto, vosk inaffidabile -> whisper locale"}
        return {"engine":"vosk-locale","text":v,"intent":vi,"discordant":False,
                "reason":"azure vuoto/ritardo, vosk affidabile" if rel else "azure vuoto, vosk utilizzabile"}
    return {"engine":None,"text":"","intent":"incerta","discordant":False,"reason":"entrambi vuoti"}
def race_deadline_ms(vosk):
    cfg=_race_cfg()
    if vosk and vosk.get("text"):
        rel,intent=vosk_reliable(vosk["text"],vosk.get("confidence"))
        if rel: return cfg["deadline_ms"]
        if intent in SIMPLE_INTENTS: return cfg["complex_deadline_ms"]
    return cfg["complex_deadline_ms"]

def _norm(text):
    t=unicodedata.normalize("NFKD",_safe_text(text).lower())
    t="".join(c for c in t if not unicodedata.combining(c))
    return re.sub(r"[^a-z0-9 ]+"," ",t).strip()

INTENT_CATEGORIES=("data","ora","giorno","motivo","ripeti","approfondisci",
 "email","calendario","whatsapp","meteo","approvazione","libera","attesa","chiudi","conferma",
 "negazione","operazione-approvazione","incerta","ambigua")

_CONFERMA_VOCAB={"si","ok","okay","va","bene","confermo","perfetto","d","accordo",
 "grazie","assistant","certo","esatto","giusto","bene","cosi"}
_NEGAZIONE_VOCAB={"no","non","annulla","annullato","lascia","perdere","fermati",
 "stop","negativo","grazie","assistant","niente","fare","farlo"}
_OP_VERBS=("mandala","mandalo","inviala","invialo","manda","invia","inviare",
 "scrivi","cancella","cancellare","elimina","eliminare","sposta","spostare",
 "modifica","modificare","crea","creare","aggiungi","aggiungere","prenota",
 "prenotare","paga","pagare","ordina","ordinare","richiamami","fissa",
 "ricordami","approvo","approvato","autorizzo","autorizzato","procedi","fallo")

def _last_topic(history,memory):
    if memory is not None and getattr(memory,"last_topic",None):
        return memory.last_topic
    if isinstance(history,(list,tuple)):
        for h in reversed(history):
            if isinstance(h,dict):
                f=h.get("fonte") or h.get("intent")
                if f in ("email","calendario","whatsapp"): return f
    return None

def classify_intent(text,history=None,memory=None):
    """Classificatore deterministico a 17 categorie (vedi INTENT_CATEGORIES).
    L'ordine e' la sicurezza: ambigui/negazioni/operazioni prima di
    qualsiasi si' generico; un si' dentro una frase lunga non conferma."""
    t=_norm(text); words=t.split()
    if not words: return "incerta"
    if t in ("eh","mmm","mm","uh","boh","blabla","xyz","affedimi"): return "incerta"
    if len(words)==1 and words[0].isdigit(): return "incerta"
    # ambigua: conflitti espliciti o STT garbled senza intento chiaro
    if any(p in t for p in ("annulla anzi","anzi no","si no","no si","si ma no",
            "forse si forse no","non so se si","email o whatsapp","whatsapp o email")):
        return "ambigua"
    if "trole" in t or "che trole" in t: return "ambigua"  # 12:25 garbled
    # negazioni esplicite (mai annullamento/approvazione)
    if any(p in t for p in ("non ti ho detto di si","non ho detto si",
            "non ti ho detto di annullare","non ho detto annulla",
            "no non annullare","non annullare","non confermo","non approvo",
            "non va bene","non farlo","non fare niente")):
        return "negazione"
    # domanda su approvazione app: intent locale scheda app, mai
    # agenda/LLM. "approvo" da solo resta operazione sotto.
    if any(p in t for p in ("devo approvare","devo autorizzare",
            "qualcosa da approvare","qualcosa da autorizzare",
            "cosa devo approvare","cosa devo autorizzare",
            "approvare qualcosa","autorizzare qualcosa",
            "scrivere qualcosa su approvare","scheda nell app",
            "scheda muse","permesso muse","permessi muse",
            "richiesta di autorizzazione","richieste di autorizzazione")) or \
            (("approv" in t or "autorizz" in t) and
             any(w in words for w in ("devo","cosa","qualcosa","serve","muse","musa"))):
        return "approvazione"
    # meteo: tool locale Open-Meteo, mai rifiuto/invenzione LLM
    if any(p in t for p in ("previsioni del tempo","previsioni meteo",
            "che tempo fa","tempo che fa","meteo","piove","piovera",
            "temperatura a","quanti gradi")):
        return "meteo"
    # operazioni / approvazioni: bloccate dal tool layer
    if any(p in t for p in ("approvo","approvato","autorizzo","procedi","fallo",
            "confermo l appuntamento","conferma l appuntamento",
            "annulla l appuntamento","annulla tutto","annulla la prenotazione",
            "mandami un messaggio","manda un messaggio","scrivi a","invia un",
            "invia il","invia la","cancella","elimina","sposta","modifica",
            "prenota","paga ","ordina","richiamami","ricordami","aggiungi",
            "crea un","crea il","fissa un","segna un appuntamento")):
        return "operazione-approvazione"
    if words[0] in ("manda","invia","scrivi","chiama","cancella","sposta",
            "crea","aggiungi","prenota","paga","ordina","fissa") and len(words)>1:
        return "operazione-approvazione"
    if len(words)>=2 and words[0] in ("si","ok","okay") and \
            any(w in _OP_VERBS for w in words[1:]):
        return "operazione-approvazione"
    if "chiama" in words and not any(p in t for p in ("mi hai chiamato","mi chiami","chiamata")):
        return "operazione-approvazione"
    # attesa (anche "si ma aspetta")
    if any(p in t for p in ("aspetta","un momento","un attimo","fammi pensare",
            "dammi un minuto","ne parliamo dopo","sono impegnato","aspetta un")):
        return "attesa"
    # chiudi
    if any(p in t for p in ("chiudi","arrivederci","ciao ciao","basta cosi")) \
            or t in ("a dopo","puoi chiudere"):
        return "chiudi"
    # motivo della chiamata
    if any(p in t for p in ("perche mi hai chiamato","perche mi chiami",
            "motivo della chiamata","motivo","di cosa hai bisogno",
            "perche questa chiamata","cosa volevi dirmi","perche mi hai telefonato")):
        return "motivo"
    if t in ("che succede","cosa succede"): return "motivo"
    # follow-up di memoria privata (da chi? / ultima cosa dice? / e whatsapp?)
    topic=_last_topic(history,memory)
    if any(p in t for p in ("da chi","chi era","chi te l ha","chi l ha")):
        return topic if topic in ("email","whatsapp") else "ambigua"
    if any(p in t for p in ("ultima cosa dice","che dice l ultimo","cosa dice",
            "che dice","ultimo messaggio dice","ultima email dice")):
        if "whatsapp" in t: return "whatsapp"
        if "email" in t or "mail" in t: return "email"
        return topic if topic in ("email","whatsapp","calendario") else "ambigua"
    if t in ("e whatsapp","e su whatsapp","whatsapp"): return "whatsapp"
    if t in ("e le email","e email","e la posta"): return "email"
    if t in ("e il calendario","e gli appuntamenti"): return "calendario"
    if t in ("e domani","domani"): return "data"
    # ripeti / approfondisci
    if any(p in t for p in ("ripeti","non ho capito","puoi ripetere",
            "cosa hai detto","ridimmelo","ripetimelo")):
        return "ripeti"
    if any(p in t for p in ("spiegami","spiegamelo","approfondisci",
            "fammi capire","dimmi di piu","in che senso","spiega meglio")):
        return "approfondisci"
    # lettura sola: whatsapp / email / calendario
    if any(p in t for p in ("whatsapp","watsapp","uatsapp","whatsap")): return "whatsapp"
    if "messagg" in t: return "whatsapp"
    if any(p in t for p in ("email","mail","posta elettronica","posta")): return "email"
    if any(p in t for p in ("calendario","appuntament","agenda","impegni")): return "calendario"
    # data / ora / giorno deterministici
    if any(p in t for p in ("che ore","che ora","ore sono","ora sono","orario")): return "ora"
    if any(p in t for p in ("che giorno","giorno della settimana","giorno e oggi",
            "giorno oggi","jorno","giorno e domani","giorno e natale",
            "giorno e domenica")):
        return "giorno"
    if any(p in t for p in ("che data","data di","data oggi","data domani",
            "quando e natale","quando e domenica","dimmi la data","la data",
            "fra tre giorni","fra 3 giorni","tra tre giorni","tra 3 giorni",
            "fra due giorni","fra una settimana","dopodomani")):
        return "data"
    if "data" in words and "oggi" in words: return "data"  # 12:30 garbled
    if "natale" in words and any(w in words for w in ("quando","che","dimmi","data","giorno")):
        return "data"
    # conferma / negazione SOLO intero enunciato breve
    if len(words)<=3 and all(w in _CONFERMA_VOCAB for w in words) and \
            any(w in words for w in ("si","ok","okay","confermo","perfetto","certo","esatto")):
        return "conferma"
    if len(words)<=3 and all(w in _NEGAZIONE_VOCAB for w in words) and \
            any(w in words for w in ("no","annulla","annullato","stop","negativo","fermati")):
        return "negazione"
    if t in ("va bene","d accordo"): return "conferma"
    if t=="lascia perdere": return "negazione"
    # topic privati fuori intent: mai LLM senza dati (invenzioni).
    # riunione/incontro/libero/domani pomeriggio -> locale/chiarimento.
    try:
        _topic=route_topic(text)
    except Exception:
        _topic=None
    if _topic in ("email","calendario","whatsapp","meteo","approvazione","topic-ambiguo"):
        return _topic
    # libera vs incerta
    if any(p in t for p in ("come stai","chi sei","mi senti","aiuto",
            "cosa sai fare","secondo te","urgente","sip","nuovo sistema",
            "non riesci a rispond","grazie","ciao","pronto","che devo dire",
            "cosa succede se","e urgente")):
        return "libera"
    if len(words)>=3: return "libera"
    return "incerta"

def classify_conversational(text):
    """-> 'conferma'|'negazione'|None. Solo intero enunciato breve."""
    i=classify_intent(text)
    return i if i in ("conferma","negazione") else None

def classify_decision(text):
    """DEPRECATA: in chiamata non si registrano decisioni/approvazioni.
    Resta per compatibilita' di import ma ritorna sempre None: nessuna
    frase detta in telefonata puo' produrre un esito di approvazione."""
    return None

DTMF_DECISIONS={"1":"conferma","2":"negazione","3":"negazione"}

def _sanitize_for_llm(text,max_len=300):
    """Contesto per LLM: niente email/telefoni/codici lunghi, troncato."""
    s=_safe_text(text)
    s=re.sub(r"[\w.+-]+@[\w-]+\.[\w.]+","[email]",s)
    def _phone(m):
        return "[numero]" if sum(c.isdigit() for c in m.group())>=9 else m.group()
    s=re.sub(r"\+?\d[\d .\-]{7,}\d",_phone,s)
    s=re.sub(r"\b[A-Za-z0-9_\-]{24,}\b","[codice]",s)
    s=" ".join(s.split())
    return s[:max_len]

class ConversationMemory:
    """Memoria conversazionale privata, separata dal contesto LLM.
    I contenuti email/calendario/whatsapp restano qui (e nella risposta
    locale a Owner): sanitized_context() li sostituisce sempre con
    un segnaposto, quindi non raggiungono mai il modello."""
    def __init__(self):
        self.turns=[]; self.last_topic=None; self.last_tool=None; self.last_reply=""
    def add(self,user,reply,intent=None,tool=None):
        self.turns.append({"owner":_safe_text(user),"risposta":_safe_text(reply),
                           "intent":intent,"fonte":intent if intent in
                           ("email","calendario","whatsapp") else None})
        self.last_reply=_safe_text(reply)
        if intent in ("email","calendario","whatsapp","meteo","approvazione"): self.last_topic=intent
        if tool is not None: self.last_tool=tool
    def sanitized_context(self):
        out=[]
        for h in self.turns[-6:]:
            if h.get("owner"):
                out.append({"role":"user","content":_sanitize_for_llm(h["owner"])})
            if h.get("risposta"):
                c=("[contenuto privato letto in chiamata]"
                   if h.get("fonte") in ("email","calendario","whatsapp")
                   else _sanitize_for_llm(h["risposta"]))
                out.append({"role":"assistant","content":c})
        return out

def _memory_from_history(history,memory):
    """Ricostruisce topic/ultimo tool dalla history se la memoria e' vuota."""
    if memory is None: memory=ConversationMemory()
    if memory.last_tool is None and isinstance(history,(list,tuple)):
        for h in reversed(history):
            if isinstance(h,dict) and (h.get("fonte") or h.get("intent")) in \
                    ("email","calendario","whatsapp"):
                fonte=h.get("fonte") or h.get("intent")
                memory.last_topic=fonte
                memory.last_tool={"fonte":fonte,"testo":_safe_text(h.get("risposta")),
                                  "mittente":_parse_sender(fonte,_safe_text(h.get("risposta"))),
                                  "ultimo":_safe_text(h.get("risposta"))}
                break
    if not memory.last_reply and isinstance(history,(list,tuple)):
        for h in reversed(history):
            if isinstance(h,dict) and h.get("risposta"):
                memory.last_reply=_safe_text(h["risposta"]); break
    return memory

def _parse_sender(fonte,testo):
    s=_safe_text(testo)
    if fonte=="whatsapp":
        m=re.search(r"messaggi whatsapp[^.]*\.\s*([^:]+?) alle \d",s)
        if m: return m.group(1).strip()
    if fonte=="email":
        m=re.search(r"email[^.]*\.\s*([^:]+?):",s)
        if m: return m.group(1).strip()
    return ""

def _normalize_tool_result(result,fonte):
    """-> (testo_da_dire, meta_privata). Tipi malformati -> ValueError
    (guasto simulato/reale: il chiamante risponde con fallback)."""
    labels={"email":"email","calendario":"appuntamenti","whatsapp":"messaggi whatsapp"}
    if isinstance(result,dict):
        items=result.get("items") or result.get("messaggi") or result.get("email") \
            or result.get("eventi") or result.get("appuntamenti") or []
        testo=_safe_text(result.get("testo") or result.get("text") or result.get("risposta"))
        if not isinstance(items,(list,tuple)): items=[]
        meta={"fonte":fonte,"mittente":"","ultimo":""}
        if items and isinstance(items[0],dict):
            it=items[0]
            meta["mittente"]=_safe_text(it.get("mittente") or it.get("from") or it.get("nome"))
            meta["ultimo"]=_safe_text(it.get("oggetto") or it.get("subject") or
                                      it.get("testo") or it.get("body") or it.get("summary"))
        if not testo:
            if not items:
                testo=f"owner, nessun contenuto {labels.get(fonte,fonte)} da leggere. altro?"
            else:
                parts=[]
                for it in items[:3]:
                    if isinstance(it,dict):
                        who=_safe_text(it.get("mittente") or it.get("from") or it.get("nome"))
                        what=_safe_text(it.get("oggetto") or it.get("subject") or
                                        it.get("testo") or it.get("body") or it.get("summary"))
                        parts.append(f"{who}: {what}" if who and what else (what or who))
                    else: parts.append(_safe_text(it))
                testo=(f"owner, hai {len(items)} {labels.get(fonte,fonte)}. "
                       +". ".join(p for p in parts if p)+". altro?")
        meta["testo"]=testo
        if not meta["mittente"]: meta["mittente"]=_parse_sender(fonte,testo)
        if not meta["ultimo"]: meta["ultimo"]=testo
        return testo,meta
    if isinstance(result,(list,tuple)):
        return _normalize_tool_result({"items":list(result)},fonte)
    if isinstance(result,str) and result.strip():
        return result.strip(),{"fonte":fonte,"testo":result.strip(),
                "mittente":_parse_sender(fonte,result),"ultimo":result.strip()}
    raise ValueError(f"tool {fonte}: risultato malformato {type(result).__name__}")

def _run_tool(fonte,t,tools):
    """Tool layer sola lettura: email=+triage, calendario=+agenda,
    whatsapp=chats/history del bridge. Nessun comando di invio/modifica
    esiste in questo percorso; le operazioni sono bloccate prima."""
    if tools and isinstance(tools,dict) and fonte in tools:
        fn=tools[fonte]
        try: result=fn(t)
        except TypeError: result=fn()
        return _normalize_tool_result(result,fonte)
    if fonte=="email": return _normalize_tool_result(_email_reply(t),fonte)
    if fonte=="calendario": return _normalize_tool_result(_calendar_reply(t),fonte)
    if fonte=="meteo": return _normalize_tool_result(_weather_reply(t),fonte)
    return _normalize_tool_result(_whatsapp_reply(t),fonte)

def _queue_maybe(text):
    if os.environ.get("CALL_QUEUE_REQUESTS","0")=="1":
        try: _queue_request(_safe_text(text))
        except Exception: pass

_APP_REDIRECT=("questa in chiamata non la faccio owner: le autorizzazioni "
 "e le operazioni si fanno dalla scheda nell'app, oppure te la segno "
 "per la app. altro?")

def _clean_sender(frm):
    m=re.match(r'\s*"?([^"<]+?)"?\s*<',frm or "")
    if m and m.group(1).strip(): return m.group(1).strip()
    return (frm or "mittente sconosciuto").strip("<> ").split("@")[0]

def _unsupported(fonte):
    """Integrazioni email/calendario/messaggistica NON incluse in v1:
    nessun accesso a caselle, calendari o bridge esterni. Chi vuole
    collegarle inietta i propri tool in brain_reply(tools=...)."""
    return (f"owner, la lettura {fonte} non e' supportata in questa "
            "versione. altro?")
def _email_reply(t): return _unsupported("email")
def _calendar_reply(t): return _unsupported("calendario")
def _whatsapp_reply(t): return _unsupported("messaggi")

_WEATHER_CACHE={}
_WMO={0:"sereno",1:"prevalentemente sereno",2:"parzialmente nuvoloso",3:"nuvoloso",
 45:"nebbia",48:"nebbia",51:"pioviggine leggera",53:"pioviggine",55:"pioviggine intensa",
 61:"pioggia leggera",63:"pioggia",65:"pioggia intensa",71:"neve leggera",73:"neve",
 75:"neve intensa",80:"rovesci leggeri",81:"rovesci",82:"rovesci forti",
 95:"temporale",96:"temporale con grandine",99:"temporale con grandine"}
def _weather_reply(t):
    """Meteo locale Open-Meteo (gratis, senza chiave): geocoding citta'
    (default: variabile CALL_CITY, altrimenti Roma) + forecast.
    Cache 30 min. Fallimento -> eccezione: brain_reply chiarisce/segna,
    mai rifiuto LLM ne' previsioni inventate."""
    import urllib.parse,urllib.request
    m=re.search(r"\b(?:a|per|su)\s+([a-z]+(?: [a-z]+)?)\s*(?:oggi|domani|stasera)?\s*$",t)
    _default_city=os.environ.get("CALL_CITY","Roma")
    city=(m.group(1).strip() if m and m.group(1).strip() not in
          ("oggi","domani","stasera","example city") else _default_city)
    if "example city" in t: city=_default_city
    domani="domani" in t; label="domani" if domani else "oggi"
    key=(city.lower(),label); now_ts=time.time()
    hit=_WEATHER_CACHE.get(key)
    if hit and now_ts-hit[0]<1800: return hit[1]
    def get(url):
        req=urllib.request.Request(url,headers={"User-Agent":"assistant-voice-call/1.0"})
        with urllib.request.urlopen(req,timeout=8) as r:
            return json.loads(r.read().decode("utf-8"))
    geo=get("https://geocoding-api.open-meteo.com/v1/search?"+
            urllib.parse.urlencode({"name":city,"count":1,"language":_lang(),"format":"json"}))
    res=(geo.get("results") or [])
    if not res: raise ValueError(f"citta meteo non trovata: {city}")
    g=res[0]; name=g.get("name") or city
    fc=get("https://api.open-meteo.com/v1/forecast?"+urllib.parse.urlencode({
        "latitude":g["latitude"],"longitude":g["longitude"],
        "daily":"weather_code,temperature_2m_max,temperature_2m_min,precipitation_probability_max",
        "current":"temperature_2m,weather_code","timezone":_tz_name(),"forecast_days":2}))
    daily=fc.get("daily") or {}; i=1 if domani else 0
    code=(daily.get("weather_code") or [None,None])[i]
    tmax=(daily.get("temperature_2m_max") or [None,None])[i]
    tmin=(daily.get("temperature_2m_min") or [None,None])[i]
    rain=(daily.get("precipitation_probability_max") or [None,None])[i]
    cond=_WMO.get(code,"condizioni variabili")
    parts=[f"owner, {label} a {name} {cond}"]
    if tmin is not None and tmax is not None:
        parts.append(f"minima {round(tmin)} gradi, massima {round(tmax)}")
    if rain is not None: parts.append(f"probabilita pioggia {round(rain)} per cento")
    if not domani:
        cur=(fc.get("current") or {}).get("temperature_2m")
        if cur is not None: parts.append(f"adesso {round(cur)} gradi")
    reply=", ".join(parts)+". altro?"
    _WEATHER_CACHE[key]=(now_ts,reply)
    return reply

_GIORNI=["lunedì","martedì","mercoledì","giovedì","venerdì","sabato","domenica"]
_MESI=["gennaio","febbraio","marzo","aprile","maggio","giugno","luglio","agosto","settembre","ottobre","novembre","dicembre"]
_NUMERI={"un":1,"uno":1,"due":2,"tre":3,"quattro":4,"cinque":5,"sei":6,"sette":7,"otto":8,"nove":9,"dieci":10}
def _fmt_date(d): return f"{_GIORNI[d.weekday()]} {d.day} {_MESI[d.month-1]} {d.year}"
def _resolve_date(t,now=None):
    """Data deterministica nel fuso configurato -> (date, etichetta) o (None,None).
    Gestisce oggi/domani/dopodomani/ieri/natale/giorni settimana/fra N giorni."""
    now=now or datetime.now(_tz())
    today=now.date(); words=t.split()
    m=re.search(r"\b(?:fra|tra)\s+(\d+|un|uno|due|tre|quattro|cinque|sei|sette|otto|nove|dieci)\s+giorn",t)
    if m:
        n=_safe_int(m.group(1)) if m.group(1).isdigit() else _NUMERI.get(m.group(1),0)
        if n: return today+timedelta(days=n),f"fra {n} giorni" if n!=3 else "fra tre giorni"
    if "fra una settimana" in t or "tra una settimana" in t:
        return today+timedelta(days=7),"fra una settimana"
    if "dopodomani" in t: return today+timedelta(days=2),"dopodomani"
    if "domani" in words: return today+timedelta(days=1),"domani"
    if "ieri" in words: return today-timedelta(days=1),"ieri"
    if "natale" in words:
        d=today.replace(month=12,day=25)
        if d<today: d=d.replace(year=today.year+1)
        return d,"natale"
    plain={"lunedi":0,"martedi":1,"mercoledi":2,"giovedi":3,"venerdi":4,"sabato":5,"domenica":6}
    for w in words:
        if w in plain:
            delta=(plain[w]-today.weekday())%7
            if delta==0 and ("prossim" in t or "prossima" in t or "prossimo" in t): delta=7
            return today+timedelta(days=delta),_GIORNI[plain[w]]
    if "oggi" in words: return today,"oggi"
    return today,"oggi"
def _datetime_reply(t,now=None,intent=None):
    now=now or datetime.now(_tz())
    if intent=="ora" or (intent is None and any(p in t for p in ("che ore","che ora","ore sono"))):
        return f"oggi è {_fmt_date(now.date())}, sono le {now:%H:%M}. altro?"
    d,label=_resolve_date(t,now)
    if label=="oggi":
        return f"oggi è {_fmt_date(d)}, sono le {now:%H:%M}. altro?"
    if label=="natale":
        return f"natale è {_fmt_date(d)}. altro?"
    if label in _GIORNI:
        return f"{label} è il {d.day} {_MESI[d.month-1]} {d.year}. altro?"
    return f"{label} è {_fmt_date(d)}. altro?"
def _is_datetime_intent(t):
    return classify_intent(t) in ("data","ora","giorno")
def _is_whatsapp_intent(t):
    if any(x in t for x in ("mandami","invia","inviare","scrivi a","manda un messaggio","manda messaggio")):
        return False
    return any(x in t for x in ("whatsapp","watsapp","uatsapp","whatsap")) or \
        ("messagg" in t and any(x in t for x in ("ricevut","arrivat","ho ricevuto")))

def _queue_request(text):
    path=os.path.join(_HERE,"richieste-chiamata.jsonl")
    with open(path,"a",encoding="utf-8") as f:
        f.write(json.dumps({"ts":datetime.now(_tz()).isoformat(timespec="seconds"),"testo":text,"stato":"da_gestire"},ensure_ascii=False)+"\n")

_PENDING_FILE=os.environ.get("CALL_PENDING_APPROVALS_FILE") or os.path.join(
    _HERE, "pending-approvals.json")

def _pending_approvals(now=None,tools=None):
    """Conteggio approvazioni pending reali, o None se non verificabile.
    Fonte: snapshot sicuro {checked_at,count} scritto ogni 3 min dal
    controllo approvazioni (permissions.list_pending); nessun dettaglio
    sensibile nel file. Freschezza max 10 min. tools['approvazione']
    iniettabile per il simulatore: callable -> int|None."""
    try:
        if isinstance(tools,dict) and callable(tools.get("approvazione")):
            n=tools["approvazione"]()
            return int(n) if n is not None else None
        with open(_PENDING_FILE,encoding="utf-8") as f:
            d=json.load(f)
        checked=datetime.fromisoformat(str(d["checked_at"]))
        if checked.tzinfo is None:
            checked=checked.replace(tzinfo=_tz())
        now=now or datetime.now(_tz())
        if now.tzinfo is None:
            now=now.replace(tzinfo=_tz())
        if abs((now-checked).total_seconds())>600:
            return None
        return max(0,int(d["count"]))
    except Exception:
        return None

def brain_reply(text,history=None,now=None,reason=None,tools=None,llm_fn=None,memory=None):
    """-> (risposta:str, chiudi:bool). Mai approvazioni in chiamata.
    Parametri iniettabili per il simulatore: now (datetime nel fuso configurato),
    reason (motivo chiamata), tools {email|calendario|whatsapp: fn},
    llm_fn(msgs)->qualsiasi tipo, memory (ConversationMemory privata).
    I contenuti dei tool sono letti e detti localmente: non entrano
    mai nei messaggi LLM (contesto sanitizzato, vedi ConversationMemory)."""
    text=_safe_text(text)
    if not isinstance(history,(list,tuple)): history=[]
    now=now or datetime.now(_tz())
    reason=_safe_text(reason if reason is not None else
                      os.environ.get("CALL_REASON") or "")
    mem=_memory_from_history(history,memory) if _flag("memory") else ConversationMemory()
    intent=classify_intent(text,history,mem)
    # flag intent OFF: niente routing deterministico, ma la sicurezza
    # (operazioni/ambigui/conferme) resta sempre attiva.
    if not _flag("intent") and intent not in (
            "operazione-approvazione","approvazione","meteo","ambigua","conferma","negazione","incerta"):
        intent="libera"
    t=_norm(text)
    reply=None; close=False; tool_meta=None
    last_reply=mem.last_reply
    if intent=="incerta":
        reply="owner, non ho capito: ripeti pure con calma."
    elif intent=="ambigua":
        if "trole" in t:
            reply=("owner, non ho capito bene: vuoi sapere data e ora di "
                   "oggi, o controllare qualcosa di oggi?")
        elif "annulla" in t:
            reply=("owner, chiariscimi: vuoi annullare o no? in chiamata "
                   "comunque non faccio operazioni.")
        elif "da chi" in t or "dice" in t:
            reply="owner, da chi cosa: email o whatsapp? dimmelo e controllo."
        elif "email" in t and "whatsapp" in t:
            reply="owner, una alla volta: prima email o whatsapp?"
        else:
            reply="owner, non ho capito bene: me lo ridici in modo semplice?"
    elif intent=="operazione-approvazione":
        _queue_maybe(text); reply=_APP_REDIRECT
    elif intent=="conferma":
        if any(p in _norm(last_reply) for p in ("scheda","autorizz","operazione","app muse")):
            reply=("owner, in chiamata un sì non vale come autorizzazione: "
                   "serve la scheda nell'app. altro?")
        else:
            reply="va bene owner, dimmi pure. altro?"
    elif intent=="negazione":
        if "non ti ho detto di si" in t or "non ho detto si" in t:
            reply="hai ragione owner, scusa: non lo prendo come un sì. dimmi pure."
        elif "annullare" in t or "annulla" in t and "non" in t:
            reply="va bene owner, non annullo niente. altro?"
        else:
            reply="va bene owner, non faccio niente. dimmi pure. altro?"
    elif intent=="attesa":
        reply="va bene owner, aspetto. dimmi quando sei pronto."
    elif intent=="chiudi":
        reply="va bene owner, chiudo io. a dopo."; close=True
    elif intent=="motivo":
        r=_sanitize_for_llm(reason,200).strip(" .")
        if not r:
            reply="ti ho chiamato per parlarti di una cosa da verificare insieme. dimmi pure."
        elif r.lower().split()[0] in ("verificare","dirti","chiederti","ricordarti",
                "parlarti","controllare","avvisarti","confermare","sentirti"):
            reply=f"ti ho chiamato per {r}. altro?"
        else:
            reply=f"ti ho chiamato per questo motivo: {r}. altro?"
    elif intent=="ripeti":
        reply=last_reply or "non ho ancora detto niente owner. dimmi pure."
    elif intent in ("data","ora","giorno"):
        reply=_datetime_reply(t,now,intent)
    elif intent=="approvazione":
        # Qualsiasi chiamata (anche messaggi di esempio): controlla le
        # approvazioni pending reali dallo snapshot sicuro aggiornato
        # ogni 3 min dal controllo approvazioni (solo conteggio+ora,
        # nessun dettaglio). Fresco <=10 min: si'/no. Stale/assente:
        # motivo approvazione -> scheda aspetta; altrimenti non
        # verificabile. Mai approvare, mai agenda/LLM.
        n=_pending_approvals(now,tools)
        r=_sanitize_for_llm(reason,200)
        motivo_appr=any(w in _norm(r) for w in
                        ("autorizz","approv","scheda","permesso"))
        if n is not None and n>0:
            scheda="una scheda" if n==1 else f"{n} schede"
            reply=(f"sì owner, in effetti c'è {scheda} da approvare su "
                   "app che aspetta. io non posso approvarla, la approvi "
                   "tu dalla scheda nell'app. altro?")
        elif n==0 and not motivo_appr:
            reply=("no owner, al momento non c'è nessuna approvazione "
                   "che aspetta nell'app. altro?")
        elif motivo_appr:
            reply=("sì owner, c'è una scheda da approvare nell'app che "
                   "aspetta: è il motivo della chiamata. io non posso "
                   "approvarla, la approvi tu dalla scheda nell'app. altro?")
        else:
            reply=("owner, in telefonata non riesco a verificare le "
                   "approvazioni adesso: controlla la scheda nell'app "
                   "Muse. io non posso approvarle. altro?")
    elif intent in ("email","calendario","whatsapp","meteo"):
        fonte=intent
        is_followup=any(p in t for p in ("da chi","chi era","ultima cosa dice",
                        "che dice","cosa dice"))
        if is_followup and _flag("memory") and mem.last_tool and \
                mem.last_tool.get("fonte")==fonte:
            lt=mem.last_tool
            if "da chi" in t or "chi era" in t:
                reply=(f"owner, era di {lt['mittente']}. altro?" if lt.get("mittente")
                       else f"owner, te lo rileggo: {lt.get('testo','')} ")
            else:
                reply=f"owner, dice: {lt.get('ultimo') or lt.get('testo','')}. altro?"
            tool_meta=lt
        elif not _flag({"calendario":"calendar","meteo":"weather"}.get(fonte,fonte)):
            reply=(f"owner, la lettura {fonte} in chiamata è spenta adesso. "
                   "te la segno per la app. altro?")
            _queue_maybe(text)
        else:
            try:
                reply,tool_meta=_run_tool(fonte,t,tools)
            except Exception as e:
                print(f"brain {fonte} KO: {type(e).__name__} {e}",flush=True)
                _queue_maybe(text)
                reply=(f"owner, non riesco a leggere {fonte} adesso. "
                       "te lo segno per la app. altro?")
    elif intent=="topic-ambiguo":
        reply=("owner, posso dirti le email nuove, i messaggi whatsapp o "
               "gli impegni di oggi e domani: cosa preferisci?")
    elif intent=="approfondisci":
        if last_reply and (mem.last_topic and
                any(p in t for p in ("spiegami","spiegamelo")) and mem.last_tool):
            reply=f"certo owner, te lo ripeto semplice: {mem.last_tool.get('testo','')} altro?"
        elif reason and last_reply and "chiamato" in _norm(last_reply):
            reply=(f"certo owner: ti ho chiamato per "
                   f"{_sanitize_for_llm(reason,200).strip(' .')}. "
                   "dimmi pure cosa vuoi sapere.")
        elif last_reply:
            reply=f"certo owner: {last_reply} vuoi che te lo rispieghi più semplice?"
        else:
            reply="certo owner, dimmi cosa vuoi che ti spieghi."
    else:  # libera
        reply=_libera_reply(text,t,history,now,reason,llm_fn,mem)
    reply=_safe_text(reply).strip() or "owner, non ho capito: ripeti pure."
    if _flag("memory"):
        mem.add(text,reply,intent,tool_meta)
        if memory is not None and memory is not mem:
            memory.turns=mem.turns; memory.last_topic=mem.last_topic
            memory.last_tool=mem.last_tool; memory.last_reply=mem.last_reply
    return reply,bool(close)

def _libera_reply(text,t,history,now,reason,llm_fn,mem):
    if any(p in t for p in ("non riesci a rispondermi","non riesci a rispondere",
            "rispondermi in telefonata","rispondere in telefonata",
            "rispondermi qui","non mi rispondi","perche non rispondi")):
        return ("sì owner, ti rispondo qui in telefonata. chiedimi per "
                "esempio le email dell'ultima ora o gli appuntamenti di domani.")
    if "sip" in t or "nuovo sistema" in t:
        return ("sì owner, ti chiamo sempre da sip. chiedimi pure "
                "le email dell'ultima ora.")
    if "come stai" in t: return "bene owner, ti sento in chiamata. dimmi pure."
    if "chi sei" in t: return "sono assistant, ti sto chiamando da sip."
    if "mi senti" in t: return "sì owner, ti sento bene. dimmi pure."
    if t in ("ciao","ciao assistant","pronto","pronto assistant"):
        return "ciao owner, ti sento. dimmi pure."
    if "grazie" in t and len(t.split())<=3: return "di niente owner. altro?"
    if "aiuto" in t or "cosa sai fare" in t or "che devo dire" in t:
        return ("in chiamata posso controllare email, calendario e messaggi "
                "whatsapp ricevuti, e dirti giorno e ora. le autorizzazioni "
                "e le operazioni si fanno solo dalla scheda nell'app. "
                "premi zero per chiudere.")
    # comando cervello esterno opzionale: solo frasi libere, output filtrato
    cmd=os.environ.get("CALL_BRAIN_CMD","").strip()
    if cmd and llm_fn is None:
        try:
            out=subprocess.run(cmd,shell=True,input=json.dumps(
                {"testo":text,"storia":mem.sanitized_context()},ensure_ascii=False),
                capture_output=True,text=True,timeout=30)
            r=_filter_llm_reply(out.stdout)
            if r: return r
        except Exception as e:
            print("brain cmd failed:",e,flush=True)
    if not _flag("llm"):
        _queue_maybe(text)
        return ("questa in chiamata non posso farla owner, te la segno "
                "per la app. altro?")
    try:
        oggi=f"oggi è {_fmt_date(now.date())}, sono le {now:%H:%M} ("+_tz_name()+")"
        msgs=[{"role":"system","content":(
            "Sei Assistant, assistente telefonico di Owner. Italiano parlato, naturale. "
            "Rispondi in 1-2 frasi brevi; la prima frase al massimo 8 parole. "
            "Niente elenchi, simboli, emoji o markdown. Non dire mai che un'azione "
            "è fatta o approvata: le conferme le gestisce il sistema. "
            "Non inventare email/appuntamenti/operazioni. Data/ora reali: "+oggi+
            ". Non calcolare data/giorno/ora. Motivo: "+_sanitize_for_llm(reason,200))}]
        if _flag("memory"): msgs+=mem.sanitized_context()[-4:]
        msgs.append({"role":"user","content":_sanitize_for_llm(text,500)})
        if llm_fn is not None:
            result=llm_fn(msgs)
        else:
            import cf_ai
            model=_lat_cfg()["primary_model"]
            result=cf_ai.llm(msgs,model=model)
        if isinstance(result,(tuple,list)) and len(result)==2 and \
                isinstance(result[1],(int,float)) or \
                (isinstance(result,tuple) and len(result)==2):
            first_ms=_safe_int(result[1]); result=result[0]
            print(f"llm primo_token_ms={first_ms}",flush=True)
        r=_filter_llm_reply(result)
        if r: return r
    except Exception as e:
        import traceback; tb=traceback.extract_tb(e.__traceback__)[-1]
        print(f"brain llm KO: {type(e).__name__} {e} @{tb.filename}:{tb.lineno}",flush=True)
    _queue_maybe(text)
    return ("questa non posso farla in chiamata owner, te la segno per "
            "la app. altro?")

def _llm_messages(text,now,reason,mem):
    oggi=f"oggi è {_fmt_date(now.date())}, sono le {now:%H:%M} ("+_tz_name()+")"
    msgs=[{"role":"system","content":(
        "Sei Assistant, assistente telefonico di Owner. Italiano parlato, naturale. "
        "Rispondi in 1-2 frasi brevi; la prima frase al massimo 8 parole. "
        "Niente elenchi, simboli, emoji o markdown. Non dire mai che un'azione "
        "è fatta o approvata: le conferme le gestisce il sistema. "
        "Non inventare email/appuntamenti/operazioni. Data/ora reali: "+oggi+
        ". Non calcolare data/giorno/ora. Motivo: "+_sanitize_for_llm(reason,200))}]
    if _flag("memory"): msgs+=mem.sanitized_context()[-4:]
    msgs.append({"role":"user","content":_sanitize_for_llm(text,500)})
    return msgs

def brain_reply_stream(text,history=None,now=None,reason=None,tools=None,llm_fn=None,memory=None,meta=None):
    """Yield clausole TTS. Deterministici da brain_reply; libera LLM
    streaming hedged -> chunker prima clausola. Meta: intent/close/reply/model.
    Filler/speculazione mai approvazioni: operazioni restano brain_reply."""
    text=_safe_text(text);now=now or datetime.now(_tz())
    reason=_safe_text(reason if reason is not None else os.environ.get("CALL_REASON") or "")
    mem=_memory_from_history(history,memory) if _flag("memory") else ConversationMemory()
    intent=classify_intent(text,history,mem)
    if meta is not None:meta.update({"intent":intent,"close":False,"reply":"","llm_model_won":None,"spec_hit":False})
    shortcut=any(p in _norm(text) for p in ("non riesci a risponder","rispondermi in telefonata","sip","nuovo sistema","come stai","chi sei","mi senti","aiuto","cosa sai fare","che devo dire")) or _norm(text) in ("ciao","ciao assistant","pronto","pronto assistant")
    if intent!="libera" or shortcut or not _flag("llm_chunker",True) or os.environ.get("CALL_BRAIN_CMD"):
        reply,close=brain_reply(text,history,now,reason,tools,llm_fn,memory)
        if meta is not None:meta.update({"reply":reply,"close":close})
        ch=Chunker() if Chunker else None
        chunks=(ch.feed(reply+" ")+ch.flush()) if ch else [reply]
        for c in chunks:yield c
        return
    msgs=_llm_messages(text,now,reason,mem);cfg=_lat_cfg();ch=Chunker();full=""
    def primary():
        import cf_ai
        for delta,first,_u,model in cf_ai.llm_token_stream(msgs,model=cfg["primary_model"],temperature=cfg["llm_temperature"],max_tokens=cfg["llm_max_tokens"]):
            if meta is not None:
                if meta.get("llm_first_token_ms") is None:meta["llm_first_token_ms"]=first
                meta.setdefault("token_at",time.perf_counter())
            yield delta
    def backup():
        import cf_ai
        for delta,first,_u,model in cf_ai.llm_token_stream(msgs,model=cfg["backup_model"],temperature=cfg["llm_temperature"],max_tokens=cfg["llm_max_tokens"]):
            if meta is not None:
                if meta.get("llm_first_token_ms") is None:meta["llm_first_token_ms"]=first
                meta.setdefault("token_at",time.perf_counter())
            yield delta
    try:
        if llm_fn is not None:
            result=llm_fn(msgs);tokens=[_safe_text(result[0] if isinstance(result,(tuple,list)) else result)]
            stream=(("p",t) for t in tokens)
        elif _flag("llm_hedge",True):
            stream=hedged_token_stream(primary,backup,hedge_ms=cfg["hedge_ms"],stats=meta)
        else:
            stream=(("p",t) for t in primary())
        for tag,tok in stream:
            if meta is not None and meta.get("llm_model_won") is None:
                meta["llm_model_won"]=tag
                if meta.get("llm_first_token_ms") is None:meta["llm_first_token_ms"]=0
            full+=tok
            if any(x in _norm(full) for x in ("approvat","registrat","autorizzat")):
                full=_APP_REDIRECT
                if meta is not None:meta["reply"]=full
                yield full;break
            for c in ch.feed(tok):
                c=_filter_llm_reply(c)
                if c:yield c
        else:
            for c in ch.flush():
                c=_filter_llm_reply(c)
                if c:yield c
    except Exception as e:
        print(f"brain stream KO: {type(e).__name__} {e}",flush=True)
        if not full:
            _queue_maybe(text);full="questa non posso farla in chiamata owner, te la segno per la app. altro?"
            yield full
    reply=_filter_llm_reply(full) or full
    if meta is not None:meta["reply"]=reply
    if _flag("memory"):
        mem.add(text,reply,intent,None)
        if memory is not None and memory is not mem:
            memory.turns=mem.turns;memory.last_topic=mem.last_topic;memory.last_tool=mem.last_tool;memory.last_reply=mem.last_reply

def _filter_llm_reply(result):
    """Output LLM di qualsiasi tipo -> str sicura o ''. Numeri puri,
    vuoti e frasi di approvazione/registrazione vengono scartati:
    il modello non puo' concedere autorizzazioni in chiamata."""
    r=" ".join(_safe_text(result).split())[:400]
    if not r or r.replace(" ","").isdigit(): return ""
    n=_norm(r)
    if "approvat" in n or "registrat" in n or "autorizzat" in n:
        return _APP_REDIRECT
    return r

def _tts_chunks(text):
    """Frasi per TTS progressivo (flag tts_progressive)."""
    chunks=[c.strip() for c in re.split(r"(?<=[.!?])\s+",_safe_text(text)) if c.strip()]
    return chunks or [_safe_text(text)]


# ---------------- conversazione su media gia' connessa ----------------

class Conversation:
    """Loop turni: parla (wav iniziale opzionale) -> ascolta -> risponde.

    turn: oggetto con recv_queue (pacchetti SRTP grezzi in arrivo) e
    send_packets(list). out_ctx: SrtpContext nostro; in_ctx: del peer.
    """

    def __init__(self, turn, out_ctx, in_ctx, max_turns=20,
                 listen_timeout=25.0, transcript_dir=None,
                 retry_timeout=12.0, codec="pcmu", stt="auto"):
        self.turn, self.out_ctx, self.in_ctx = turn, out_ctx, in_ctx
        self.codec = codec if codec in ("opus", "pcmu") else "pcmu"
        self.stt = stt if stt in ("auto", "azure", "nova", "whisper", "vosk") else "auto"
        self.opus_enc = self.opus_dec = None
        if self.codec == "opus":
            try:
                from opus_codec import OpusEncoder, OpusDecoder
                self.opus_enc, self.opus_dec = OpusEncoder(), OpusDecoder()
            except Exception as e:
                print("opus non disponibile, fallback pcmu:", e, flush=True)
                self.codec = "pcmu"
        self.last_stt_engine = None
        self._opus_lock = threading.Lock()  # encode/decode libopus non thread-safe
        self._packet_lock = threading.Lock()
        self._speak_lock = threading.RLock()  # mai silenzio interleave nel parlato
        # UNA websocket Nova per intera chiamata: riaprirla a ogni turno
        # dava 429 (collaudo 12:02). Apertura in background con backoff,
        # audio bufferizzato nel VAD finche' non e' pronta.
        self.nova = None
        self._nova_lock = threading.Lock()
        self._nova_opening = False
        self.azure = None
        self._azure_lock = threading.Lock()
        self._azure_opening = False
        self._azure_gen = 0
        self.azure_result = None
        self._listen_gate_until = 0.0  # gate eco greeting+250ms
        self._rtp_last_send = None
        self.rtp_out_gap_max_ms = 0
        self.loop_lag_max_ms = 0
        print(f"codec negoziato: {self.codec}, stt: {self.stt}", flush=True)
        self.max_turns, self.listen_timeout = max_turns, listen_timeout
        self.retry_timeout = retry_timeout
        self.peer_closed = False
        # whisper (fallback) e precache TTS NON partono qui: contendevano
        # CPU col greeting (7s di silenzio alla risposta, 16/12). Partono
        # in background dopo il saluto, in run(). Nova e' primario.
        self.answer_at = None
        self.seq = int.from_bytes(os.urandom(2), "big")
        self.ts = int.from_bytes(os.urandom(4), "big") & 0x7FFFFFFF
        self.ssrc = int.from_bytes(os.urandom(4), "big") & 0x7FFFFFFF
        self.roc = 0
        self.history = []
        self.prefetch_cache={}
        self.latency_records=[]
        self._spec=None
        self._cancel_speak=threading.Event()
        self.memory = ConversationMemory()  # privata, separata da LLM
        self.dtmf_digits = []
        # Trascrizioni NON salvate di default: solo con transcript_dir
        # esplicito o CALL_SAVE_TRANSCRIPT=1 (consenso dell'interlocutore).
        if transcript_dir is None and os.environ.get("CALL_SAVE_TRANSCRIPT")=="1":
            transcript_dir = os.environ.get(
                "CALL_TRANSCRIPT_DIR", os.path.join(_HERE, "transcripts"))
        self.transcript_path = None
        if transcript_dir:
            os.makedirs(transcript_dir, exist_ok=True)
            self.transcript_path = os.path.join(
                transcript_dir, datetime.now().strftime("%Y%m%d-%H%M%S") + ".jsonl")

    def _precache_tts(self):
        reason=_safe_text(os.environ.get("CALL_REASON") or "")
        extra=list(FILLERS) if _flag("intent_cache",True) else []
        if reason:extra.append(f"ti ho chiamato per questo motivo: {reason.strip(' .')}. altro?")
        for phrase in tuple(extra)+("un attimo owner, controllo.", self.TIMEOUT_PROMPT,
                       self.FIRST_TIMEOUT_PROMPT,
                       "va bene owner, dimmi pure. altro?",
                       "va bene owner, non faccio niente. dimmi pure. altro?",
                       "owner, non ho capito: ripeti pure con calma.",
                       "non ho capito owner, ripeti pure.",
                       "chiudo owner, a dopo.",
                       "va bene owner, chiudo io. a dopo."):
            try:
                pcm, vol = normalize_output_pcm16(tts_pcm16_8k(phrase, rate=self._tts_rate()))
                _PCMU_CACHE[(self.codec, phrase)] = ((pcm if self.codec=="opus" else audioop.lin2ulaw(pcm, 2)), vol)
            except Exception:
                pass

    def _log(self, rec):
        if not self.transcript_path: return
        rec = {"ts": datetime.now().isoformat(timespec="seconds"), **rec}
        with open(self.transcript_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")

    def _packet(self, payload, pt=0, ts_step=160):
        now = time.perf_counter()
        if self._rtp_last_send is not None:
            gap = round((now - self._rtp_last_send) * 1000)
            if gap > self.rtp_out_gap_max_ms:
                self.rtp_out_gap_max_ms = gap
        self._rtp_last_send = now
        with self._packet_lock:
            hdr = struct.pack("!BBHII", 0x80, pt, self.seq & 0xFFFF,
                              self.ts & 0xFFFFFFFF, self.ssrc)
            pkt = self.out_ctx.encrypt(hdr, payload, self.seq & 0xFFFF,
                                       self.ssrc, roc=self.roc)
            self.seq += 1
            if self.seq > 0xFFFF:
                self.seq = 0; self.roc += 1
            self.ts += ts_step
            return pkt
    def _opus_encode(self, pcm16):
        """Encode serializzato + guard frame: mai concorrente col thread
        silenzio (Fatal silk/resampler 12:30), mai dopo peer chiuso."""
        if self.peer_closed or self._peer_gone():
            self.peer_closed = True
            return []
        if len(pcm16) % 2:
            pcm16 = pcm16[:-1]
        if not pcm16:
            return []
        with self._opus_lock:
            if self.peer_closed:
                return []
            return self.opus_enc.encode(pcm16)

    def _send_batched(self, packets, cancel=None):
        sent=0
        for i in range(0,len(packets),5):
            if cancel is not None and cancel.is_set():
                break  # audio Assistant scartato, mai rimesso in coda
            batch=packets[i:i+5]
            self.turn.send_packets(batch, interval=0.02)
            sent+=len(batch)
        return sent
    def speak_pcm16(self, pcm16, mulaw=None, cancel=None):
        with self._speak_lock:
            return self._speak_pcm16_locked(pcm16, mulaw=mulaw, cancel=cancel)

    def _speak_pcm16_locked(self, pcm16, mulaw=None, cancel=None):
        if self.peer_closed or self._peer_gone():
            self.peer_closed = True
            return 0
        if self.codec == "opus" and mulaw is None:
            pcm16, vol = normalize_output_pcm16(pcm16)
            print("volume uscita:", json.dumps(vol), flush=True)
            self.last_volume = vol
            packets = [self._packet(p, pt=111, ts_step=960)
                       for p in self._opus_encode(pcm16)]
            return self._send_batched(packets, cancel=cancel)
        if mulaw is None:
            pcm16, vol = normalize_output_pcm16(pcm16)
            print("volume uscita:", json.dumps(vol), flush=True)
            self.last_volume = vol
            mulaw = audioop.lin2ulaw(pcm16, 2)
        packets = [self._packet(mulaw[i:i+160].ljust(160, b"\xff"))
                   for i in range(0, len(mulaw), 160)]
        return self._send_batched(packets, cancel=cancel)

    def _opus_decode(self, payload):
        with self._opus_lock:
            return self.opus_dec.decode(payload)
    def _tts_rate(self):
        return 48000 if self.codec == "opus" else 8000
    def speak_text(self, text, cancel=None):
        with self._speak_lock:
            return self._speak_text_locked(text, cancel=cancel)

    def _speak_text_locked(self, text, cancel=None):
        if self.peer_closed or self._peer_gone():
            self.peer_closed = True
            print("assistant (chiamata, peer chiuso, non invio):", text, flush=True)
            return 0
        print("assistant (chiamata):", text, flush=True)
        key = (self.codec, text)
        if key not in _PCMU_CACHE:
            pcm, vol = normalize_output_pcm16(tts_pcm16_8k(text, rate=self._tts_rate()))
            _PCMU_CACHE[key] = ((pcm if self.codec == "opus" else audioop.lin2ulaw(pcm, 2)), vol)
            print("volume uscita:", json.dumps(vol), flush=True)
        data, self.last_volume = _PCMU_CACHE[key]
        if self.codec == "opus":
            packets = [self._packet(p, pt=111, ts_step=960) for p in self._opus_encode(data)]
            return self._send_batched(packets, cancel=cancel)
        return self.speak_pcm16(b"", mulaw=data, cancel=cancel)

    def speak_text_incremental(self, text):
        """TTS incrementale per frase: genera la prima frase e la manda
        mentre le successive si generano in thread (inferenza fuori dal
        percorso RTP). Frasi gia' in cache PCMU: invio immediato."""
        if not _flag("tts_progressive"):
            return self.speak_text(text)
        chunks = _tts_chunks(text)
        if len(chunks) == 1 or (self.codec, text) in _PCMU_CACHE:
            return self.speak_text(text)
        print("assistant (chiamata):", text, flush=True)
        ready = queue.Queue()
        def gen():
            for c in chunks:
                try:
                    if (self.codec, c) not in _PCMU_CACHE:
                        pcm, vol = normalize_output_pcm16(tts_pcm16_8k(c, rate=self._tts_rate()))
                        _PCMU_CACHE[(self.codec, c)] = ((pcm if self.codec=="opus" else audioop.lin2ulaw(pcm, 2)), vol)
                    ready.put(c)
                except Exception as e:
                    ready.put(e); return
            ready.put(None)
        threading.Thread(target=gen, daemon=True).start()
        sent = 0
        while True:
            item = ready.get()
            if item is None:
                break
            if isinstance(item, Exception):
                raise item
            sent += self.speak_text(item)
        return sent

    def _prefetch(self):
        """Sola lettura in background a inizio chiamata; contenuti solo
        locali, mai nel prompt LLM. I tool esterni impiegano 1-6s:
        timeout bg 20s (non blocca saluto/turni). MAI cache di errore:
        un prefetch fallito/lento non deve avvelenare la lettura live
        (regressione 16/12 15:11: 'non riesco a leggerlo' da cache)."""
        if not _flag("prefetch",True):return
        def one(fonte,fn):
            try:
                import concurrent.futures
                with concurrent.futures.ThreadPoolExecutor(max_workers=1) as ex:
                    reply=ex.submit(fn).result(timeout=20)
                if reply and "non riesco a legger" not in reply:
                    self.prefetch_cache[fonte]=(time.time(),reply)
                    threading.Thread(target=lambda:tts_pcm16_8k(
                        reply,rate=self._tts_rate()),daemon=True).start()
            except Exception as e:
                print(f"prefetch {fonte} KO (niente cache): "
                      f"{type(e).__name__}",flush=True)
        jobs={"meteo":lambda:_weather_reply("meteo example city oggi"),
              "email":lambda:_email_reply("email ultima ora"),
              "calendario":lambda:_calendar_reply("appuntamenti oggi"),
              "whatsapp":lambda:_whatsapp_reply("whatsapp da rispondere")}
        for fonte,fn in jobs.items():
            threading.Thread(target=one,args=(fonte,fn),daemon=True).start()
    def _prefetch_fresh(self,fonte,text=""):
        """Reply cache solo se fresca (<180s) e query generica: query
        specifiche (fornitore, da rispondere, oggi/domani...) vanno
        sempre live, la cache generica risponderebbe un'altra cosa."""
        hit=self.prefetch_cache.get(fonte)
        if not hit:return None
        ts,reply=hit if isinstance(hit,tuple) else (0,hit)
        if time.time()-ts>180:return None
        t=_norm(text)
        # Cache prefetch: email=ultima ora, whatsapp=da rispondere,
        # calendario=oggi. Query diverse vanno live.
        if fonte=="email" and any(w in t for w in
                ("fornitore","example-supplier","oggi","stamattina","giornata")):
            return None
        if fonte=="whatsapp" and not any(w in t for w in
                ("da rispondere","devo rispondere","in attesa",
                 "senza risposta","non ho risposto")):
            return None
        if fonte=="calendario" and "domani" in t:
            return None
        return reply
    def _tools_from_prefetch(self):
        if not self.prefetch_cache:return None
        live={"email":_email_reply,"calendario":_calendar_reply,
              "whatsapp":_whatsapp_reply,"meteo":_weather_reply}
        def make(fonte):
            def fn(t=""):
                cached=self._prefetch_fresh(fonte,t)
                return cached if cached is not None else live[fonte](t)
            return fn
        return {k:make(k) for k in self.prefetch_cache}
    def speak_stream(self,chunks,speech_end=None,cls="free",meta=None):
        """Parla clausole man mano; filler cache se >700ms senza audio.
        Ritorna metriche first_audio/first_content da fine parlato."""
        speech_end=speech_end or time.perf_counter();meta=meta or {}
        q=queue.Queue();cancel=threading.Event();self._cancel_speak=cancel
        def produce():
            try:
                for c in chunks:
                    if cancel.is_set():break
                    if c:q.put(c)
            except Exception as e:q.put(e)
            finally:q.put(None)
        threading.Thread(target=produce,daemon=True).start()
        buffered=[]
        def barge():
            if not _flag("barge_in",True):return
            loud=0;start=time.perf_counter()
            while not cancel.is_set() and time.perf_counter()-start<30:
                try:raw=self.turn.recv_queue.get(timeout=0.05)
                except Exception:
                    if first_content is not None and pcm_q.empty():return
                    continue
                buffered.append(raw)
                if time.perf_counter()-start<0.3:continue
                try:
                    dec=self.in_ctx.decrypt(raw) if self.in_ctx else None
                    if not dec:continue
                    hdr,payload=dec
                    pcm=self._opus_decode(payload) if hdr["pt"]==111 and self.opus_dec else pcmu_to_pcm16(payload)
                    rms=audioop.rms(pcm,2) if pcm else 0
                except Exception:rms=0
                loud=loud+1 if rms>900 else 0
                if loud>=10:cancel.set();print("barge_in: interruzione utente",flush=True);return
        barge_th=threading.Thread(target=barge,daemon=True);barge_th.start()
        # TTS synth parallelo: gen prossima clausola mentre parla attuale
        pcm_q=queue.Queue()
        def synth():
            while True:
                item=q.get()
                if item is None:pcm_q.put(None);return
                if isinstance(item,Exception):pcm_q.put(item);return
                try:
                    if (self.codec,item) not in _PCMU_CACHE and _flag("llm_chunker",True):
                        pcm_q.put(("stream",item));continue
                    if (self.codec,item) not in _PCMU_CACHE:
                        pcm,vol=normalize_output_pcm16(tts_pcm16_8k(item,rate=self._tts_rate()))
                        _PCMU_CACHE[(self.codec,item)]=((pcm if self.codec=="opus" else audioop.lin2ulaw(pcm,2)),vol)
                    pcm_q.put(item)
                except Exception as e:pcm_q.put(e);return
        threading.Thread(target=synth,daemon=True).start()
        first_audio=None;first_content=None;filler=False;sent=0;spoken=[]
        # speech_end = t_last_voice (ultimo frame voce): latenze oneste,
        # includono silenzio VAD. Filler a 700ms SOLO se nessun token LLM
        # ancora (token arrivato = audio in arrivo), variato a rotazione,
        # interrompibile appena il contenuto e' pronto (zero ritardo).
        filler_deadline=speech_end+_lat_cfg()["filler_ms"]/1000
        filler_stop=threading.Event()
        def _content_ready():
            return filler_stop.is_set() or cancel.is_set() or not pcm_q.empty()
        while True:
            timeout=None
            if first_audio is None and not filler and _flag("filler",True) and cls=="free":
                timeout=max(0,filler_deadline-time.perf_counter())
            try:item=pcm_q.get(timeout=timeout)
            except queue.Empty:
                if first_audio is None and not filler:
                    if meta.get("token_at") is not None:
                        continue  # token arrivato: niente filler, aspetta
                    filler=True;first_audio=time.perf_counter()
                    self._filler_idx=getattr(self,"_filler_idx",0)+1
                    ftext=FILLERS[self._filler_idx%len(FILLERS)]
                    class _FC:
                        def is_set(self_):return _content_ready()
                    sent+=self.speak_text(ftext,cancel=_FC())
                    continue
                continue
            if item is None:break
            if isinstance(item,Exception):raise item
            if cancel.is_set():
                # barge-in: coda audio Assistant SCARTATA, mai ripresa
                while True:
                    try:pcm_q.get_nowait()
                    except queue.Empty:break
                break
            if isinstance(item,tuple) and item[0]=="stream":
                spoken.append(item[1]);print("assistant (chiamata):",item[1],flush=True)
                for pcm in tts_stream_pcm16(item[1],rate=self._tts_rate()):
                    if cancel.is_set():break
                    if first_audio is None:first_audio=time.perf_counter()
                    if first_content is None:first_content=first_audio
                    sent+=self.speak_pcm16(pcm,cancel=cancel)
            else:
                spoken.append(item)
                if first_audio is None:first_audio=time.perf_counter()
                if first_content is None:first_content=first_audio
                sent+=self.speak_text(item,cancel=cancel)
            self._listen_gate_until=time.perf_counter()+0.25
        rec={"class":cls,"first_audio_ms":round((first_audio-speech_end)*1000) if first_audio else None,
             "first_content_ms":round((first_content-speech_end)*1000) if first_content else None,
             "filler":filler,"cancel":bool(cancel.is_set()),"llm_model_won":meta.get("llm_model_won"),
             "hedge_fired":bool(meta.get("hedge_fired")),
             "llm_first_token_ms":meta.get("llm_first_token_ms"),"spec_hit":bool(meta.get("spec_hit"))}
        filler_stop.set();cancel.set();barge_th.join(timeout=0.2)
        for raw in buffered:
            try:self.turn.recv_queue.put_nowait(raw)
            except Exception:pass
        self.latency_records.append(rec);print("latency",json.dumps(rec),flush=True)
        return sent,rec," ".join(spoken)
    def _silence_thread(self, stop):
        # Silenzio continuo a cadenza frame (20ms opus): prima 1 pacchetto
        # ogni 100ms con salto timestamp = buchi PLC/jitter, voce
        # disturbata a meta' chiamata (16/12). Mai mentre si parla:
        # _speak_lock non bloccante, niente interleave/ts race col filler.
        while not stop.is_set():
            if self.peer_closed or self._peer_gone():
                self.peer_closed = True
                return
            if self._speak_lock.acquire(blocking=False):
                try:
                    if self.codec == "opus":
                        enc = self._opus_encode(b"\x00\x00" * 960)
                        if not enc: return
                        pkt = self._packet(enc[0], pt=111, ts_step=960)
                    else:
                        silence = audioop.lin2ulaw(b"\x00\x00" * 160, 2)
                        pkt = self._packet(silence, ts_step=160)
                    self.turn.send_packets([pkt], interval=0)
                except Exception:
                    return
                finally:
                    self._speak_lock.release()
            stop.wait(0.02)

    def _loop_watchdog(self, stop):
        """Lag di scheduling del processo (proxy loop eventi): se Whisper
        o altro bloccasse SIP/RTP, qui si vede >50ms. Whisper e' gia'
        processo separato (WhisperWorker subprocess), SIP reader e
        silenzio sono thread separati."""
        last = time.perf_counter()
        while not stop.wait(0.02):
            now = time.perf_counter()
            lag = round((now - last - 0.02) * 1000)
            last = now
            if lag > self.loop_lag_max_ms:
                self.loop_lag_max_ms = lag
            if lag > 50:
                print(f"loop_lag ms={lag}", flush=True)

    def flush_recv_queue(self):
        """Scarta pacchetti arrivati mentre parlavamo/elaboravamo:
        senza, l'ascolto consuma silenzio/eco stantii e forma enunciati
        fasulli (collaudo 16/12/2026). Ritorna quanti scartati."""
        n = 0
        while True:
            try:
                self.turn.recv_queue.get_nowait(); n += 1
            except queue.Empty:
                break
        if n:
            print(f"ascolto: scartati {n} pacchetti stantii dalla coda",
                  flush=True)
        return n

    def _peer_gone(self):
        fn = getattr(self.turn, "peer_closed", None)
        return bool(fn() if callable(fn) else fn)

    def _nova_start_async(self):
        if self.stt != "nova":  # auto: Azure primario, Nova in cooldown
            return
        with self._nova_lock:
            if self.nova is not None or self._nova_opening:
                return
            self._nova_opening = True
        threading.Thread(target=self._nova_open_thread, daemon=True).start()

    def _nova_open_thread(self):
        from nova3_stt import Nova3Session
        try:
            import random
            for attempt, delay in enumerate((0, 2.0, 5.0, 10.0, 60.0)):
                if delay:
                    time.sleep(delay + random.uniform(0, delay*0.25))
                try:
                    session = Nova3Session()
                    with self._nova_lock:
                        self.nova = session
                    print("nova3 streaming attivo (sessione chiamata)", flush=True)
                    return
                except Exception as e:
                    print(f"nova3 apertura tentativo {attempt+1} KO http={getattr(e,'http',None)} code={getattr(e,'code',None)} retry_after={getattr(e,'retry_after',None)} cf_ray={getattr(e,'cf_ray',None)}", flush=True)
                    if getattr(e,"code",None) in (3036,2018):
                        print("nova3 quota esaurita, sospensione fino reset UTC",flush=True); break
                    if "429" not in str(e):
                        break
                    ra=getattr(e,"retry_after",None)
                    if ra:
                        try: time.sleep(min(float(ra),60))
                        except: pass
            print("nova3 non disponibile, whisper locale", flush=True)
        finally:
            with self._nova_lock:
                self._nova_opening = False

    def _nova_drop(self):
        with self._nova_lock:
            session, self.nova = self.nova, None
        if session is not None:
            try: session.close()
            except Exception: pass

    def _azure_enabled(self):
        return self.stt in ("auto", "azure") and _flag("azure", True)

    def _azure_start_async(self):
        if not self._azure_enabled():
            return
        with self._azure_lock:
            if self.azure is not None or self._azure_opening:
                return
            self._azure_opening = True
            self._azure_gen += 1
            gen = self._azure_gen
        threading.Thread(target=self._azure_open_thread, args=(gen,),
                         daemon=True).start()

    def _azure_open_thread(self, gen=0):
        try:
            from azure_speech import AzureSpeechSession
            session = AzureSpeechSession()
            with self._azure_lock:
                stale = gen != self._azure_gen
                if not stale:
                    self.azure = session
            if stale:  # turno gia' finito: mai riusare nel turno dopo
                session.close(); return
            print("azure speech F0 streaming attivo (sessione chiamata)",
                  flush=True)
        except Exception as e:
            print("azure speech non disponibile, fallback vosk:", e,
                  flush=True)
        finally:
            with self._azure_lock:
                self._azure_opening = False

    def _azure_drop(self):
        with self._azure_lock:
            self._azure_gen += 1  # invalida apertura in corso
            session, self.azure = self.azure, None
        if session is not None:
            try: session.close()
            except Exception: pass

    def _vosk_enabled(self):
        return self.stt in ("auto", "vosk") and _flag("vosk", True)

    def listen(self, timeout=None):
        """-> (pcm16 16k enunciato, dtmf_o_None); testo nova in
        self.nova_text se streaming riuscito. VAD su frame 20ms 16k."""
        self.diag = {"ascolto_inizio": time.perf_counter()}
        self.nova_text = None
        self.azure_result = None
        self.vosk_result = None
        self._vosk_sess = None
        discarded = self.flush_recv_queue()  # prima: sessione vosk puo' aspettare worker
        if self._vosk_enabled():
            try:
                from vosk_stt import vosk_session
                self._vosk_sess = vosk_session()
            except Exception as e:
                print("vosk sessione KO, whisper:", e, flush=True)
        vad = VadUtterance()
        self._spec=None;self._partial_seen=[]
        deadline = time.time() + (self.listen_timeout if timeout is None else timeout)
        last_dtmf, last_dtmf_at = None, 0.0
        pt_counts, decrypt_fail = {}, 0
        result = None
        self._nova_start_async()
        # Azure: NIENTE preopen (F0 1 connessione, diagnosi Claude):
        # si apre solo quando il VAD rileva parlato, mai greeting.
        fed_bytes = 0  # byte enunciato gia' inviati a Nova questo turno
        azure_fed = 0
        vosk_fed = 0
        ratecv_state = None
        while time.time() < deadline:
            if self.nova is not None and fed_bytes and \
                    self.nova.speech_final.is_set() and vad.started:
                self.diag["fine_enunciato"] = time.perf_counter()
                result = (vad.pcm16(), None)
                break
            try:
                raw = self.turn.recv_queue.get(timeout=0.05)
            except queue.Empty:
                if self._peer_gone() and not vad.started:
                    self.peer_closed = True
                    break
                continue
            if self.in_ctx is None:
                continue
            dec = self.in_ctx.decrypt(raw)
            if dec is None:
                decrypt_fail += 1
                continue
            hdr, payload = dec
            pt_counts[hdr["pt"]] = pt_counts.get(hdr["pt"], 0) + 1
            if hdr["pt"] == 101:
                digit, end = parse_dtmf(payload)
                if digit and end and (digit != last_dtmf or time.time() - last_dtmf_at > 0.5):
                    last_dtmf, last_dtmf_at = digit, time.time()
                    self.dtmf_digits.append(digit)
                    print("DTMF:", digit, flush=True)
                    result = (b"", digit)
                    break
                continue
            try:
                if hdr["pt"] == 111 and self.opus_dec is not None:
                    pcm48 = self._opus_decode(payload)
                    pcm, ratecv_state = audioop.ratecv(pcm48, 2, 1, 48000, 16000, ratecv_state)
                elif hdr["pt"] == 0:
                    pcm, ratecv_state = audioop.ratecv(pcmu_to_pcm16(payload), 2, 1, 8000, 16000, ratecv_state)
                elif hdr["pt"] == 8:
                    pcm, ratecv_state = audioop.ratecv(pcma_to_pcm16(payload), 2, 1, 8000, 16000, ratecv_state)
                else:
                    continue
            except Exception as e:
                print("decode audio KO:", e, flush=True)
                continue
            pcm = clip_pcm16(pcm)  # stesso buffer per VAD/Azure/Vosk
            if time.perf_counter() < self._listen_gate_until:
                continue  # eco greeting: niente audio ai riconoscitori
            seconds = len(pcm) / 2 / 16000.0
            was_started = vad.started
            done = vad.feed(pcm, seconds)
            if vad.started and not was_started:
                self._azure_start_async()  # parlato rilevato: apri ora
            if self.nova is not None and vad.started:
                # buffer enunciato: se Nova si e' aperta a meta' frase,
                # invia tutto l'accumulato (pre-roll incluso), poi incrementale
                buf = vad.pcm16()
                if fed_bytes < len(buf):
                    try:
                        self.nova.feed(buf[fed_bytes:])
                        fed_bytes = len(buf)
                    except Exception as e:
                        print("nova3 feed KO, fallback whisper su buffer:", e, flush=True)
                        self._nova_drop()
                        self._nova_start_async()  # riapre per prossimo turno, backoff in thread
            if self.azure is not None and vad.started:
                buf = vad.pcm16()
                if azure_fed < len(buf):
                    try:
                        self.azure.feed(buf[azure_fed:])
                        azure_fed = len(buf)
                    except Exception as e:
                        print("azure feed KO, fallback vosk su buffer:", e,
                              flush=True)
                        self._azure_drop()
            if self._vosk_sess is not None and vad.started:
                buf = vad.pcm16()
                if vosk_fed < len(buf):
                    try:
                        self._vosk_sess.feed(buf[vosk_fed:])
                        vosk_fed = len(buf)
                    except Exception as e:
                        print("vosk feed KO, whisper su buffer:", e, flush=True)
                        self._vosk_sess = None
            # VAD adattivo + speculazione sicura dai parziali
            partial=""
            try:partial=(self.azure.partial_text() if self.azure else "") or (self._vosk_sess.partial if self._vosk_sess else "")
            except Exception:partial=""
            if partial and (not self._partial_seen or self._partial_seen[-1]!=partial):
                self._partial_seen.append(partial)
            if _flag("vad_adaptive",True) and vad.started:
                vad.end_silence=end_silence_ms(partial,vad.speech_seconds*1000,match_fast_intent(partial))/1000
            if _flag("speculation",True) and vad.started and partial and vad.silence_run>=_lat_cfg()["spec_silence_ms"]/1000 and self._spec is None:
                intent_p=classify_intent(partial,self.history,self.memory)
                if intent_p=="libera":
                    meta={};chunks=[]
                    def _spec_run(p=partial,m=meta,ch=chunks):
                        try:
                            for c in brain_reply_stream(p,self.history,memory=self.memory,meta=m):ch.append(c)
                        except Exception:pass
                    th=threading.Thread(target=_spec_run,daemon=True);th.start()
                    self._spec={"partial":partial,"chunks":chunks,"meta":meta,"thread":th}
            if done:
                self.diag["fine_enunciato"] = time.perf_counter()
                self.diag["t_last_voice"]=vad.last_voice_at or (self.diag["fine_enunciato"]-vad.silence_run)
                self.diag["speech_end_est"]=self.diag["t_last_voice"]
                result = (vad.pcm16(), None)
                break
        if result is None:
            result = (vad.pcm16() if vad.started else b"", None)
        if self.nova is not None and fed_bytes and result[0]:
            try:
                text = self.nova.finish_turn()  # websocket resta aperta
                if text:
                    self.nova_text = text
                    self.last_stt_engine = "nova3"
            except Exception as e:
                print("nova3 finish turno KO, fallback whisper:", e, flush=True)
                self._nova_drop()
                self._nova_start_async()
        # Race Azure/Vosk: Vosk finish subito (locale), Azure solo entro
        # deadline se Vosk affidabile (500ms semplici / 900ms complesse).
        # Azure tardivo: chiusura logica, finalizza in background, scartato.
        self.stt_selection = None
        if self._vosk_sess is not None and result[0]:
            try:
                self.vosk_result = self._vosk_sess.finish()
                print("vosk:", self.vosk_result.get("text"),
                      "conf", self.vosk_result.get("confidence"), flush=True)
            except Exception as e:
                print("vosk finish KO, whisper:", e, flush=True)
            self._vosk_sess = None
        if self.azure is not None and azure_fed and result[0]:
            try:
                if _flag("azure_race", True):
                    deadline = race_deadline_ms(self.vosk_result)
                else:
                    deadline = None
                t_race = time.perf_counter()
                self.azure_result = self.azure.finish_turn(
                    wait=2.5, deadline_ms=deadline)
                self.diag["azure_wait_ms"] = round(
                    (time.perf_counter()-t_race)*1000)
                print("azure:", self.azure_result.get("text"),
                      "conf", self.azure_result.get("confidence"),
                      "diag", json.dumps(self.azure_result.get("diag", {})),
                      flush=True)
            except Exception as e:
                print("azure finish KO, fallback vosk:", e, flush=True)
            finally:
                self._azure_drop()  # una connessione per turno: chiudi
        if not azure_fed:
            self._azure_drop()
        if result[0] and (self.azure_result or self.vosk_result):
            self.stt_selection = select_stt_race(self.azure_result,
                                                 self.vosk_result)
            print("stt race:", json.dumps(self.stt_selection), flush=True)
            if self.stt_selection.get("engine") in ("azure-f0","vosk-locale"):
                self.last_stt_engine = self.stt_selection["engine"]
        self.last_listen_stats = {
            "queue_discarded": discarded, "pt_counts": pt_counts,
            "decrypt_fail": decrypt_fail, "codec": self.codec,
            "rtp_out_gap_max_ms": self.rtp_out_gap_max_ms,
            "loop_lag_max_ms": self.loop_lag_max_ms, **vad.stats()}
        try:
            from azure_speech import analyze_pcm16
            self.last_listen_stats["signal"] = analyze_pcm16(result[0])
        except Exception:
            pass
        if getattr(self, "stt_selection", None):
            self.last_listen_stats["stt_selection"] = {
                k: self.stt_selection.get(k)
                for k in ("engine","intent","discordant","reason")}
        print("ascolto stats:", json.dumps(self.last_listen_stats), flush=True)
        return result

    GREETING_TEXT = os.environ.get("CALL_GREETING_TEXT", "ciao owner, sono assistant, parla pure")
    TIMEOUT_PROMPT = "altro? dimmi pure, o chiudo io."
    FIRST_TIMEOUT_PROMPT = "owner, mi senti? parla pure."

    def _speak_safe(self, text):
        """False se il peer ha gia' chiuso: niente traceback."""
        try:
            self.speak_text(text)
            return True
        except Exception as e:
            print("invio audio fallito (peer chiuso?):", e, flush=True)
            self.peer_closed = True
            return False

    def run(self, greeting_pcm16=None):
        self._nova_start_async()  # solo --stt nova
        if _flag("llm_keepalive",True):
            threading.Thread(target=lambda:__import__("cf_ai").warm(),daemon=True).start()
        threading.Thread(target=tts_prespawn,daemon=True).start()
        self._prefetch()
        # Azure NON si apre qui: preopen durante greeting = ipotesi H1/H2
        _wd_stop = threading.Event()
        threading.Thread(target=self._loop_watchdog, args=(_wd_stop,),
                         daemon=True).start()
        self._wd_stop = _wd_stop
        if greeting_pcm16 is None:
            greeting_pcm16 = tts_pcm16_8k(self.GREETING_TEXT, rate=self._tts_rate())
            print("assistant (chiamata):", self.GREETING_TEXT, flush=True)
        if greeting_pcm16:
            try:
                if self.answer_at:
                    print(f"greeting primo audio dopo answer: {round((time.perf_counter()-self.answer_at)*1000)}ms", flush=True)
                self.speak_pcm16(greeting_pcm16)
                self._listen_gate_until = time.perf_counter() + 0.25
                preload_whisper()
                if self._vosk_enabled():
                    try:
                        from vosk_stt import preload_vosk; preload_vosk()
                    except Exception: pass
                threading.Thread(target=self._precache_tts, daemon=True).start()
            except Exception as e:
                print("saluto non inviato (peer chiuso?):", e, flush=True)
                self._log({"evento": "peer_chiuso"})
                return self.history
        silence_prompts = 0
        for turn_no in range(self.max_turns):
            timeout = (self.listen_timeout if silence_prompts == 0
                       else self.retry_timeout)
            pcm, digit = self.listen(timeout=timeout)
            if self.peer_closed:
                print("owner ha chiuso la chiamata", flush=True)
                self._log({"evento": "peer_chiuso"})
                break
            if digit is not None:
                silence_prompts = 0
                esito = DTMF_DECISIONS.get(digit)
                self._log({"dtmf": digit, "esito": esito})
                if digit == "0":
                    self._speak_safe("chiudo owner, a dopo.")
                    break
                # DTMF solo conversazionale: mai un'approvazione
                if esito == "conferma":
                    reply = "va bene owner, dimmi pure. altro?"
                elif esito == "negazione":
                    reply = "va bene owner, non faccio niente. dimmi pure. altro?"
                else:
                    reply = f"hai premuto {digit}."
                self.history.append({"dtmf": digit, "esito": None,
                                     "intent": esito, "risposta": reply})
                self.memory.add(f"[dtmf {digit}]", reply, esito)
                if not self._speak_safe(reply):
                    self._log({"evento": "peer_chiuso"})
                    break
                continue
            if not pcm:
                if silence_prompts == 0:
                    silence_prompts = 1
                    prompt = (self.FIRST_TIMEOUT_PROMPT if not self.history
                              else self.TIMEOUT_PROMPT)
                    print("ascolto: silenzio, prompt di richiamo", flush=True)
                    self._log({"evento": "timeout_prompt", "prompt": prompt})
                    if not self._speak_safe(prompt):
                        self._log({"evento": "peer_chiuso"})
                        break
                    continue
                print("ascolto: silenzio anche dopo prompt, chiudo", flush=True)
                self._log({"evento": "timeout_chiusura"})
                self._speak_safe("chiudo owner, a dopo.")
                break
            silence_prompts = 0
            wav_path = ((self.transcript_path or os.path.join(
                _HERE, "transcripts", "call.jsonl")).replace(
                ".jsonl", f"-turn{turn_no+1}.wav"))
            if os.environ.get("CALL_SAVE_AUDIO")=="1":
                write_wav(wav_path, pcm, rate=16000)
                print("enunciato salvato:", wav_path, flush=True)
            else:
                wav_path=""  # audio solo RAM, nessuna registrazione permanente
            stop = threading.Event()
            sil = threading.Thread(target=self._silence_thread, args=(stop,), daemon=True)
            sil.start()
            t0 = time.time()
            diag = getattr(self, "diag", {})
            diag["stt_inizio"] = time.perf_counter()
            try:
                if getattr(self, "stt_selection", None) and \
                        self.stt_selection.get("discordant"):
                    text = "annulla anzi no"  # -> chiarimento, mai arbitrario
                    self.last_stt_engine = "chiarimento"
                elif getattr(self, "stt_selection", None) and \
                        self.stt_selection.get("text"):
                    text = self.stt_selection["text"]
                    self.last_stt_engine = self.stt_selection["engine"]
                elif getattr(self, "azure_result", None) and \
                        self.azure_result.get("text"):
                    text = self.azure_result["text"]
                    self.last_stt_engine = "azure-f0"
                elif getattr(self, "nova_text", None):
                    text = self.nova_text
                else:
                    text=None
                    # fallback locale primario: vosk se confidente,
                    # altrimenti whisper small secondo fallback
                    vr=getattr(self,"vosk_result",None)
                    if vr and vr.get("text"):
                        try:
                            from vosk_stt import vosk_uncertain
                            if not vosk_uncertain(vr["text"], vr.get("confidence"),
                                    self.last_listen_stats.get("speech_seconds",0)):
                                text=vr["text"]; self.last_stt_engine="vosk-locale"
                            else:
                                print("vosk incerta conf",vr.get("confidence"),
                                      "-> whisper small",flush=True)
                        except Exception as e:
                            print("vosk guard KO, whisper:",e,flush=True)
                    try:
                        from call_config import FLAGS
                        if not text and FLAGS["whisper_turbo"]:
                            import cf_ai; text,ms=cf_ai.whisper_turbo(pcm); self.last_stt_engine="whisper-turbo-cf"; print(f"whisper turbo cf {ms}ms",flush=True)
                    except Exception as e:
                        print("whisper turbo KO, locale:",e,flush=True); text=None
                    if not text:
                        self.last_stt_engine = "whisper-locale"
                        text = transcribe_pcm16(pcm, rate=16000)
                diag["stt_fine"] = time.perf_counter()
                print("owner (chiamata):", text, flush=True)
                intent = None; stream_meta={}; stream_chunks=None
                if not text:
                    reply, close, esito = ("non ho capito owner, ripeti pure.",
                                           False, None)
                else:
                    intent = classify_intent(text, self.history, self.memory)
                    if intent in ("email","calendario","whatsapp","meteo") and self._prefetch_fresh(intent,text) is None:
                        try: self.speak_text("un attimo owner, controllo.")
                        except Exception: pass
                    spec=getattr(self,"_spec",None)
                    if spec and speculation_valid(spec["partial"],text):
                        spec["thread"].join(timeout=2)
                        if spec["chunks"]:
                            stream_chunks=list(spec["chunks"]);stream_meta=dict(spec["meta"]);stream_meta["spec_hit"]=True
                            reply=stream_meta.get("reply") or " ".join(stream_chunks);close=bool(stream_meta.get("close"))
                    if stream_chunks is None:
                        stream_chunks=brain_reply_stream(text,self.history,tools=self._tools_from_prefetch(),memory=self.memory,meta=stream_meta)
                        reply="";close=False
                    esito = None  # in chiamata non esistono approvazioni
                diag["brain_fine"] = time.perf_counter()
                # TTS incrementale in speak: qui solo precache se frase singola
                reply_pcm = None
            finally:
                stop.set(); sil.join(timeout=2)
            latency = round(time.time() - t0, 2)
            base = diag.get("fine_enunciato", diag.get("stt_inizio"))
            diag_ms = {k: round((v - base) * 1000) for k, v in diag.items()
                       if isinstance(v, float) and base}
            print(f"latenza turno (stt+brain): {latency}s diag_ms={diag_ms}",
                  flush=True)
            # Transcript DOPO l'audio: prima si loggava reply="" per gli
            # intent in stream (motivo/email/calendario vuoti nel collaudo
            # 16/12) anche se la risposta era stata pronunciata.
            self.history.append({"owner": text, "risposta": reply,
                                 "esito": esito, "intent": intent,
                                 "fonte": intent if intent in
                                 ("email","calendario","whatsapp","meteo","approvazione") else None})
            lat_rec=None; sent_packets=0; spoken=""; audio_ok=False
            try:
                speech_end=diag.get("t_last_voice",diag.get("speech_end_est",base))
                cls="free" if intent=="libera" else "intent"
                if stream_chunks is not None:
                    sent_packets,lat_rec,spoken=self.speak_stream(stream_chunks,speech_end=speech_end,cls=cls,meta=stream_meta)
                    reply=stream_meta.get("reply") or spoken;close=bool(stream_meta.get("close"))
                else:
                    t_sp=time.perf_counter()
                    sent_packets=self.speak_text_incremental(reply);spoken=reply
                    lat_rec={"class":cls,
                        "first_audio_ms":round((t_sp-speech_end)*1000) if speech_end else None,
                        "first_content_ms":round((t_sp-speech_end)*1000) if speech_end else None,
                        "filler":False,"cancel":False,"llm_model_won":None,
                        "hedge_fired":False,"llm_first_token_ms":None,"spec_hit":False}
                    self.latency_records.append(lat_rec)
                audio_ok=bool(sent_packets)
                self.history[-1]["risposta"]=reply
                self._listen_gate_until = time.perf_counter() + 0.25
                print(f"primo audio dopo fine parlato: {lat_rec}",flush=True)
            except Exception as e:
                print("risposta non inviata (peer chiuso?):", e, flush=True)
                reply=stream_meta.get("reply") or spoken or reply
                self.history[-1]["risposta"]=reply
                self._log({"owner": text, "risposta": reply, "esito": esito,
                       "intent": intent, "latenza_secondi": latency,
                       "diagnostica_ms": diag_ms, "latency": lat_rec,
                       "audio_inviato": False, "pacchetti_audio": sent_packets,
                       "audio": os.path.basename(wav_path) if wav_path else None,
                       "turn_id": turn_no+1,
                       "stt_engine": getattr(self,"last_stt_engine",None),
                       "stats": self.last_listen_stats})
                self._log({"evento": "peer_chiuso"})
                break
            self._log({"owner": text, "risposta": reply, "esito": esito,
                       "intent": intent,
                       "latenza_secondi": latency, "diagnostica_ms": diag_ms,
                       "latency": lat_rec, "audio_inviato": audio_ok,
                       "pacchetti_audio": sent_packets,
                       "audio": os.path.basename(wav_path) if wav_path else None, "turn_id": turn_no+1, "stt_engine": getattr(self,"last_stt_engine",None),
                       "stats": self.last_listen_stats})
            if close:
                break
        self._nova_drop()  # chiudi websocket a fine chiamata
        self._azure_drop()
        print("trascrizione salvata:", self.transcript_path, flush=True) if self.transcript_path else None
        return self.history
