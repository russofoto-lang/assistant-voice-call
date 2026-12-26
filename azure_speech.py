#!/usr/bin/env python3
"""Azure Speech-to-Text F0 italynorth, it-IT, websocket raw stdlib.

Risorsa Azure Speech propria (es. piano Free F0: 5 ore/mese, 1
sessione concorrente). Chiave SOLO da variabile d'ambiente
AZURE_SPEECH_KEY, header Ocp-Apim-Subscription-Key, verso
<region>.stt.speech.microsoft.com. Mai chiave in file/chat/log.
Niente SDK, niente spese impreviste:
contatore locale prudenziale avviso 250 min/mese, blocco 280.
Protocollo: stessa websocket dell'SDK ufficiale
/speech/recognition/interactive/cognitiveservices/v1 (diagnosi Claude
16/12: conversation rimandava il finale), messaggi
speech.config/speech.context/audio con header Path/X-RequestId.
Audio PCM16 16kHz mono, header WAV a ogni turno, request_id nuovo a
ogni turno, fine turno con messaggio audio vuoto. UNA connessione per
turno, aperta solo a parlato rilevato (mai preopen durante greeting:
F0 = 1 connessione concorrente, semaforo globale), chiusa a fine turno.
"""
import array, contextlib, fcntl, json, math, os, struct, sys, threading, time, uuid
from datetime import datetime, timezone

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, _HERE)

ENABLED = os.environ.get("AZURE_SPEECH_ENABLED", "1") == "1"
REGION = os.environ.get("AZURE_SPEECH_REGION", "italynorth")
HOST = f"{REGION}.stt.speech.microsoft.com"
LOCALE = os.environ.get("AZURE_SPEECH_LOCALE","it-IT")
USAGE_PATH = os.environ.get("AZURE_USAGE_PATH",
                            os.path.join(_HERE, "azure-usage.json"))
WARN_SECONDS = 250 * 60
HARD_SECONDS = 280 * 60
PHRASES = ["Owner", "Assistant", "Example", "App", "SIP",
           "Cloudflare", "ChatGPT", "Codex", "Gemini", "GitHub", "Example City",
           "Example", "Example", "Example", "Vosk", "Azure"]
PHRASES_REDUCED = ["Assistant", "Owner", "App",
                   "Calendario", "Appuntamenti"]
BLOCK_MS = int(os.environ.get("AZURE_BLOCK_MS", "40"))
PHRASE_MODE = os.environ.get("AZURE_PHRASE_MODE", "reduced")
FINALIZATION = os.environ.get("AZURE_FINALIZATION", "controlled")
DIAG_ENABLED = os.environ.get("CALL_FEATURE_AZURE_DIAG", "1") not in ("0","false","no","off")
MODE = os.environ.get("AZURE_MODE", "interactive")  # interactive|conversation
NO_TURN_START_MS = int(os.environ.get("AZURE_NO_TURN_START_MS", "400"))
_session_lock = threading.Lock()  # F0: 1 concorrente (semaforo)
_open_concurrent = 0
_open_lock = threading.Lock()

def _concurrent(delta=0):
    global _open_concurrent
    with _open_lock:
        _open_concurrent += delta
        return _open_concurrent


class AzureDisabled(RuntimeError):
    pass


class AzureQuota(RuntimeError):
    pass


@contextlib.contextmanager
def _usage_lock():
    fd = os.open(USAGE_PATH + ".lock", os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _month():
    return datetime.now(timezone.utc).strftime("%Y-%m")


def usage_month():
    """(mese, secondi usati, stato ok|warn|block) — solo numeri."""
    m = _month()
    try:
        used = float(json.load(open(USAGE_PATH)).get(m, 0))
    except Exception:
        used = 0.0
    state = "block" if used >= HARD_SECONDS else \
        "warn" if used >= WARN_SECONDS else "ok"
    return m, used, state


def add_usage(seconds):
    if seconds <= 0:
        return usage_month()[1]
    m = _month()
    with _usage_lock():
        try:
            d = json.load(open(USAGE_PATH))
            if not isinstance(d, dict):
                d = {}
        except Exception:
            d = {}
        d = {m: round(float(d.get(m, 0)) + seconds, 1)}
        tmp = f"{USAGE_PATH}.tmp{os.getpid()}"
        with open(tmp, "w") as f:
            json.dump(d, f)
        os.chmod(tmp, 0o600)
        os.replace(tmp, USAGE_PATH)
        return d[m]


def status():
    m, used, state = usage_month()
    return {"enabled": ENABLED, "region": REGION, "host": HOST,
            "locale": LOCALE, "month": m, "used_seconds": used,
            "used_minutes": round(used / 60, 1), "quota_state": state,
            "warn_minutes": 250, "hard_minutes": 280}


def _ts():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _wav_header(rate=16000):
    return (b"RIFF" + struct.pack("<I", 0) + b"WAVEfmt " +
            struct.pack("<IHHIIHH", 16, 1, 1, rate, rate * 2, 2, 16) +
            b"data" + struct.pack("<I", 0))


def _parse_message_full(payload):
    """-> (path, request_id, dict). Diagnostica sanitizzata: mai testo loggato."""
    if isinstance(payload, bytes):
        payload = payload.decode("utf-8", "replace")
    head, _, body = payload.partition("\r\n\r\n")
    if not body:
        head, _, body = payload.partition("\n\n")
    path = ""; request_id = ""
    for line in head.replace("\r\n", "\n").split("\n"):
        low = line.lower()
        if low.startswith("path:"):
            path = line.split(":", 1)[1].strip()
        elif low.startswith("x-requestid:"):
            request_id = line.split(":", 1)[1].strip()
    try:
        data = json.loads(body) if body.strip() else {}
    except Exception:
        data = {}
    return path, request_id, data if isinstance(data, dict) else {}


def _parse_message(payload):
    path, _rid, data = _parse_message_full(payload)
    return path, data


def _phrase_text(data):
    """(testo, confidence) detailed/simple: NBest Display prioritario,
    poi Lexical/ITN/MaskedITN, poi DisplayText. Confidence assente
    non significa testo assente."""
    if not isinstance(data, dict):
        return "", None
    nbest = data.get("NBest") or []
    if isinstance(nbest, list):
        for best in nbest:
            if not isinstance(best, dict):
                continue
            for k in ("Display", "Lexical", "ITN", "MaskedITN"):
                v = best.get(k)
                if isinstance(v, str) and v.strip():
                    conf = best.get("Confidence")
                    return v.strip(), conf if isinstance(conf,(int,float)) else None
    for k in ("DisplayText", "Text", "Display", "Lexical"):
        v = data.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip(), None
    return "", None


def _phrase_diag(data):
    """Metadati sanitizzati speech.phrase: niente contenuto."""
    if not isinstance(data, dict):
        return {"parse_error": True}
    nbest = data.get("NBest") if isinstance(data.get("NBest"), list) else []
    best = nbest[0] if nbest and isinstance(nbest[0], dict) else {}
    text, conf = _phrase_text(data)
    return {"recognition_status": data.get("RecognitionStatus"),
            "nbest_count": len(nbest),
            "has_display": bool(best.get("Display")),
            "has_display_text": bool(data.get("DisplayText")),
            "has_lexical": bool(best.get("Lexical")),
            "confidence": conf, "offset": data.get("Offset"),
            "duration": data.get("Duration"), "text_len": len(text)}


def analyze_pcm16(pcm16, silence_rms=160):
    """Qualita' segnale PCM16 16k: RMS parlato/silenzio, picco, clipping,
    SNR stimato, discontinuita' grossolane. Nessun contenuto salvato."""
    if not pcm16 or len(pcm16) < 2:
        return {"samples": 0, "duration_s": 0.0}
    a = array.array("h"); a.frombytes(pcm16[:len(pcm16)//2*2])
    frames = [a[i:i+320] for i in range(0, len(a), 320)]  # 20ms
    def rms(fr):
        return math.sqrt(sum(x*x for x in fr)/len(fr)) if fr else 0.0
    speech = [rms(f) for f in frames if rms(f) > silence_rms]
    sil = [rms(f) for f in frames if rms(f) <= silence_rms]
    peak = max(abs(x) for x in a)
    clipped = sum(1 for x in a if abs(x) >= 32760)
    jumps = sum(1 for i in range(1,len(a)) if abs(a[i]-a[i-1]) > 20000)
    sr = math.sqrt(sum(x*x for x in speech)/len(speech)) if speech else 0.0
    nr = math.sqrt(sum(x*x for x in sil)/len(sil)) if sil else 0.0
    return {"samples": len(a), "duration_s": round(len(a)/16000,3),
            "bytes": len(a)*2, "peak": peak,
            "clipping_pct": round(100*clipped/len(a),4),
            "rms_speech": round(sr), "rms_silence": round(nr),
            "snr_db_est": round(20*math.log10(sr/nr),1) if sr and nr else None,
            "discontinuities": jumps,
            "expected_bytes_32k_per_s": len(a)*2}


class AzureSpeechSession:
    """Streaming it-IT, una websocket/chiamata, unico lettore.

    Diagnostica sanitizzata (mai testo nei log): eventi con timestamp
    monotono ms, request_id abbreviato, RecognitionStatus, conteggi.
    Blocchi PCM configurabili (default 40ms=1280B): feed piccoli da
    RTP vengono accumulati, non inviati a raffica frammentata.
    Finalizzazione: empty|silence|controlled (default controlled:
    coda silenzio 200ms + audio vuoto). Risultati tardivi dopo chiusura
    logica: registrati in diag, scartati, mai contaminano turno dopo
    (routing per X-RequestId + buffer pending finche' turn.end).
    """

    def __init__(self, timeout=5.0, block_ms=None, phrase_mode=None,
                 finalization=None):
        if not ENABLED:
            raise AzureDisabled("azure speech disattivato")
        _m, used, state = usage_month()
        if state == "block":
            raise AzureQuota("azure F0: tetto locale 280 min/mese raggiunto")
        if state == "warn":
            print("azure F0: avviso 250 min/mese superato", flush=True)
        if not _session_lock.acquire(blocking=False):
            raise AzureQuota("azure F0: 1 sola sessione concorrente")
        self._lock_held = True
        self.block_ms = int(block_ms or BLOCK_MS)
        self.block_bytes = max(640, self.block_ms * 32)
        self.phrase_mode = phrase_mode or PHRASE_MODE
        self.finalization = finalization or FINALIZATION
        self.session_id = uuid.uuid4().hex[:8]
        self._t0 = time.perf_counter()
        self.diag_events = []
        self.error = None
        self.sent_seconds = 0.0
        self._closed = False
        self._turn_open = False
        self._finalizing = False
        self._request_id = None
        self._turn_no = 0
        self._turns = {}          # request_id -> stato turno
        self._pending = bytearray()  # audio turno dopo mentre finalizza
        self._buf = bytearray()      # accumulo blocchi
        self._send_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self.finals, self.partial, self.confidences = [], "", []
        self.last_diag = {}
        try:
            from nova3_stt import _WS
            _key = os.environ.get("AZURE_SPEECH_KEY", "")
            if not _key:
                raise RuntimeError("AZURE_SPEECH_KEY non impostata")
            path = (f"/speech/recognition/{MODE}/cognitiveservices/v1"
                    f"?language={LOCALE}&format=detailed")
            self.ws = _WS(HOST, path,
                          {"Ocp-Apim-Subscription-Key": _key,
                           "X-ConnectionId": uuid.uuid4().hex},
                          timeout=timeout)
            self._diag("az_open", concurrent=_concurrent(1), mode=MODE)
            self._send_text("speech.config", {
                "context": {
                    "system": {"version": "1.0.0"},
                    "os": {"platform": "Linux", "name": "assistant-voice-call",
                           "version": "1"},
                    "audio": {"source": {"type": "Stream"}}}})
            self._diag("speech_config_sent")
        except Exception as e:
            self._diag("az_open_fail", error=type(e).__name__,
                       http=getattr(e, "http", None),
                       code=getattr(e, "code", None),
                       concurrent=_concurrent(0))
            self._release()
            raise
        threading.Thread(target=self._reader, daemon=True).start()

    def _now_ms(self):
        return round((time.perf_counter() - self._t0) * 1000)

    def _diag(self, event, request_id=None, **kw):
        if not DIAG_ENABLED:
            return
        rec = {"t_ms": self._now_ms(), "session": self.session_id,
               "event": event}
        if request_id:
            rec["request"] = str(request_id)[:8]
        rec.update({k: v for k, v in kw.items() if v is not None})
        self.diag_events.append(rec)
        if len(self.diag_events) > 500:
            del self.diag_events[:-500]

    def _release(self):
        if getattr(self, "_lock_held", False):
            self._lock_held = False
            _session_lock.release()

    def _send_text(self, path, obj, request_id=None):
        head = (f"Path: {path}\r\n"
                f"X-RequestId: {request_id or uuid.uuid4().hex}\r\n"
                f"X-Timestamp: {_ts()}\r\n"
                "Content-Type: application/json\r\n\r\n")
        with self._send_lock:
            self.ws.send(head + json.dumps(obj), opcode=1)

    def _send_audio(self, payload, request_id=None, count=True):
        rid = request_id or self._request_id
        head = (f"Path: audio\r\nX-RequestId: {rid}\r\n"
                f"X-Timestamp: {_ts()}\r\n"
                "Content-Type: audio/x-wav\r\n").encode()
        with self._send_lock:
            self.ws.send(struct.pack(">H", len(head)) + head + payload,
                         opcode=2)
        st = self._turns.get(rid)
        if st is not None and payload and count:
            st["chunks"] += 1
            st["pcm_bytes"] += len(payload)
            if st["first_pcm_ms"] is None:
                st["first_pcm_ms"] = self._now_ms()
            st["last_pcm_ms"] = self._now_ms()

    def _phrases(self):
        if self.phrase_mode == "none":
            return []
        if self.phrase_mode == "current":
            return PHRASES
        return PHRASES_REDUCED

    def _start_turn(self):
        self._turn_no += 1
        rid = uuid.uuid4().hex
        self._request_id = rid
        st = {"turn_no": self._turn_no, "request_id": rid, "finals": [],
              "final_keys": set(), "partial": "", "confidences": [],
              "statuses": [], "chunks": 0, "pcm_bytes": 0,
              "first_pcm_ms": None, "last_pcm_ms": None,
              "started_ms": self._now_ms(), "logical_closed": False,
              "late_discarded": 0, "unknown_events": 0,
              "turn_end": threading.Event(), "phrase_seen": threading.Event(),
              "first_hypothesis_ms": None, "first_phrase_ms": None,
              "turn_start_ms": None, "first_audio_ms": None}
        self._turns[rid] = st
        phrases = self._phrases()
        if phrases:
            # solo phraseList: phraseDetection/phraseOutput chiudevano ws
            self._send_text("speech.context",
                            {"phraseList": {"phrases": phrases}}, rid)
            self._diag("speech_context_sent", rid,
                       phrase_mode=self.phrase_mode, phrases=len(phrases))
        else:
            self._diag("speech_context_skipped", rid, phrase_mode="none")
        self._send_audio(_wav_header(), rid, count=False)
        st["first_audio_ms"] = self._now_ms()
        self._diag("az_first_audio", rid, header_bytes=44,
                   header_hex=_wav_header()[:16].hex(),
                   block_ms=self.block_ms)
        self._turn_open = True
        return st

    def _reader(self):
        """Unico lettore websocket: distribuisce per X-RequestId."""
        try:
            while not self._closed:
                _op, payload = self.ws.recv()
                path, rid, data = _parse_message_full(payload)
                st = self._turns.get(rid) or self._turns.get(self._request_id)
                known = path in ("turn.start", "speech.startDetected",
                                 "speech.hypothesis", "speech.fragment",
                                 "speech.endDetected", "speech.phrase",
                                 "turn.end")
                extra = {}
                if path == "speech.phrase":
                    extra = _phrase_diag(data)
                elif path in ("speech.hypothesis", "speech.fragment"):
                    extra = {"text_len": len(_phrase_text(data)[0] or
                                             data.get("Text") or "")}
                self._diag(path or "unknown", rid, **extra)
                if st is None:
                    continue
                if not known:
                    st["unknown_events"] += 1
                    continue
                if path == "turn.start":
                    st["turn_start_ms"] = self._now_ms()
                if path in ("speech.hypothesis", "speech.fragment"):
                    text = (data.get("Text") or _phrase_text(data)[0]).strip()
                    if st["first_hypothesis_ms"] is None:
                        st["first_hypothesis_ms"] = self._now_ms()
                    if text and not st["logical_closed"]:
                        st["partial"] = text
                        if rid == self._request_id:
                            self.partial = text
                elif path == "speech.phrase":
                    status = data.get("RecognitionStatus")
                    st["statuses"].append(status)
                    if st["first_phrase_ms"] is None:
                        st["first_phrase_ms"] = self._now_ms()
                    text, conf = _phrase_text(data)
                    if status in (None, "Success") and text:
                        key = (data.get("Offset"), text)
                        if st["logical_closed"]:
                            st["late_discarded"] += 1
                        elif key not in st["final_keys"]:
                            st["final_keys"].add(key)
                            st["finals"].append(text)
                            if isinstance(conf, (int, float)):
                                st["confidences"].append(float(conf))
                            if rid == self._request_id:
                                self.finals = list(st["finals"])
                                self.confidences = list(st["confidences"])
                    # mai sovrascrivere finali validi con vuoto/timeout
                    st["partial"] = ""
                    if rid == self._request_id:
                        self.partial = ""
                    st["phrase_seen"].set()
                elif path == "turn.end":
                    st["turn_end"].set()
                    if rid == self._request_id:
                        self._finalizing = False
                        self._flush_pending()
        except Exception as e:
            if not self._closed:
                self.error = e
                self._diag("az_closed", self._request_id,
                           error=type(e).__name__,
                           close_code=getattr(e, "close_code", None),
                           http=getattr(e, "http", None))
            for st in self._turns.values():
                st["turn_end"].set(); st["phrase_seen"].set()

    def _flush_pending(self):
        if self._pending and not self._closed and not self._turn_open:
            data = bytes(self._pending); self._pending.clear()
            self._diag("pending_flush", bytes=len(data))
            self.feed(data)

    def feed(self, pcm16_16k):
        if self._closed:
            raise AzureDisabled("sessione azure chiusa")
        if not pcm16_16k:
            return
        _m, used, _s = usage_month()
        if used + self.sent_seconds >= HARD_SECONDS:
            raise AzureQuota("azure F0: tetto locale 280 min/mese in sessione")
        if self._finalizing and not self._turn_open:
            # turno precedente in finalizzazione background: bufferizza,
            # mai contaminare la richiesta precedente/successiva
            self._pending.extend(pcm16_16k)
            return
        if not self._turn_open:
            self._start_turn()
        self._buf.extend(pcm16_16k)
        self.sent_seconds += len(pcm16_16k) / 32000.0
        while len(self._buf) >= self.block_bytes:
            chunk = bytes(self._buf[:self.block_bytes])
            del self._buf[:self.block_bytes]
            self._send_audio(chunk)

    def text(self):
        st = self._turns.get(self._request_id) or {}
        finals = st.get("finals") or self.finals
        partial = st.get("partial") or self.partial
        return " ".join(finals + ([partial] if partial else [])).strip()

    def partial_text(self):
        st = self._turns.get(self._request_id) or {}
        return (st.get("partial") or self.partial or "").strip()

    def _flush_buf(self):
        if self._buf:
            chunk = bytes(self._buf); self._buf.clear()
            self._send_audio(chunk)

    def finish_turn(self, wait=2.5, deadline_ms=None):
        """Finalizza turno. deadline_ms: chiusura logica entro deadline
        (race Vosk); finalizzazione tecnica continua in background e
        risultati tardivi vengono scartati senza seconda risposta."""
        rid = self._request_id
        st = self._turns.get(rid)
        if st is None or not self._turn_open:
            return {"text": "", "confidence": None, "engine": "azure-f0",
                    "diag": {"status": "no_turn"}}
        self._flush_buf()
        mode = self.finalization
        try:
            if mode in ("silence", "controlled"):
                tail = b"\x00\x00" * (3200 if mode == "silence" else 3200)
                # 200ms silenzio: endpointing naturale, poi vuoto se controlled
                for i in range(0, len(tail), self.block_bytes):
                    self._send_audio(tail[i:i+self.block_bytes], rid, count=False)
                self._diag("tail_silence_sent", rid, tail_ms=200, mode=mode)
            if mode in ("empty", "controlled"):
                self._send_audio(b"", rid)
                self._diag("empty_audio_sent", rid, mode=mode)
        except Exception as e:
            self.error = e
            self._diag("finalize_send_error", rid, error=type(e).__name__)
        self._turn_open = False
        self._finalizing = True
        # Diagnosi Claude: nessun turn.start entro 400ms dal primo audio
        # = connessione/protocollo, non audio: Vosk subito, niente attesa.
        if st["turn_start_ms"] is None and st["first_audio_ms"] is not None \
                and self._now_ms() - st["first_audio_ms"] >= NO_TURN_START_MS:
            st["logical_closed"] = True
            self._diag("az_no_turn_start", rid,
                       since_first_audio_ms=self._now_ms() - st["first_audio_ms"])
            diag = self._turn_diag(st, False, 0)
            diag["azure_state"] = "no_turn_start"
            self.last_diag = diag
            threading.Thread(target=self._background_finalize,
                             args=(rid,), daemon=True).start()
            return {"text": "", "confidence": None, "engine": "azure-f0",
                    "diag": diag}
        wait_s = (deadline_ms / 1000.0) if deadline_ms else wait
        t_wait = time.perf_counter()
        ended = st["turn_end"].wait(timeout=wait_s)
        if not ended and deadline_ms:
            # chiusura logica: race vinta da Vosk, Azure finisce dietro
            st["logical_closed"] = True
            self._diag("logical_close_deadline", rid, deadline_ms=deadline_ms)
            threading.Thread(target=self._background_finalize,
                             args=(rid,), daemon=True).start()
        elif not st["phrase_seen"].is_set() and st["partial"]:
            time.sleep(min(0.3, wait_s))
        if deadline_ms and not ended and not st["finals"]:
            text = ""  # ipotesi parziale a deadline: mai battere Vosk
        else:
            text = " ".join(st["finals"]).strip() or st["partial"].strip()
        conf = (sum(st["confidences"]) / len(st["confidences"])
                if st["confidences"] else None)
        diag = self._turn_diag(st, ended, round((time.perf_counter()-t_wait)*1000))
        self.last_diag = diag
        if rid == self._request_id and ended:
            self._finalizing = False
            self.finals, self.partial, self.confidences = [], "", []
        return {"text": text, "confidence": conf, "engine": "azure-f0",
                "diag": diag}

    def _background_finalize(self, rid):
        st = self._turns.get(rid)
        if st is None:
            return
        st["turn_end"].wait(timeout=5.0)
        self._diag("background_finalize_done", rid,
                   late_discarded=st["late_discarded"],
                   statuses=",".join(str(s) for s in st["statuses"]))
        if rid == self._request_id:
            self._finalizing = False
            self._flush_pending()

    def _turn_diag(self, st, ended, wait_ms):
        audio_ms = round(st["pcm_bytes"] / 32) if st["pcm_bytes"] else 0
        transmit_ms = None
        if st["first_pcm_ms"] is not None and st["last_pcm_ms"] is not None:
            transmit_ms = st["last_pcm_ms"] - st["first_pcm_ms"]
        return {"turn_no": st["turn_no"], "request": st["request_id"][:8],
                "statuses": list(st["statuses"]),
                "final_segments": len(st["finals"]),
                "chunks": st["chunks"], "pcm_bytes": st["pcm_bytes"],
                "audio_ms_calc": audio_ms, "transmit_ms": transmit_ms,
                "pacing_drift_ms": (transmit_ms - audio_ms
                                    if transmit_ms is not None else None),
                "first_hypothesis_ms": st["first_hypothesis_ms"],
                "first_phrase_ms": st["first_phrase_ms"],
                "turn_start_ms": st["turn_start_ms"],
                "first_audio_ms": st["first_audio_ms"],
                "azure_state": ("ok" if st["turn_start_ms"] is not None
                                else "no_turn_start"),
                "turn_end_seen": bool(ended), "wait_ms": wait_ms,
                "late_discarded": st["late_discarded"],
                "unknown_events": st["unknown_events"],
                "block_ms": self.block_ms, "phrase_mode": self.phrase_mode,
                "finalization": self.finalization,
                "error": type(self.error).__name__ if self.error else None}

    def finish(self, wait=2.5):
        result = self.finish_turn(wait=wait)
        self.close()
        return result

    def close(self):
        if getattr(self, "_closed", True):
            self._release()
            return
        self._closed = True
        try:
            self.ws.close()
        except Exception:
            pass
        self._diag("az_close", concurrent=_concurrent(-1))
        add_usage(self.sent_seconds)
        self._release()


def transcribe_pcm16(pcm16, pace=False, block_ms=None, phrase_mode=None,
                     finalization=None, chunk_bytes=640):
    """One-shot test: feed a chunk piccoli (come RTP 20ms) o pace reale."""
    session = AzureSpeechSession(block_ms=block_ms, phrase_mode=phrase_mode,
                                 finalization=finalization)
    try:
        if pace:
            step = int(32000 * 0.04)
            for i in range(0, len(pcm16), step):
                session.feed(pcm16[i:i + step]); time.sleep(0.04)
        else:
            for i in range(0, len(pcm16), chunk_bytes):
                session.feed(pcm16[i:i + chunk_bytes])
        result = session.finish()
        result["diag_events"] = list(session.diag_events)
        result["signal"] = analyze_pcm16(pcm16)
        return result
    except Exception:
        session.close()
        raise


def _mock_test():
    import tempfile
    global USAGE_PATH
    path, data = _parse_message(
        "Path: speech.phrase\r\nX-RequestId: abc\r\n\r\n"
        + json.dumps({"RecognitionStatus": "Success", "NBest": [
            {"Confidence": 0.91, "Display": "Che giorno è oggi?"}]}))
    assert path == "speech.phrase", path
    assert _phrase_text(data) == ("Che giorno è oggi?", 0.91)
    assert len(_wav_header()) == 44
    with tempfile.TemporaryDirectory() as td:
        USAGE_PATH = os.path.join(td, "azure-usage.json")
        assert usage_month()[2] == "ok"
        add_usage(251 * 60)
        assert usage_month()[2] == "warn", usage_month()
        add_usage(30 * 60)
        assert usage_month()[2] == "block", usage_month()
    assert WARN_SECONDS == 250 * 60 and HARD_SECONDS == 280 * 60
    # parsing robusto: Lexical senza Display, DisplayText, status vuoto
    assert _phrase_text({"NBest":[{"Lexical":"ciao"}]})[0] == "ciao"
    assert _phrase_text({"DisplayText":"ciao"})[0] == "ciao"
    assert _phrase_text({"RecognitionStatus":"NoMatch","NBest":[]})[0] == ""
    d = _phrase_diag({"RecognitionStatus":"InitialSilenceTimeout","NBest":[]})
    assert d["recognition_status"] == "InitialSilenceTimeout" and d["text_len"] == 0
    sig = analyze_pcm16(b"\x00\x10" * 16000)
    assert sig["samples"] == 16000 and sig["bytes"] == 32000, sig
    assert PHRASES_REDUCED == ["Assistant","Owner","App","Calendario","Appuntamenti"]
    print("azure_speech mock OK", status())


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "--mock":
        _mock_test()
    else:
        print(json.dumps(status()))
