#!/usr/bin/env python3
"""Test offline end-to-end, nessuna chiamata:
TTS sintetico -> PCMU -> SRTP encrypt (peer) -> decrypt -> VAD ->
faster-whisper it -> brain -> TTS risposta -> SRTP -> decrypt verifica.
Anche DTMF PT101 e auth SRTP manomessa rifiutata."""
import audioop, base64, os, queue, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from voice_conversation import (Conversation, SrtpContext, VadUtterance,
                                brain_reply, parse_answer_crypto, parse_dtmf,
                                pcmu_to_pcm16, transcribe_pcm16, tts_pcm16_8k)

class FakeTurn:
    def __init__(self):
        self.recv_queue = queue.Queue()
        self.sent = []
    def send_packets(self, packets, interval=0.02):
        self.sent.extend(packets)
        return len(packets)

def main():
    # chiavi peer finte via SDP answer (mai loggate)
    peer_key, peer_salt = os.urandom(16), os.urandom(14)
    sdp = ("m=audio 12062 RTP/SAVP 0 101\r\n"
           "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:"
           + base64.b64encode(peer_key + peer_salt).decode() + "\r\n")
    in_ctx, suite = parse_answer_crypto(sdp)
    assert in_ctx and suite == "AES_CM_128_HMAC_SHA1_80", suite
    peer_ctx = SrtpContext(peer_key, peer_salt)
    out_ctx = SrtpContext(os.urandom(16), os.urandom(14))

    phrase = "ciao assistant, che ore sono?"
    pcm = tts_pcm16_8k(phrase)
    mulaw = audioop.lin2ulaw(pcm, 2)
    turn = FakeTurn()
    seq, ts, ssrc = 1000, 0, 4242
    for i in range(0, len(mulaw), 160):
        chunk = mulaw[i:i+160].ljust(160, b"\xff")
        hdr = struct.pack("!BBHII", 0x80, 0, seq, ts, ssrc)
        turn.recv_queue.put(peer_ctx.encrypt(hdr, chunk, seq, ssrc))
        seq += 1; ts += 160
    # 1.2s silenzio per chiudere enunciato VAD
    silence = audioop.lin2ulaw(b"\x00\x00" * 160, 2)
    for _ in range(60):
        hdr = struct.pack("!BBHII", 0x80, 0, seq, ts, ssrc)
        turn.recv_queue.put(peer_ctx.encrypt(hdr, silence, seq, ssrc))
        seq += 1; ts += 160

    conv = Conversation(turn, out_ctx, in_ctx, max_turns=1,
                        listen_timeout=10, transcript_dir="/tmp/sip-test-transcripts")
    # la coda pre-riempita viene scartata come stantia: ripush in thread
    queued = []
    while not turn.recv_queue.empty():
        queued.append(turn.recv_queue.get())
    import threading, time
    def repush():
        time.sleep(0.5)
        for pkt in queued:
            turn.recv_queue.put(pkt)
    threading.Thread(target=repush, daemon=True).start()
    heard_pcm, digit = conv.listen()
    assert digit is None and heard_pcm, "VAD/decrypt: nessun enunciato"
    print(f"decrypt+PCMU+VAD ok: {len(heard_pcm)/2/16000:.1f}s audio")

    # auth manomessa rifiutata
    bad = bytearray(peer_ctx.encrypt(struct.pack("!BBHII", 0x80, 0, 7, 0, ssrc),
                                     silence, 7, ssrc))
    bad[15] ^= 0xFF
    assert in_ctx.decrypt(bytes(bad)) is None, "auth SRTP non verificata"
    print("auth SRTP manomessa rifiutata ok")

    text = transcribe_pcm16(heard_pcm, rate=16000)
    print("trascrizione:", text)
    assert "ore" in text.lower(), text

    reply, close = brain_reply(text, [])
    print("risposta brain:", reply)
    assert "sono le" in reply and not close

    conv.speak_text(reply)
    assert turn.sent, "nessun pacchetto SRTP risposta"
    dec = out_ctx.decrypt(turn.sent[10])
    assert dec and dec[0]["pt"] == 0
    rms = audioop.rms(pcmu_to_pcm16(dec[1]), 2)
    print(f"TTS risposta SRTP ok: {len(turn.sent)} pacchetti, rms campione {rms}")
    assert rms > 100

    # DTMF fine evento cifra 5
    d, end = parse_dtmf(bytes([5, 0x80 | 10]) + struct.pack("!H", 800))
    assert (d, end) == ("5", True)
    print("DTMF ok")
    print("SELFTEST OK")

if __name__ == "__main__":
    main()

def test_attenuated_noisy():
    """Voce telefonica bassa (-18dB) + rumore: VAD deve agganciare,
    normalizzazione + whisper devono capire. Coda stantia scartata."""
    import random
    from voice_conversation import filter_hallucination, normalize_pcm16
    assert filter_hallucination("Sottotitoli e revisione a cura di QTSS") == ""
    assert filter_hallucination("ciao assistant") == "ciao assistant"
    pcm = tts_pcm16_8k("ciao assistant, che ore sono?")
    quiet = audioop.mul(pcm, 2, 0.12)  # circa -18dB
    print("rms voce attenuata:", audioop.rms(quiet, 2),
          "picco:", audioop.max(quiet, 2))
    norm, gain = normalize_pcm16(quiet)
    print("gain normalizzazione:", gain, "rms dopo:", audioop.rms(norm, 2))
    assert gain > 3
    # rumore di fondo leggero sommato
    rnd = random.Random(42)
    noisy = audioop.add(quiet, b"".join(
        struct.pack("<h", rnd.randint(-250, 250))
        for _ in range(len(quiet) // 2)), 2)
    peer_key, peer_salt = os.urandom(16), os.urandom(14)
    sdp = ("a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:"
           + base64.b64encode(peer_key + peer_salt).decode() + "\r\n")
    in_ctx, _ = parse_answer_crypto(sdp)
    peer_ctx = SrtpContext(peer_key, peer_salt)
    out_ctx = SrtpContext(os.urandom(16), os.urandom(14))
    turn = FakeTurn()
    seq, ts, ssrc = 5000, 0, 777
    def push(pcm16):
        nonlocal seq, ts
        mulaw = audioop.lin2ulaw(pcm16, 2)
        for i in range(0, len(mulaw), 160):
            chunk = mulaw[i:i+160].ljust(160, b"\xff")
            hdr = struct.pack("!BBHII", 0x80, 0, seq, ts, ssrc)
            turn.recv_queue.put(peer_ctx.encrypt(hdr, chunk, seq, ssrc))
            seq += 1; ts += 160
    # pacchetti stantii (silenzio vecchio) prima dell'ascolto: da scartare
    push(b"\x00\x00" * 8000)
    conv = Conversation(turn, out_ctx, in_ctx, max_turns=1,
                        listen_timeout=10,
                        transcript_dir="/tmp/sip-test-transcripts")
    # l'ascolto parte e svuota la coda; poi arriva la voce vera
    import threading, time
    def later():
        time.sleep(0.5); push(noisy); push(b"\x00\x00" * 9600)
    threading.Thread(target=later, daemon=True).start()
    heard, digit = conv.listen()
    print("stats ascolto attenuato:", conv.last_listen_stats)
    assert digit is None and heard, "VAD non ha agganciato voce attenuata"
    assert conv.last_listen_stats["queue_discarded"] >= 50
    text = transcribe_pcm16(heard)
    print("trascrizione attenuata:", text)
    assert "ore" in text.lower(), text
    print("TEST ATTENUATO/RUMORE OK")

if __name__ == "__main__" and os.environ.get("TEST_ATTENUATED"):
    test_attenuated_noisy()

def test_decisions_and_flow():
    """Cervello approvazioni + transcript esito + timeout prompt +
    peer chiuso senza eccezioni. Nessuna chiamata."""
    import json, threading, time
    from voice_conversation import classify_decision, brain_reply
    cases = {"sì": "approvato", "sì, confermo": "approvato",
             "ok": "approvato", "va bene": "approvato",
             "no": "negato", "non confermo": "negato",
             "non va bene": "negato", "annulla": "annullato",
             "lascia perdere": "annullato",
             "che ore sono?": None,
             "sì ma prima dimmi quanto costa tutto il lavoro": None}
    for text, expected in cases.items():
        got = classify_decision(text)
        assert got == expected, (text, got, expected)
    reply, close = brain_reply("sì, confermo", [])
    assert "approvato" in reply and not close
    reply, close = brain_reply("aiuto", [])
    assert "annulla" in reply and "zero" in reply
    reply, close = brain_reply("che giorno è oggi?", [])
    assert "/" in reply
    print("decisioni cervello ok")

    # flusso completo: Owner dice "sì, confermo", poi silenzio ->
    # prompt "altro?", poi silenzio -> chiusura pulita.
    peer_key, peer_salt = os.urandom(16), os.urandom(14)
    sdp = ("a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:"
           + base64.b64encode(peer_key + peer_salt).decode() + "\r\n")
    in_ctx, _ = parse_answer_crypto(sdp)
    peer_ctx = SrtpContext(peer_key, peer_salt)
    out_ctx = SrtpContext(os.urandom(16), os.urandom(14))
    turn = FakeTurn()
    turn.peer_closed = lambda: False
    conv = Conversation(turn, out_ctx, in_ctx, max_turns=5,
                        listen_timeout=6, retry_timeout=2,
                        transcript_dir="/tmp/sip-test-transcripts")
    pcm = tts_pcm16_8k("sì, confermo")
    mulaw = audioop.lin2ulaw(pcm, 2)
    seq, ts, ssrc = 2000, 0, 999
    packets = []
    for i in range(0, len(mulaw), 160):
        chunk = mulaw[i:i+160].ljust(160, b"\xff")
        hdr = struct.pack("!BBHII", 0x80, 0, seq, ts, ssrc)
        packets.append(peer_ctx.encrypt(hdr, chunk, seq, ssrc))
        seq += 1; ts += 160
    silence = audioop.lin2ulaw(b"\x00\x00" * 160, 2)
    for _ in range(60):
        hdr = struct.pack("!BBHII", 0x80, 0, seq, ts, ssrc)
        packets.append(peer_ctx.encrypt(hdr, silence, seq, ssrc))
        seq += 1; ts += 160
    def later():
        time.sleep(3.5)  # dopo greeting+flush
        for pkt in packets:
            turn.recv_queue.put(pkt)
    threading.Thread(target=later, daemon=True).start()
    history = conv.run()
    assert history and history[0].get("esito") == "approvato", history
    recs = [json.loads(l) for l in open(conv.transcript_path)]
    assert any(r.get("esito") == "approvato" for r in recs), recs
    assert any(r.get("evento") == "timeout_prompt" for r in recs), recs
    assert any(r.get("evento") == "timeout_chiusura" for r in recs), recs
    lat = [r["latenza_secondi"] for r in recs if "latenza_secondi" in r]
    print(f"flusso decisioni ok, latenza turno: {lat}s, transcript esito ok")

    # peer chiude subito: run deve uscire pulito, evento peer_chiuso
    turn2 = FakeTurn()
    turn2.peer_closed = lambda: True
    conv2 = Conversation(turn2, out_ctx, in_ctx, max_turns=3,
                         listen_timeout=5, retry_timeout=2,
                         transcript_dir="/tmp/sip-test-transcripts")
    conv2.run()
    recs2 = [json.loads(l) for l in open(conv2.transcript_path)]
    assert any(r.get("evento") == "peer_chiuso" for r in recs2), recs2
    print("peer chiuso gestito ok")

def test_whisper_latency():
    """Worker persistente: seconda trascrizione senza ricaricare modello."""
    import time
    pcm = tts_pcm16_8k("sì, mi senti?")
    t0 = time.time(); text1 = transcribe_pcm16(pcm); d1 = time.time() - t0
    t0 = time.time(); text2 = transcribe_pcm16(pcm); d2 = time.time() - t0
    print(f"whisper worker: 1a {d1:.1f}s ({text1!r}), 2a {d2:.1f}s ({text2!r})")
    assert "senti" in text2.lower()
    assert d2 < 6.0, d2
    print("latenza whisper worker ok")

if __name__ == "__main__" and os.environ.get("TEST_DECISIONS"):
    test_decisions_and_flow()
    test_whisper_latency()
