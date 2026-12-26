#!/usr/bin/env python3
"""Opus via libopus di sistema (ctypes, nessuna dipendenza pip).
48kHz mono effettivo, frame 20ms, VBR voip 32kbps, FEC in-band."""
import ctypes, ctypes.util

_lib = None
def _load():
    global _lib
    if _lib is None:
        name = ctypes.util.find_library("opus") or "libopus.so.0"
        _lib = ctypes.CDLL(name)
        _lib.opus_encoder_create.restype = ctypes.c_void_p
        _lib.opus_encoder_create.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.c_int)]
        _lib.opus_decoder_create.restype = ctypes.c_void_p
        _lib.opus_decoder_create.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.POINTER(ctypes.c_int)]
        _lib.opus_encode.restype = ctypes.c_int
        _lib.opus_encode.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_int]
        _lib.opus_decode.restype = ctypes.c_int
        _lib.opus_decode.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_int]
        _lib.opus_encoder_ctl.restype = ctypes.c_int
        _lib.opus_encoder_destroy.argtypes = [ctypes.c_void_p]
        _lib.opus_decoder_destroy.argtypes = [ctypes.c_void_p]
    return _lib

OPUS_APPLICATION_VOIP = 2048
# ctl request ids (opus_defines.h)
_SET_BITRATE, _SET_VBR, _SET_INBAND_FEC, _SET_PACKET_LOSS_PERC, _SET_DTX = 4002, 4006, 4012, 4014, 4016

class OpusEncoder:
    def __init__(self, rate=48000, channels=1, bitrate=32000):
        lib = _load(); err = ctypes.c_int(0)
        self.enc = lib.opus_encoder_create(rate, channels, OPUS_APPLICATION_VOIP, ctypes.byref(err))
        if not self.enc or err.value:
            raise RuntimeError(f"opus_encoder_create err={err.value}")
        self.rate, self.channels = rate, channels
        for req, val in ((_SET_BITRATE, bitrate), (_SET_VBR, 1),
                         (_SET_INBAND_FEC, 1), (_SET_PACKET_LOSS_PERC, 10), (_SET_DTX, 0)):
            lib.opus_encoder_ctl(self.enc, req, ctypes.c_int(val))
    def encode(self, pcm16):
        """pcm16 mono 48k, multiplo di 960 campioni (20ms) -> list[bytes]"""
        if not pcm16:
            return []
        if len(pcm16) % 2:
            pcm16 = pcm16[:-1]  # guard: mai frame dispari a libopus
        frame = 960 * self.channels
        out = []
        buf = ctypes.create_string_buffer(4000)
        for i in range(0, len(pcm16), frame * 2):
            chunk = pcm16[i:i + frame * 2].ljust(frame * 2, b"\x00")
            n = _load().opus_encode(self.enc, chunk, frame, buf, 4000)
            if n < 0: raise RuntimeError(f"opus_encode {n}")
            out.append(buf.raw[:n])
        return out
    def close(self):
        if self.enc: _load().opus_encoder_destroy(self.enc); self.enc = None

class OpusDecoder:
    def __init__(self, rate=48000, channels=1):
        lib = _load(); err = ctypes.c_int(0)
        self.dec = lib.opus_decoder_create(rate, channels, ctypes.byref(err))
        if not self.dec or err.value:
            raise RuntimeError(f"opus_decoder_create err={err.value}")
        self.rate, self.channels = rate, channels
    def decode(self, packet, fec=0):
        if not packet:
            return b"\x00\x00" * 960
        buf = ctypes.create_string_buffer(5760 * 2 * self.channels)
        n = _load().opus_decode(self.dec, packet, len(packet), buf, 5760, fec)
        if n < 0: raise RuntimeError(f"opus_decode {n}")
        return buf.raw[:n * 2 * self.channels]
    def close(self):
        if self.dec: _load().opus_decoder_destroy(self.dec); self.dec = None

def available():
    try:
        e = OpusEncoder(); e.close(); return True
    except Exception:
        return False
