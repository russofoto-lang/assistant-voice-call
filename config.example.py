# config.example.py — copiare in call_config.py (ignorato da git) e
# personalizzare. NESSUN valore vero qui: solo segnaposto e default.
# Credenziali SOLO da variabili d'ambiente, mai in questo file:
#   SIP_PASS, SIP_USER, SIP_DOMAIN, SIP_CALLEE, OWNER_NAME, ASSISTANT_NAME
#   AZURE_SPEECH_KEY, AZURE_SPEECH_REGION
#   CF_API_TOKEN, CF_ACCOUNT_ID, CF_AI_GATEWAY
#   TURN_HOST, TURN_PORT, TURN_USERNAME, TURN_CREDENTIAL
#   TTS_CMD, TTS_VOICE, WHISPER_PY, CALL_CITY
#   CALL_TIMEZONE (default Europe/Rome), CALL_LANGUAGE (default it),
#   AZURE_SPEECH_LOCALE (default it-IT)
#   CALL_SAVE_TRANSCRIPT=1 / CALL_SAVE_AUDIO=1: salvataggio trascrizioni
#   e audio SPENTO di default, accendere solo col consenso dell'interlocutore.
#   CALL_QUEUE_REQUESTS=1: coda richieste su file, spenta di default.
# Integrazioni email/calendar/whatsapp/memory: NON incluse in v1
# (stub "non supportata"); i flag restano per tool iniettati propri.
import os
def _b(n,d=True): return os.environ.get(n,"1" if d else "0").lower() not in ("0","false","no","off")
def _f(n,d):
    try: return float(os.environ.get(n,d))
    except Exception: return d
# Feature flag separati: ogni motore/capacita' si accende/spegne da solo.
# azure speech (account proprio), default ON se chiave presente. vosk locale
# primario (worker isolato), default ON. parakeet non collegato OFF.
# intent/tts_progressive: default ON; email/calendar/whatsapp/memory OFF.
# Le protezioni anti-approvazione NON sono sotto flag: sempre attive.
FLAGS={
 "nova":_b("CALL_FEATURE_NOVA"),
 "azure":_b("CALL_FEATURE_AZURE"),
 "parakeet":_b("CALL_FEATURE_PARAKEET",False),
 "vosk":_b("CALL_FEATURE_VOSK"),
 "whisper_turbo":_b("CALL_FEATURE_WHISPER_TURBO",False),
 "local_whisper":_b("CALL_FEATURE_LOCAL_WHISPER"),
 "intent":_b("CALL_FEATURE_INTENT"),
 "llm":_b("CALL_FEATURE_LLM"),
 "email":_b("CALL_FEATURE_EMAIL",False),
 "calendar":_b("CALL_FEATURE_CALENDAR",False),
 "whatsapp":_b("CALL_FEATURE_WHATSAPP",False),
 "memory":_b("CALL_FEATURE_MEMORY",False),
 "tts_progressive":_b("CALL_FEATURE_TTS_PROGRESSIVE"),
 "azure_race":_b("CALL_FEATURE_AZURE_RACE"),
 "azure_diag":_b("CALL_FEATURE_AZURE_DIAG"),
 # Latenza Claude: flag separati, attivabili uno alla volta.
 "llm_keepalive":_b("CALL_FEATURE_LLM_KEEPALIVE"),
 "llm_chunker":_b("CALL_FEATURE_LLM_CHUNKER"),
 "intent_cache":_b("CALL_FEATURE_INTENT_CACHE"),
 "vad_adaptive":_b("CALL_FEATURE_VAD_ADAPTIVE"),
 "llm_hedge":_b("CALL_FEATURE_LLM_HEDGE"),
 "filler":_b("CALL_FEATURE_FILLER"),
 "speculation":_b("CALL_FEATURE_SPECULATION"),
 "prefetch":_b("CALL_FEATURE_PREFETCH"),
 "barge_in":_b("CALL_FEATURE_BARGE_IN"),
 "weather":_b("CALL_FEATURE_WEATHER"),
}
def flag(name,default=False):
    """Lettura sicura di un flag: nome ignoto/tipo strano -> default."""
    try: return bool(FLAGS.get(str(name),default))
    except Exception: return bool(default)
NOVA={"endpointing_ms":int(_f("NOVA_ENDPOINTING_MS",350)),"keepalive_s":_f("NOVA_KEEPALIVE_S",3),"block_ms":int(_f("NOVA_BLOCK_MS",40)),"prebuffer_ms":int(_f("NOVA_PREBUFFER_MS",250)),"handshake_timeout_s":_f("NOVA_HANDSHAKE_TIMEOUT_S",2),"backoff_s":(0,2,5,10,60)}
BUDGET_NEURONS=_f("CF_BUDGET_NEURONS_DAY",8500)

# Race Azure/Vosk: deadline dalla fine parlato, soglie Vosk configurabili.
AZURE_RACE={"deadline_ms":int(_f("AZURE_RACE_DEADLINE_MS",500)),
 "complex_deadline_ms":int(_f("AZURE_RACE_COMPLEX_DEADLINE_MS",900)),
 "vosk_reliable":_f("VOSK_CONF_RELIABLE",0.85),
 "vosk_usable":_f("VOSK_CONF_USABLE",0.70),
 "block_ms":int(_f("AZURE_BLOCK_MS",40)),
 "phrase_mode":__import__("os").environ.get("AZURE_PHRASE_MODE","reduced"),
 "finalization":__import__("os").environ.get("AZURE_FINALIZATION","controlled")}

LATENCY={"filler_ms":int(_f("CALL_FILLER_MS",700)),
 "hedge_ms":int(_f("CALL_HEDGE_MS",1000)),
 "spec_silence_ms":int(_f("CALL_SPEC_SILENCE_MS",300)),
 "llm_max_tokens":int(_f("CALL_LLM_MAX_TOKENS",90)),
 "llm_temperature":_f("CALL_LLM_TEMPERATURE",0.3),
 "primary_model":__import__("os").environ.get("CALL_LLM_MODEL","@cf/meta/llama-3.1-8b-instruct-fast"),
 "backup_model":__import__("os").environ.get("CALL_LLM_BACKUP_MODEL","@cf/google/gemma-4-26b-a4b-it")}
