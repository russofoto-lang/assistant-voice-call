# assistant-voice-call

**EN —** A self-hosted voice assistant that calls its owner over SIP/TLS,
speaks, listens, transcribes and holds a short spoken conversation.
Pure-Python SIP stack (no vendor SDK), SRTP media through a TURN relay,
pluggable speech-to-text (Azure Speech, Deepgram Nova-3 via Cloudflare AI
Gateway, Vosk, faster-whisper) and an optional LLM brain (Cloudflare
Workers AI). Credentials come only from environment variables.
Italian-first prompts; MIT licensed.

**IT —** Un assistente vocale self-hosted che chiama il proprietario su
SIP/TLS, parla, ascolta, trascrive e tiene una breve conversazione
parlata. Stack SIP scritto in Python puro (nessun SDK di fornitore),
media SRTP tramite relay TURN, trascrizione intercambiabile e cervello
LLM opzionale. Credenziali solo da variabili d'ambiente.

## Cosa fa

- Chiama un indirizzo SIP proprio (annuncio vocale o conversazione).
- Conversazione a turni con rilevamento fine parlato, barge-in e
  risposte brevi pensate per la voce.
- Trascrizione con più motori e fallback automatico.
- Intent locali deterministici (ora, data, meteo, lettura fonti
  opzionali) prima dell'LLM, per risparmiare token e latenza.
- Protezioni: in chiamata un "sì" vocale non vale mai come
  autorizzazione; le operazioni si confermano fuori dalla telefonata.

## Architettura

| File | Ruolo |
|---|---|
| `call_owner.py` | Ingresso: annuncio o conversazione, esito JSON |
| `sip_call.py` | Client SIP/TLS: REGISTER, INVITE, media TURN/SRTP |
| `sip_dialog.py` | Costruzione richieste SIP e gestione dialogo |
| `voice_conversation.py` | Turni, VAD, intent, cervello, TTS |
| `azure_speech.py` | Trascrizione Azure Speech (websocket) |
| `nova3_stt.py` | Trascrizione Deepgram Nova-3 via Cloudflare |
| `vosk_stt.py` | Trascrizione locale Vosk (fallback) |
| `cf_ai.py`, `cf_pool.py` | LLM e whisper su Cloudflare Workers AI |
| `cf_budget.py` | Controllo costi/quote Cloudflare |
| `opus_codec.py` | Codec Opus via libopus di sistema |
| `config.example.py` | Configurazione d'esempio (copiare in `call_config.py`) |
| `simulator.py`, `test_*.py` | Collaudo offline, nessuna chiamata vera |

## Trasporto SIP/RTP

- Segnalazione SIP su **TLS** (porta 5061), digest authentication.
  Nessun SIP su UDP/TCP in chiaro in questa implementazione.
- Media **SRTP** (PCMU/Opus) con ICE relay-only: il traffico RTP
  passa da un relay **TURN su TCP/TLS 443** con credenziali proprie;
  nessun socket UDP locale viene aperto. Il peer deve supportare
  ICE e SRTP con chiave in SDP (SDES).
- Trascrizione e LLM opzionali viaggiano su HTTPS/WSS verso i
  fornitori scelti (Azure, Cloudflare) con account propri.

## Requisiti

- Python 3.12+, `ffmpeg`, un comando TTS locale (`TTS_CMD`).
- Pacchetti Python in `requirements.txt`, versioni fissate:
  `aioice` (BSD-3), `dnspython` (ISC), `ifaddr` (MIT),
  `cryptography` (Apache-2.0/BSD-3); opzionali commentati
  `vosk` (Apache-2.0), `numpy` (BSD-3).
- Un account SIP proprio raggiungibile in TLS (5061) per chiamante e
  chiamato. Il media passa da un relay TURN su TCP/TLS: servono
  credenziali TURN proprie.
- Opzionali, con account propri: Azure Speech, Cloudflare Workers AI /
  AI Gateway. Senza, restano trascrizione locale e intent deterministici.
- Integrazioni email/calendario/messaggistica: **non incluse in v1**
  e non supportate (stub che lo dichiarano in chiamata). Chi vuole
  collegarle inietta i propri tool in `brain_reply(tools=...)`,
  a suo rischio e con i propri consensi.
- Fuso orario e lingua: default `Europe/Rome` e italiano,
  sovrascrivibili con `CALL_TIMEZONE`, `CALL_LANGUAGE`,
  `AZURE_SPEECH_LOCALE`.

Nota: due moduli opzionali citati nel codice (`transcribe_call.py` per
faster-whisper, `latency.py` per lo streaming avanzato) non sono inclusi
in questa copia: senza, quei percorsi restano disattivati o in fallback.

## Installazione e configurazione

```bash
pip install -r requirements.txt
cp config.example.py call_config.py   # personalizzare, mai committarlo

export SIP_USER=assistant             # utente SIP chiamante
export SIP_DOMAIN=sip.example.com     # dominio SIP
export SIP_CALLEE=owner               # utente SIP chiamato
export SIP_PASS='...'                 # solo ambiente, mai in file
export OWNER_NAME=owner ASSISTANT_NAME=assistant
export TURN_HOST=turn.example.com TURN_USERNAME='...' TURN_CREDENTIAL='...'
export TTS_CMD=tts TTS_VOICE=default
# opzionali:
export AZURE_SPEECH_KEY='...' AZURE_SPEECH_REGION=westeurope
export CF_API_TOKEN='...' CF_ACCOUNT_ID='...' CF_AI_GATEWAY=example-gateway

python3 call_owner.py --dry-run "messaggio di prova"
python3 call_owner.py --mode announce "messaggio di prova"
python3 call_owner.py --mode conversation --timeout 180 "motivo della chiamata"
```

La password SIP può anche stare in un file locale `.sip_pass` con
permessi `600` (ignorato da git). Nessuna credenziale va in codice,
configurazione, log o chat.

## Protezioni anti-abuso

Presenti nel codice:

- Destinatario unico da configurazione (`SIP_CALLEE`): nessun numero
  arbitrario da riga di comando.
- Sospensione chiamate dal proprietario (`chiamate-sospese.json`).
- Timeout complessivo del processo (`--timeout`), timeout di ascolto e
  tetto ai turni di conversazione.
- Tetti di spesa/quota: budget neuroni Cloudflare giornaliero, limite
  minuti Azure mensile con blocco, limite giornaliero e cooldown Nova-3.
- Un "sì" in chiamata non autorizza operazioni, invii o pagamenti.

Mancanti, da aggiungere prima di un uso aperto a terzi:

- Allowlist esplicita e verificata dei destinatari chiamabili.
- Limite duro di chiamate al giorno e durata massima interna alla
  conversazione (oggi il tetto è il timeout del processo).
- Rate limit per destinatario e registro chiamate con consenso.

## Avvisi importanti

- **È un'IA**: chi riceve la chiamata deve sapere che parla con un
  assistente automatico, non con una persona.
- **Consenso e privacy**: trascrizione ed eventuale registrazione
  richiedono il consenso dell'interlocutore e il rispetto delle leggi
  locali (privacy/GDPR, registrazione delle chiamate, obbligo di
  dichiarare l'IA). **Audio e trascrizioni non vengono salvati di
  default**: si attivano solo con `CALL_SAVE_AUDIO=1` /
  `CALL_SAVE_TRANSCRIPT=1`, consapevolmente e col consenso. Anche la
  coda richieste su file è spenta di default
  (`CALL_QUEUE_REQUESTS=1` per accenderla).
- **Solo informative**: le telefonate servono ad avvisare e conversare,
  non ad approvare, pagare, inviare o cancellare alcunché.
- Chiamare solo persone che hanno acconsentito a ricevere chiamate
  dall'assistente. Niente chiamate di massa, niente spam.
- I servizi esterni (SIP, TURN, Azure, Cloudflare) hanno costi e
  termini propri: verificarli prima dell'uso.

## Licenza

MIT — vedi `LICENSE`. Le librerie di terze parti mantengono le loro
licenze, elencate in `requirements.txt`.
