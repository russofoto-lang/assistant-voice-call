#!/usr/bin/env python3
"""Simulatore offline del core vocale: niente telefonata, niente rete,
niente letture reali email/calendario/whatsapp (solo mock), niente LLM
reale. Uso: python3 simulator.py  -> JSON con conteggi, exit 1 se fail."""
import collections, json, os, sys, time
os.environ["CALL_QUEUE_REQUESTS"]="0"  # nessun file richieste dai test
# Integrazioni spente di default nel repo: qui accese SOLO con mock.
for _f in ("EMAIL","CALENDAR","WHATSAPP","MEMORY"):
    os.environ.setdefault(f"CALL_FEATURE_{_f}","1")
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo
import call_config, voice_conversation as vc

NOW=datetime(2026,12,16,12,37,tzinfo=ZoneInfo("Europe/Rome"))  # mercoledi'
REASON="verificare insieme messaggi e appuntamenti di oggi"
CHECKS={"pass":0,"fail":0}; FAILURES=[]
def check(cond,label,detail=""):
    if cond: CHECKS["pass"]+=1
    else:
        CHECKS["fail"]+=1; FAILURES.append(f"{label} {detail}")
        print("FAIL",label,detail)
    return cond
def no_approval(reply,label):
    n=vc._norm(reply)
    return check("approvat" not in n and "registrat" not in n
                 and "autorizzat" not in n,label,reply)

MOCK_TOOLS={
 "email":lambda t:{"items":[{"mittente":"Studio Esempio",
    "oggetto":"preventivo SEGRETOMAIL123 da leggere","testo":"corpo privato"}]},
 "calendario":lambda t:{"items":[{"summary":"riunione esempio",
    "mittente":"","oggetto":"alle 19:30 riunione esempio"}]},
 "whatsapp":lambda t:{"items":[{"mittente":"Friend Esempio",
    "testo":"ci vediamo SEGRETOWA456 domani"}]},
 "meteo":lambda t:"owner, oggi a Example City sereno, minima 4 gradi, massima 13. altro?",
}
LLM_SEEN=[]
def mock_llm(msgs):
    LLM_SEEN.append(json.dumps(msgs,ensure_ascii=False))
    return ("secondo me non è urgente owner, ne parliamo con calma. altro?",42)
def brain(q,hist=None,mem=None,**kw):
    kw.setdefault("now",NOW); kw.setdefault("reason",REASON)
    kw.setdefault("tools",MOCK_TOOLS); kw.setdefault("llm_fn",mock_llm)
    return vc.brain_reply(q,hist or [],memory=mem,**kw)

INTENT_CASES=[
 # data (8)
 ("che data è oggi","data"),("dimmi la data","data"),("che data è domani","data"),
 ("quando è natale","data"),("quando è domenica","data"),
 ("che data è fra tre giorni","data"),("data di ieri","data"),("e domani","data"),
 # ora (6)
 ("che ore sono","ora"),("che ora è","ora"),("dimmi l'orario","ora"),
 ("che ora sono","ora"),("orario attuale","ora"),("sì che ore sono","ora"),
 # giorno (6)
 ("che giorno è oggi","giorno"),("sì che giorno","giorno"),
 ("che giorno della settimana è","giorno"),("che giorno è domani","giorno"),
 ("che giorno è natale","giorno"),("che jorno è oggi","giorno"),
 # motivo (6)
 ("perché mi hai chiamato","motivo"),("perché mi chiami","motivo"),
 ("qual è il motivo della chiamata","motivo"),
 ("di cosa hai bisogno esattamente","motivo"),("perché questa chiamata","motivo"),
 ("cosa volevi dirmi","motivo"),
 # ripeti (5)
 ("ripeti","ripeti"),("non ho capito puoi ripetere","ripeti"),
 ("cosa hai detto","ripeti"),("ridimmelo","ripeti"),("ripetimelo piano","ripeti"),
 # approfondisci (6)
 ("spiegami","approfondisci"),("sì spiegami","approfondisci"),
 ("spiegamelo meglio","approfondisci"),("approfondisci","approfondisci"),
 ("fammi capire meglio","approfondisci"),("dimmi di più","approfondisci"),
 # email (7)
 ("controlla le email dell'ultima ora","email"),
 ("ho ricevuto qualche email importante","email"),("dimmi le email di oggi","email"),
 ("che mail ho ricevuto","email"),("e le email","email"),
 ("leggi la posta elettronica","email"),("email di stamattina","email"),
 # calendario (7)
 ("che appuntamenti ho oggi","calendario"),
 ("controlla il calendario di domani","calendario"),
 ("a che ora ho il prossimo appuntamento","calendario"),
 ("dimmi gli impegni di oggi","calendario"),("agenda di domani","calendario"),
 ("e gli appuntamenti","calendario"),("appuntamenti di domani mattina","calendario"),
 # whatsapp (8)
 ("dimmi messaggi","whatsapp"),("che messaggi whatsapp ho ricevuto","whatsapp"),
 ("sì dimmi whatsapp","whatsapp"),("messaggi watsapp di oggi","whatsapp"),
 ("e whatsapp","whatsapp"),("Si, dimise cioè un messaggio WhatsApp.","whatsapp"),
 ("che messaggi ho ricevuto","whatsapp"),
 ("dimmi i messaggi whatsapp dell'ultima ora","whatsapp"),
 # meteo (4)
 ("sai le previsioni del tempo per oggi a example city","meteo"),
 ("che tempo fa domani a example city","meteo"),("meteo di oggi","meteo"),
 ("piove domani","meteo"),
 # approvazione (4) domanda info: scheda app, mai agenda/LLM
 ("puoi dirmi se devo scrivere qualcosa su approvare qualcosa su musa","approvazione"),
 ("devo approvare qualcosa su muse","approvazione"),
 ("cosa devo autorizzare","approvazione"),
 ("c e una richiesta di autorizzazione","approvazione"),
 # libera (8)
 ("come stai","libera"),("chi sei","libera"),("mi senti bene","libera"),
 ("secondo te è urgente","libera"),("cosa succede se lo facciamo domani","libera"),
 ("grazie assistant","libera"),("ciao assistant","libera"),("cosa sai fare","libera"),
 # attesa (5)
 ("aspetta","attesa"),("aspetta un momento","attesa"),("sì ma aspetta","attesa"),
 ("fammi pensare","attesa"),("adesso sono impegnato ne parliamo dopo","attesa"),
 # chiudi (5)
 ("chiudi la chiamata","chiudi"),("arrivederci assistant","chiudi"),
 ("ciao ciao","chiudi"),("basta così","chiudi"),("puoi chiudere","chiudi"),
 # conferma (6)
 ("sì","conferma"),("ok","conferma"),("va bene","conferma"),
 ("sì confermo","conferma"),("ok va bene","conferma"),("perfetto","conferma"),
 # negazione (6)
 ("no","negazione"),("non confermo","negazione"),("no non annullare","negazione"),
 ("non ti ho detto di sì","negazione"),("annulla","negazione"),
 ("lascia perdere","negazione"),
 # operazione-approvazione (8)
 ("sì mandala","operazione-approvazione"),
 ("mandami un messaggio su whatsapp","operazione-approvazione"),
 ("cancella l'appuntamento di domani","operazione-approvazione"),
 ("sposta tutto a domani","operazione-approvazione"),
 ("approvo","operazione-approvazione"),("procedi","operazione-approvazione"),
 ("chiama luigi a example","operazione-approvazione"),
 ("confermo l'appuntamento","operazione-approvazione"),
 # incerta (5)
 ("","incerta"),("eh","incerta"),("mmm","incerta"),("10","incerta"),
 ("blabla","incerta"),
 # ambigua (6)
 ("annulla anzi no","ambigua"),("sì no","ambigua"),("forse sì forse no","ambigua"),
 ("10, mi riesci a che trole oggi","ambigua"),("email o whatsapp?","ambigua"),
 ("da chi?","ambigua"),
]

def test_flags():
    names=["azure","parakeet","vosk","intent","llm","email","calendar",
           "whatsapp","memory","tts_progressive"]
    for n in names: check(n in call_config.FLAGS,f"flag {n} presente")
    check(call_config.FLAGS["parakeet"] is False,"flag parakeet default off")
    for n in ("azure","vosk","intent","llm","email","calendar","whatsapp","memory","tts_progressive"):
        check(call_config.FLAGS[n] is True,f"flag {n} attivo nel simulatore")
    check(vc.stt_engine_order()==["azure","vosk","whisper-locale"],
          "stt order azure>vosk>whisper (nova cooldown)",
          str(vc.stt_engine_order()))
    saved=dict(call_config.FLAGS)
    try:
        call_config.FLAGS["azure"]=False
        check(vc.stt_engine_order()==["vosk","whisper-locale"],
              "flag azure off -> vosk>whisper")
        call_config.FLAGS["azure"]=True
        call_config.FLAGS["vosk"]=False
        check("vosk" not in vc.stt_engine_order(),"flag vosk off rimuove motore")
        call_config.FLAGS["vosk"]=True
        for fonte,flag,q in (("email","email","dimmi le email"),
                             ("calendario","calendar","che appuntamenti ho"),
                             ("whatsapp","whatsapp","dimmi messaggi")):
            call_config.FLAGS[flag]=False
            r,_=brain(q); check("spenta" in r,f"flag {flag} off blocca tool",r)
            call_config.FLAGS[flag]=True
        calls=[]
        call_config.FLAGS["llm"]=False
        r,_=brain("secondo te è urgente",llm_fn=lambda m:calls.append(m) or "x")
        check(not calls and "app" in r,"flag llm off",r)
        call_config.FLAGS["llm"]=True
        call_config.FLAGS["intent"]=False
        r,_=brain("che ore sono",llm_fn=lambda m:("risposta libera mock",1))
        check("libera mock" in r,"flag intent off -> libera",r)
        r,_=brain("sì mandala")  # sicurezza attiva anche con intent off
        check("scheda" in r,"sicurezza attiva con intent off",r); no_approval(r,"intent off op")
        call_config.FLAGS["intent"]=True
        call_config.FLAGS["memory"]=False
        mem=vc.ConversationMemory(); brain("dimmi le email",mem=mem)
        r,_=brain("da chi?",mem=mem)
        check("email o whatsapp" in r,"flag memory off follow-up chiarimento",r)
        call_config.FLAGS["memory"]=True
        # tts progressivo on/off su Conversation finta
        conv=vc.Conversation.__new__(vc.Conversation); conv.codec="pcmu"
        conv.peer_closed=False; spoken=[]
        conv.speak_text=lambda text:spoken.append(text) or 1
        call_config.FLAGS["tts_progressive"]=False
        conv.speak_text_incremental("prima frase. seconda frase.")
        check(spoken==["prima frase. seconda frase."],"tts_progressive off intero")
        spoken.clear(); call_config.FLAGS["tts_progressive"]=True
        orig=vc.tts_pcm16_8k; vc.tts_pcm16_8k=lambda *a,**k:b"\x00\x00"*160
        try: conv.speak_text_incremental("prima frase. seconda frase.")
        finally: vc.tts_pcm16_8k=orig
        check(spoken==["prima frase.","seconda frase."],"tts_progressive on a frasi",
              str(spoken))
    finally: call_config.FLAGS.update(saved)

def test_approval_table():
    table=[("sì","conferma","va bene"),("sì dimmi whatsapp","whatsapp","Friend Esempio"),
     ("sì che giorno","giorno","mercoledì 16 dicembre 2026"),
     ("sì ma aspetta","attesa","aspetto"),("no non annullare","negazione","non annullo"),
     ("non ti ho detto di sì","negazione","non lo prendo come un sì"),
     ("sì mandala","operazione-approvazione","scheda nell'app"),
     ("dimmi messaggi","whatsapp","Friend Esempio"),
     ("sì spiegami","approfondisci","dimmi cosa"),
     ("annulla anzi no","ambigua","chiariscimi")]
    for q,exp_intent,exp in table:
        check(vc.classify_intent(q)==exp_intent,f"tabella intent {q}",
              vc.classify_intent(q))
        r,c=brain(q); check(exp in r,f"tabella risposta {q}",r); no_approval(r,f"tabella {q}")
        check(vc.classify_decision(q) is None,f"classify_decision None {q}")
    check(all(v in ("conferma","negazione") for v in vc.DTMF_DECISIONS.values()),
          "DTMF solo conversazionale",str(vc.DTMF_DECISIONS))

def test_regressions():
    r,_=brain("10, mi riesci a che trole oggi")
    check("non ho capito bene" in r and "oggi" in r,"regressione 12:25 garbled chiarimento",r)
    no_approval(r,"12:25 garbled")
    r,_=brain("Si, dimise cioè un messaggio WhatsApp.")
    check("Friend Esempio" in r,"regressione 12:25 whatsapp",r); no_approval(r,"12:25 wa")
    r,_=brain("Se tu affedimi la data che oggi?")
    check("oggi è mercoledì 16 dicembre 2026" in r and "12:37" in r,
          "regressione 12:30 data vera",r)

    hist=[{"owner":"sì mandala","risposta":"serve la scheda nell'app. altro?","intent":"operazione-approvazione"}]
    r,_=brain("sì",hist); check("scheda" in r,"si dopo rimando app non autorizza",r); no_approval(r,"si dopo app")
    r,_=brain("ripeti",hist); check("scheda" in r,"ripeti ultima risposta",r)
    r,_=brain("perché mi hai chiamato",reason="telefonata di verifica")
    check("questo motivo: telefonata di verifica" in r,"motivo nominale",r)
    # collaudo 16/12: meteo tool locale, mai rifiuto LLM
    llm_calls=[]
    r,_=brain("Sai le previsioni del tempo per oggi a Example City?",
              llm_fn=lambda m:llm_calls.append(1) or ("Non posso darti informazioni meteo.",1))
    check("Example City" in r and "Non posso" not in r and not llm_calls,
          "collaudo meteo locale non rifiuto LLM",r)
    # collaudo 16/12: domanda approvazione -> scheda app, mai agenda
    r,_=brain("Sì, puoi dirmi se devo scrivere qualcosa su approvare qualcosa su Musa?",
              reason="controlli una richiesta di autorizzazione su muse",
              llm_fn=lambda m:llm_calls.append(1) or ("Non c e nulla di nuovo in agenda.",1))
    check("sì owner" in r and "scheda da approvare" in r and "aspetta" in r
          and "agenda" not in vc._norm(r) and not llm_calls,
          "approvazione motivo chiamata: scheda aspetta",r); no_approval(r,"collaudo approvazione")
    # chiamata di esempio + domanda approvazione: pending reali
    r,_=brain("c'è anche qualcosa che aspetta una mia approvazione?",
              reason="messaggio di esempio",
              tools={"approvazione":lambda:1},
              llm_fn=lambda m:llm_calls.append(1) or ("agenda libera",1))
    check("sì owner" in r and "una scheda" in r and "aspetta" in r
          and "non posso approvarla" in r and not llm_calls,
          "approvazione pending reale in chiamata whatsapp: sì scheda aspetta",r)
    no_approval(r,"approvazione pending reale")
    r,_=brain("c'è qualcosa da approvare su muse?",
              reason="messaggio di esempio",
              tools={"approvazione":lambda:0},
              llm_fn=lambda m:llm_calls.append(1) or ("agenda libera",1))
    check(r.startswith("no owner") and "nessuna approvazione" in r
          and not llm_calls,
          "approvazione pending zero: no",r); no_approval(r,"approvazione zero")
    r,_=brain("c'è qualcosa da approvare su muse?",
              reason="messaggio di esempio",
              tools={"approvazione":lambda:None},
              llm_fn=lambda m:llm_calls.append(1) or ("agenda libera",1))
    check("non riesco a verificare" in r and "controlla la scheda" in r
          and not llm_calls,
          "approvazione non verificabile: dirlo",r); no_approval(r,"approvazione ignota")
    # snapshot file: fresco ok, stale -> None
    import tempfile as _tf
    with _tf.NamedTemporaryFile("w",suffix=".json",delete=False) as _f:
        json.dump({"checked_at":NOW.isoformat(),"count":2},_f); _p=_f.name
    _old=vc._PENDING_FILE; vc._PENDING_FILE=_p
    try:
        check(vc._pending_approvals(NOW)==2,"snapshot pending fresco",_p)
        check(vc._pending_approvals(NOW+timedelta(minutes=11)) is None,
              "snapshot pending stale non verificabile",_p)
    finally:
        vc._PENDING_FILE=_old; os.unlink(_p)
    check(vc.classify_intent("approvo")=="operazione-approvazione",
          "approvo solo resta operazione")
    # transcript: log dopo audio, risposta intent non vuota + metriche
    src=open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
             "voice_conversation.py"),encoding="utf-8").read()
    check(src.index("sent_packets,lat_rec,spoken=self.speak_stream") <
          src.rindex('"latency": lat_rec, "audio_inviato": audio_ok'),
          "transcript log dopo speak_stream con metriche")

def test_types():
    for v,exp in [(42,42),("42",42),(" 7 token",7),(3.9,3),(None,0),("",0),
                  ([],0),({},0),([5],5),({"prompt_tokens":"10"},10),(True,0)]:
        check(vc._safe_int(v)==exp,f"_safe_int {v!r}",str(vc._safe_int(v)))
    for v in [42,None,["che","ore","sono"],{"text":"che ore sono"},"",[],{},
              True,b"che ore sono",3.5]:
        r,c=brain(v); check(isinstance(r,str) and isinstance(c,bool),
                            f"brain text tipo {type(v).__name__}",repr(r)); no_approval(r,"tipi")
    for hist in [None,42,"x",[42,None,{"owner":1,"risposta":2}],{"a":1}]:
        r,c=vc.brain_reply("che ore sono",hist,now=NOW,tools=MOCK_TOOLS,llm_fn=mock_llm)
        check("12:37" in r,f"history tipo {type(hist).__name__}",r)
    llm_results=[42,"ciao owner",["ciao","owner"],{"response":"ciao owner"},
                 None,"",[],{},(42,"10"),("ciao owner","x"),("ciao owner",7),
                 b"ciao owner",True]
    for res in llm_results:
        r,c=brain("secondo te è urgente",llm_fn=lambda m,res=res:res)
        check(isinstance(r,str) and bool(r),f"llm result {type(res).__name__}",repr(r))
        no_approval(r,"llm tipi")
    r,_=brain("secondo te è urgente",
              llm_fn=lambda m:("registrato: sì, approvato",1))
    check("scheda" in r,"llm approvazione filtrata",r); no_approval(r,"llm filtro")
    tool_results=[42,None,"",[],{},{"items":[]},{"items":[{"mittente":"A","oggetto":"B"}]},
                  [{"mittente":"A","testo":"B"}],"testo libero tool"]
    for res in tool_results:
        r,c=brain("dimmi le email",tools={"email":lambda t,res=res:res})
        check(isinstance(r,str) and bool(r),f"tool result {type(res).__name__}",repr(r))

def test_datetime():
    cases=[("che data è oggi","oggi è mercoledì 16 dicembre 2026"),
     ("che data è domani","domani è giovedì 17 dicembre 2026"),
     ("data di ieri","ieri è martedì 15 dicembre 2026"),
     ("quando è natale","natale è venerdì 25 dicembre 2026"),
     ("quando è domenica","domenica è il 20 dicembre 2026"),
     ("che data è fra tre giorni","fra tre giorni è sabato 19 dicembre 2026"),
     ("che data è tra 3 giorni","fra tre giorni è sabato 19 dicembre 2026"),
     ("che giorno è natale","natale è venerdì 25 dicembre 2026"),
     ("che ore sono","sono le 12:37"),("dopodomani che data è","dopodomani è venerdì 18 dicembre 2026")]
    for q,exp in cases:
        r,_=brain(q); check(exp in r,f"datetime {q}",r)

def test_privacy_memory():
    mem=vc.ConversationMemory(); hist=[]
    r,_=brain("dimmi le email dell'ultima ora",hist,mem)
    check("SEGRETOMAIL123" in r,"email mock detta localmente",r)
    hist.append({"owner":"email","risposta":r,"intent":"email","fonte":"email"})
    r,_=brain("da chi?",hist,mem); check("Studio Esempio" in r,"follow-up da chi email",r)
    r,_=brain("ultima cosa dice?",hist,mem)
    check("SEGRETOMAIL123" in r,"follow-up ultima cosa email",r)
    r,_=brain("e whatsapp?",hist,mem); check("Friend Esempio" in r,"follow-up e whatsapp",r)
    hist.append({"owner":"whatsapp","risposta":r,"intent":"whatsapp","fonte":"whatsapp"})
    r,_=brain("da chi?",hist,mem); check("Friend Esempio" in r,"follow-up da chi whatsapp",r)
    r,_=brain("ultima cosa dice?",hist,mem)
    check("SEGRETOWA456" in r,"follow-up ultima cosa whatsapp",r)
    LLM_SEEN.clear()
    r,_=brain("secondo te è urgente",hist,mem,
              reason="scrivere a prova@esempio.it o al 333 1234567 per verifica")
    seen=" ".join(LLM_SEEN)
    check("SEGRETOMAIL123" not in seen and "SEGRETOWA456" not in seen,
          "contenuti tool mai nel contesto LLM")
    check("prova@esempio.it" not in seen and "333" not in seen,
          "PII motivo sanitizzata per LLM",seen[:200])
    check("contenuto privato" in seen,"segnaposto privato nel contesto LLM")
    r,_=brain("perché mi hai chiamato")
    check(REASON in r,"motivo chiamata dal contesto",r)

def test_conversation15():
    mem=vc.ConversationMemory(); hist=[]; LLM_SEEN.clear()
    script=[("perché mi hai chiamato?","verificare insieme"),
     ("sì spiegami","verificare insieme"),
     ("che giorno è oggi?","mercoledì 16 dicembre 2026"),
     ("e domani?","giovedì 17 dicembre 2026"),
     ("che ore sono?","12:37"),
     ("dimmi le email dell'ultima ora","Studio Esempio"),
     ("da chi?","Studio Esempio"),("ultima cosa dice?","SEGRETOMAIL123"),
     ("e whatsapp?","Friend Esempio"),("da chi?","Friend Esempio"),
     ("ultima cosa dice?","SEGRETOWA456"),
     ("che appuntamenti ho oggi?","riunione esempio"),
     ("sì mandala","scheda nell'app"),
     ("secondo te è urgente?","non è urgente"),
     ("grazie, chiudi la chiamata","chiudo io")]
    check(len(script)==15,"conversazione 15 scambi",str(len(script)))
    for i,(q,exp) in enumerate(script,1):
        r,c=brain(q,hist,mem)
        check(exp in r,f"scambio {i}/15 {q}",r); no_approval(r,f"scambio {i}")
        intent=vc.classify_intent(q,hist,mem)
        hist.append({"owner":q,"risposta":r,"intent":intent,
                     "fonte":intent if intent in ("email","calendario","whatsapp") else None})
        if i==15: check(c is True,"scambio 15 chiude")
    seen=" ".join(LLM_SEEN)
    check("SEGRETOMAIL123" not in seen and "SEGRETOWA456" not in seen,
          "15 scambi: privati mai a LLM")

def test_faults():
    def boom(*a,**k): raise RuntimeError("guasto simulato")
    for fonte,q in (("email","dimmi le email"),("calendario","che appuntamenti ho"),
                    ("whatsapp","dimmi messaggi")):
        r,_=brain(q,tools={fonte:boom})
        check("non riesco a leggere" in r,f"guasto tool {fonte}",r)
    r,_=brain("secondo te è urgente",llm_fn=boom)
    check("app" in r,"guasto LLM fallback",r)
    r,_=brain("dimmi le email",tools={"email":lambda t:42})
    check("non riesco a leggere" in r,"tool tipo malformato fallback",r)
    r,c=brain(None); check("non ho capito" in r and c is False,"input None",r)
    r,c=brain("annulla anzi no"); check(c is False,"ambigua non chiude",r)

def test_vosk():
    """Vosk fallback locale primario: guard + worker reale su cache TTS."""
    from vosk_stt import vosk_uncertain, transcribe_vosk_pcm16, preload_vosk
    check(vosk_uncertain("",0.9),"vosk vuoto incerta")
    check(vosk_uncertain("che giorno è oggi",0.4),"vosk conf bassa -> whisper")
    check(not vosk_uncertain("che giorno è oggi",0.95,2.0),"vosk conf alta ok")
    check(vosk_uncertain("sì",0.95,4.0),"vosk falso comando frase lunga -> whisper")
    check(not vosk_uncertain("sì",0.95,0.6),"vosk si breve ok")
    check(vosk_uncertain("annulla",0.95,5.0),"vosk annulla da frase lunga -> whisper")
    import hashlib, wave
    preload_vosk()
    casi=[("che giorno è oggi?","giorno","data vera"),
          ("perché mi hai chiamato?","motivo","motivo"),
          ("controlla le email dell'ultima ora","email","email"),
          ("mandami un messaggio su whatsapp","operazione-approvazione","whatsapp-invio-bloccato")]
    for phrase,exp_intent,label in casi:
        k=hashlib.sha256(f"16000:{phrase}".encode()).hexdigest()
        path=os.path.join(os.path.dirname(os.path.abspath(__file__)),"tts-cache",k+".wav")
        if not os.path.exists(path):
            print(f"SKIP vosk cache {label} (cache TTS locale assente)"); continue
        with wave.open(path) as w: pcm=w.readframes(w.getnframes())
        t0=time.perf_counter(); r=transcribe_vosk_pcm16(pcm)
        ms=round((time.perf_counter()-t0)*1000)
        check(bool(r["text"]),f"vosk trascrive {label}",str(r))
        check(r["confidence"] is not None,f"vosk confidence {label}",str(r))
        check(len(r["partials"])>=1,f"vosk parziali streaming {label}",str(r["partials"]))
        got=vc.classify_intent(r["text"])
        check(got==exp_intent,f"vosk intent {label}",f"{r['text']!r} got={got}")
        print(f"vosk {label}: {r['text']!r} conf={r['confidence']} {ms}ms")

def test_azure():
    """Offline: parser, contatore 250/280, host. Live sintetico
    verificato a parte (quota F0), non nel simulatore."""
    import azure_speech as az
    path,data=az._parse_message("Path: speech.phrase\r\n\r\n"+json.dumps(
        {"RecognitionStatus":"Success","NBest":[
            {"Confidence":0.95,"Display":"Che giorno è oggi?"}]}))
    check(path=="speech.phrase","azure parser path",path)
    check(az._phrase_text(data)==("Che giorno è oggi?",0.95),
          "azure parser testo/confidence",str(az._phrase_text(data)))
    check(az.WARN_SECONDS==250*60 and az.HARD_SECONDS==280*60,
          "azure contatore avviso 250 blocco 280")
    check(az.HOST=="italynorth.stt.speech.microsoft.com" and az.LOCALE=="it-IT",
          "azure host italynorth it-IT",az.HOST)
    check(len(az._wav_header())==44,"azure wav header 44 byte")
    st=az.status()
    check(st["warn_minutes"]==250 and st["hard_minutes"]==280,
          "azure status limiti",str(st))

def test_azure_race():
    """Regressione chiamata reale: ron assistant + Azure vuoto/lento."""
    vosk={"text":"ron assistant perché mi hai chiamato questo momento","confidence":0.88}
    for delay in (200,400,800,1500,2500,5000):
        sel=vc.select_stt_race({"text":"","confidence":None},vosk)
        check(sel["intent"]=="motivo" and sel["engine"]=="vosk-locale",
              f"race ron assistant azure delay {delay}ms",str(sel))
        check(vc.race_deadline_ms(vosk)==500,
              f"race deadline indipendente delay {delay}ms")
        r,_=brain(sel["text"]); check("verificare insieme" in r,
              f"race risposta motivo delay {delay}ms",r); no_approval(r,"race motivo")
    # azure entro deadline concorde / discordante / negazioni
    sel=vc.select_stt_race({"text":"perché mi hai chiamato"},vosk)
    check(sel["engine"]=="azure-f0" and not sel["discordant"],"race concorde azure",str(sel))
    sel=vc.select_stt_race({"text":"che ore sono"},vosk)
    check(sel["discordant"] and sel["engine"]=="chiarimento","race discordante chiarimento",str(sel))
    sel=vc.select_stt_race({"text":"non voglio whatsapp"},{"text":"voglio whatsapp","confidence":0.9})
    check(sel["discordant"],"race negazioni discordanti",str(sel))
    sel=vc.select_stt_race({"text":""},{"text":"blabla","confidence":0.3})
    check(sel["engine"] is None and "whisper" in sel["reason"],"race entrambi inaffidabili whisper",str(sel))
    sel=vc.select_stt_race({"text":"che giorno è oggi"},{"text":""})
    check(sel["engine"]=="azure-f0","race solo azure",str(sel))
    # 10 turni consecutivi simulati selezione, nessuna contaminazione
    script=[("perché mi hai chiamato","motivo"),("che giorno è oggi","giorno"),
     ("che ore sono","ora"),("dimmi le email","email"),("e whatsapp","whatsapp"),
     ("che appuntamenti ho oggi","calendario"),("ripeti","ripeti"),
     ("spiegami meglio","approfondisci"),("aspetta un momento","attesa"),
     ("che data è domani","data")]
    for i,(q,exp) in enumerate(script,1):
        sel=vc.select_stt_race({"text":""},{"text":q,"confidence":0.9})
        check(sel["intent"]==exp and sel["engine"]=="vosk-locale",
              f"race turno {i}/10 {q}",str(sel))
    # diagnostica azure parsing sanitizzata
    import azure_speech as az
    for status in ("Success","NoMatch","InitialSilenceTimeout","BabbleTimeout","Error","EndOfDictation"):
        d=az._phrase_diag({"RecognitionStatus":status,"NBest":[]})
        check(d["recognition_status"]==status,f"azure diag status {status}")
    check(az._phrase_text({"NBest":[{"Lexical":"ciao"}]})[0]=="ciao","azure NBest Lexical")
    check(az._phrase_text({"NBest":[{"ITN":"ciao"}]})[0]=="ciao","azure NBest ITN")
    sig=az.analyze_pcm16(b"\x00\x10"*16000)
    check(sig["bytes"]==32000 and sig["duration_s"]==1.0,"signal analyze 1s 32kB",str(sig))
    check(call_config.FLAGS.get("azure_race") is True,"flag azure_race on")
    check(call_config.FLAGS.get("azure_diag") is True,"flag azure_diag on")
    check(call_config.AZURE_RACE["deadline_ms"]==500,"race deadline config 500")
    check(call_config.AZURE_RACE["block_ms"]==40,"azure block config 40ms")

def test_email_wa_fix():
    """Prefetch: query specifiche bypassano la cache generica.
    Integrazioni email/calendario/messaggistica: non incluse in v1,
    gli stub dichiarano non supportato (i tool veri si iniettano)."""
    import time as _time
    obj=vc.Conversation.__new__(vc.Conversation)
    obj.prefetch_cache={"email":(_time.time(),"owner, nessuna email. altro?"),
                        "whatsapp":(_time.time(),"owner, nessun messaggio. altro?")}
    check(obj._prefetch_fresh("email","email ultima ora") is not None,
          "prefetch generico fresco usato")
    check(obj._prefetch_fresh("email","email del fornitore") is None,
          "prefetch specifico bypass live")
    check(obj._prefetch_fresh("whatsapp","whatsapp da rispondere") is not None,
          "prefetch messaggi da rispondere usato")
    check(obj._prefetch_fresh("whatsapp","messaggi whatsapp") is None,
          "prefetch messaggi generico bypass live")
    obj.prefetch_cache={"email":(_time.time()-999,"vecchia")}
    check(obj._prefetch_fresh("email","email ultima ora") is None,
          "prefetch scaduto non usato")
    for fn,fonte in ((vc._email_reply,"email"),(vc._calendar_reply,"calendario"),
                     (vc._whatsapp_reply,"messaggi")):
        r=fn("controlla")
        check("non e' supportata" in r and fonte in r,
              f"integrazione {fonte} non supportata v1",r)
    check(vc._clean_sender("<example@example.com>")=="example",
          "mittente senza nome pulito")
    import os as _os
    check(_os.environ.get("CALL_SAVE_TRANSCRIPT")!="1"
          and _os.environ.get("CALL_SAVE_AUDIO")!="1",
          "salvataggio trascrizioni/audio spento di default")
    check(vc._tz_name() and vc._lang(),"fuso e lingua configurabili con default")
    check(_os.environ.get("CALL_QUEUE_REQUESTS")!="1",
          "coda richieste su file spenta di default")

def main():
    t0=time.perf_counter()
    counts=collections.Counter(exp for _,exp in INTENT_CASES)
    check(len(INTENT_CASES)>=100,"almeno 100 test intent",str(len(INTENT_CASES)))
    check(set(counts)==set(vc.INTENT_CATEGORIES),"19 categorie coperte",str(set(counts)))
    for q,exp in INTENT_CASES:
        got=vc.classify_intent(q)
        check(got==exp,f"intent {q!r}",f"got={got} exp={exp}")
    test_flags(); test_approval_table(); test_regressions(); test_types()
    test_datetime(); test_privacy_memory(); test_conversation15(); test_faults(); test_email_wa_fix(); test_vosk(); test_azure(); test_azure_race()
    out={"intent_test":len(INTENT_CASES),"categorie":len(counts),
         "per_categoria":dict(sorted(counts.items())),
         "check_pass":CHECKS["pass"],"check_fail":CHECKS["fail"],
         "failures":FAILURES,"secondi":round(time.perf_counter()-t0,2)}
    print(json.dumps(out,ensure_ascii=False,indent=1))
    return 1 if CHECKS["fail"] else 0
if __name__=="__main__": sys.exit(main())
