#!/usr/bin/env python3
"""Chiama il proprietario su SIP con annuncio TTS chiaro. Esito JSON.
Uso: call_owner.py [--mode announce|conversation] [--timeout 180] "messaggio"
Identita' SIP solo da ambiente: SIP_USER, SIP_DOMAIN, SIP_CALLEE
(default segnaposto assistant / sip.example.com / owner). Nomi parlati:
OWNER_NAME, ASSISTANT_NAME (default owner / assistant).
Password: env SIP_PASS o file ./.sip_pass (chmod 600).
Mai creata/loggata qui. Exit: 0 risposto, 3 non risposto, 10 password assente, 1 errore.
"""
import argparse, datetime, json, os, re, subprocess, sys, tempfile
HERE=os.path.dirname(os.path.abspath(__file__))
def sospensione_attiva():
    # owner puo' sospendere le chiamate: file con {"sospese_fino_a": iso}
    try:
        d=json.load(open(os.path.join(HERE,"chiamate-sospese.json"),encoding="utf-8"))
        fino=datetime.datetime.fromisoformat(d["sospese_fino_a"])
        return fino if datetime.datetime.now(fino.tzinfo)<fino else None
    except Exception:
        return None
def out(esito, motivo, **kw):
    print(json.dumps({"esito":esito,"motivo":motivo,"canale":"sip",**kw},ensure_ascii=False)); 
def main():
    ap=argparse.ArgumentParser(); ap.add_argument("messaggio"); ap.add_argument("--mode",choices=["announce","conversation"],default="announce"); ap.add_argument("--timeout",type=int,default=180); ap.add_argument("--codec",choices=["opus","pcmu"],default="opus"); ap.add_argument("--stt",choices=["auto","azure","nova","whisper","vosk"],default="auto"); ap.add_argument("--dry-run",action="store_true"); a=ap.parse_args()
    msg=a.messaggio.strip()
    if not msg: out("errore","messaggio_vuoto"); return 1
    fino=sospensione_attiva()
    if fino and not a.dry_run:
        out("sospeso","chiamate_sospese_dal_proprietario",sospese_fino_a=fino.isoformat()); return 11
    owner_name=os.environ.get("OWNER_NAME","owner")
    assistant_name=os.environ.get("ASSISTANT_NAME","assistant")
    testo=msg if msg.lower().startswith(owner_name.lower()) else f"{owner_name}, sono {assistant_name}. {msg}"
    if a.mode=="announce" and "hai altro da chiedermi" not in testo.lower():
        testo=testo.rstrip(". ")+f". {owner_name}, hai altro da chiedermi?"
    pw=os.environ.get("SIP_PASS","")
    src="env" if pw else None
    if not pw:
        p=os.path.join(HERE,".sip_pass")
        if os.path.exists(p):
            if os.stat(p).st_mode & 0o077: out("errore","file_password_permessi_non_600"); return 1
            pw=open(p,encoding="utf-8").read().strip(); src="file" if pw else None
    if a.dry_run:
        out("dry_run","nessuna_chiamata",mode=a.mode,codec=a.codec,stt=a.stt,password_presente=bool(pw),password_fonte=src,testo=testo); return 0
    if not pw: out("errore","password_assente"); return 10
    env=dict(os.environ,SIP_PASS=pw,CALL_MODE=a.mode,CALL_CODEC=a.codec,CALL_STT=a.stt)
    wav=os.path.join(HERE,"prova.wav")
    tmp=None
    try:
        if a.mode=="announce":
            tmp=tempfile.mkdtemp(prefix="call-owner-")
            mp3=os.path.join(tmp,"a.mp3"); wav=os.path.join(tmp,"a.wav")
            subprocess.run([os.environ.get("TTS_CMD","tts"),"--text",testo,"--voice",os.environ.get("TTS_VOICE","default"),"--language",os.environ.get("CALL_LANGUAGE","it"),"--speed","112","--output",mp3],check=True,capture_output=True,timeout=90)
            subprocess.run(["ffmpeg","-v","error","-y","-i",mp3,"-ac","1","-ar","8000","-sample_fmt","s16",wav],check=True,capture_output=True,timeout=60)
        else:
            env["CALL_GREETING_TEXT"]=testo+" parla pure."; env["CALL_REASON"]=testo
            # greeting TTS generato PRIMA dello squillo: alla risposta
            # deve partire subito, non pagare generazione (~2-3s)
            try:
                sys.path.insert(0,HERE)
                from voice_conversation import tts_pcm16_8k
                tts_pcm16_8k(env["CALL_GREETING_TEXT"],rate=48000 if a.codec=="opus" else 8000)
            except Exception as e:
                print("prewarm greeting KO:",e,file=sys.stderr)
        try:
            r=subprocess.run([sys.executable,os.path.join(HERE,"sip_call.py"),os.environ.get("SIP_USER","assistant"),os.environ.get("SIP_DOMAIN","sip.example.com"),os.environ.get("SIP_CALLEE","owner"),wav],env=env,capture_output=True,text=True,timeout=a.timeout)
            log=r.stdout+r.stderr; code=r.returncode
        except subprocess.TimeoutExpired as e:
            log=(e.stdout or b"").decode(errors="replace") if isinstance(e.stdout,bytes) else (e.stdout or ""); code=-9
        # log su stderr, mai password (non presente nel log sip)
        sys.stderr.write(log[-4000:])
        m=re.search(r"INVITE result: (\d+)",log); invite=m.group(1) if m else None
        if invite=="200" and "DONE" in log: out("risposto","annuncio_consegnato",invite=invite); return 0
        if invite in ("408","480","486","603") or code==3: out("non_risposto",f"invite_{invite or 'timeout'}",invite=invite); return 3
        out("errore",f"exit_{code}_invite_{invite}",invite=invite); return 1
    except Exception as e:
        out("errore",type(e).__name__); return 1
    finally:
        if tmp:
            import shutil; shutil.rmtree(tmp,ignore_errors=True)
if __name__=="__main__": raise SystemExit(main())
