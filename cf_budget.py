"""Budget centralizzato Workers AI: neurons stimati, reset UTC, solo numeri.
Lock su file: condiviso tra processi (chiamata, test, simulatori).
Tetto: BUDGET_NEURONS (call_config) ed eventuale CF_NEURONS_HARD_CAP
(tetto prudenziale di sessione/test, vince il piu' basso)."""
import contextlib,fcntl,json,os,threading
from datetime import datetime,timezone
from call_config import BUDGET_NEURONS
HERE=os.path.dirname(os.path.abspath(__file__)); PATH=os.path.join(HERE,"cf-budget.json"); LOCK=threading.Lock()
# neurons: docs Cloudflare pricing 16/12/2026 (per min audio / per M token)
RATES={"nova_ws_min":836.36,"whisper_turbo_min":46.63,
 "granite_in_m":1542,"granite_out_m":10158,"gptoss_in_m":18182,"gptoss_out_m":72727,
 "gemma4_in_m":9091,"gemma4_out_m":27273,"llama32_3b_in_m":4625,"llama32_3b_out_m":30475}
LLM_RATES={"@cf/google/gemma-4-26b-a4b-it":(9091,27273),
 "@cf/meta/llama-3.2-3b-instruct":(4625,30475),
 "@cf/ibm-granite/granite-4.0-h-micro":(1542,10158)}
def cap():
    try: hard=float(os.environ.get("CF_NEURONS_HARD_CAP") or 0)
    except Exception: hard=0
    return min(BUDGET_NEURONS,hard) if hard>0 else BUDGET_NEURONS
def _today(): return datetime.now(timezone.utc).strftime("%Y-%m-%d")
@contextlib.contextmanager
def _file_lock():
    fd=os.open(PATH+".lock",os.O_CREAT|os.O_RDWR,0o600)
    try: fcntl.flock(fd,fcntl.LOCK_EX); yield
    finally: fcntl.flock(fd,fcntl.LOCK_UN); os.close(fd)
def _load():
    try:d=json.load(open(PATH))
    except Exception:d={}
    if d.get("date")!=_today(): d={"date":_today(),"neurons":0.0,"nova_seconds":0.0,"whisper_turbo_seconds":0.0,"llm_input_tokens":0,"llm_output_tokens":0,"requests":0}
    if not d.get("nova_seconds"):
        try:
            u=json.load(open(os.path.join(HERE,"nova3-usage.json"))); s=float(u.get(_today(),0))
            if s: d["nova_seconds"]=s; d["neurons"]=max(d["neurons"],s/60*RATES["nova_ws_min"])
        except Exception:pass
    return d
def _save(d):
    t=f"{PATH}.tmp{os.getpid()}"; json.dump(d,open(t,"w")); os.replace(t,PATH)
def status():
    with LOCK,_file_lock():
        d=_load(); _save(d)
        return {**d,"budget":cap(),"residui":round(cap()-d["neurons"],1)}
def reserve(neurons):
    with LOCK,_file_lock():
        d=_load()
        if d["neurons"]+neurons>cap(): _save(d); return False
        d["neurons"]+=neurons; d["requests"]+=1; _save(d); return True
def llm_neurons(model,in_tok,out_tok):
    ri,ro=LLM_RATES.get(model,(RATES["gemma4_in_m"],RATES["gemma4_out_m"]))  # ignoto: stima prudenziale gemma
    return in_tok/1e6*ri+out_tok/1e6*ro
def add(kind,amount,model=None):
    with LOCK,_file_lock():
        d=_load()
        if kind=="nova_seconds": d["nova_seconds"]+=amount; d["neurons"]+=amount/60*RATES["nova_ws_min"]
        elif kind=="whisper_turbo_seconds": d["whisper_turbo_seconds"]+=amount; d["neurons"]+=amount/60*RATES["whisper_turbo_min"]
        elif kind=="llm_tokens":
            i,o=int(amount[0]),int(amount[1])
            d["llm_input_tokens"]=int(d.get("llm_input_tokens") or 0)+i
            d["llm_output_tokens"]=int(d.get("llm_output_tokens") or 0)+o
            d["neurons"]+=llm_neurons(model,i,o)
        _save(d); return d
def can_afford(neurons): return status()["neurons"]+neurons<=cap()
