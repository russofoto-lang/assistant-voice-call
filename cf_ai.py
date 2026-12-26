"""Workers AI HTTP. Token SOLO da variabile d'ambiente CF_API_TOKEN."""
import base64,io,json,os,sys,time,urllib.error,urllib.request,wave
import cf_budget
HERE=os.path.dirname(os.path.abspath(__file__))
class CfError(RuntimeError):
    def __init__(self,http,code=None,retry_after=None,cf_ray=None):
        super().__init__(f"cloudflare http {http} code {code}"); self.http=http;self.code=code;self.retry_after=retry_after;self.cf_ray=cf_ray
def _account(): return os.environ.get("CF_ACCOUNT_ID","") or open(os.path.join(HERE,".cf_account_id")).read().strip()
def _post(model,payload,timeout=20,stream=False):
    token=os.environ.get("CF_API_TOKEN","")
    if not token: raise CfError(401,"CF_API_TOKEN non impostata")
    url=f"https://api.cloudflare.com/client/v4/accounts/{_account()}/ai/run/{model}"
    req=urllib.request.Request(url,data=json.dumps(payload).encode(),headers={"Content-Type":"application/json","Authorization":f"Bearer {token}","cf-aig-collect-log-payload":"false","User-Agent":"assistant-voice-call/1.0"},method="POST")
    class NR(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*a): raise RuntimeError("redirect refused")
    try:
        r=urllib.request.build_opener(NR()).open(req,timeout=timeout)
    except urllib.error.HTTPError as e:
        code=None
        try:
            d=json.loads(e.read().decode(errors="replace")); errs=d.get("errors") or [{}]; code=errs[0].get("code")
        except:pass
        err=CfError(e.code,code,e.headers.get("Retry-After"),e.headers.get("CF-Ray"))
        if str(code)=="3036":
            try:
                import nova3_stt; nova3_stt._record_429(err.retry_after,code=code,cf_ray=err.cf_ray,http=e.code)
            except Exception: pass
        raise err from None
    return r
def whisper_turbo(pcm16_16k,timeout=8):
    secs=len(pcm16_16k)/2/16000; est=secs/60*cf_budget.RATES["whisper_turbo_min"]
    if not cf_budget.can_afford(est): raise CfError(429,3036)
    buf=io.BytesIO()
    with wave.open(buf,"wb") as w: w.setnchannels(1);w.setsampwidth(2);w.setframerate(16000);w.writeframes(pcm16_16k)
    t=time.perf_counter(); r=_post("@cf/openai/whisper-large-v3-turbo",{"audio":base64.b64encode(buf.getvalue()).decode(),"language":os.environ.get("CALL_LANGUAGE","it"),"task":"transcribe"},timeout)
    d=json.loads(r.read().decode(errors="replace")); cf_budget.add("whisper_turbo_seconds",secs)
    res=d.get("result") or d; return (res.get("text") or "").strip(),round((time.perf_counter()-t)*1000)
# llama-3.2-3b deprecato 20/11/2026 (docs CF: HTTP 410 code 5028);
# sostituto consigliato docs: gemma-4-26b-a4b-it. Rimappatura qui perche'
# voice_conversation ha ancora llama come default env.
DEPRECATED_MODELS={"@cf/meta/llama-3.2-3b-instruct":"@cf/google/gemma-4-26b-a4b-it",
 "@cf/meta/llama-3.2-1b-instruct":"@cf/google/gemma-4-26b-a4b-it"}
DEFAULT_LLM="@cf/google/gemma-4-26b-a4b-it"
def resolve_model(model):
    return DEPRECATED_MODELS.get(model or DEFAULT_LLM, model or DEFAULT_LLM)
def llm_stream(messages,model=DEFAULT_LLM,timeout=15,temperature=0.25,max_tokens=100,cancel=None):
    """Yield (testo_cumulativo, ms_primo_token_contenuto, usage).
    Reasoning OFF su gemma via chat_template_kwargs.enable_thinking=false
    (docs CF get-started 08/12/2026): senza, il thinking mangia max_tokens.
    Chunk reasoning_content ignorati: primo token = primo contenuto visibile."""
    model=resolve_model(model)
    est_in=max(1,len(json.dumps(messages,default=str))//3)
    est=cf_budget.llm_neurons(model,est_in,max_tokens)
    if not cf_budget.can_afford(est): raise CfError(429,3036)
    payload={"messages":messages,"stream":True,"temperature":temperature,"max_tokens":max_tokens}
    if "gemma-4" in model: payload["chat_template_kwargs"]={"enable_thinking":False}
    t=time.perf_counter()
    try:
        import call_config
        use_pool=call_config.flag("llm_keepalive",True)
    except Exception:
        use_pool=True
    if use_pool:
        import cf_pool
        try:
            r=cf_pool.stream_llm(_account(),model,payload,timeout=timeout,cancel=cancel)
        except cf_pool.CfHttpError as e:
            err=CfError(e.http,e.code,e.retry_after,e.cf_ray)
            if str(e.code)=="3036":
                try:
                    import nova3_stt; nova3_stt._record_429(err.retry_after,code=e.code,cf_ray=e.cf_ray,http=e.http)
                except Exception: pass
            raise err from None
    else:
        r=_post(model,payload,timeout,True)
    text=""; first=None; usage={"prompt_tokens":0,"completion_tokens":0,"neurons":0.0}
    for raw in r:
        line=raw.decode(errors="replace").strip()
        if not line.startswith("data:"): continue
        data=line[5:].strip()
        if data=="[DONE]": break
        try:d=json.loads(data)
        except Exception:continue
        u=d.get("usage") or {}
        if "response" in d and u.get("total_tokens"):
            usage={"prompt_tokens":u.get("prompt_tokens") or 0,
                   "completion_tokens":u.get("completion_tokens") or 0,
                   "neurons":u.get("neurons") or 0.0}  # riepilogo finale
        elif u:  # usage incrementale per chunk
            usage["prompt_tokens"]+=u.get("prompt_tokens") or 0
            usage["completion_tokens"]+=u.get("completion_tokens") or 0
            usage["neurons"]+=u.get("neurons") or 0.0
        chunk=d.get("response") or ""
        if not isinstance(chunk,str): chunk=str(chunk)
        if not chunk:
            try:
                delta=d["choices"][0]["delta"]
                chunk=delta.get("content") or ""  # mai reasoning_content
                if not isinstance(chunk,str): chunk=str(chunk)
            except Exception:chunk=""
        if chunk:
            if first is None:first=round((time.perf_counter()-t)*1000)
            text+=chunk; yield text,first,usage
    i=int(usage.get("prompt_tokens") or est_in); o=int(usage.get("completion_tokens") or max(1,len(text)//4))
    cf_budget.add("llm_tokens",(i,o),model=model)
def llm(messages,model=DEFAULT_LLM,timeout=15):
    text="";first=None
    for text,first,_u in llm_stream(messages,model,timeout): pass
    return text.strip(),first

def warm():
    """Pool keep-alive: 2 connessioni TLS calde (GET verify, 0 neuroni),
    riusate dai turni LLM e dall'hedge. Prima urllib: handshake a turno."""
    try:
        import cf_pool
        return cf_pool.warm(2)>0
    except Exception:
        return False

def llm_token_stream(messages,model=DEFAULT_LLM,timeout=15,temperature=0.3,max_tokens=90,cancel=None):
    """Yield (delta, first_ms, usage, model). Budget riservato a monte."""
    prev=""
    for text,first,usage in llm_stream(messages,model,timeout,temperature,max_tokens,cancel=cancel):
        delta=text[len(prev):] if text.startswith(prev) else text
        prev=text
        if delta: yield delta,first,usage,resolve_model(model)
