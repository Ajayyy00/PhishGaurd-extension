"""Single per-user, loopback-only inference service. No request logs."""
import hmac,time,secrets,logging,math,re,threading
from access import *
from flask import Flask,request,Response
from werkzeug.serving import make_server
def proof(key,msg):return hmac.digest(key,msg.encode(),'sha256').hex()
def app_for(seed,state):
    app=Flask(__name__)
    app.config['MAX_CONTENT_LENGTH']=5200
    app.logger.disabled=True
    seen={}
    @app.post('/v1/<op>')
    def handle(op):
        now=time.time()
        if (request.host!=f'127.0.0.1:{PORT}' or request.remote_addr!='127.0.0.1'
            or request.headers.get('Origin')!=ORIGIN or not enabled() or request.mimetype!='application/json'
            or op not in ('health','reserve','embed')):return '',403
        h=request.headers
        exp=h.get('X-Expires','')
        nonce=h.get('X-Nonce','')
        if not (re.fullmatch('[0-9]{10}',exp) and now<int(exp)<=now+91 and re.fullmatch('[a-f0-9-]{36}',nonce)):return '',401
        key=hmac.digest(seed,(ORIGIN+exp).encode(),'sha256')
        body=request.get_data(as_text=True)
        if not hmac.compare_digest(h.get('X-Proof',''),proof(key,nonce+op+body)):return '',401
        for k,t in list(seen.items()):
            if t<=now:del seen[k]
        if nonce in seen or len(seen)>=2048:return '',409
        seen[nonce]=int(exp)
        data=request.get_json(silent=True)
        if type(data)!=dict:return '',400
        result={'status':state['status'],'instance':state['instance']}
        if op=='embed':
            ids=data.get('ids')
            if (set(data)!={'ids'} or type(ids)!=list or not 3<=len(ids)<=512 or ids[0]!=101 or ids[-1]!=102
                or not all(type(i)==int and 0<=i<30522 for i in ids)):return '',400
            if state['status']!='ready':return '',503
            try:
                count('embed')
                t=time.perf_counter()
                vec=state['infer'](ids)
                require(enabled() and len(vec)==384 and all(math.isfinite(x) for x in vec))
                result.update(vector=vec,ms=1000*(time.perf_counter()-t))
                state['sample']('embedding')
            except Exception:return '',503
        elif data:return '',400
        elif op=='reserve':
            if state['status']!='ready':return '',503
            try:result['slot']=count('observations')
            except PermissionError:return '',429
        raw=json.dumps(result,separators=(',',':'),allow_nan=False)
        return Response(raw,mimetype='application/json',headers={'Cache-Control':'no-store','X-Proof':proof(key,nonce+raw)})
    return app

def main():
    require(enabled() and (HOME/'provisioned').is_file())
    import psutil
    logging.getLogger('werkzeug').disabled=True
    t=time.perf_counter()
    seed=secrets.token_bytes(32)
    state={'status':'starting','instance':secrets.token_hex(12)}
    samples=[]
    def sample(stage):
        m=psutil.Process().memory_info()
        samples.append(dict(stage=stage,ms=1000*(time.perf_counter()-t),rss=m.rss,peak=m.peak_wset,cpu=time.process_time()))
        tmp=HOME/'stats.tmp'
        tmp.write_text(json.dumps(samples))
        tmp.replace(HOME/'stats.json')
    state['sample']=sample
    server=make_server('127.0.0.1',PORT,app_for(seed,state))
    server.timeout=.4
    (HOME/'seed').write_bytes(seed)
    (HOME/'pid').write_text(str(os.getpid()))
    sample('startup')
    def boot():
        try:
            for n in scope['staged']:vet(n,(ASSETS/n).read_bytes())
            from engine import init
            state['infer']=init()
            sample('ready')
            state['status']='ready'
        except Exception:
            state['status']='failed'
            sample('failed')
    from http.server import HTTPServer
    from demo import Demo
    web=HTTPServer(('127.0.0.1',18571),Demo)
    threading.Thread(target=web.serve_forever,daemon=True).start()
    thread=threading.Thread(target=boot)
    thread.start()
    try:
        while enabled() and not (HOME/'stop').exists():server.handle_request()
    finally:
        server.server_close()
        web.shutdown();web.server_close()
        (HOME/'seed').unlink(missing_ok=True)
        thread.join()
        sample('stopped')
        (HOME/'pid').unlink(missing_ok=True)
        if not enabled():retire()
if __name__=='__main__':main()
