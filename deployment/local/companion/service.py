"""Single-process authenticated transport. No reference imports or token logs."""
import hmac, json, math, re, time, secrets, logging, sys, os
from flask import Flask, request, Response
from werkzeug.serving import make_server

PORT=18592
ORIGIN='chrome-extension://kgjbmgphclooboodlmfpdkpnmbcgbicl'
def proof(key,msg):
    return hmac.digest(key,msg.encode(),'sha256').hex()

def create(seed,origin,session,encoder):
    app=Flask(__name__)
    app.config['MAX_CONTENT_LENGTH']=5200
    app.logger.disabled=True
    seen={}
    instance=secrets.token_hex(12)

    @app.post('/v1/<op>')
    def handle(op):
        now=time.time()
        if (request.host!=f'127.0.0.1:{PORT}' or request.remote_addr!='127.0.0.1'
            or request.headers.get('Origin')!=origin or not session.enabled()
            or request.mimetype!='application/json' or op not in ('health','reserve','embed')):
            return '',403
        exp=request.headers.get('X-Expires','')
        nonce=request.headers.get('X-Nonce','')
        if not (re.fullmatch('[0-9]{10}',exp) and now<int(exp)<=now+91
                and re.fullmatch('[a-f0-9-]{36}',nonce)):
            return '',401
        key=hmac.digest(seed,(origin+exp).encode(),'sha256')
        body=request.get_data(as_text=True)
        if not hmac.compare_digest(request.headers.get('X-Proof',''),proof(key,nonce+op+body)):
            return '',401
        for k,t in list(seen.items()):
            if t<=now:del seen[k]
        if nonce in seen or len(seen)>=2048:return '',409
        seen[nonce]=int(exp)
        data=request.get_json(silent=True)
        if type(data)!=dict:return '',400
        result={'status':encoder.status,'instance':instance}
        if op=='embed':
            ids=data.get('ids')
            if (set(data)!={'ids'} or type(ids)!=list or not 3<=len(ids)<=512 or ids[0]!=101 or ids[-1]!=102
                or not all(type(i)==int and 0<=i<30522 for i in ids)):return '',400
            if encoder.status!='ready':return '',503
            try:
                session.count('embed')
                t=time.perf_counter()
                vec=encoder(ids)
                if len(vec)!=384 or not all(math.isfinite(x) for x in vec):return '',503
                result.update(vector=vec,ms=1000*(time.perf_counter()-t))
            except Exception:return '',503
        elif data:return '',400
        elif op=='reserve':
            if encoder.status!='ready':return '',503
            try:result['slot']=session.count('observations')
            except PermissionError:return '',429
        if not session.enabled() or int(exp)<=time.time():return '',403
        raw=json.dumps(result,separators=(',',':'),allow_nan=False)
        return Response(raw,mimetype='application/json',headers={'Cache-Control':'no-store','X-Proof':proof(key,nonce+raw)})
    return app

def bind(seed,origin,session,encoder):
    logging.getLogger('werkzeug').disabled=True
    server=make_server('127.0.0.1',PORT,create(seed,origin,session,encoder))
    server.timeout=.25
    return server

if __name__=='__main__':
    from deployment import run
    run(bind,ORIGIN)
