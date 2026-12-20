"""Public diagnostics. No model loader or page endpoint exists in this service."""
from pathlib import Path
import json, logging, secrets, threading, time
from collections import deque
from flask import Flask, request, jsonify
from werkzeug.serving import make_server
ID=json.loads((Path(__file__).resolve().parents[1]/'extension/identity.json').read_bytes())['id']
HOST='127.0.0.1:18570'
ORIGIN='chrome-extension://'+ID

def create(code):
    app=Flask(__name__,static_folder=None)
    app.config['MAX_CONTENT_LENGTH']=512
    state=dict(code=code,created=time.monotonic(),ticket=None,until=0)
    failures=deque()
    used=deque(maxlen=128)
    lock=threading.Lock()
    @app.after_request
    def headers(r):
        r.headers['Cache-Control']='no-store'
        return r
    @app.post('/v1/<op>')
    def endpoint(op):
        if request.host!=HOST or request.remote_addr!='127.0.0.1' or request.headers.get('Origin')!=ORIGIN or request.query_string:
            return '',403
        if request.get_data()!=b'{}' or not request.is_json or op not in ('pair','health','disconnect'):
            return '',400
        nonce=request.headers.get('X-PG-Request','')
        if len(nonce)!=36 or not nonce.isascii():return '',400
        auth=request.headers.get('Authorization','')
        with lock:
            now=time.monotonic()
            if nonce in used:return '',409
            while failures and failures[0]<now-60:failures.popleft()
            if op=='pair':
                if len(failures)>=6:return '',429
                if not state['code'] or now-state['created']>=600 or not secrets.compare_digest(auth.encode(),('Pair '+state['code']).encode()):
                    failures.append(now)
                    return '',401
                used.append(nonce)
                state.update(code=None,ticket=secrets.token_hex(32),until=now+3600)
                return jsonify(ticket=state['ticket'],nonce=nonce)
            if not state['ticket'] or now>=state['until'] or not secrets.compare_digest(auth.encode(),('Bearer '+state['ticket']).encode()):
                return '',401
            used.append(nonce)
            if op=='disconnect':state['ticket']=None
            return jsonify(version='5G.1',models=False,nonce=nonce)
    return app

if __name__=='__main__':
    code=secrets.token_hex(8)
    logging.getLogger('werkzeug').disabled=True
    try:
        server=make_server('127.0.0.1',18570,create(code))
    except (OSError,SystemExit):
        raise SystemExit('Cannot bind loopback port 18570. Check existing service. No process was stopped.')
    print('PhishGuard 5G.1 | public diagnostics only | models unavailable | Ctrl+C stops service')
    print('One-use pairing code (10 minutes):',code,flush=True)
    del code
    try:server.serve_forever()
    except KeyboardInterrupt:pass
    finally:server.server_close()
