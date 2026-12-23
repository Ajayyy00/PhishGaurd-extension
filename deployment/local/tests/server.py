"""Rehearsal only. No protected loader, seed file or credential exchange endpoint."""
import sys, threading, json, importlib.util, re, runpy
from pathlib import Path
root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/'companion'))
from service import bind,ORIGIN

class Lab:
    status='ready'
    def __init__(self):
        self.counts=dict(observations=0,embed=0)
    def enabled(self):return True
    def count(self,op):
        self.counts[op]+=1
        if self.counts[op]>18:raise PermissionError
        return self.counts[op]
    def __call__(self,ids):return [1.0]+[0.0]*383

if __name__=='__main__':
    args=json.loads(sys.stdin.readline())
    origin=args['origin']
    assert origin!=ORIGIN and re.fullmatch('chrome-extension://[a-p]{32}',origin)
    lab=Lab();lab.counts['observations']=args['count']
    svc=bind(bytes.fromhex(args['seed']),origin,lab,lab)
    from http.server import ThreadingHTTPServer as HTTPServer
    fixture=root.parent/'run1p/demo.py'
    demo=runpy.run_path(str(fixture))['Demo']
    web=HTTPServer(('127.0.0.1',18571),demo)
    for server in (web,svc):
        threading.Thread(target=server.serve_forever,daemon=True).start()
    print('ready',flush=True)
    sys.stdin.readline()
    print(lab.counts["observations"],flush=True)
    for server in (web,svc):
        server.shutdown();server.server_close()
