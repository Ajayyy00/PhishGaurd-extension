"""Per-user reference deployment only. No historical ticket or comparative quotas."""
import os,sys,hashlib,json,time,importlib.metadata,platform,re,subprocess,secrets,uuid,hmac,http.client
from pathlib import Path
from access import STORE,HERE,ROOT,R,scope,require,vet,sha
from service import bind,ORIGIN,PORT,proof
BASE=STORE/'final-local-v1'
PERMIT=STORE/'final-local-authorization.json'
EXT=BASE/'extension'
GTE=['gte-config.json','gte-tokenizer.json','gte-model.safetensors']
sys.path.append(str(R/'run1p'))
from inventory import verify_acl
def validate(data):
    require(set(data)=={'purpose','rights','independent','reference','origins','end','build','pins'})
    require(data['purpose']=='persistent-local-v1' and data['rights'] is True and data['independent'] is True)
    require(data['reference']=='repaired-cuda' and type(data['end']) is int and time.time()<data['end'])
    require(data['pins']=='d8ca472ce7540f072798a3e1c16f7174f7137532fb75e8e824d0e51f0e229dae')
    require(data['build']==sha((HERE/'benchmarks/build.json').read_bytes()))
    origins=data['origins']
    require(type(origins)==list and len(origins)<=100 and len(set(origins))==len(origins))
    for v in origins:
        require(re.fullmatch(r'https?://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}',v)
                and not v.endswith(('.local','.localhost','.test','.internal','.onion','.invalid')))
    return data
def receipt():
    require(sys.platform=='win32' and __debug__ and PERMIT.resolve()==PERMIT)
    verify_acl([PERMIT])
    return validate(json.loads(PERMIT.read_bytes()))
def dependencies():
    cfg=scope['runtime']
    require(platform.python_version()==cfg['python'])
    for k in ('flask','werkzeug','torch','safetensors','transformers','tokenizers','numpy'):
        require(importlib.metadata.version(k)==cfg['dependencies'][k])
def valid_location():
    require(BASE.is_absolute() and BASE==BASE.resolve() and BASE.parent==STORE and BASE.name=='final-local-v1')
    verify_acl([BASE])
def enable_check():
    return (time.time()<int((BASE/'end').read_text()) and
        not any(os.path.lexists(BASE/n) for n in ('stop','CLOSED','REVOKED','REVIEWED')) and
        (BASE/'clearance').read_text()==sha(PERMIT.read_bytes()))
def enabled():
    try:return enable_check()
    except (OSError,ValueError):return False
serial=0
def count(kind):
    global serial
    require(enabled() and kind in ('embed','observations'))
    serial+=1
    return serial
def public(data):
    for k,h in json.loads((HERE/'benchmarks/build.json').read_bytes())['files'].items():
        require(Path(k).name==k)
        b=(ROOT/'dist/phishguard-final'/k).read_bytes()
        require(sha(b)==h)
        if k in ['worker.js','observer.js']:
            # Continuing rights never imply access to old experimental origins.
            b,n=re.subn(rb'const fixtures=\[.*?\];',b'const fixtures=[];',b)
            require(n==1)
            old=b'const publicOrigins=[];'
            require(b.count(old)==1)
            b=b.replace(old,('const publicOrigins='+json.dumps(data['origins'])+';').encode())
        yield k,b
def source(k):
    if k.startswith('ort'):return ROOT.parent/'phase1-local-runtime/web/node_modules/onnxruntime-web/dist'/k
    return STORE/('v3-phase4adq' if k in GTE else 'v3-phase4e/assets')/k
def verify(data):
    valid_location()
    require(enabled() and data==receipt() and int((BASE/'end').read_text())==data['end'])
    dependencies()
    verify_acl([EXT,EXT/'runtime',*[source(k) for k in GTE]])
    for k,b in public(data):
        p=EXT/k
        require(p.resolve()==p and p.read_bytes()==b)
    for k in scope['staged']:
        p=EXT/'runtime'/k
        require(enabled() and p.resolve()==p)
        vet(k,p.read_bytes())
def stage():
    data=receipt()
    valid_location()
    dependencies()
    require(not (BASE/'clearance').exists() and not EXT.exists())
    runtime=EXT/'runtime'
    runtime.mkdir(parents=True)
    verify_acl([EXT,runtime,*[source(k) for k in scope['staged'][:5]+GTE]])
    for k,b in public(data):(EXT/k).write_bytes(b)
    for k in scope['staged']+GTE:
        p=source(k)
        require(data==receipt() and p.resolve()==p)
        b=vet(k,p.read_bytes())
        if k not in GTE:(runtime/k).write_bytes(b)
    (BASE/'end').write_text(str(data['end']))
    (BASE/'clearance').write_text(sha(PERMIT.read_bytes()))
    verify(data)
def health():
    require(enabled())
    exp=str(int(time.time())+30)
    key=hmac.digest((BASE/'seed').read_bytes(),(ORIGIN+exp).encode(),'sha256')
    nonce=str(uuid.uuid4())
    conn=http.client.HTTPConnection('127.0.0.1',PORT,timeout=3)
    try:
        conn.request('POST','/v1/health','{}',{'Content-Type':'application/json','Origin':ORIGIN,'X-Expires':exp,'X-Nonce':nonce,'X-Proof':proof(key,nonce+'health{}')})
        rsp=conn.getresponse()
        raw=rsp.read(2048).decode()
        require(rsp.status==200 and hmac.compare_digest(rsp.getheader('X-Proof',''),proof(key,nonce+raw)))
        require(json.loads(raw)['status']=='ready' and enabled())
    finally:conn.close()
def serve():
    verify(receipt())
    class Engine:
        status='starting'
        def __call__(self,ids):
            require(enabled())
            return self.encode(ids)
    engine=Engine()
    seed=secrets.token_bytes(32)
    server=bind(seed,ORIGIN,sys.modules[__name__],engine)
    try:
        (BASE/'seed').write_bytes(seed)
        from encoder import init
        engine.encode=init(lambda _:None,enabled,lambda:'reference')
        engine.status='ready'
        while enabled():server.handle_request()
    finally:
        server.server_close()
        (BASE/'seed').unlink(missing_ok=True)
if __name__=='__main__':
    try:
        {'preflight':receipt,'serve':serve,'stage':stage,'health':health}[sys.argv[1]]()
        print('OK') if sys.stdout else None
    except BaseException as err:
        if sys.stderr:print('Unavailable',type(err).__name__,file=sys.stderr)
        sys.exit(1)
