"""Local one-use synthetic comparison. No grant issued by installing or importing."""
import os,sys,time,shutil,threading,subprocess,psutil,json,platform,importlib.metadata,secrets,traceback,datetime
from pathlib import Path
H=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(H/'companion'),str(H),str(H.parent/'run1p')]
import access as a
from access import require,HOME,ROOT,STORE,R,scope,arm
# Authenticate the inherited loader before importing it.
require(a.sha((R/'run1p/inventory.py').read_bytes())=='5b36fd5d4391c3b1cadf9d0dbdb5f0f65cc8f67d90f52594cf1a068105a668b6')
from inventory import inventory,load,verify_acl
from evaluate import examine
W=HOME/'work'
G='MultimodalRestoration_20261224-110316'
B=H/'benchmarks'
def check():
    require(__debug__ and sys.platform=='win32' and H==Path.cwd() and a.datetime.date.today()<a.datetime.date(2027,1,7))
    cfg=scope['runtime']
    require(platform.python_version()==cfg['python'] and all(importlib.metadata.version(k)==v for k,v in cfg['dependencies'].items()))
    require(subprocess.check_output(['node','-v']).decode().strip()==cfg['node'])
    require(subprocess.check_output(['git','branch','--show-current']).decode().strip()=='multimodal-restoration')
    require(subprocess.check_output(['node','-p',"require(require('path').join(require('os').homedir(),'.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules/playwright/package.json')).version"]).decode().strip()==cfg['playwright'])
    require(len(scope['requiredPinsOnly'])==19 and len(scope['staged'])==8)
    require(sum(scope['requiredPinsOnly'][k]['bytes'] for k in scope['staged'])==40033777)
    for k in ('run1','run1r','run1r2'):
        require((R/k/'evidence/CLOSED').is_file() and not (R/k/'access.once').exists())
    a.pinned(a.LOCK,'c40d5cb395c5b5521817087c34290b4a75eeb0e80964da69204477dc22426751')
    for k,h in a.pinned(R/'run1r2/preflight-lock.json','8a64b89d7578ab2e7c46a6e1a0c4b87abdc72f318bcbd3856d29810f31773420').items():
        require(a.sha((R/'run1r2'/k).read_bytes())==h)
    for k,h in [('inventory','5b36fd5d4391c3b1cadf9d0dbdb5f0f65cc8f67d90f52594cf1a068105a668b6'),('reference','f69dd215295080eaffb042f45ceeaaad2f1c0218c4965e29ee9fd32581c20779')]:
        require(a.sha((R/'run1p'/(k+'.py')).read_bytes())==h)
    public=json.loads(max(B.glob('shell-*.json')).read_bytes())
    require(public['state']=='missing' and public['cleaned'] and not public['requests'] and 'failure' not in public)
    require(all((ROOT/'screenshot'/G/x['target']).is_file() for x in public['shots']))
    require(not subprocess.check_output(['git','diff','--name-only','f716a73eb3c2fdc2c7afef7b742e702b75fc21ee','--','../run1p','../phase5c','../run1r2','../phase4e','../phase5g','../phase4b']))
    subprocess.run(['node','build.cjs','--check'],check=True)
    require(not a.enabled())
def manage(action):
    subprocess.run(['pwsh','-NoProfile','-File',str(H/'companion/temporary.ps1'),action],check=True,capture_output=True)
def stop(child):
    if child and child.poll() is None:
        for p in psutil.Process(child.pid).children(recursive=True)[::-1]:
            try:p.terminate()
            except psutil.NoSuchProcess:pass
        child.terminate()
        child.wait(timeout=10)
def retire_work():
    require(W.parent==HOME==HOME.resolve() and W==W.resolve())
    if W.exists():
        for _ in range(12):
            try:shutil.rmtree(W);break
            except OSError:time.sleep(.35)
    require(not W.exists())
def stage():
    name=arm()
    require(not W.exists())
    (HOME/name).mkdir()
    out=W/'extension'
    runtime=out/'runtime'
    runtime.mkdir(parents=True)
    verify_acl([HOME,W,out,runtime])
    files=inventory(scope)
    for k in files:load(files,k)
    for k in scope['staged']:
        p=runtime/k
        with p.open('xb') as f:f.write(load(files,k))
        a.vet(k,p.read_bytes())
    for k,h in json.loads((B/'build.json').read_bytes())['files'].items():
        raw=(ROOT/'dist/phishguard-restored'/k).read_bytes()
        require(Path(k).name==k and a.sha(raw)==h)
        with (out/k).open('xb') as f:f.write(raw)
def parity_worker():
    name=arm()
    import reference
    compare=reference.reference()
    for k,n in json.loads((R/'run1r2/imports.json').read_bytes()).items():
        require(Path(sys.modules[k].__file__).resolve()==(R/'run1r2'/n).resolve())
    seen=set()
    for raw in sys.stdin.buffer:
        slot,rev,url,projection,body,actual=json.loads(raw)
        require(a.enabled() and 1<=slot<=18 and url in a.plan['urls'] and slot not in seen)
        seen.add(slot)
        diff=compare(url,projection,body,actual)['parity']
        with (HOME/name/('comparison-%02d.json'%slot)).open('x') as out:
            json.dump(dict(slot=slot,rev=rev,**diff),out,allow_nan=False)
def failure(e):
    return [type(e).__name__,[(Path(x.filename).name,x.lineno) for x in traceback.extract_tb(e.__traceback__)[-5:]]]
def save(name,d):
    with (B/name).open('x') as f:json.dump(d,f,indent=2,allow_nan=False)
def run(name,d):
    os.environ['RESTORE_ARM']=name
    (HOME/'current').write_text(name)
    stage()
    d.update(pins=19,staged=8,maxBytes=0)
    before=set(B.glob('protected-*.json'))
    from budget import Budget
    budget=Budget(HOME,943718400,a.enabled,d)
    event=threading.Event()
    child=None
    phase='browser'
    def watch():
        while not event.wait(.35):
            try:
                budget.measure(phase)
            except Exception:
                stop(child)
                break
    watcher=threading.Thread(target=watch,daemon=True)
    watcher.start()
    env=dict(os.environ,TEMP=str(W),TMP=str(W),RESTORE_GALLERY=G,RESTORE_PYTHON=sys.executable,HF_HUB_OFFLINE='1',CUDA_CACHE_DISABLE='1')
    def start_browser():
        nonlocal child
        child=subprocess.Popen(['node','controller.cjs','protected'],env=env,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
    def start_reference():
        nonlocal child
        child=subprocess.Popen([sys.executable,'-E','-s','-B',__file__,'parity'],env=env,stdin=subprocess.PIPE,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    try:
        budget.launch(start_browser)
        data=child.communicate(timeout=430)[0]
        d['exit']=child.returncode
        created=set(B.glob('protected-*.json'))-before
        require(len(created)==1)
        d['trace']=created.pop().name
        phase='retirement'
        budget.transition(retire_work)
        require('abort' not in d)
        require(len(data.splitlines())<=18 and a.enabled())
        if data:
            phase='reference'
            W.mkdir()
            budget.measure(phase)
            budget.launch(start_reference)
            child.communicate(data,timeout=260)
            d['referenceExit']=child.returncode
            diag=HOME/name/'ref-error.json'
            if diag.exists():
                d['referenceError']=json.loads(diag.read_bytes())
                diag.unlink()
    finally:
        event.set();watcher.join()
        stop(child)
        (HOME/'seed').unlink(missing_ok=True)
        retire_work()
        d.update(cleaned=True,refs=[json.loads(f.read_bytes()) for f in sorted((HOME/name).glob('comparison-*.json'))],
          service=[[json.loads(s) for s in f.read_text().splitlines()] for f in sorted((HOME/name).glob('samples-*.jsonl'))],
          counts={k:len(list((HOME/name).glob(k+'[0-9]*'))) for k in ['embed','observations','references']})
    require('abort' not in d and d['exit']==d.get('referenceExit')==0)
    ledger=json.loads((B/d['trace']).read_bytes())
    require(d['counts']==dict(embed=sum(r.get('backendMs') is not None for r in ledger['rows']),observations=18,references=18))
    require(examine(dict(ledger,cleaned=True),d['refs'])['verdict']=='PASS')
def execute():
    check()
    require(os.environ.get('RESTORE_RIGHTS')=='confirmed-independent-and-temporary-host' and not HOME.exists())
    require((STORE/'live-1p/CLOSED').is_file() and not (STORE/'live-1p/clearance').exists())
    require(not (B/'comparison.json').exists() and not list(B.glob('protected-*.json')))
    result={'arms':{}}
    manage('Create')
    try:
        verify_acl([HOME])
        require(HOME==HOME.resolve())
        os.environ['RESTORE_SESSION']=secrets.token_hex(32)
        (HOME/'end').write_text(str(int(time.time())+1500))
        (HOME/'clearance').write_text(a.sha(os.environ['RESTORE_SESSION'].encode()))
        require(a.enabled())
        manage('Register')
        result['arms']['reference']={}
        run('reference',result['arms']['reference'])
    except BaseException as e:
        result['failure']=failure(e)
    finally:
        (HOME/'CLOSED').touch()
        (HOME/'clearance').unlink(missing_ok=True)
        (HOME/'seed').unlink(missing_ok=True)
        try:
            retire_work()
            manage('Close')
            result['unregistered']=True
            for name in ['bridge.exe','host.json','current','end','stop']:(HOME/name).unlink(missing_ok=True)
            for name in result['arms']:
                for mask in ('samples-*.jsonl','comparison-*.json'):
                    for f in (HOME/name).glob(mask):f.unlink()
        except BaseException as e:result['cleanupError']=failure(e)
        result.update(closed=not a.enabled(),removed=not W.exists() and not (HOME/'seed').exists() and not (HOME/'clearance').exists())
        save('comparison.json',result)
        print({k:v for k,v in result.items() if k!='arms'},[(k,d.get('counts')) for k,d in result['arms'].items()])
    require(not result.keys()&{'failure','cleanupError'} and result['closed'] and result['removed'])
if __name__=='__main__':
    if sys.argv[1:]==['parity']:
        try:parity_worker()
        except BaseException as e:
            (HOME/arm()/'ref-error.json').write_text(json.dumps(failure(e)))
            sys.exit(1)
    elif sys.argv[1:]==['execute']:execute()
    elif sys.argv[1:]==['check']:check();print('Public preflight passed. No session issued.')
    else:raise PermissionError
