# Read public evidence only. Never opens the model store or executes inference.
import hashlib, json
from collections import Counter
from pathlib import Path
from evaluate import examine
here=Path(__file__).resolve().parent
root=here.parents[1]
b=here/'benchmarks'
def read(file):
    return json.loads(file.read_bytes())
def verify():
    # Check original records before deriving statistics.
    problems=[]
    for name,pin in read(here/'public-inventory.json').items():
        path=root/name
        if not path.resolve().is_relative_to(root) or not path.is_file():
            problems.append(('missing or outside tree',name))
        elif path.stat().st_size!=pin['bytes'] or hashlib.sha256(path.read_bytes()).hexdigest()!=pin['sha256']:
            problems.append(('changed',name))
    if problems:
        raise ValueError(problems)
    files=read(b/'build.json')['files']
    directory=root/'dist'/'phishguard-restored'
    assert set(files)==set(p.name for p in directory.iterdir())
    for name,digest in files.items():
        assert hashlib.sha256((directory/name).read_bytes()).hexdigest()==digest
    shots=root/'screenshot'/'MultimodalRestoration_20261224-110316'
    gallery=read(shots/'manifest.json')
    for item in gallery:
        assert hashlib.sha256((shots/item['target']).read_bytes()).hexdigest()==item['sha256']
    shell=[read(p) for p in b.glob('shell-*.json')]
    assert any(r.get('relaunched') for r in shell)
    assert all(r['state']=='missing' and not r['requests'] and r['cleaned'] and 'failure' not in r for r in shell)
    out=dict(files=len(files),screenshots=len(gallery),public='PASS',genuine='NOT RUN')
    if not (b/'comparison.json').is_file():return out
    run=read(b/'comparison.json')
    closed=all(run.get(k) is True for k in ['closed','removed','unregistered']) and 'cleanupError' not in run
    arm=run['arms'].get('reference',{})
    log=read(b/arm['trace']) if 'trace' in arm else dict(rows=[],mode='protected',launches=[],errors=['No trace'])
    refs=arm.get('refs',[])
    result=examine(dict(log,cleaned=closed and arm.get('cleaned') is True),refs)
    out.update(genuine=result['verdict'] if closed and 'failure' not in run else 'INCOMPLETE',
               closed=closed,analysis=result,counts=arm.get('counts'),verdicts=dict(Counter(r['state'] for r in log['rows'])),
               reasons=dict(Counter(r['why'] for r in log['rows'])),checks=log.get('tests',[]))
    if refs:
        out['maxDifference']={k:max(r['urlDiff'][k] for r in refs) for k in ('v4','v6')}
        out['maxDifference']['gte']=max(r['maxAbs'] for r in refs)
        for i,k in enumerate(('C1','F-tree','DQ2')):
            out['maxDifference'][k]=max(r['marginDiff'][i] for r in refs)
    if out['genuine']=='PASS':
        assert all(read(b/'cleanup.json').values())
        assert arm['exit']==arm['referenceExit']==0 and not arm.get('abort')
        assert log['launches'][0]['version']==log['launches'][1]['version']
        assert len({r['binding']['epoch'] for r in log['rows'][:14]})==1
        assert len({r['binding']['epoch'] for r in log['rows'][14:]})==1
        assert all(r['state']!='unavailable' for r in log['rows'])
        assert log['rows'][3]['change']=='Manual rescan' and len(log['rows'][3]['hits'])==4
        assert all(r['binding']['field']==field for r,field in zip(log['rows'],[1,2,3,3,4,5,5,1]))
        assert all(not r['hits'] for r in log['rows'][7:])
        assert all(r['binding']['tab']==log['rows'][8]['binding']['tab'] for r in log['rows'][8:14])
        assert all(len(r['target']) and r['target'] in {x['target'] for x in gallery} for r in log['shots'])
        assert len(log['shots'])==len(set(x['target'] for x in log['shots']))
        assert all(sum('/'+arm['trace'][:-5]+'-'+r['scenario']+'.png' in x['target'] for x in log['shots'])>=2 for r in log['rows'])
        assert sum(s['stage']=='embedding' for service in arm['service'] for s in service)==arm['counts']['embed']
        out['resourceChecks']=dict(temporaryBytes=arm['maxBytes'],maxSampledServiceRSS=max(s['rss'] for service in arm['service'] for s in service),
             validatedAbove320ms=[r['scenario'] for r in log['rows'] if r['validated']>320])
        assert arm['counts']==dict(embed=18-result['hits']['gte'],observations=18,references=18)
        assert arm['pins']==19 and arm['staged']==8 and 0<arm['maxBytes']<943718400
        assert len(arm['service'])==2 and all('ready' in [r['stage'] for r in s] for s in arm['service'])
        assert set(result['details'][i]['status'] for i in range(18))=={'MATCH'}
    return out
if __name__=='__main__':print(json.dumps(verify(),indent=2,allow_nan=False))
