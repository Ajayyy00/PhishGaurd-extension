"""Rebuild every slot. Missing comparisons and unavailable responses earn no credit."""
import hashlib, json, math, sys, statistics
from pathlib import Path
from collections import Counter
HERE=Path(__file__).resolve().parent
sys.path.insert(0,str(HERE.parent/'run1r2'))
from checks import parity_ok
plan=json.loads((HERE.parent/'run1p/plan.json').read_bytes())
slots=[(str(k),i) for i,v in enumerate(plan['schedule'],1) for k in v]
tests={'authenticated owner','Tab isolation','No stale result after outage','No revived state',
       'Worker stopped','Cleared on restart','Fresh worker epoch','Restored theme','Permission removed','No unexpected page requests'}
def stats(a):
    a=sorted(n for n in a if type(n) in (int,float) and n>=0 and math.isfinite(n))
    if not a:return {'n':0}
    return dict(n=len(a),p50=a[(len(a)-1)//2],maximum=max(a),**{('p'+str(p)+('Screen' if len(a)<20 else '')):a[math.ceil(p*len(a)/100)-1] for p in (95,99) if p!=99 or len(a)>=100})
def parity(x):
    return bool(parity_ok(x) and all(v is True for v in x['tokens'].values()) and type(x['cosine']) in (float,int))
def examine(log,refs=()):
    mode=log['mode']
    assert mode in ('public','protected','bare')
    rows=log['rows']
    details=[]
    docs=set()
    valid=[]
    touched=set()
    for i,(key,launch) in enumerate(slots,1):
        row=rows[i-1] if i<=len(rows) else {}
        status='MISSING'
        if row:
            ok=row.get('scenario')==key and row.get('launch')==launch
            if mode=='bare':status='BARE' if ok else 'FAIL'
            elif row.get('state')=='unavailable':status='UNAVAILABLE' if ok else 'FAIL'
            else:
                b=row.get('binding') or {}
                rev=i if i<=7 else 1
                expected=[1,2,3,3,4,5,5,1,1,1,1,1,1,1,1,1,1,1][i-1]
                ok=ok and all(b.get(k) for k in ('epoch','tab','doc','instance')) and b.get('rev')==rev and b.get('field')==expected and b.get('route')==int(i==7)
                if rev==1:
                    ok=ok and b.get('doc') not in docs
                    docs.add(b.get('doc'))
                else:
                    ok=ok and all(b.get(k)==rows[0].get('binding',{}).get(k) for k in ('doc','instance','tab','epoch'))
                if i in (8,9,15):
                    ok=ok and ((b.get('tab')==rows[0].get('binding',{}).get('tab')) if i==8 else (b.get('tab')!=rows[0].get('binding',{}).get('tab') if i==9 else b.get('epoch')!=rows[0].get('binding',{}).get('epoch')))
                ok=ok and all(row.get(k) is True for k in ('ownerBound','popup','dashboard'))
                ok=ok and row.get('slot')==i and stats([row.get(k) for k in ('validated','ms','workerMs','extraction')])['n']==4
                ok=ok and (row.get('state'),row.get('why')) in [('uncertain','margin'),('uncertain','disagreement'),('phishing','classified'),('legitimate','classified')]
                hits=row.get('hits',[])
                ok=ok and len(set(hits))==len(hits) and set(hits)<={'v4','v6','C1','gte'} and (rev>1 or not hits)
                ok=ok and (('gte' in hits and row.get('backendMs') is None) or ('gte' not in hits and stats([row.get('backendMs')])['n']==1))
                if ok:valid.append(row)
                if mode=='public':
                    status='TEST ONLY' if ok and row.get('probe') is True else 'FAIL'
                else:
                    found=[x for x in refs if x.get('slot')==i]
                    ok=ok and len(found)==1 and found[0].get('rev')==rev and parity(found[0])
                    if ok:
                        r=found[0]
                        ok=r['reason']==row['why'] and {None:'uncertain',0:'legitimate',1:'phishing'}[r['expected']]==row['state']
                    status='MATCH' if ok else 'FAIL' if found else 'NO REFERENCE'
        details.append(dict(slot=i,scenario=key,launch=launch,status=status))
    counted=Counter(x['status'] for x in details)
    target={'public':'TEST ONLY','protected':'MATCH','bare':'BARE'}[mode]
    ok=(len(rows)==counted[target]==18 and len(log['launches'])==2 and not log['errors'] and log.get('network')==0 and log.get('cleaned') is True
        and (mode=='bare' or tests<=set(log['tests'])) and (len(refs)==18 if mode=='protected' else not refs))
    verdict='PASS' if ok else ('PARTIAL' if 0<counted[target]<18 else 'FAIL')
    return dict(mode=mode,verdict=verdict,counts=dict(counted),details=details,accepted=len(valid),
      measurements={name:{k:stats([r.get(k) for r in rr]) for k in ['extraction','validated','ms','workerMs','backendMs']}
      for name,rr in [('overall',valid),('first',valid[:1]),('subsequent',valid[1:]),('updates',[r for r in valid if r['binding']['rev']>1]),('restart',[r for r in valid if r['launch']==2])]},
      hits={k:sum(k in row['hits'] for row in valid) for k in ('C1','v6','v4','gte')})
