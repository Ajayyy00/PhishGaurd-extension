"""In-memory analysis only. Never reconstruct rows from aggregate totals."""
from collections import Counter,defaultdict
from itertools import groupby
from math import nextafter,inf,ceil
from candidate import need,number,classify
SEED=20261223
STATES=('phishing','no_alert','uncertain','unavailable','unsupported')
def ratio(n,d):return n/d if d else None
def metrics(y,p):
    need(len(y)==len(p)>0 and all(type(i)==int and i in (0,1) for i in y) and all(i in STATES for i in p))
    counts=Counter(zip(y,p))
    cells=[{k:counts[j,k] for k in STATES} for j in range(2)]
    b,a=cells
    tn,fp,tp,fn=b['no_alert'],b['phishing'],a['phishing'],a['no_alert']
    n=len(y);pos=sum(a.values());neg=n-pos;d=tp+tn+fp+fn
    return dict(cells=cells,tp=tp,fp=fp,fn=fn,tn=tn,coverage=d/n,coverage_b=ratio(tn+fp,neg),coverage_p=ratio(tp+fn,pos),
        accuracy=ratio(tp+tn,d),correct_all=(tp+tn)/n,recall=ratio(tp,pos),fpr=ratio(fp,neg),conditional_fpr=ratio(fp,tn+fp),
        precision=ratio(tp,tp+fp),**{k:(a[k]+b[k])/n for k in STATES[2:]})
def select(y,s,role):
    need(role=='cut' and len(s)==len(y) and all(type(i)==int and i in (0,1) for i in y))
    neg=y.count(0);pos=y.count(1)
    need(neg and pos and all(number(v) or v in ('unavailable','unsupported') for v in s))
    pairs=sorted((v,t) for v,t in zip(s,y) if number(v))
    if not pairs:return dict(primary=None,diagnostic=None,curve=[])
    scores=[];zero=[0];one=[0]
    for v,g in groupby(pairs,lambda x:x[0]):
        cls=[z[1] for z in g]
        scores.append(v);zero.append(zero[-1]+cls.count(0));one.append(one[-1]+cls.count(1))
    m=len(scores)
    low=[nextafter(float(scores[0]),-inf)]+scores
    high=scores+[nextafter(float(scores[-1]),inf)]
    best=[None,None];curve={}
    # Prefix i no alerts, suffix j phishing. Integer constraints, no split ties.
    # Vectorize all low cutoffs for each high. Memory linear in unique scores.
    import numpy as np
    z=np.asarray(zero);o=np.asarray(one)
    for j in range(m,-1,-1):
        fp=zero[-1]-zero[j];tp=one[-1]-one[j]
        if not number(high[j]):continue
        d=z[:j+1]+o[:j+1]+tp+fp
        errors=o[:j+1]+fp
        for target in (60,70,80,90,95,99,100):
            i=int(d.searchsorted(ceil(target*len(y)/100)))
            if i>j:continue
            if not number(low[i]):i+=1
            if i>j:continue
            key=(int(d[i]),int(errors[i]),-tp,fp,low[i],high[j])
            if target not in curve or key<curve[target]:curve[target]=key
        if 400*fp>3*neg:continue
        valid=np.flatnonzero((d>0)&(20*errors<=d))
        if not len(valid):continue
        i=int(valid[-1])
        if not number(low[i]):continue
        for k in (0,1):
            if k==0 and 10*tp<9*pos:continue
            key=((-tp,-int(d[i])) if k else (-int(d[i]),-tp))+(fp,low[i],high[j])
            if best[k] is None or key<best[k]:best[k]=key
    def point(key):
        if key is None:return None
        lo,hi=key[-2:]
        return dict(low=lo,high=hi,**metrics(y,[classify(v,lo,hi) if number(v) else v for v in s]))
    # Unconstrained diagnostic curve includes high cutoffs beyond FPR budget.
    return dict(primary=point(best[0]),diagnostic=point(best[1]),
                curve=[dict(target=t,**point(curve[t])) for t in sorted(curve)])
def paired(y,b,c,clusters):
    import numpy as np
    need(len(y)==len(clusters))
    ref,challenger=metrics(y,b),metrics(y,c)
    transitions=Counter(zip(y,b,c))
    changed=Counter()
    blocks=defaultdict(lambda:np.zeros((2,7),dtype=np.int64))
    for label,a,v,k in zip(y,b,c,clusters):
        need(k is not None)
        actual=STATES[1-label]
        if a=='uncertain' and v in STATES[:2]:changed['resolved_correct' if v==actual else 'resolved_wrong']+=1
        if a in STATES[:2] and v not in STATES[:2]:changed['lost_decisions']+=1
        if a!='phishing' and v=='phishing' and label==0:changed['extra_false_alerts']+=1
        if a=='phishing' and v!='phishing' and label==1:changed['newly_missed']+=1
        for arm,p in enumerate((a,v)):
            blocks[k][arm]+=[1,label,1-label,p in STATES[:2],p==actual,label and p=='phishing',not label and p=='phishing']
    need(len(blocks)>=2)
    data=np.array([blocks[k] for k in sorted(blocks)])
    rng=np.random.default_rng(SEED)
    values=[]
    for start in range(0,10000,25):
        total=data[rng.integers(len(data),size=(25,len(data)))].sum(axis=1)
        with np.errstate(invalid='ignore',divide='ignore'):
            a=total[:,:,[3,4,4,5,6]]/total[:,:,[0,0,3,1,2]]
        values.append(np.stack([a[:,0],a[:,1],a[:,1]-a[:,0]],axis=1))
    raw=np.concatenate(values)
    intervals={}
    for i,k in enumerate(['coverage','correct_all','accuracy','recall','fpr']):
        intervals[k]={}
        for j,arm in enumerate(('B','challenger','change')):
            sample=raw[:,j,i]
            intervals[k][arm]=None if not np.isfinite(sample).all() or np.ptp(sample)==0 else np.quantile(sample,[.025,.975]).tolist()
    return dict(B=ref,candidate=challenger,transitions={'/'.join(map(str,k)):v for k,v in transitions.items()},
                changes=dict(changed),intervals=intervals)

def support(paired_report):
    a=paired_report['candidate']
    point=all(a[k]!=None and (a[k]<=t if k=='fpr' else a[k]>=t)
              for k,t in [('accuracy',.95),('fpr',.01),('recall',.90),('coverage',.95)])
    b=paired_report['intervals']
    checks=[('coverage','change',0,0),('recall','change',0,0),('coverage','challenger',0,.95),
            ('accuracy','challenger',0,.95),('recall','challenger',0,.90),('fpr','challenger',1,.01)]
    def ok(k,arm,i,t):
        v=b[k][arm]
        if v is None:return False
        if i:return v[i]<=t
        return v[i]>t if (k,arm)==('coverage','change') else v[i]>=t
    return dict(point=point,interval_screen=point and a['fp']>=5 and all(ok(*test) for test in checks))
