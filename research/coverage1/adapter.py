"""Closed adapter. No path, env variable or command line grants access."""
from candidate import need,vector,names,ROUNDS,RECIPE
from datetime import date
import re
ROLES=('fit','cut','eval')
def inspect_manifest(rows,minimum=(2000,2000,2000)):
    # Sanitized metadata only. One preselected representative per independent group.
    seen=set()
    counts={k:[0,0] for k in ROLES}
    dates={k:[] for k in ROLES}
    for r in rows:
        role=r['role']
        need(role in ROLES and type(r['label'])==int and r['label'] in (0,1))
        need(r['representation']=='rendered-topic-v1' and r['clearance'] is True and r['overlap']=='excluded')
        need(r['base'] in ('independent','out-of-fold'))
        dates[role].append(date.fromisoformat(r['observed']))
        for k in ('group','domain','tenant','alias','template','campaign','exact'):
            x=r[k]
            need(type(x)==str and re.fullmatch('[0-9a-f]{64}',x) and (k,x) not in seen)
            seen.add((k,x))
        counts[role][r['label']]+=1
    for k,n in zip(ROLES,minimum,strict=True):need(min(counts[k])>=n)
    for a,b in zip(ROLES,ROLES[1:]):need((min(dates[b])-max(dates[a])).days>=31)
    return counts
def authorize():
    raise PermissionError('No Coverage 1 protected authority. Separate reviewed custody integration required.')
def fit_pair():
    authorized=authorize()
    # Deferred interface. Same enrolled and complete training rows for both heads.
    import lightgbm as lgb
    import numpy as np
    rows=authorized.training_only()
    need(all(r['role']=='fit' for r in rows))
    result={}
    for kind in ('compact','plain'):
        X=np.array([vector(kind,r[kind]) for r in rows],dtype='float32')
        y=[r['label'] for r in rows]
        need(min(y.count(0),y.count(1))>=2000 and all(type(v)==int and v in (0,1) for v in y))
        ds=lgb.Dataset(X,label=y,feature_name=names(kind))
        result[kind]=lgb.train(dict(RECIPE),ds,num_boost_round=ROUNDS)
    return result
