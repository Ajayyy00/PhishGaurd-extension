"""Additional reporting layer. Anonymous in-memory panels only, no acquisition."""
from candidate import classify,need,number
from metrics import paired,metrics,support,STATES
from collections import Counter
import hashlib,json

def operating_point(selection,model_sha,protocol_sha):
    a=selection['primary']
    if not a:return None
    need(number(a['low']) and number(a['high']) and a['low']<a['high'])
    body=dict(model=model_sha,protocol=protocol_sha,low=a['low'],high=a['high'])
    for x in (model_sha,protocol_sha):need(len(x)==64 and all(k in '0123456789abcdef' for k in x))
    return dict(body,sha=hashlib.sha256(json.dumps(body,sort_keys=True).encode()).hexdigest())

def evaluate_grouped(rows,lock,model_sha,protocol_sha):
    need(lock and lock==operating_point(dict(primary=lock),model_sha,protocol_sha))
    need(len(rows)==len(set(r['id'] for r in rows)))
    strata={}
    ys=[];reference=[];candidate=[];clusters=[]
    for r in rows:
        need(r['role']=='eval' and r['B'] in STATES and r['scheme'] in ('http','https') and r['id'])
        need(all(type(r[k]) is bool for k in ('nondefault','root','sensitive')))
        value=r['score']
        need(value in ('unsupported','unavailable') or number(value))
        pred=value if type(value)==str else classify(value,lock['low'],lock['high'])
        ys.append(r['label']);reference.append(r['B']);candidate.append(pred);clusters.append(r['cluster'])
        for key,condition in [('HTTP',r['scheme']=='http'),('default HTTPS',r['scheme']=='https' and not r['nondefault']),
              ('nondefault',r['nondefault']),('HTTPS root',r['scheme']=='https' and r['root']),
              ('deep',not r['root']),('sensitive',r['sensitive']),('source-'+r['source_id'],True)]:
            if condition:strata.setdefault(key,[]).append(len(ys)-1)
    result=paired(ys,reference,candidate,clusters)
    result['screen']=support(result)
    if min(ys.count(0),ys.count(1))<2000 or len(set(clusters))!=len(rows):
        result['screen']['interval_screen']=False
    result['strata']={}
    for key,index in strata.items():
        y=[ys[i] for i in index]
        d=result['strata'][key]={}
        for arm,seq in [('B',reference),('candidate',candidate)]:
            summary=metrics(y,[seq[i] for i in index])
            d[arm]=summary if min(y.count(0),y.count(1))>=100 else dict(cells=summary['cells'])
    return result
