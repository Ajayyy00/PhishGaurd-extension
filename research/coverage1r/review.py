"""Only signed, previously enrolled observations reach the registered screen."""
from candidate import need,number,classify
from controls import vote
from collections import Counter
from metrics import metrics,support,STATES,select,paired
from adapter import verify_role,match,inventory,pin,authenticate
from integrity import digest,sha,HERE
import json

def model_id(kind,native,portable):
    need(kind in ('plain','compact','fselect') and type(native)==bytes and native and
         type(portable)==bytes and portable)
    return dict(kind=kind,native=sha(native),portable=sha(portable))

def check_panel(enrollment,signature,role,rows,scores,model,receipt,point=None):
    verify_role(enrollment,signature,role,rows)
    need(set(model)=={'kind','native','portable'} and model['kind'] in ('plain','compact','fselect'))
    pin(model['native']);pin(model['portable'])
    fields=['score'] if role=='cut' else ['score','margins','present','v6']
    pairs=match(rows,role,scores,fields)
    for _,s in pairs:
        need(number(s['score']) or s['score'] in ('unavailable','unsupported'))
    statement=dict(use=role,enrollment=digest(enrollment),model=model,ledger=inventory(scores),
                   point=digest(point) if point else None)
    authenticate(statement,receipt)
    return pairs

def operating_point(enrollment,signature,rows,scores,model,receipt):
    pairs=check_panel(enrollment,signature,'cut',rows,scores,model,receipt)
    selection=select([r['label'] for r,_ in pairs],[s['score'] for _,s in pairs],'cut')
    primary=selection['primary']
    if not primary:return None,selection
    binding=dict(enrollment=digest(enrollment),model=model,protocol=enrollment['protocol'],
        schema=enrollment['schema'],implementation=enrollment['implementation'],
        fit=enrollment['roles']['fit'],cut=enrollment['roles']['cut'],evaluation=enrollment['roles']['eval'],
        selection=inventory(scores),low=primary['low'],high=primary['high'])
    return binding,selection

def evaluate_grouped(enrollment,signature,rows,scores,kind,native,portable,point,point_signature,receipt):
    need(point and type(point)==dict)
    authenticate(dict(use='pre-evaluation-freeze',point=point),point_signature)
    model=model_id(kind,native,portable)
    need(point['model']==model and point['enrollment']==digest(enrollment))
    for key in ('protocol','schema','implementation'):need(point[key]==enrollment[key])
    for key,role in [('fit','fit'),('cut','cut'),('evaluation','eval')]:need(point[key]==enrollment['roles'][role])
    pin(point['selection'])
    need(number(point['low']) and number(point['high']) and point['low']<point['high'])
    pairs=check_panel(enrollment,signature,'eval',rows,scores,model,receipt,point)
    b=json.loads((HERE/'B.json').read_bytes())
    records=[]
    controls={k:[] for k in ['A','C','D','F-tree','v6']}
    reasons=Counter()
    for r,s in pairs:
        m=s['margins']
        need(type(m)==list and len(m)==3 and all(x is None or number(x) for x in m) and type(s['present'])==bool)
        reference,reason=vote('B',m,b['points'],b['limits'],s['present'])
        reasons[reason]+=1
        for policy in ('A','C','D'):
            controls[policy].append(vote(policy,m,b['points'],b['limits'],s['present'])[0])
        need(s['v6'] is None or number(s['v6']) and 0<=s['v6']<=1)
        for label,value in [('F-tree',m[1] if s['present'] else None),('v6',s['v6'])]:
            controls[label].append('unavailable' if value is None else
                ('phishing' if value>=b['points'][label] else 'no_alert'))
        records.append(dict(r,B=reference,cluster=r['group'],source_id=r['source'],score=s['score']))
    rows=records
    lock=point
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
    result['B_reasons']=dict(reasons)
    result['descriptive']={k:metrics(ys,seq) for k,seq in controls.items()}
    if min(ys.count(0),ys.count(1))<2000 or len(set(clusters))!=len(rows):
        result['screen']['interval_screen']=False
    result['strata']={}
    for key,index in strata.items():
        y=[ys[i] for i in index]
        d=result['strata'][key]={}
        for arm,seq in [('B',reference),('candidate',candidate)]:
            summary=metrics(y,[seq[i] for i in index])
            d[arm]=summary if min(y.count(0),y.count(1))>=100 else dict(cells=summary['cells'])
    result['binding']=digest(point)
    result['candidate_kind']=kind
    result['primary']=kind=='compact'
    return result
