"""Acceptance on redacted observations only. No averages can mask failed rows."""
import math

def good(x):
    return type(x) in (int,float) and math.isfinite(x) and 0<=x<=1e-5

def parity_ok(p):
    try:
        return (p['available'] is True and p['agreement'] is True and p['reasonMatch'] is True
                and p['tokens']==dict(v4=True,v6=True,gte=True)
                and good(p['maxAbs']) and .99999<=p['cosine']<=1+1e-12
                and len(p['marginDiff'])==3 and all(map(good,p['marginDiff']))
                and set(p['urlDiff'])=={'v4','v6'} and all(map(good,p['urlDiff'].values())))
    except (KeyError,TypeError,ValueError):
        return False

def inspect(live,service,refs):
    obs=live['observations']
    ok={'genuine':live['mode']=='protected','clean':not live['errors'] and live['network']==0,
        'four':len(obs)==4,'parity':len(refs)==4 and all(map(parity_ok,refs))}
    last={k:0 for k in ('C1','v6','v4','gte','F','DQ2','B','tokenize')}
    embeddings=[]
    for i,o in enumerate(obs,1):
        d=o['data']
        v=d['result']
        seen=o['popup']
        hits=v['hits']
        actual=o['owner']['calls']
        wanted=['Initial scan','Sensitive focus','Sensitive focus','Manual scan'][i-1]
        ok['binding'+str(i)]=(o['bound'] and d['rev']==seen['rev']==i and
                 d['field']==seen['field']==min(3,i) and d['change']==wanted and not d['issue']
                 and not d['pending'] and d['forms']==d['post']==1 and d['foreign']==0
                 and d['kinds']==([] if i==1 else ['password']))
        ok['display'+str(i)]=(v['state']==seen['state'] and
              seen['title']=={'legitimate':'No alert detected','phishing':'Suspected phishing',
                            'uncertain':'Uncertain'}[v['state']] and
              v['why'] in (['disagreement','margin'] if v['state']=='uncertain' else ['classified']))
        ok['compute'+str(i)]=(o['owner']['stage']=='ready' and
              o['features']==dict(lex=25,context=35,embedding=384,tokenizers=True,finiteMargins=3)
              and math.isfinite(v['inference']) and v['inference']>=0 and
              len(hits)==len(set(hits)) and set(hits)<={'C1','v4','v6','gte'}
              and (i>1 or not hits) and actual=={k:n+int(k not in hits) for k,n in last.items()})
        last=actual
        if 'gte' not in hits:embeddings.append(i)
    ok['embeddingRequests']=embeddings==[r['rev'] for r in service['calls']] and 1<=len(embeddings)<=4
    ok['dashboard']=live.get('dashboard')==dict(rev=4,field=3,state=v['state'],reason=v['why'])
    return ok
