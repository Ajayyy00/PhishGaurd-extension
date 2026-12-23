"""In-memory custodian interface. No file loader, data discovery or default execution."""
import json, subprocess
from candidate import vector,names,need,number,export,raw,ROUNDS,RECIPE,classify,f32
from adapter import verify_role,match,authenticate,inventory
from integrity import canonical,digest,HERE
from review import model_id

def encode(booster,kind):
    if kind!='fselect':return export(booster,kind)
    # Original DQ was fitted on a positional 422-column float32 matrix.
    m=booster.dump_model()
    need(m['feature_names']==['Column_'+str(i) for i in range(422)] and
         m['objective'].startswith('binary') and m['num_class']==1 and not m['average_output']
         and len(m['tree_info'])==240)
    def tree(t,depth=0):
        if 'leaf_value' in t:
            need(number(t['leaf_value']))
            return t['leaf_value']
        need(depth<64 and t['decision_type']=='<=' and t['missing_type']!='Zero'
             and number(t['threshold']) and type(t['split_feature'])==int and 0<=t['split_feature']<422)
        return [t['split_feature'],t['threshold'],tree(t['left_child'],depth+1),tree(t['right_child'],depth+1)]
    return dict(kind=kind,features=names(kind),trees=[tree(t['tree_structure']) for t in m['tree_info']])

def matrix(kind,features):
    import numpy as np
    need(features)
    x=np.asarray([vector(kind,d) for d in features],dtype='float32')
    need(x.shape==(len(features),len(names(kind))) and np.isfinite(x).all())
    return x

def javascript(portable,features,limits):
    payload=dict(model=json.loads(portable),inputs=features,limits=limits)
    task=subprocess.run(['node','parity.mjs'],cwd=HERE,input=canonical(payload),
        capture_output=True,timeout=120)
    need(task.returncode==0)
    results=json.loads(task.stdout)
    need(len(results)==len(features))
    return results

def compare(kind,portable,features,margins,limits=None):
    """Raw parity before selection. With cutoffs require exact inclusive states too."""
    model=json.loads(portable)
    need(len(features)==len(margins)>0)
    js=javascript(portable,features,limits)
    peak=0.
    for data,a,j in zip(features,margins,js,strict=True):
        b=raw(model,kind,data)
        need(number(a) and number(j['score']))
        peak=max(peak,abs(a-b),abs(a-j['score']))
        need(peak<=1e-5)
        if limits is not None:need(classify(a,*limits)==classify(b,*limits)==j['state'])
    return peak

def runtime():
    import lightgbm
    need(lightgbm.__version__=='4.6.0')
    return lightgbm

def serialize(booster,kind,features):
    native=booster.model_to_string().encode()
    restored=runtime().Booster(model_str=native.decode())
    portable=canonical(encode(restored,kind))
    need(portable==canonical(encode(booster,kind)))
    x=matrix(kind,features)
    margins=booster.predict(x,raw_score=True).tolist()
    need(margins==restored.predict(x,raw_score=True).tolist())
    error=compare(kind,portable,features,margins)
    return model_id(kind,native,portable),native,portable,error

def _fit_head(kind,x,y,features):
    # Private numerical step of the paired fit. Plain takes no encoder input.
    need(kind in ('compact','plain') and x.shape==(len(y),len(names(kind))))
    lib=runtime()
    ds=lib.Dataset(x,label=y,feature_name=names(kind))
    model=lib.train(dict(RECIPE),ds,num_boost_round=ROUNDS)
    return serialize(model,kind,features)

def fit_pair(enrollment,signature,rows,features,permit,consume):
    verify_role(enrollment,signature,'fit',rows)
    pairs=match(rows,'fit',features,['compact'])
    statement=dict(use='fit-pair-once',enrollment=digest(enrollment),features=inventory(features))
    authenticate(statement,permit)
    data=[s['compact'] for r,s in pairs]
    views={'compact':data,'plain':[dict(context=d['context'],lex=d['lex']) for d in data]}
    arrays={k:matrix(k,v) for k,v in views.items()}
    need((arrays['compact'][:,1:]==arrays['plain']).all())
    y=[r['label'] for r,s in pairs]
    need(consume(digest(statement)) is True)  # external atomic single-use custody ledger
    result={}
    for k,x in arrays.items():
        result[k]=_fit_head(k,x,y,views[k])
    return result

def score_role(enrollment,signature,role,rows,features,model,native,portable,point,permit,consume):
    """Run only an approved complete input ledger. Missing scores remain in place."""
    need(role in ('cut','eval') and (point is None)==(role=='cut'))
    verify_role(enrollment,signature,role,rows)
    k=model['kind']
    need(model==model_id(k,native,portable))
    if point is not None:need(point['model']==model and point['enrollment']==digest(enrollment))
    statement=dict(use='score-'+role,enrollment=digest(enrollment),features=inventory(features),
        model=model,point=digest(point) if point else None)
    authenticate(statement,permit)
    pairs=match(rows,role,features,['data']+(['margins','present','v6'] if role=='eval' else []))
    need(consume(digest(statement)) is True)
    source=runtime().Booster(model_str=native.decode())
    need(canonical(encode(source,k))==portable)
    valid=[s['data'] for r,s in pairs if s['data'] not in ('unavailable','unsupported')]
    error=None
    scores=[]
    if valid:
        scores=source.predict(matrix(k,valid),raw_score=True).tolist()
        error=compare(k,portable,valid,scores,[point['low'],point['high']] if point else None)
    it=iter(scores)
    output=[]
    for r,s in pairs:
        item=s.copy()
        d=item.pop('data')
        item['score']=d if d in ('unavailable','unsupported') else next(it)
        output.append(item)
    return output,error
