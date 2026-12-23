"""No model file loader. Inputs are already reduced by the approved extractor."""
from pathlib import Path
import json,math,struct
SCHEMA=json.loads(Path(__file__).with_name('schema.json').read_bytes())
CTX=SCHEMA['context']
LEX=SCHEMA['keep']
C=[k for k in CTX if k!=SCHEMA['drop']]
RECIPE=dict(objective='binary',boosting_type='gbdt',num_leaves=15,max_depth=5,min_data_in_leaf=30,
            learning_rate=.05,seed=20261223,deterministic=True,force_col_wise=True,num_threads=2,
            feature_fraction=1.,bagging_fraction=1.,bagging_freq=0,device_type='cpu',verbosity=-1)
ROUNDS=120
def need(ok):
    if not ok:raise ValueError('contract')
def number(v):
    return type(v) in (int,float) and math.isfinite(v)
def f32(x):return struct.unpack('<f',struct.pack('<f',x))[0]
def logit(v):
    need(number(v) and 0<=v<=1)
    p=max(1e-7,min(1-1e-7,v))
    return f32(math.log(p/(1-p)))
def names(kind):
    need(kind in ('compact','plain','fselect'))
    if kind=='fselect':return ['logit_v6','logit_v4','present']+CTX+['g'+str(i) for i in range(384)]
    return (['logit_v6'] if kind=='compact' else [])+C+LEX
def vector(kind,data):
    keys=names(kind)
    required={'context','v6','v4','gte'} if kind=='fselect' else {'context','lex'}|({'v6'} if kind=='compact' else set())
    need(type(data)==dict and set(data)==required)
    c=data['context']
    cols=CTX if kind=='fselect' else C
    need(type(c)==dict and set(c)==set(cols) and c['parsed']==1)
    def count(v):
        need(type(v)==int and 0<=v<=2**24)
        return v
    x=[f32(math.log1p(count(c[k]))) for k in cols]
    if kind=='fselect':
        g=data['gte']
        need(type(g)==list and len(g)==384 and all(number(i) for i in g) and abs(math.hypot(*g)-1)<1e-4)
        return [logit(data['v6']),logit(data['v4']),1]+x+[f32(v) for v in g]
    l=data['lex']
    need(type(l)==dict and set(l)==set(LEX) and l['host_chars']>0 and l['has_ip'] in (0,1) and l['root_only'] in (0,1))
    result=([logit(data['v6'])] if kind=='compact' else [])+x+[count(l[k]) for k in LEX]
    need(len(result)==len(keys))
    return result
def reduce_input(kind,context,lex,v6=None):
    need(kind in ('plain','compact') and len(context)==35 and len(lex)==25)
    c=dict(zip(CTX,context));l=dict(zip(SCHEMA['lexical'],lex))
    d={'context':{k:c[k] for k in C},'lex':{k:l[k] for k in LEX}}
    if kind=='compact':d['v6']=v6
    return d
def classify(score,lo,hi):
    need(number(lo) and number(hi) and lo<hi)
    if not number(score):return 'unavailable'
    return 'phishing' if score>=hi else 'no_alert' if score<=lo else 'uncertain'
def export(booster,kind):
    model=booster.dump_model()
    need(model['objective'].startswith('binary') and not model['average_output'] and model['num_class']==1)
    need(kind in ('plain','compact') and model['feature_names']==names(kind) and len(model['tree_info'])==ROUNDS)
    def convert(n):
        if 'leaf_value' in n:
            need(number(n['leaf_value']))
            return n['leaf_value']
        need(n['decision_type']=='<=' and n['missing_type']!='Zero' and number(n['threshold']))
        need(type(n["split_feature"])==int and 0<=n["split_feature"]<len(names(kind)))
        return [n['split_feature'],n['threshold'],convert(n['left_child']),convert(n['right_child'])]
    return dict(kind=kind,features=names(kind),trees=[convert(t['tree_structure']) for t in model['tree_info']])
def raw(model,kind,row):
    need(model['kind']==kind and model['features']==names(kind))
    need(len(model['trees'])==(240 if kind=='fselect' else ROUNDS))
    x=vector(kind,row)
    def walk(t,d=0):
        if number(t):return t
        need(type(t)==list and len(t)==4 and type(t[0])==int and 0<=t[0]<len(x) and number(t[1]) and d<(64 if kind=='fselect' else 5))
        return walk(t[2 if x[t[0]]<=t[1] else 3],d+1)
    y=0.
    for tree in model['trees']:y+=walk(tree)
    need(number(y))
    return y
