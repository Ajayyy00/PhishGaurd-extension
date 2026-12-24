import json,sys,math
from pathlib import Path
import numpy as np
import lightgbm as lgb
p=Path(__file__).resolve().parent
root=p.parents[1];repo=root/'outputs/PhishGaurd-extension';out=root/'outputs/Compact_V4';out.mkdir(exist_ok=True)
sys.path.insert(0,str(repo/'research/coverage1r'));sys.path.insert(0,str(repo/'research/compact-v4'))
from candidate import RECIPE,ROUNDS
from selection import select,metrics,paired
from runtime import Encoder,transform,score,decision

rows=[json.loads(x) for x in (p/'features.ndjson').read_text(encoding='utf8').splitlines()]
ext=json.loads((p/'extraction.json').read_text())
parts={role:[r for r in rows if r['role']==role] for role in ('fit','cut','eval')}
encoder=Encoder(root/'outputs/Compact_V2/v6-fp32.onnx',root/'outputs/PhishGuard-public-model-recovery/v6.json')
for i,r in enumerate(rows):
 if 'v4' in r or 'v2' in r:r['v6']=encoder.probability(r['url'])
 if i%1000==0:print('encoded',i,flush=True)

def matrix(rs,field):
 return np.asarray([transform(r[field],r['v6']) for r in rs],dtype=np.float32)
def raw_panel(model,rs,field):
 usable=[r for r in rs if field in r]
 arr=matrix(usable,field)
 values=[score(model,x) for x in arr]
 lookup=dict(zip((r['id'] for r in usable),values,strict=True))
 return [lookup.get(r['id'],'unavailable') for r in rs],arr,values
def convert(node):
 if 'leaf_value' in node:return node['leaf_value']
 assert node['decision_type']=='<='
 return [node['split_feature'],node['threshold'],convert(node['left_child']),convert(node['right_child'])]
def states(s,q):
 return [decision(float(v),q['low'],q['high']) if v!='unavailable' else v for v in s]

fit=[r for r in parts['fit'] if 'v4' in r]
labels=np.array([r['label'] for r in fit]);counts=np.bincount(labels);assert len(counts)==2 and min(counts)>0
x=matrix(fit,'v4');prob=np.array([r['v6'] for r in fit])
names=['logit_v6',*ext['names']]
cy=[r['label'] for r in parts['cut']];ey=[r['label'] for r in parts['eval']]
records=[]
for mode in ('balanced','hard_negative','hard_both'):
 weight=np.ones(len(fit))
 if mode!='balanced':weight[labels==0]+=2*prob[labels==0]
 if mode=='hard_both':weight[labels==1]+=1.5*(1-prob[labels==1])
 for label in (0,1):weight[labels==label]*=len(labels)/(2*weight[labels==label].sum())
 m=lgb.train(dict(RECIPE),lgb.Dataset(x,label=labels,weight=weight,feature_name=names),num_boost_round=ROUNDS)
 blob={'kind':'v4','features':names,'trees':[convert(t['tree_structure']) for t in m.dump_model()['tree_info']]}
 cut,_,_=raw_panel(blob,parts['cut'],'v4')
 sel=select(cy,cut,'cut');point=sel['primary'] or sel['diagnostic']
 assert point is not None
 key=(sel['primary'] is not None,point['recall'],point['coverage'],-point['fpr'])
 records.append((key,mode,m,blob,sel,point))
_,mode,native,model,selection,point=max(records,key=lambda item:item[0])
print('selected',mode,flush=True)
(out/'v4.json').write_text(json.dumps(model,separators=(',',':')))
(out/'v4.txt').write_bytes(native.model_to_string().encode())
frozen_dir=root/'outputs/Compact_V3'
baseline=json.loads((frozen_dir/'refit_v2.json').read_text())
old_selection=json.loads((frozen_dir/'results.json').read_text())['models']['refit_v2']['selection']
assert len(baseline['features'])==len(next(r['v2'] for r in rows if 'v2' in r))+1
oldpoint=old_selection['primary'] or old_selection['diagnostic']
a=states(raw_panel(baseline,parts['eval'],'v2')[0],oldpoint)
scores,eval_x,portable=raw_panel(model,parts['eval'],'v4')
reload=lgb.Booster(model_file=str(out/'v4.txt'))
native_scores=reload.predict(eval_x,raw_score=True).tolist()
parity=max(abs(u-v) for u,v in zip(native_scores,portable,strict=True));assert parity<1e-5 and states(native_scores,point)==states(portable,point)
b=states(scores,point)
lat=sorted(r['ms'] for r in rows)
report={'enrollment':json.loads((p/'enrollment.json').read_text()),'extraction':ext,'extraction_ms':{'n':len(lat),'p95':lat[math.ceil(.95*len(lat))-1],'max':lat[-1]},'fit_classes':counts.tolist(),'mode':mode,'models':{'frozen_refit_v2':{'evaluation':metrics(ey,a)},'v4':{'selection':selection,'evaluation':metrics(ey,b)}},'cutoff_candidates':{item[1]:{'primary':bool(item[4]['primary']),'selected':item[5]} for item in records},'paired':paired(ey,a,b,[r['id'] for r in parts['eval']]),'native_portable_max_error':parity}
(out/'results.json').write_text(json.dumps(report,indent=2))
print({k:v['evaluation'] for k,v in report['models'].items()},flush=True)
