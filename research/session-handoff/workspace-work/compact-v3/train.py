import json,sys,math
from pathlib import Path
import numpy as np
import lightgbm as lgb
p=Path(__file__).resolve().parent;root=p.parents[1];repo=root/'outputs/PhishGaurd-extension';out=root/'outputs/Compact_V3';out.mkdir(exist_ok=True)
sys.path.insert(0,str(repo/'research/coverage1r'));sys.path.insert(0,str(repo/'research/compact-v3'))
from candidate import RECIPE,ROUNDS
from selection import select,metrics,paired
from runtime import Encoder,transform,score,decision
data=[json.loads(x) for x in (p/'features.ndjson').read_text(encoding='utf8').splitlines()]
ext=json.loads((p/'extraction.json').read_text());features=ext['names']
oldout=root/'outputs/Compact_V2'; frozen=json.loads((oldout/'v2.json').read_text()); oldnames=frozen['features'][1:];assert features[:len(oldnames)]==oldnames
encoder=Encoder(oldout/'v6-fp32.onnx',root/'outputs/PhishGuard-public-model-recovery/v6.json')
for i,r in enumerate(data):
 if 'v3' in r:r['v6']=encoder.probability(r['url'])
 if i%500==0:print('encoded',i,flush=True)
def convert(n):
 if 'leaf_value' in n:return n['leaf_value']
 assert n['decision_type']=='<='
 return [n['split_feature'],n['threshold'],convert(n['left_child']),convert(n['right_child'])]
def timing(a):
 a=sorted(a);return {'n':len(a),'p50':a[math.ceil(.5*len(a))-1],'p95':a[math.ceil(.95*len(a))-1],'max':a[-1]} if a else None
res={'enrollment':json.loads((p/'enrollment.json').read_text()),'extraction':ext,'extraction_ms':timing([r['ms'] for r in data]),'models':{},'cutoff_fpr_budget':.0075}
pred={}
prior=json.loads((oldout/'results.json').read_text())['models']['v2']['selection'];priorpoint=prior['primary'] or prior['diagnostic']
for k in ('frozen_v2','refit_v2','v3'):
 f_names=features if k=='v3' else oldnames
 def x(r):return transform(r['v3'][:len(f_names)],r['v6'])
 def matrix(rows):return np.asarray([x(r) for r in rows],dtype=np.float32)
 fit=[r for r in data if r['role']=='fit' and 'v3' in r]
 report={}
 if k=='frozen_v2':portable=frozen;report['selection']=prior;point=priorpoint
 else:
  labels=np.asarray([r['label'] for r in fit],dtype=int);counts=np.bincount(labels);weights=len(labels)/(2*counts[labels])
  model=lgb.train(dict(RECIPE),lgb.Dataset(matrix(fit),label=labels,weight=weights,feature_name=['logit_v6',*f_names]),num_boost_round=ROUNDS)
  (out/f'{k}.txt').write_bytes(model.model_to_string().encode())
  portable={'kind':k,'features':['logit_v6',*f_names],'trees':[convert(t['tree_structure']) for t in model.dump_model()['tree_info']]}
  (out/f'{k}.json').write_text(json.dumps(portable,separators=(',',':')))
  report['fit_valid']=len(fit);report['fit_classes']=counts.tolist()
 for role in ('cut','eval'):
  rr=[r for r in data if r['role']==role];valid=[r for r in rr if 'v3' in r]
  vals=[score(portable,x(r)) for r in valid]
  if k!='frozen_v2':
   native=model.predict(matrix(valid),raw_score=True).tolist();dif=max(abs(a-b) for a,b in zip(vals,native));assert dif<1e-5
  lookup=dict(zip([r['id'] for r in valid],vals));y=[r['label'] for r in rr];s=[lookup.get(r['id'],'unavailable') for r in rr]
  if role=='cut':
   if k!='frozen_v2':
    selection=select(y,s,'cut');point=selection['primary'] or selection['diagnostic'];report['selection']=selection;assert point
   continue
  states=[decision(v,point['low'],point['high']) if isinstance(v,float) else v for v in s]
  report['evaluation']=metrics(y,states);pred[k]=(y,states,[r['id'] for r in rr])
  if k!='frozen_v2':report['parity_max']=dif
  print(k,report['evaluation'],flush=True)
 res['models'][k]=report
for base in ('frozen_v2','refit_v2'):
 y,a,ids=pred[base];yy,b,j=pred['v3'];assert y==yy and ids==j
 res[f'paired_{base}']=paired(y,a,b,ids)
(out/'results.json').write_text(json.dumps(res,indent=2))
