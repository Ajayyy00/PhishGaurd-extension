import json,sys,time,math
from pathlib import Path
import numpy as np
import lightgbm as lgb
p=Path(__file__).resolve().parent;root=p.parents[1];repo=root/'outputs/PhishGaurd-extension';out=root/'outputs/Compact_V2'
sys.path.insert(0,str(repo/'research/coverage1r'))
sys.path.insert(0,str(repo/'research/compact-v2'))
from candidate import RECIPE,ROUNDS,reduce_input,vector,names
from metrics import select,metrics,paired
from runtime import Encoder,transform,score,decision
data=[json.loads(x) for x in (p/'features.ndjson').read_text(encoding='utf8').splitlines()]
ext=json.loads((p/'extraction.json').read_text()); features=ext['names']
encoder=Encoder(out/'v6-fp32.onnx',root/'outputs/PhishGuard-public-model-recovery/v6.json')
for i,r in enumerate(data):
 if 'v2' in r or 'context' in r:r['v6']=encoder.probability(r['url'])
 if i%500==0:print('encoded',i,flush=True)
def convert(n):
 if 'leaf_value' in n:return n['leaf_value']
 assert n['decision_type']=='<='
 return [n['split_feature'],n['threshold'],convert(n['left_child']),convert(n['right_child'])]
def timing(a):
 a=sorted(a);return {'n':len(a),'p50':a[math.ceil(.5*len(a))-1],'p95':a[math.ceil(.95*len(a))-1],'max':a[-1]} if a else None
res={'enrollment':json.loads((p/'enrollment.json').read_text()),'extraction':ext,'models':{},'v2_extraction_ms':timing([r['ms'] for r in data if 'ms' in r]),'old_extraction_ms':timing([r['oldMs'] for r in data if 'oldMs' in r])}
pred={}
for k in ('original','v2'):
 field='context' if k=='original' else 'v2'
 def x(r):
  return vector('compact',reduce_input('compact',r['context'],r['lex'],r['v6'])) if k=='original' else transform(r['v2'],r['v6'])
 def matrix(rows):return np.asarray([x(r) for r in rows],dtype=np.float32)
 fit=[r for r in data if r['role']=='fit' and 'context' in r and 'v2' in r]
 f_names=names('compact') if k=='original' else ['logit_v6',*features]
 model=lgb.train(dict(RECIPE),lgb.Dataset(matrix(fit),label=[r['label'] for r in fit],feature_name=f_names),num_boost_round=ROUNDS)
 native=model.model_to_string();(out/f'{k}.txt').write_bytes(native.encode())
 portable={'kind':k,'features':f_names,'trees':[convert(t['tree_structure']) for t in model.dump_model()['tree_info']]}
 (out/f'{k}.json').write_text(json.dumps(portable,separators=(',',':')))
 report={'fit_valid':len(fit)}
 for role in ('cut','eval'):
  rr=[r for r in data if r['role']==role];valid=[r for r in rr if field in r]
  vals=model.predict(matrix(valid),raw_score=True).tolist()
  dif=max(abs(a-score(portable,x(r))) for a,r in zip(vals,valid));assert dif<1e-5
  lookup=dict(zip([r['id'] for r in valid],vals))
  y=[r['label'] for r in rr];s=[lookup.get(r['id'],'unavailable') for r in rr]
  if role=='cut':
   selection=select(y,s,'cut');point=selection['primary'] or selection['diagnostic'];report['selection']=selection;assert point
  else:
   states=[decision(v,point['low'],point['high']) if isinstance(v,float) else v for v in s]
   report['evaluation']=metrics(y,states);report['parity_max']=dif;pred[k]=(y,states,[r['id'] for r in rr])
   print(k,report['evaluation'],flush=True)
 res['models'][k]=report
y,a,ids=pred['original'];yy,b,j=pred['v2'];assert y==yy and ids==j
res['paired']=paired(y,a,b,ids)
(out/'results.json').write_text(json.dumps(res,indent=2))
