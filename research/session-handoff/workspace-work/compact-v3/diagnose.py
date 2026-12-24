import json,sys,collections
from pathlib import Path
import numpy as np
p=Path(__file__).resolve().parent;root=p.parents[1];repo=root/'outputs/PhishGaurd-extension';out=root/'outputs/Compact_V2'
sys.path.insert(0,str(repo/'research/coverage1r'));sys.path.insert(0,str(repo/'research/compact-v2'))
from candidate import reduce_input,vector
from runtime import Encoder,transform,score,decision
enc=Encoder(out/'v6-fp32.onnx',root/'outputs/PhishGuard-public-model-recovery/v6.json')
d=json.loads((out/'results.json').read_text()); models={k:json.loads((out/f'{k}.json').read_text()) for k in ('original','v2')}
points={k:(d['models'][k]['selection']['primary'] or d['models'][k]['selection']['diagnostic']) for k in models}
rows=[json.loads(x) for x in (root/'work/compact-v2/features.ndjson').read_text().splitlines() if json.loads(x)['role']=='eval']
features=d['extraction']['names']; groups=collections.defaultdict(list); transitions=collections.Counter()
for r in rows:
 v=enc.probability(r['url']); states={}
 for k in models:
  if k=='original' and 'context' not in r:states[k]='unavailable';continue
  x=vector('compact',reduce_input('compact',r['context'],r['lex'],v)) if k=='original' else transform(r['v2'],v)
  q=points[k];states[k]=decision(score(models[k],x),q['low'],q['high'])
 transitions[(r['label'],states['original'],states['v2'])]+=1
 if r['label']==1:
  key='lost' if states['original']=='phishing' and states['v2']!='phishing' else 'gained' if states['original']!='phishing' and states['v2']=='phishing' else 'both_detected' if states['v2']=='phishing' else 'both_missed'
  groups[key].append([v,*r['v2']])
report={'transitions':{str(k):v for k,v in transitions.items()},'groups':{}}
for k,a in groups.items():
 ar=np.asarray(a);report['groups'][k]={'n':len(a),'median':dict(zip(['v6_probability',*features],np.median(ar,axis=0).tolist())),'nonzero_fraction':dict(zip(['v6_probability',*features],np.mean(ar>0,axis=0).tolist()))}
(p/'diagnosis.json').write_text(json.dumps(report,indent=2))
print({k:len(v) for k,v in groups.items()})
for k in ['lost','gained','both_missed','both_detected']:
 a=report['groups'][k];print(k,{n:round(a['median'][n],3) for n in ['v6_probability','host_length','path_length','forms','password','title_brand_mismatch','prefix_truncated','visible_text_length','links','external_scripts']})
