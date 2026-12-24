import json,sys
from pathlib import Path
from collections import Counter
root=Path.cwd();out=root/'outputs';w=root/'work/post-v5';d=out/'Post_V5_Investigation'
sys.path.insert(0,str(out/'PhishGaurd-extension/research/compact-v4'))
sys.path.insert(0,str(root/'work/compact-v5'))
from runtime import Encoder,score,transform,decision
from url_views import views
enc=Encoder(out/'Compact_V2/v6-fp32.onnx',out/'PhishGuard-public-model-recovery/v6.json')
audit=json.loads((d/'artifact-audit.json').read_text())
pins=[audit['frozen'][m] for m in ('V4','V5')]
models=[json.loads((root/p['model']).read_text()) for p in pins]
tallies=[Counter(),Counter()];result={}
for line in (root/'work/compact-v5/features.ndjson').open(encoding='utf8'):
 r=json.loads(line)
 if r['role']!='eval':continue
 p=enc.probability(r['url']); states=[]
 for i,(m,q,features) in enumerate(zip(models,pins,(r['v4'],r['v4']+views(enc,r['url'],p)))):
  raw=score(m,transform(features,p));state=decision(raw,q['low'],q['high'])
  tallies[i][r['label'],state]+=1;states.append({'score':raw,'state':state})
 result[r['id']]=states
old=json.loads((out/'Compact_V5/results.json').read_text())
for tally,k in zip(tallies,('frozen_v4','v5')):
 for label,cells in enumerate(old['models'][k]['evaluation']['cells']):
  assert all(tally[label,state]==n for state,n in cells.items())
(w/'replayed-v5-evaluation.json').write_text(json.dumps(result,indent=2))
(d/'v5-checkpoint-replay.json').write_text(json.dumps({'rows':len(result),'both_confusion_matrices_match':True},indent=2))
print('Verified V5 checkpoint on',len(result),'historical observations')
