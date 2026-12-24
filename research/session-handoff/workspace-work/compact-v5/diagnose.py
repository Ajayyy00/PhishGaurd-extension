import json,sys,statistics
from collections import Counter,defaultdict
from pathlib import Path
p=Path(__file__).resolve().parent;root=p.parents[1]
sys.path.insert(0,str(root/'outputs/PhishGaurd-extension/research/compact-v4'))
from runtime import Encoder,transform,score,decision
enc=Encoder(root/'outputs/Compact_V2/v6-fp32.onnx',root/'outputs/PhishGuard-public-model-recovery/v6.json')
a=root/'outputs/Compact_V3';b=root/'outputs/Compact_V4'
models=[json.loads((a/'refit_v2.json').read_text()),json.loads((b/'v4.json').read_text())]
selections=[json.loads((a/'results.json').read_text())['models']['refit_v2']['selection'],json.loads((b/'results.json').read_text())['models']['v4']['selection']]
points=[s['primary'] or s['diagnostic'] for s in selections]
names=models[1]['features'][1:];counts=Counter();phish=defaultdict(list);benign=defaultdict(list)
for line in (root/'work/compact-v4/features.ndjson').open(encoding='utf8'):
 r=json.loads(line)
 if r['role']!='eval':continue
 v=enc.probability(r['url'])
 states=[decision(score(m,transform(r[k],v)),q['low'],q['high']) if k in r else 'unavailable' for m,k,q in zip(models,('v2','v4'),points)]
 counts[(r['label'],*states)]+=1
 if 'v4' in r:
  tag=('alert' if states[0]=='phishing' else 'miss')+'_'+('alert' if states[1]=='phishing' else 'miss')
  (phish if r['label'] else benign)[tag].append(dict(zip(names,r['v4']))|{'v6_probability':v})
keys=['v6_probability','root_path','forms','password','prefix_truncated','sparse_root','foreign_link_domains','path_length','visible_text_length']
def describe(groups):
 return {k:{'n':len(rs),'median':{x:statistics.median(r[x] for r in rs) for x in keys},'positive_fraction':{x:sum(r[x]>0 for r in rs)/len(rs) for x in keys}} for k,rs in groups.items()}
out={'transitions':{str(k):v for k,v in counts.items()},'phishing':describe(phish),'benign':describe(benign)}
(p/'diagnosis.json').write_text(json.dumps(out,indent=2));print(json.dumps(out['phishing'],indent=2))
