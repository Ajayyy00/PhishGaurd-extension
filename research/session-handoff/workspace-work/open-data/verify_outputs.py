import json,hashlib
from pathlib import Path
p=Path('outputs/Open_Data_Experiment')
r=json.loads((p/'results.json').read_text())
for k in ('plain','compact'):
 d=json.loads((p/f'{k}.json').read_text())
 print(k,'trees',len(d['trees']),'features',len(d['features']),'native', (p/f'{k}.txt').stat().st_size,r['models'][k]['model_bytes'])
 assert len(d['trees'])==120
 assert (p/f'{k}.txt').stat().st_size==r['models'][k]['model_bytes']
items={}
for f in sorted(p.iterdir()):
 if f.is_file() and f.name!='manifest.json':
  b=f.read_bytes();items[f.name]={'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest()}
(p/'manifest.json').write_text(json.dumps(items,indent=2))
