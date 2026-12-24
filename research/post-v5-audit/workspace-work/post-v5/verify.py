from pathlib import Path
import ast,hashlib,json
from collections import Counter
root=Path.cwd(); out=root/'outputs'; dest=out/'Post_V5_Investigation'
def hash_file(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
verified={}; missing=[]; mismatches=[]; matrices={}
def check(path,sha,size=None):
 name=path.relative_to(root).as_posix()
 if not path.is_file():missing.append(name);return
 actual=hash_file(path)
 if actual!=sha or size is not None and path.stat().st_size!=size:mismatches.append(name);return
 verified[name]=actual
for name in ('Open_Data_Experiment','Compact_V2','Compact_V3','Compact_V4','Compact_V5'):
 folder=out/name
 for rel,pin in json.loads((folder/'manifest.json').read_text()).items():
  check(folder/rel,pin if isinstance(pin,str) else pin['sha256'],None if isinstance(pin,str) else pin.get('bytes'))
d=out/'PhishGuard-public-model-recovery'
for pin in json.loads((d/'recovery-manifest.json').read_text())['verified']:check(d/pin['name'],pin['sha256'],pin['bytes'])
for folder in (root/'work').glob('compact-v*'):
 for line in (folder/'download.py').read_text(encoding='utf-8-sig').splitlines():
  if line.startswith('expected='):
   for i,(size,sha) in ast.literal_eval(line.split('=',1)[1]).items():check(folder/f'train-{i:03d}.parquet',sha,size)
for folder in [root/'work/open-data',*sorted((root/'work').glob('compact-v*'))]:
 f=folder/'features.ndjson';ids=set();counts=Counter()
 for line in f.open(encoding='utf8'):
  r=json.loads(line);assert r['id'] not in ids;ids.add(r['id']);counts[(r['role'],r['label'])]+=1
 matrices[folder.name]={'rows':len(ids),'sha256':hash_file(f),'role_counts':{str(k):v for k,v in counts.items()},'capture_snapshot_present':(folder/'selected.ndjson').is_file()}
for i,sha in enumerate(('9a9c693a95daeddb127c4446df4c5673b3f1a39e457ffe964b9849069bd739fe','260cb9c93299f6b244d48321fe115523159770f4e73446b382473628c6e81d74','75d891908c1f921542ea9e4f94578f8442da05333621f1cb3ef386c9698935a7')):check(root/f'work/open-data/train-{i:03d}.parquet',sha)
frozen={}
for k,folder,name in [('V2 refit','Compact_V3','refit_v2'),('V4','Compact_V4','v4'),('V5','Compact_V5','v5')]:
 p=out/folder
 m=json.loads((p/(name+'.json')).read_text());s=json.loads((p/'results.json').read_text())['models'][name]['selection'];q=s['primary'] or s['diagnostic']
 frozen[k]={'model':str((p/(name+'.json')).relative_to(root)),'sha256':hash_file(p/(name+'.json')),'trees':len(m['trees']),'features':len(m['features']),'kind':'primary' if s['primary'] else 'diagnostic','low':q['low'],'high':q['high']}
report=dict(verified=verified,missing=missing,mismatches=mismatches,matrices=matrices,frozen=frozen)
(dest/'artifact-audit.json').write_text(json.dumps(report,indent=2))
print(len(verified),'verified',missing,mismatches);print(json.dumps(frozen))
