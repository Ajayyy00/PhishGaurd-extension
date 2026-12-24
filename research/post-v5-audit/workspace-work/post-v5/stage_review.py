import hashlib,json,shutil
from pathlib import Path
root=Path.cwd();out=root/'outputs';r=out/'PhishGaurd-extension/research/post-v5-audit'
r.mkdir(exist_ok=True)
e=r/'aggregate-evidence';e.mkdir(exist_ok=True)
orig=out/'Post_V5_Investigation'
shutil.copyfile(orig/'REPORT.md',r/'REPORT.md')
for f in orig.iterdir():
 if f.suffix in ('.json','.csv') and f.name!='manifest.json':shutil.copyfile(f,e/f.name)
src=r/'workspace-work'/'post-v5';src.mkdir(parents=True,exist_ok=True)
for f in (root/'work/post-v5').iterdir():
 if f.suffix in ('.py','.cjs'):shutil.copyfile(f,src/f.name)
art=json.loads((e/'artifact-audit.json').read_text())
schemas={}
for label,d in art['frozen'].items():
 m=json.loads((root/d['model']).read_text());schemas[label]={**d,'ordered_features':m['features']}
for v,n in [('Compact_V2','v2'),('Compact_V3','v3'),('Open_Data_Experiment','plain'),('Open_Data_Experiment','compact')]:
 p=out/v; raw=json.loads((p/(n+'.json')).read_text()); candidates=json.loads((p/'results.json').read_text())['models']; s=candidates[n]['selection']; q=s['primary'] or s['diagnostic']
 file=p/(n+'.json');schemas[v+'/'+n]={'model':file.relative_to(root).as_posix(),'sha256':hashlib.sha256(file.read_bytes()).hexdigest(),'trees':len(raw['trees']),'ordered_features':raw['features'],'kind':'primary' if s['primary'] else 'diagnostic','low':q['low'],'high':q['high']}
(r/'frozen-configurations.json').write_text(json.dumps(schemas,indent=2)+'\n')
(r/'publication-manifest.json').write_text(json.dumps({f.relative_to(r).as_posix():hashlib.sha256(f.read_bytes()).hexdigest() for f in [*sorted(e.glob('*')),r/'frozen-configurations.json']},indent=2)+'\n')
