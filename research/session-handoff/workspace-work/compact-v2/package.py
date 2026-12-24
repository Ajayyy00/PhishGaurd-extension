from pathlib import Path
import zipfile,json,hashlib
out=Path('outputs/Compact_V2')
paths=[*Path('work/compact-v2').glob('*.py'),*Path('work/compact-v2').glob('*.cjs'),Path('work/compact-v2/PLAN.md'),Path('work/compact-v2/v6-config.json'),Path('work/compact-v2/v6-head-config.json'),*Path('outputs/PhishGaurd-extension/research/compact-v2').glob('*.mjs'),Path('outputs/PhishGaurd-extension/research/compact-v2/runtime.py'),Path('work/open-data/train.py')]
with zipfile.ZipFile(out/'experiment-source.zip','w',compression=zipfile.ZIP_DEFLATED) as z:
 for f in paths:z.write(f,f.as_posix())
with zipfile.ZipFile(out/'experiment-source.zip') as z:assert z.testzip() is None and len(z.namelist())==len(set(z.namelist()))
m={f.name:{'bytes':f.stat().st_size,'sha256':hashlib.sha256(f.read_bytes()).hexdigest()} for f in out.iterdir() if f.is_file() and f.name!='manifest.json'}
(out/'manifest.json').write_text(json.dumps(m,indent=2))
