from pathlib import Path
from html import escape
import hashlib, json
root=Path(__file__).resolve().parent
folder=root.parents[1]/'screenshot'/'MultimodalRestoration_20261224-110316'
entries=[]
for file in sorted((root/'benchmarks').glob('*.json')):
    for row in json.loads(file.read_bytes()).get('shots',[]):
        path=folder/row['target']
        assert path.resolve().is_relative_to(folder.resolve()) and path.suffix=='.png'
        data=path.read_bytes()
        assert data.startswith(b'\x89PNG\r\n\x1a\n')
        entries.append(dict(row,bytes=len(data),sha256=hashlib.sha256(data).hexdigest()))
entries.sort(key=lambda entry:entry['at'])
assert entries and len(entries)==len({e['target'] for e in entries})==len(list(folder.rglob('*.png')))
(folder/'manifest.json').write_text(json.dumps(entries,indent=2)+'\n',encoding='utf8',newline='\n')
out='''<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>PhishGuard | Restoration</title>
<style>body{font:17px/1.5 system-ui;color:#143352;background:#eff5f9;margin:4vw}section{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,460px),1fr));gap:22px}figure{margin:0;background:white;padding:20px;border-radius:12px}img{max-width:100%;max-height:530px}small{display:block;color:#395972;margin-bottom:10px}a{color:#00635a}</style>
<h1>PhishGuard · Multimodal restoration</h1>
<p>Headed Chrome on isolated fixtures. Select a capture to see its original size. These are functional checks without ground-truth labels.</p>
<p><a href="manifest.json">Capture hashes and times</a></p><section>'''
for i,e in enumerate(entries,1):
    target=escape(e['target'])
    label=escape(e['target'].split('/',1)[0][3:].replace('_',' ')+' / '+Path(e['target']).stem.split('-',2)[-1])
    kind='Public build' if e['mode']=='shell' else 'Isolated fixture session'
    out+=f'<figure><figcaption><strong>{i}. {label}</strong><small>{kind} · {escape(e["at"])}</small></figcaption><a href="{target}"><img loading="lazy" alt="{label}" src="{target}"></a></figure>\n'
(folder/'index.html').write_text(out+'</section></html>\n',encoding='utf8',newline='\n')
print(folder,len(entries))
