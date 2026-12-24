import urllib.request,concurrent.futures,os,hashlib
from pathlib import Path
d=Path('work/open-data');d.mkdir(exist_ok=True)
base='https://huggingface.co/datasets/phreshphish/phreshphish/resolve/eca603e0ecd4f698f8d4d226c088659e72681239/data/'
def fetch(i):
    name=f'train-{i:03d}.parquet'; path=d/name; tmp=path.with_suffix('.partial')
    if path.exists(): return name,path.stat().st_size
    with urllib.request.urlopen(base+name,timeout=120) as r, tmp.open('wb') as f:
        while chunk:=r.read(2**20): f.write(chunk)
    tmp.rename(path)
    return name,path.stat().st_size
with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
    for result in ex.map(fetch,[0,1,2]): print(result,flush=True)
