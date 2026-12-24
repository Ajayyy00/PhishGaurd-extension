import concurrent.futures, hashlib, urllib.request
from pathlib import Path
base=Path(__file__).resolve().parent
url='https://huggingface.co/datasets/phreshphish/phreshphish/resolve/eca603e0ecd4f698f8d4d226c088659e72681239/data/'
expected={10:(496786679,'2248103f6867733767b12abbe7f39d2e0c8f9872be1c2889f7fe12c7ba8fd9ed'),11:(489298015,'f0444a6a5ac7931141be5853f46ef4c0ca5cffb1e0954c0fac378f5b4901a089')}
def fetch(i):
 name=f'train-{i:03d}.parquet'; target=base/name; partial=target.with_suffix('.partial'); size,sha=expected[i]
 if not target.exists():
  for attempt in range(40):
   offset=partial.stat().st_size if partial.exists() else 0
   if offset==size:break
   try:
    req=urllib.request.Request(url+name,headers={'Range':f'bytes={offset}-{min(size-1,offset+32*1024*1024-1)}'})
    with urllib.request.urlopen(req,timeout=45) as r:
     mode='ab' if offset and r.status==206 else 'wb'
     with partial.open(mode) as f:
      while chunk:=r.read(2**20):f.write(chunk)
    if partial.stat().st_size==size:break
   except Exception as e:print(name,'retry',attempt,type(e).__name__,flush=True)
  if partial.stat().st_size!=size:raise RuntimeError(name+' size')
  partial.replace(target)
 with target.open('rb') as f: actual=hashlib.file_digest(f,'sha256').hexdigest()
 if actual!=sha:raise RuntimeError(name+' checksum')
 return name,size,'verified'
with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
 for f in concurrent.futures.as_completed([pool.submit(fetch,i) for i in expected]):print(f.result(),flush=True)
