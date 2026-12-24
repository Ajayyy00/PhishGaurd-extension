import concurrent.futures, hashlib, urllib.request
from pathlib import Path
base=Path(__file__).resolve().parent
url='https://huggingface.co/datasets/phreshphish/phreshphish/resolve/eca603e0ecd4f698f8d4d226c088659e72681239/data/'
expected={12:(539858399,'ac98e35172589cfb4fb3ba0995edd893691b5a56270f5984491c9b1482920e63'),13:(516513156,'c8ffb87097fcda5c3b8ec8e7fda7b23351bd39e6f32aa32e4641ad9b68ba48f7')}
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
