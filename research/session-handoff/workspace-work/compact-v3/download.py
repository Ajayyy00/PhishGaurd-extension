import concurrent.futures, hashlib, urllib.request
from pathlib import Path
base=Path(__file__).resolve().parent
url='https://huggingface.co/datasets/phreshphish/phreshphish/resolve/eca603e0ecd4f698f8d4d226c088659e72681239/data/'
expected={6:(421664373,'a09a5acf3e160c0449ec829c02b9868181e0832895fe096ce50671c9f6b21186'),7:(470883056,'6ea74e3fe2fb8e60aeb1e839b768c63f847a53a4b522eaeb039f646fef7e6d99'),8:(489853296,'744bfac082fcc8f038c69b87a89d5232e8d89eee56f5c5da13507cafc271a3a1')}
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
