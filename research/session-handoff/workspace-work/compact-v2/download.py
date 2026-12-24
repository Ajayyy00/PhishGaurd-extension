import concurrent.futures, hashlib, urllib.request
from pathlib import Path
base=Path(__file__).resolve().parent
url='https://huggingface.co/datasets/phreshphish/phreshphish/resolve/eca603e0ecd4f698f8d4d226c088659e72681239/data/'
expected={3:(433568855,'0f6bd169f813a9446294597602d1b93457da62c753594d8d1ecb78d20d5dec40'),4:(403296550,'82fa46160b9d7779994f7f7ec8cb612f942b8410a0a3325e26134bad72c708ab'),5:(463326261,'d5dde3895c6a78daf59ef8c3ee3e67a72a30bc7a7e34782a9dfa503d998334fa')}
def fetch(i):
 name=f'train-{i:03d}.parquet'; target=base/name; partial=target.with_suffix('.partial'); size,sha=expected[i]
 if not target.exists():
  for attempt in range(3):
   offset=partial.stat().st_size if partial.exists() else 0
   if offset==size:break
   try:
    req=urllib.request.Request(url+name,headers={'Range':f'bytes={offset}-'} if offset else {})
    with urllib.request.urlopen(req,timeout=120) as r:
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
