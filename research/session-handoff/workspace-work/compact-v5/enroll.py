import json,sys,hashlib,time
from pathlib import Path
from collections import Counter,defaultdict
from urllib.parse import urlsplit
import pyarrow.parquet as pq
BASE=Path(__file__).resolve().parent
REPO=BASE.parents[1]/'outputs/PhishGaurd-extension'
suffix=set(json.loads((REPO/'ml/suffixes.json').read_text(encoding='utf8'))['public'])
def hashstr(s):return hashlib.sha256(s.encode('utf-8','surrogatepass')).hexdigest()
def key(host):
    parts=host.split('.'); n=len(parts); count=1
    for i in range(n):
        s='.'.join(parts[i:])
        if '!'+s in suffix: count=n-i-1;break
        if s in suffix or '*.'+'.'.join(parts[i+1:]) in suffix: count=max(count,n-i)
    return '.'.join(parts[-min(n,count+1):])
def role(date):
    if '2024-07-02'<=date<='2025-03-31':return 'fit'
    if '2025-05-01'<=date<='2025-06-30':return 'cut'
    if '2025-08-01'<=date<='2025-09-08':return 'eval'
files=sorted((BASE.parent/'open-data').glob('train-*.parquet'))+sorted((BASE.parent/'compact-v2').glob('train-*.parquet'))+sorted((BASE.parent/'compact-v3').glob('train-*.parquet'))+sorted((BASE.parent/'compact-v4').glob('train-*.parquet'))+[BASE/f'train-{i:03d}.parquet' for i in (12,13)]
records=[];links={};parents=[];counts=Counter();drop=Counter()
def find(i):
    while i!=parents[i]:
        parents[i]=parents[parents[i]];i=parents[i]
    return i
for file in files:
    for attempt in range(180):
        if file.exists():break
        time.sleep(5)
    else:raise RuntimeError('archive download incomplete')
    print('Reading archive',file.name,flush=True)
    for batch in pq.ParquetFile(file).iter_batches(batch_size=128,columns=['sha256','url','label','date','html']):
        for r in batch.to_pylist():
            date=str(r['date']); y={'benign':0,'phish':1}.get(r['label'])
            counts[(role(date) or 'gap',str(y))]+=1
            if y is None or not isinstance(r['html'],str): drop['null']+=1; continue
            try:
                u=urlsplit(r['url'])
                if u.scheme not in ('http','https') or not u.hostname or u.username or u.password:raise ValueError()
                hostname=u.hostname.encode('idna').decode().lower().rstrip('.')
                port=u.port
                netloc=('['+hostname+']' if ':' in hostname else hostname)+(f':{port}' if port and port not in (80 if u.scheme=='http' else 443,) else '')
                url=f'{u.scheme}://{netloc}{u.path or "/"}'
                if len(url)>2048:raise ValueError()
            except (ValueError,TypeError,UnicodeError):drop['url']+=1;continue
            i=len(records);parents.append(i)
            record=(r['sha256'],y,('fit' if role(date)=='fit' else 'old') if file.parent!=BASE else role(date),hashstr('pg-open-20261223'+r['sha256']),url,date)
            records.append(record)
            for k in (('domain',key(hostname)),('html',hashstr(r['html'])),('url',url)):
                if k in links: parents[find(i)]=find(links[k])
                else:links[k]=i
groups=defaultdict(list)
for i,r in enumerate(records):groups[find(i)].append(r)
pool=defaultdict(list)
for g,rs in groups.items():
    roles={r[2] for r in rs};labels={r[1] for r in rs}
    if len(roles)!=1 or 'old' in roles or None in roles or len(labels)!=1: drop['group_conflict']+=len(rs);continue
    r=min(rs,key=lambda r:r[3]);pool[(r[2],r[1])].append((r,g))
chosen={}
for k,rs in pool.items():
    print('role support',k,len(rs),flush=True)
    for r,g in sorted(rs,key=lambda z:z[0][3])[:8000 if k[0]=='fit' else 2000]:chosen[r[0]]=(r,g)
summary={'sources':[p.name for p in files],'raw':{str(k):v for k,v in counts.items()},'dropped':dict(drop),'eligible_groups':{str(k):len(v) for k,v in pool.items()},'selected':{str(k):min(len(v),8000 if k[0]=='fit' else 2000) for k,v in pool.items()}}
(BASE/'enrollment.json').write_text(json.dumps(summary,indent=2))
assert all(pool[(k,y)] for k in ('fit','cut','eval') for y in (0,1))
with (BASE/'selected.ndjson').open('w',encoding='utf8') as out:
    for file in files:
        for batch in pq.ParquetFile(file).iter_batches(batch_size=128,columns=['sha256','html']):
            for r in batch.to_pylist():
                if r['sha256'] not in chosen:continue
                rec,g=chosen.pop(r['sha256']); _,y,k,digest,url,date=rec
                html=r['html']
                out.write(json.dumps(dict(id=digest,label=y,role=k,url=url,html=html[:192*1024+1],oversized=len(html)>192*1024,date=date),ensure_ascii=True)+'\n')
assert not chosen
