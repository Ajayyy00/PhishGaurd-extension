import hashlib,json
from pathlib import Path
import pyarrow.parquet as pq
p=Path('work/post-v5');misses=json.loads((p/'miss-cases.json').read_text());wanted={k for k,v in misses.items() if v['features']['prefix_truncated']}
with (p/'truncation-captures.ndjson').open('w',encoding='utf8') as out:
 for f in sorted(Path('work/compact-v4').glob('train-*.parquet')):
  for batch in pq.ParquetFile(f).iter_batches(columns=['sha256','url','html'],batch_size=128):
   for row in batch.to_pylist():
    k=hashlib.sha256(('pg-open-20261223'+row['sha256']).encode()).hexdigest()
    if k in wanted:out.write(json.dumps({'id':k,'html':row['html'][:384*1024+1]})+'\n');wanted.remove(k)
assert not wanted
