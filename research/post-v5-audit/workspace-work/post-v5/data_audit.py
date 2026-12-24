import ast,hashlib,json,re,sys
from collections import Counter,defaultdict
from pathlib import Path
from urllib.parse import urlsplit
import pyarrow.parquet as pq
root=Path.cwd();dest=root/'outputs/Post_V5_Investigation'
suffix=set(json.loads((root/'outputs/PhishGaurd-extension/ml/suffixes.json').read_text(encoding='utf8'))['public'])
def parent(host):
 parts=host.strip('.').split('.'); count=1
 for i in range(len(parts)):
  s='.'.join(parts[i:])
  if '!'+s in suffix:count=len(parts)-i-1;break
  if s in suffix or '*.'+'.'.join(parts[i+1:]) in suffix:count=max(count,len(parts)-i)
 return '.'.join(parts[-count-1:])
roles=defaultdict(lambda:defaultdict(Counter))
flags=Counter();members=defaultdict(set)
for run in ('open-data','compact-v2','compact-v3','compact-v4','compact-v5'):
 f=root/f'work/{run}/features.ndjson'
 with f.open(encoding='utf8') as h:
  for line in h:
   r=json.loads(line);members[(run,r['role'])].add(r['id'])
with (root/'work/compact-v5/selected.ndjson').open(encoding='utf8') as h:
 for line in h:
  r=json.loads(line);role=r['role'];html=r['html']; u=urlsplit(r['url'])
  roles['domain'][parent(u.hostname)][role]+=1
  roles['archive_prefix_exact'][hashlib.sha256(html.encode('utf8','surrogatepass')).digest()][role]+=1
  # Conservative candidate screen: identical normalized text with numeric/space edits.
  small=html[:32768]
  small=re.sub(r'<(?:script|style)\b[^>]*>.*?</(?:script|style)\s*>',' ',small,flags=re.I|re.S)
  content=re.sub(r'<[^>]*>',' ',small)
  content=re.sub(r'\d+','#',content.casefold())
  tokens=re.findall(r'[a-z#]+',content)
  if len(tokens)>=40:
   fingerprint=hashlib.sha256(' '.join(tokens).encode()).digest()
   roles['normalized_text_prefix'][fingerprint][role]+=1
  flags[role, 'all']+=1
  if r.get('oversized'):flags[role,'prefix_truncated_192k']+=1
joint={}
for k,groups in roles.items():
 cross=[v for v in groups.values() if len(v)>1]
 joint[k]={'keys':len(groups),'cross_role_keys':len(cross),'rows_in_cross_role_keys':sum(sum(v.values()) for v in cross)}
prior=set().union(*(v for (run,role),v in members.items() if run!='compact-v5'))
statistics={}
for file in sorted((root/'work').glob('*/train-*.parquet')):
 p=pq.ParquetFile(file)
 statistics[file.name]={'records':p.metadata.num_rows,'columns':p.schema_arrow.names}
res={'v5_group_screen':joint,
 'v5_exact_id_overlap_with_prior_enrollment':{role:len(members['compact-v5',role]&prior) for role in ('fit','cut','eval')},
 'v5_counts':{str(k):v for k,v in flags.items()},'shards':statistics,
 'interpretation':'Normalized-prefix matches are template candidates; absence is not proof of campaign separation. Publisher identifiers do not provide campaign or independent verification dates.'}
(dest/'dataset-audit.json').write_text(json.dumps(res,indent=2));print(json.dumps(joint),res['v5_exact_id_overlap_with_prior_enrollment'],flush=True)
