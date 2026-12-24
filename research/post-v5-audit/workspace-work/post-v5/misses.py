import json,sys,re,hashlib,statistics
from pathlib import Path
from html.parser import HTMLParser
from collections import Counter,defaultdict
from scipy.stats import beta
import pyarrow.parquet as pq
root=Path.cwd();out=root/'outputs';dest=out/'Post_V5_Investigation'
sys.path.insert(0,str(out/'PhishGaurd-extension/research/compact-v4'))
from runtime import Encoder, transform, score, decision
enc=Encoder(out/'Compact_V2/v6-fp32.onnx',out/'PhishGuard-public-model-recovery/v6.json')
verification=json.loads((dest/'artifact-audit.json').read_text())
pins=[verification['frozen'][x] for x in ('V2 refit','V4')]
models=[json.loads((root/p['model']).read_text()) for p in pins]
rows={}; counts=Counter(); misses={}
def get_rows():
 for line in (root/'work/compact-v4/features.ndjson').open(encoding='utf8'):
  r=json.loads(line)
  if r['role']=='eval':yield r
for r in get_rows():
 p=enc.probability(r['url']); results=[]
 for pin,model,k in zip(pins,models,('v2','v4')):
  raw=score(model,transform(r[k],p)) if k in r else None
  state=decision(raw,pin['low'],pin['high']) if raw is not None else 'unavailable'
  results.append({'state':state,'margin_to_alert':raw-pin['high'] if raw is not None else None,'raw':raw})
 states=tuple(x['state'] for x in results);counts[(r['label'],*states)]+=1
 rows[r['id']]=dict(label=r['label'],v6=p,baseline=results[0],v4=results[1])
 if r['label']==1 and 'phishing' not in states:
  f=dict(zip(models[1]['features'][1:],r['v4']))
  misses[r['id']]=dict(rows[r['id']],features={k:f[k] for k in ('forms','password','otp','card','credential_text','root_path','prefix_truncated','node_truncated','visible_text_length','has_title','title_brand_mismatch')})
assert len(misses)==98
# Parse only captured text and tags. No page execution or external requests.
class Scan(HTMLParser):
 def __init__(self):
  super().__init__(convert_charrefs=True);self.skip=0;self.in_title=False;self.title=[];self.text=[]
 def handle_starttag(self,tag,attrs):
  if tag in ('script','style','noscript','template'):self.skip+=1
  if tag=='title':self.in_title=True
 def handle_endtag(self,tag):
  if tag in ('script','style','noscript','template'):self.skip=max(0,self.skip-1)
  if tag=='title':self.in_title=False
 def handle_data(self,text):
  if not self.skip:
   self.text.append(text)
   if self.in_title:self.title.append(text)
signals={
 'explicit_unavailable':r'\b(?:page not found|404 not found|site can.t be reached|website is unavailable|page is unavailable|account suspended|site suspended|service unavailable|domain (?:has expired|is for sale)|bad gateway|access denied|this domain is parked|this site has been suspended|site not found)\b',
 'hosting_placeholder':r'\b(?:coming soon|under construction|default web page|welcome to nginx|apache2 default page|successfully installed)\b',
 'challenge_or_interstitial':r'\b(?:checking your browser|verify you are human|just a moment|enable javascript and cookies|security check|redirecting you)\b',
 'sign_in_or_account':r'\b(?:sign[ -]?in|log[ -]?in|password|one.time code|verify your account)\b'}
fingerprints=defaultdict(list); found=set();metadata_fields=set()
for file in sorted((root/'work/compact-v4').glob('train-*.parquet')):
 pf=pq.ParquetFile(file);metadata_fields.update(pf.schema_arrow.names)
 cols=[c for c in ('sha256','label','date','target','lang','html') if c in pf.schema_arrow.names]
 for batch in pf.iter_batches(columns=cols,batch_size=128):
  for r in batch.to_pylist():
   key=hashlib.sha256(('pg-open-20261223'+r['sha256']).encode()).hexdigest()
   if key not in misses:continue
   f=misses[key];s=Scan();s.feed((r['html'] or '')[:262144])
   text=' '.join(' '.join(s.text).lower().split()); title=' '.join(s.title).lower()
   evidence={k:bool(re.search(v,title+' '+text[:800],re.I)) for k,v in signals.items()}
   evidence['words_under_25']=len(re.findall(r'\w+',text))<25
   evidence['archive_prefix_over_128k']=len(r['html'] or '')>131072
   f.update({'archive_label':r['label'],'capture_date':str(r['date']),'publisher_target_present':bool(r.get('target')),'archive_signals':evidence})
   normalized=re.sub(r'\d+','#',text)
   if len(text.split())>=40:fingerprints[hashlib.sha256(normalized.encode()).hexdigest()].append(key)
   found.add(key)
assert found==set(misses)
audit={'shared_misses':len(misses),'shared_missing_features':sum('unavailable' in (f['baseline']['state'],f['v4']['state']) for f in misses.values()),
 'transitions':{str(k):v for k,v in counts.items()},'archive_columns':sorted(metadata_fields),
 'archive_signals':dict(Counter(k for f in misses.values() for k,v in f['archive_signals'].items() if v)),
 'normalized_text_duplicate_clusters_within_misses':sum(len(v)>1 for v in fingerprints.values()),
 'case_feature_signals':{k:sum(f['features'][k]>0 for f in misses.values()) for k in next(iter(misses.values()))['features']},
 'within_half_margin_of_alert':{k:sum(-.5<=f[k]['margin_to_alert']<0 for f in misses.values()) for k in ('baseline','v4')},
 'median_margin_to_alert':{k:statistics.median(f[k]['margin_to_alert'] for f in misses.values()) for k in ('baseline','v4')},
 'confirmed_incorrect_labels':0,'label_verification_status':'unresolved; publisher labels and captures only'}
(dest/'miss-audit.json').write_text(json.dumps(audit,indent=2))
# Case-level predictions and archives remain in work/.
(root/'work/post-v5/miss-cases.json').write_text(json.dumps(misses,indent=2))
(root/'work/post-v5/replayed-v4-evaluation.json').write_text(json.dumps(rows,indent=2))
def upper(k,n):return float(beta.ppf(.95,k+1,n-k)) if k<n else 1.
panel={'examples':[{'n':n,'fp':k,'one_sided_exact_95_upper':upper(k,n)} for n,k in [(94,0),(299,0),(766,17),(2000,10),(2000,12),(3000,15)]],
 'first_n_zero_alerts':next(n for n in range(1,1000) if upper(0,n)<.01)}
(dest/'fpr-panel-design.json').write_text(json.dumps(panel,indent=2))
print(json.dumps(audit,indent=2))
