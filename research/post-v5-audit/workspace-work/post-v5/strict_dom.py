import csv,hashlib,json,sys
from pathlib import Path
import lightgbm as lgb
import numpy as np
from scipy.stats import beta
def curves(y,s):
 y=np.asarray(y);order=np.argsort(-s,kind='stable');y=y[order];s=s[order]
 ends=np.r_[np.flatnonzero(np.diff(s)),len(s)-1]
 tp=np.r_[0,np.cumsum(y)[ends]];fp=np.r_[0,np.cumsum(1-y)[ends]]
 tpr=tp/tp[-1];fpr=fp/fp[-1]
 precision=np.divide(tp,tp+fp,out=np.ones(len(tp)),where=(tp+fp)>0)
 return fpr,tpr,precision,float(np.trapz(tpr,fpr)),float(np.dot(np.diff(tpr),precision[1:]))
root=Path.cwd();out=root/'outputs';dest=out/'Post_V5_Investigation';repo=out/'PhishGaurd-extension'
for path in (repo/'research/coverage1r',repo/'research/compact-v4',root/'work/compact-v5'):sys.path.insert(0,str(path))
from candidate import RECIPE,ROUNDS
from selection import select,metrics,paired
from runtime import Encoder,transform,decision
from url_views import views,VIEW_NAMES
# This split uses only previously enrolled V5 FIT rows. It is a development screen.
with (root/'work/compact-v5/features.ndjson').open(encoding='utf8') as handle:
 rows=[r for line in handle if (r:=json.loads(line))['role']=='fit']
splits={k:[] for k in ('fit','cut','dev')}
for label in (0,1):
 items=sorted((r for r in rows if r['label']==label),key=lambda r:hashlib.sha256(('post-v5-dev-v1:'+r['id']).encode()).hexdigest())
 a=len(items)*3//5;b=len(items)*4//5
 for k,part in zip(splits,(items[:a],items[a:b],items[b:])):splits[k].extend(part)
features=json.loads((root/'work/compact-v5/extraction.json').read_text())['names']
lexical=['host_length','domain_length','subdomain_count','path_length','path_depth','host_digits','host_hyphens','path_digits','path_hyphens','path_percent','punycode','ip_host','root_path','url_credential_terms','host_credential_terms','host_entropy','path_entropy','host_brand_match','host_brand_mismatch']
doc='prefix_truncated node_truncated has_title headings forms inputs password username otp card hidden_inputs submit_controls credential_forms unsupported_actions post_forms empty_actions links empty_links scripts frames images meta_refresh inline_sensitive_handlers credential_text urgency_text payment_text visible_text_length text_truncated credential_without_form hidden_forms credential_term_count title_length contact_or_policy'.split()
assert set(doc)<=set(features)
parts={'strict_dom_only':doc}

vectors={};labels={}
for k,part in splits.items():
 matrices=[]
 for r in part:
  matrices.append([0.,*r['v4'],0.,0.,0.,0.])
 labels[k]=[r['label'] for r in part];vectors[k]=np.asarray(matrices,dtype=np.float32)
 print(k,len(part),flush=True)
ordered=['logit_v6',*features,*VIEW_NAMES]
ys=np.asarray(labels['fit']);counts=np.bincount(ys);weight=len(ys)/(2*counts[ys])
report={};states={}
with (dest/'strict-dom-curves.csv').open('w',newline='') as h:
 csvout=csv.writer(h);csvout.writerow(['arm','curve','x','y'])
 for name,featureset in parts.items():
  index=[ordered.index(f) for f in featureset]
  if not index:
   cut=vectors['cut'][:,0].astype(float);dev=vectors['dev'][:,0].astype(float)
  else:
   model=lgb.train(dict(RECIPE),lgb.Dataset(vectors['fit'][:,index],label=ys,weight=weight,feature_name=featureset),num_boost_round=ROUNDS)
   cut=model.predict(vectors['cut'][:,index],raw_score=True)
   dev=model.predict(vectors['dev'][:,index],raw_score=True)
  s=select(labels['cut'],cut.tolist(),'cut');pt=s['primary'] or s['diagnostic']
  fpr,tpr,precision,auc,ap=curves(labels['dev'],dev)
  recall=tpr
  csvout.writerows((name,'ROC',x,y) for x,y in zip(fpr,tpr));csvout.writerows((name,'PR',x,y) for x,y in zip(recall,precision))
  d={'features':featureset,'roc_auc':auc,'average_precision':ap,
     'retrospective_recall_ceiling_at_1pct_fpr':float(max(tpr[fpr<=.01])),'primary':bool(s['primary']),'cutoff':pt,'cut_score_quantiles':{},'dev_score_quantiles':{}}
  for role,score_data in [('cut',cut),('dev',dev)]:
   for label in (0,1):
    d[f'{role}_score_quantiles'][str(label)]=np.quantile(score_data[np.asarray(labels[role])==label],[.05,.5,.95]).tolist()
  if pt:
   predicted=[decision(v,pt['low'],pt['high']) for v in dev]
   d['dev']=metrics(labels['dev'],predicted)
   m=d['dev'];n=labels['dev'].count(0);k=m['fp']
   d['dev_fpr_exact_one_sided_95_upper']=float(beta.ppf(.95,k+1,n-k)) if k<n else 1.
   states[name]=predicted
  report[name]=d
  print(name,d.get('dev',{}).get('recall'),d.get('dev',{}).get('fpr'),flush=True)
pairs={}
if 'compact' in states:
 for name,x in states.items():
  if name!='compact':
   pairs[name]=paired(labels['dev'],states['compact'],x,[r['id'] for r in splits['dev']])['intervals']
result={'scope':'historical development only; never a final holdout','split':{k:[labels[k].count(0),labels[k].count(1)] for k in splits},'arms':report,'paired_vs_compact':pairs}
(dest/'strict-dom-ablation.json').write_text(json.dumps(result,indent=2))
