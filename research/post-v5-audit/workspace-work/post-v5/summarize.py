import json,sys,statistics
from pathlib import Path
from collections import Counter
from scipy.stats import beta,binom
root=Path.cwd();w=root/'work/post-v5';o=root/'outputs/Post_V5_Investigation'
sys.path.insert(0,str(root/'outputs/PhishGaurd-extension/research/compact-v4'))
from runtime import transform,score,decision
audit=json.loads((o/'artifact-audit.json').read_text());pin=audit['frozen']['V4']
m=json.loads((root/pin['model']).read_text())
cases=json.loads((w/'miss-cases.json').read_text())
v=json.loads((w/'truncation-vectors.json').read_text())
group=Counter();diff=[];mismatch=0
for r in v['rows']:
 c=cases[r['id']]; p=c['v6']; a=score(m,transform(r['base'],p)); b=score(m,transform(r['alt'],p))
 if abs(a-c['v4']['raw'])>1e-9:mismatch+=1;continue
 group[(c['v4']['state'],decision(b,pin['low'],pin['high']))]+=1;diff.append(b-a)
res={'tested':len(v['rows']),'baseline_mismatch':mismatch,'zero_network_requests':v['requests']==0,
 'paired_transitions':{str(k):n for k,n in group.items()},'median_margin_change':statistics.median(diff),'largest_increase':max(diff),'largest_decrease':min(diff)}
(o/'truncation-diagnostic.json').write_text(json.dumps(res,indent=2));print(res)
f=o/'fpr-panel-design.json'; d=json.loads(f.read_text()); plans=[]
for n in (1600,2000,2500,3000,4000):
 allowed=max(k for k in range(int(n*.01)+1) if beta.ppf(.95,k+1,n-k)<.01)
 plans.append(dict(n=n,max_false_alerts_for_upper_below_1pct=allowed,power_if_true_fpr_0_5pct=float(binom.cdf(allowed,n,.005)),upper_at_max=float(beta.ppf(.95,allowed+1,n-allowed))))
d['planning']=plans;f.write_text(json.dumps(d,indent=2))
print(plans)
d=json.loads((o/'development-ablation.json').read_text())
for n,v in d['arms'].items():
 x=v['dev'];print(n,round(v['roc_auc'],4),round(v['average_precision'],4),round(x['coverage'],4),round(x['accuracy'],4),round(x['recall'],4),x['fp'],round(v['dev_fpr_exact_one_sided_95_upper'],4),round(v['retrospective_recall_ceiling_at_1pct_fpr'],4),v['primary'])
print(d['paired_vs_compact']['multi_view']['recall'])
