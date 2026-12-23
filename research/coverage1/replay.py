"""Recompute public aggregate statistics only. No reconstruction or model calls."""
import json,hashlib,csv,sys
from pathlib import Path
from candidate import need
HERE=Path(__file__).resolve().parent
BASE=HERE.parents[1]
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def get(p):return json.loads(p.read_bytes())
def dump(p,x):p.write_text(json.dumps(x,indent=2,sort_keys=True,allow_nan=False)+'\n',encoding='utf8',newline='\n')
def replay(out):
    lock=get(HERE/'lock.json')
    need(sha(HERE/'lock.json')==(HERE/'lock.sha256').read_text().strip())
    for k,h in lock['code'].items():need(sha(HERE/k)==h)
    for k,h in lock['public'].items():need(sha(BASE/k)==h)
    def e(k):return get(BASE/'evidence'/(k+'.json'))
    def digest(k):return sha(BASE/'evidence'/(k+'.json'))
    fr=e('final_freeze/lock');base=e('final_freeze/evaluation');v=e('voting/evaluation')
    dq=e('phase4adq2/lock');up=e('phase4adq/lock')
    need(dq['points']==fr['points'] and fr['tree']==dq['models']['tree']['hash'])
    for k in ('C1','F-tree','v4','v6'):need(dq['points'][k]==up['points'][k]['primary']['cut'])
    need(base['lock']==digest('final_freeze/lock') and base['historical']==digest('phase4adq2/results-E'))
    need(v['ordered']==base['ordered'] and v['selection']==digest('voting/selection'))
    need(e('voting/selection')['scale']==.25 and base['limits']==fr['limits'])
    for d in (fr,v,e('voting/selection')):
        for k,h in d['pins'].items():need(lock['dependencies'][k]==h)
    need(dq['protocol']==digest('phase4adq2/protocol') and dq['selection']==digest('phase4adq2/selection'))
    need(dq['models']==e('phase4adq2/selection')['models'])
    need(e('phase4adq2/eligibility')['populations']['select']['membership']==e('voting/selection')['ordered'])
    flags=v['votes']
    need(sum(flags.values())==2783 and flags['111']+flags['000']==2077)
    M=v['metrics']
    need(M['B']['reasons']==base['reasons']==dict(classified=1637,disagreement=706,margin=440,missing=3))
    need(M['C']['fp']==192 and M['B']['fp']==10 and M['C']['missing']==[3,0])
    def same(x,y):
        for k in ['counts','n','tp','fp','tn','fn','missing']:need(x[k]==y[k])
    same(base['baseline'],M['A']);same(base['selective'],M['B'])
    rows=[];unique={}
    def add(role,name,d,cut,rank=None):
        b,p=d['counts'];n=b+p
        tp,fp,tn,fn=[d[k] for k in ('tp','fp','tn','fn')]
        nb,np=d['missing']
        need(n==d['n'] and b==fp+tn+nb and p==tp+fn+np)
        valid=tp+fp+tn+fn
        # C's complete-vote totals and the common readiness gate identify the three missing benign.
        ub=3 if name in ('B','C','D0.25') else 0
        need(nb>=ub and (not rank or (rank['benign'],rank['phishing'],rank['missing'])==(b,p,0)))
        rows.append(dict(cohort=role,policy=name,enrolled=n,benign=b,phishing=p,cut=cut,decided=valid,
          tp=tp,fp=fp,tn=tn,fn=fn,uncertain_b=nb-ub,uncertain_p=np,missing_b=ub,missing_p=0,
          unavailable_rate=ub/n,unsupported_rate=None,coverage=valid/n,coverage_b=(tn+fp)/b,coverage_p=(tp+fn)/p,
          accuracy=(tp+tn)/valid,correct_all=(tp+tn)/n,precision=tp/(tp+fp) if tp+fp else None,
          full_recall=tp/p,full_fpr=fp/b,classified_fpr=fp/(tn+fp),rank_r1=rank['r1'] if rank else None))
    for role in ('E','V','W','Comp'):
        d=e('phase4adq2/results-'+role)
        need(d['role']==role and d['lock']==digest('phase4adq2/lock'))
        overall=d['groups']['overall'];models=overall['primary']
        joint=d['complement_neither_Fonly_C1only_both']
        unique[role]={}
        for i,(target,cell) in enumerate([('benign','fp'),('phishing','tp')]):
            a,f,c,z=joint[target]
            need(a+f+c+z==overall['counts'][i] and f+z==models['F-tree'][cell] and c+z==models['C1'][cell])
            unique[role][target]={'F_only':f,'C1_only':c,'both':z,'neither':a}
        if role=='E':
            need(joint['phishing'][1:3]==[323,71] and joint['benign'][1:3]==[12,271])
            same(M['A'],models['tree'])
            for policy in ('B','C','D0.25'):
                need(M[policy]['counts']==overall['counts'])
                add(role,policy,M[policy],'frozen votes')
        for k in ('tree','C1','F-tree','v6'):
            need(models[k]['counts']==overall['counts'] and models[k]['missing']==[0,0])
            add(role,'A' if k=='tree' else k,models[k],fr['points'][k],models[k]['rank'])
    summary=dict(status='BLOCKED for new outcomes',counts=base['reasons'],controls=rows,unique=unique,
        voting_changes={k:{f:d[f] for f in ('resolved_correct','resolved_wrong','extra_tp','extra_fp','dropped','flips')} for k,d in M.items()},
        targets=dict(needed=(2786*95+99)//100,additional=2647-1637,unanimous=2077,ceiling=2077/2786,
          even_after_margin=2647-2077,allowed_fp=1464//100,remaining_fp=1464//100-10,required_tp=(1322*9+9)//10),
        new_results={k:None for k in ['compact','plain','fselect','risk_curve','paired_intervals','memory','latency']})
    dump(out/'summary.json',summary)
    with (out/'historical.csv').open('w',newline='',encoding='utf8') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]),lineterminator='\n');w.writeheader();w.writerows(rows)
    print('Verified public historical evidence. No new scores.',len(rows),'rows, four separate cohorts.')
    return summary
if __name__=='__main__':replay(HERE)
