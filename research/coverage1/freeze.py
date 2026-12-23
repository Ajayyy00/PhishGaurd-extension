"""Create once in initial checkout. Replays only verify the recorded lock."""
from replay import BASE,HERE,sha,get,dump,need
from candidate import RECIPE,ROUNDS
from pathlib import Path
import subprocess
if __name__=='__main__':
    need(not (HERE/'lock.json').exists() and not (HERE/'lock.sha256').exists())
    parent='bdabe7a9665100e14b11142fe0e485423b4d533a'
    need(subprocess.check_output(['git','rev-parse','HEAD']).decode().strip()==parent)
    dependencies={}
    for f in ['final_freeze/lock','voting/evaluation','voting/selection']:
        for k,h in get(BASE/('evidence/'+f+'.json'))['pins'].items():
            need(sha(BASE/k)==h)
            dependencies[k]=h
    paths=['evidence/'+n+'.json' for n in [
        'final_freeze/evaluation','final_freeze/lock','voting/evaluation','voting/selection',
        'phase4adq/lock','phase4adq2/lock','phase4adq2/protocol','phase4adq2/selection','phase4adq2/eligibility',
        *['phase4adq2/results-'+r for r in ('E','W','V','Comp')]]]
    paths+=['FINAL_VOTING_EVALUATION.md','research/deployment1/benchmarks/build.json','research/phase4adq/metrics_dq.py',
        'research/voting/vote.py','research/phase4adq/model_dq.py','research/final_freeze/freeze.py','research/phase4adq2/fusion2.py']
    code='candidate.py adapter.py controls.py scorer.mjs profile.mjs metrics.py schema.json PROTOCOL.md replay.py browser.cjs'.split()
    lock=dict(parent=parent,code={k:sha(HERE/k) for k in code},dependencies=dependencies,
        public={k:sha(BASE/k) for k in paths},recipe=RECIPE,rounds=ROUNDS,primary='compact versus B',
        sourceOnly={k:sha(BASE/k) for k in ['research/phase5g/schema.json','research/phase1b/projection.py',
          'research/phase5c/extension/extract.js','research/deployment1/extension/scope.js','research/deployment1/build.cjs']},
        access=False,cutoffs=None,fitted=None,seed=20261223,draws=10000,targets=dict(fullFpr=.01,fullRecall=.9,accuracy=.95,coverage=.95),
        minPerClass=2000,minSubgroup=100,lightgbm='4.6.0',representation='rendered-topic-v1')
    dump(HERE/'lock.json',lock)
    (HERE/'lock.sha256').write_text(sha(HERE/'lock.json')+'\n',newline='\n')
