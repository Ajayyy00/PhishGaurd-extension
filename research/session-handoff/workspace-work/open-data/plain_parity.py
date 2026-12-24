import json,sys
from pathlib import Path
import numpy as np
import lightgbm as lgb
p=Path(__file__).resolve().parent
out=p.parents[1]/'outputs/Open_Data_Experiment'; repo=p.parents[1]/'outputs/PhishGaurd-extension'
sys.path.insert(0,str(repo/'research/coverage1r'))
from candidate import reduce_input,vector
from training import compare
rows=[json.loads(x) for x in (p/'features.ndjson').read_text(encoding='utf8').splitlines()]
inputs=[reduce_input('plain',r['context'],r['lex']) for r in rows if r['role']=='eval' and 'context' in r]
model=lgb.Booster(model_file=str(out/'plain.txt'))
pred=model.predict(np.asarray([vector('plain',x) for x in inputs],dtype='float32'),raw_score=True).tolist()
points=json.loads((out/'results.json').read_text())['models']['plain']['selection'];point=points['primary'] or points['diagnostic']
error=compare('plain',(out/'plain.json').read_bytes(),inputs,pred,[point['low'],point['high']])
(out/'plain_parity.json').write_text(json.dumps(dict(rows=len(inputs),max_raw_difference=error,exact_state_parity=True),indent=2))
print('Plain parity',len(inputs),error,flush=True)
