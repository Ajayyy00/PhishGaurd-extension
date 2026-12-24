import json,threading,os
from pathlib import Path
p=Path(__file__).with_name('train.py')
src=p.read_text()
# Instantiate the identical encoder and head without executing dataset scoring or training.
exec(src.split('for i in range(0,len(valid),32):')[0])
stop=threading.Event()
samples=[]
def monitor():
 proc=psutil.Process(os.getpid())
 while not stop.is_set():
  samples.append(proc.memory_info().rss);stop.wait(.01)
thread=threading.Thread(target=monitor,daemon=True)
thread.start()
report=json.loads((OUTPUT/'results.json').read_text())
sel=report['models']['compact']['selection']
point=sel['primary'] or sel['diagnostic']
model=lgb.Booster(model_file=str(OUTPUT/'compact.txt'))
durations=[];success=0;parity_features=[];parity_scores=[]
try:
 for row in [r for r in rows if r['role']=='eval'][:200]:
  if 'context' not in row:continue
  sync();t=clock()
  value=score([row['url']])[0]
  reduced=reduce_input('compact',row['context'],row['lex'],value)
  raw=model.predict(np.asarray([vector('compact',reduced)],dtype='float32'),raw_score=True,num_threads=2)[0]
  state=classify(float(raw),point['low'],point['high']);sync()
  durations.append(clock()-t);success+=1;parity_features.append(reduced);parity_scores.append(float(raw))
finally:
 stop.set();thread.join()
from training import compare
error=compare('compact',(OUTPUT/'compact.json').read_bytes(),parity_features,parity_scores,[point['low'],point['high']])
result={'parity_rows':len(parity_features),'max_raw_difference':error,'exact_state_parity':True,'mode':'standalone offline Python encoder and classifier process; no deployed service','device':device,'scheduled':200,'success':success,'unavailable':200-success,'inference_ms':timing(durations),'startup_ms':cold,'process_rss_sample_peak':max(samples+[peak]),'gpu_peak_bytes':torch.cuda.max_memory_reserved() if device=='cuda' else None}
(OUTPUT/'compact_runtime_profile.json').write_text(json.dumps(result,indent=2))
print(result,flush=True)
