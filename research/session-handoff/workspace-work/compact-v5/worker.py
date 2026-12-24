import sys,json,time,threading,os
from pathlib import Path
import psutil
p=Path(__file__).resolve().parent;root=p.parents[1];repo=root/'outputs/PhishGaurd-extension';out=root/'outputs/Compact_V5'
sys.path.insert(0,str(repo/'research/compact-v4'))
proc=psutil.Process(os.getpid());peak=proc.memory_info().rss;stop=threading.Event()
def monitor():
 global peak
 while not stop.is_set():
  peak=max(peak,proc.memory_info().rss);stop.wait(.01)
threading.Thread(target=monitor,daemon=True).start()
t=time.perf_counter()
from runtime import Encoder,transform,score,decision
model=json.loads((out/'v5.json').read_text());r=json.loads((out/'results.json').read_text())['models']['v5']['selection'];point=r['primary'] or r['diagnostic']
from url_views import views
encoder=Encoder(root/'outputs/Compact_V2/v6-fp32.onnx',root/'outputs/PhishGuard-public-model-recovery/v6.json')
print(json.dumps({'ready':True,'startupMs':(time.perf_counter()-t)*1000,'peak':peak}),flush=True)
for line in sys.stdin:
 try:
  d=json.loads(line)
  if d.get('stop'):
   print(json.dumps({'peak':max(peak,proc.memory_info().rss)}),flush=True);break
  t=time.perf_counter()
  prob=encoder.probability(d['url'])
  features=d['v4']
  if len(model['features'])>len(features)+1: features=features+views(encoder,d['url'],prob)
  v=score(model,transform(features,prob))
  print(json.dumps({'state':decision(v,point['low'],point['high']),'inferenceMs':(time.perf_counter()-t)*1000,'peak':peak}),flush=True)
 except Exception:print(json.dumps({'state':'unavailable'}),flush=True)
stop.set()
