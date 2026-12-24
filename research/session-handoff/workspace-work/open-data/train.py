"""Exploratory paired fit; archived input only. No production model host."""
import os,sys,json,time,math,hashlib,statistics
from pathlib import Path
from collections import Counter
BASE=Path(__file__).resolve().parent
ROOT=BASE.parents[1]
REPO=ROOT/'outputs/PhishGaurd-extension'
MODELS=ROOT/'outputs/PhishGuard-public-model-recovery'
OUTPUT=ROOT/'outputs/Open_Data_Experiment'
OUTPUT.mkdir(exist_ok=True)
sys.path.insert(0,str(REPO/'research/coverage1r'))
import numpy as np
import lightgbm as lgb
from candidate import reduce_input,vector,names,RECIPE,ROUNDS,export,classify
from metrics import select,metrics,paired
import psutil
# Use the installed CPU/GPU PyTorch package; other dependencies come from experiment venv.
sys.path.append(str(Path(sys.base_prefix)/'Lib/site-packages'))
os.environ['HF_HUB_OFFLINE']='1'
os.environ['TRANSFORMERS_OFFLINE']='1'
os.environ['TOKENIZERS_PARALLELISM']='false'
import torch
from torch import nn
from safetensors.torch import load_file
from tokenizers import Tokenizer
from transformers import ModernBertConfig,ModernBertModel
torch.set_num_threads(2)
device='cuda' if torch.cuda.is_available() else 'cpu'
clock=lambda:time.perf_counter()*1000
peak=0
def sample():
 global peak
 peak=max(peak,psutil.Process().memory_info().rss)
def timing(values):
 a=sorted(values)
 if not a:return None
 return dict(n=len(a),p50=a[math.ceil(len(a)*.5)-1],p95=a[math.ceil(len(a)*.95)-1],max=a[-1])
def get_encoder():
 cfg=json.loads((BASE/'v6-config.json').read_text())
 cfg['global_rope_theta']=cfg['rope_parameters']['full_attention']['rope_theta']
 cfg['local_rope_theta']=cfg['rope_parameters']['sliding_attention']['rope_theta']
 config=ModernBertConfig(**cfg)
 config._attn_implementation='sdpa'
 net=ModernBertModel(config)
 net.load_state_dict(load_file(str(MODELS/'v6.encoder')),strict=True)
 return net.eval().to(device)
class Head(nn.Module):
 def __init__(self):
  super().__init__()
  self.in_norm=nn.LayerNorm(512);self.in_proj=nn.Sequential(nn.Linear(512,256),nn.GELU())
  self.res_norm=nn.LayerNorm(256);self.res_dense1=nn.Linear(256,512);self.res_dense2=nn.Linear(512,256)
  self.out_norm=nn.LayerNorm(256);self.classifier=nn.Linear(256,2)
 def forward(self,hs,mask):
  u=hs[:,0];v=(hs*mask[...,None]).sum(1)/mask.sum(1,keepdim=True)
  x=self.in_proj(self.in_norm(torch.cat([u,v,torch.abs(u-v),u*v],dim=-1)))
  x=x+self.res_dense2(torch.nn.functional.gelu(self.res_dense1(self.res_norm(x))))
  return self.classifier(self.out_norm(x))
start=clock()
enc=get_encoder()
head=Head();head.load_state_dict({k.removeprefix('head.'):v for k,v in load_file(str(MODELS/'v6.head')).items()},strict=True);head.eval().to(device)
tokenizer=Tokenizer.from_file(str(MODELS/'v6.json'));tokenizer.enable_truncation(max_length=512);tokenizer.enable_padding(pad_id=3,pad_token='[PAD]')
for _wait in range(120):
 if (BASE/'extraction.json').is_file():break
 time.sleep(5)
else:raise RuntimeError('extraction incomplete')
rows=[json.loads(x) for x in (BASE/'features.ndjson').read_text().splitlines()]
valid=[r for r in rows if 'context' in r]
print('Encoder initialized',device,'valid',len(valid),flush=True)
cold=clock()-start;sample()
def sync():
 if device=='cuda':torch.cuda.synchronize()
@torch.inference_mode()
def score(urls):
 encodings=tokenizer.encode_batch([u.lower() for u in urls])
 ids=torch.tensor([e.ids for e in encodings],device=device)
 mask=torch.tensor([e.attention_mask for e in encodings],device=device)
 assert all(e.ids[0]==1 and e.ids[sum(e.attention_mask)-1]==2 for e in encodings)
 hs=enc(input_ids=ids,attention_mask=mask).last_hidden_state.float()
 return torch.softmax(head(hs,mask),dim=-1)[:,1].cpu().tolist()
for i in range(0,len(valid),32):
 chunk=valid[i:i+32]; probs=score([r['url'] for r in chunk])
 for r,p in zip(chunk,probs,strict=True):r['v6']=p
 if i%512==0:print('v6 scores',i,flush=True)
 sample()
# No model selection on evaluation, and no row repair or fallback with missing evidence.
res={'device':device,'torch':torch.__version__,'encoder_startup_ms':cold,'enrollment':json.loads((BASE/'enrollment.json').read_text()),'extraction':json.loads((BASE/'extraction.json').read_text()),'extract_ms':timing([r['ms'] for r in rows]),'models':{},'targets':{'coverage':.95,'accuracy':.95,'recall':.90,'fpr':.01,'extraction_p95_ms':25,'validated_p95_ms':320,'service_peak_bytes':300000000}}
predictions={}
for kind in ['plain','compact']:
 def feature(r):
  return reduce_input(kind,r['context'],r['lex'],r.get('v6'))
 def matrix(rr):
  return np.asarray([vector(kind,feature(r)) for r in rr],dtype='float32')
 fit=[r for r in valid if r['role']=='fit']
 assert len(set(r['label'] for r in fit))==2
 train=lgb.Dataset(matrix(fit),label=[r['label'] for r in fit],feature_name=names(kind))
 model=lgb.train(dict(RECIPE),train,num_boost_round=ROUNDS)
 native=model.model_to_string()
 portable=export(model,kind)
 (OUTPUT/f'{kind}.txt').write_bytes(native.encode('utf8'))
 (OUTPUT/f'{kind}.json').write_text(json.dumps(portable,separators=(',',':')))
 conf={}
 for role in ['cut','eval']:
  rr=[r for r in rows if r['role']==role]
  okay=[r for r in rr if 'context' in r]
  scores=dict(zip([r['id'] for r in okay],model.predict(matrix(okay),raw_score=True).tolist(),strict=True))
  y=[r['label'] for r in rr];s=[scores.get(r['id'],'unavailable') for r in rr]
  if role=='cut':
   points=select(y,s,'cut');p=points['primary'] or points['diagnostic']
   conf['selection']=points
   conf['primary_feasible']=points['primary'] is not None
   if p is None: raise RuntimeError('no diagnostic point')
  else:
   states=[classify(v,p['low'],p['high']) if isinstance(v,float) else v for v in s]
   conf['evaluation']=metrics(y,states);predictions[kind]=(y,states,[r['id'] for r in rr])
   score_times=[];encoder_times=[]
   for r in okay[:200]:
    if kind=='compact':
     sync();t=clock();score([r['url']]);sync();encoder_times.append(clock()-t)
    t=clock();model.predict(matrix([r]),raw_score=True,num_threads=2);score_times.append(clock()-t)
   conf['numeric_ms']=timing(score_times);conf['encoder_ms']=timing(encoder_times)
   conf['model_bytes']=len(native.encode());conf['portable_bytes']=(OUTPUT/f'{kind}.json').stat().st_size
   sample();conf['offline_process_peak_bytes']=peak
   print(kind,'primary feasible:',conf['primary_feasible'],'evaluation:',conf['evaluation'],flush=True)
 res['models'][kind]=conf
y,a,ids=predictions['plain'];yy,b,j=predictions['compact'];assert y==yy and ids==j
res['paired_plain_compact']=paired(y,a,b,ids)
(OUTPUT/'results.json').write_text(json.dumps(res,indent=2))
print('Done',flush=True)
