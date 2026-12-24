from pathlib import Path
import sys,json, numpy as np
p=Path(__file__).resolve().parent
old=p.parent/'open-data'/'train.py'
src=old.read_text(encoding='utf-8-sig').split('start=clock()')[0]
exec(src.replace("device='cuda' if torch.cuda.is_available() else 'cpu'","device='cpu'").replace("config._attn_implementation='sdpa'","config._attn_implementation='eager'"))
import onnx,onnxruntime as ort
enc=get_encoder()
head=Head(); head.load_state_dict({k.removeprefix('head.'):v for k,v in load_file(str(MODELS/'v6.head')).items()},strict=True);head.eval()
class Pipeline(nn.Module):
 def forward(self,ids,mask):
  h=enc(input_ids=ids,attention_mask=mask).last_hidden_state.float()
  return torch.softmax(head(h,mask),dim=-1)[:,1]
class Wrapper(nn.Module):
 def __init__(self):
  super().__init__();self.encoder=enc;self.head=head
 def forward(self,ids,mask):
  h=self.encoder(input_ids=ids,attention_mask=mask).last_hidden_state.float()
  return torch.softmax(self.head(h,mask),dim=-1)[:,1]
net=Wrapper().eval()
ids=torch.tensor([[1,271,267,479,2]])
mask=torch.ones_like(ids)
target=ROOT/'outputs/Compact_V2';target.mkdir(exist_ok=True)
graph=target/'v6-fp32.onnx'
torch.onnx.export(net,(ids,mask),str(graph),input_names=['ids','mask'],output_names=['probability'],dynamic_axes={'ids':{0:'batch',1:'length'},'mask':{0:'batch',1:'length'},'probability':{0:'batch'}},opset_version=17)
onnx.checker.check_model(str(graph))
opts=ort.SessionOptions();opts.intra_op_num_threads=2;opts.inter_op_num_threads=1
sess=ort.InferenceSession(str(graph),sess_options=opts,providers=['CPUExecutionProvider'])
tok=Tokenizer.from_file(str(MODELS/'v6.json'));tok.no_padding();tok.enable_truncation(max_length=512)
urls=['https://example.test/','https://example.test/login','https://example.test/'+('long-path/'*100),'http://xn--bcher-kva.example/verify','https://example.test/account/reset?x=y']
errors=[]
for u in urls:
 x=np.array([tok.encode(u).ids],dtype=np.int64);m=np.ones_like(x)
 with torch.inference_mode(): a=net(torch.from_numpy(x),torch.from_numpy(m)).numpy()
 b=sess.run(None,{'ids':x,'mask':m})[0];errors.append(float(np.max(np.abs(a-b))))
print('ONNX parity',errors,flush=True)
(target/'onnx-parity.json').write_text(json.dumps({'max_probability_error':max(errors),'synthetic_cases':len(errors),'passed':max(errors)<1e-4,'bytes':graph.stat().st_size},indent=2))
assert max(errors)<1e-4
