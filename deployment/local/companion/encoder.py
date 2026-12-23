from access import *
from types import SimpleNamespace
def isolated(torch):
    F = torch.nn.functional
    def check(ok, _):
        require(ok)

    class Stack:
        @torch.inference_mode()
        def embed(self,ids):
            n=max(map(len,ids))
            check(n<=512 and all(t[0]==101 and t[-1]==102 for t in ids),'embedding input')
            x=torch.tensor([t+[0]*(n-len(t)) for t in ids],device=self.device)
            mask=torch.arange(n,device=self.device)[None,:]<torch.tensor([len(t) for t in ids],device=self.device)[:,None]
            h=self.model(input_ids=x,attention_mask=mask).last_hidden_state.float()
            pooled=(h*mask.unsqueeze(-1)).sum(1)/mask.sum(1,keepdim=True)
            return F.normalize(pooled,p=2,dim=1).cpu().numpy()
    return Stack



def init(sample,enabled=enabled,arm=arm):
    require(enabled())
    os.environ.update(HF_HUB_OFFLINE='1',TRANSFORMERS_OFFLINE='1',HF_HUB_DISABLE_TELEMETRY='1',
                     TOKENIZERS_PARALLELISM='false',USE_TF='0',USE_FLAX='0',CUDA_CACHE_DISABLE='1')
    import torch
    sample("torch")
    torch.set_num_threads(2)
    torch.manual_seed(20261213)
    from transformers import BertConfig,BertModel
    from safetensors.torch import load
    sample("bert")
    def read(k):
        require(enabled())
        p=STORE/'v3-phase4adq'/k
        require(p.resolve()==p)
        return vet(k,p.read_bytes())
    cfg=BertConfig.from_dict(json.loads(read('gte-config.json')))
    model=BertModel(cfg,add_pooling_layer=False)
    sample("model")
    state=load(read('gte-model.safetensors'))
    model.load_state_dict({k:v for k,v in state.items() if not k.startswith('pooler.') and k!='embeddings.position_ids'},strict=True)
    sample("loaded")
    del state
    require(torch.cuda.is_available())
    device=torch.device('cuda')
    model.eval().to(device)
    model.half()
    sample("cuda")
    # Authenticate the same three inputs. The browser already supplies token IDs.
    raw=read('gte-tokenizer.json')
    if arm()=='reference':
        from tokenizers import Tokenizer
        tokenizer=Tokenizer.from_str(raw.decode())
        tokenizer.no_truncation()
        tokenizer.no_padding()
    del raw
    sample("tokenizer-check")
    stack=SimpleNamespace(model=model,device=device)
    run=isolated(torch).embed
    return lambda ids:run(stack,[ids])[0].tolist()
