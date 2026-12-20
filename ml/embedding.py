"""GTE-small reference integration. Public builds have no authority provider."""
import json
import os
from types import SimpleNamespace


def require(ok):
    if not ok:
        raise PermissionError("GTE not authorized or unsupported")


def load_verified(name):
    # No private path, environment switch, implicit download or previous grant.
    # An independently reviewed broker must verify rights, session, size and hash.
    raise PermissionError("Model access closed")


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



def embedding():
    config=load_verified("gte-config.json")
    os.environ.update(HF_HUB_OFFLINE='1', TRANSFORMERS_OFFLINE='1', HF_HUB_DISABLE_TELEMETRY='1',
                      TOKENIZERS_PARALLELISM='false', USE_TF='0', USE_FLAX='0')
    import torch
    torch.set_num_threads(2)
    torch.manual_seed(20261213)
    require(torch.cuda.is_available())
    from transformers import BertConfig, BertModel
    from safetensors.torch import load as tensors
    from tokenizers import Tokenizer
    Stack=isolated(torch)
    cfg=BertConfig.from_dict(json.loads(config))
    model=BertModel(cfg, add_pooling_layer=False)
    state=tensors(load_verified('gte-model.safetensors'))
    model.load_state_dict({k:v for k,v in state.items() if not k.startswith('pooler.')
                           and k!='embeddings.position_ids'}, strict=True)
    device=torch.device('cuda')
    model.eval().to(device)
    model.half()
    stack=SimpleNamespace(model=model,device=device)
    tokenizer=Tokenizer.from_str(load_verified('gte-tokenizer.json').decode())
    tokenizer.no_truncation()
    tokenizer.no_padding()
    return lambda ids: Stack.embed(stack,[ids])[0], tokenizer, str(device)
