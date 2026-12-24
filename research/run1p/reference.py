import os, sys, json
from access import R, LOCK, require, enabled, scope, count as reserve
from inventory import inventory,load
def guard():return inventory(scope)
def modules():
    os.environ.update(HF_HUB_OFFLINE='1',TRANSFORMERS_OFFLINE='1',HF_HUB_DISABLE_TELEMETRY='1',
                      TOKENIZERS_PARALLELISM='false',USE_TF='0',USE_FLAX='0')
    sys.path[:0] = [str(R/k) for k in ('phase4adq','phase4adq2','phase1b','phase2','final_freeze')]
    from encoders import Stack, torch
    torch.set_num_threads(2)
    torch.manual_seed(20261213)
    return Stack, torch


def embedding(files):
    from types import SimpleNamespace
    Stack, torch = modules()
    from transformers import BertConfig, BertModel
    from safetensors.torch import load as tensors
    from tokenizers import Tokenizer
    cfg = BertConfig.from_dict(json.loads(load(files,'gte-config.json')))
    model = BertModel(cfg,add_pooling_layer=False)
    state = tensors(load(files,'gte-model.safetensors'))
    model.load_state_dict({k:v for k,v in state.items() if not k.startswith('pooler.') and k!='embeddings.position_ids'},strict=True)
    device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
    model.eval().to(device)
    if device.type=='cuda':
        model.half()
    stack = SimpleNamespace(model=model,device=device)
    tokenizer = Tokenizer.from_str(load(files,'gte-tokenizer.json').decode())
    tokenizer.no_truncation()
    tokenizer.no_padding()
    return lambda ids: Stack.embed(stack,[ids])[0], tokenizer, str(device)


def reference():
    files = guard()
    embed, tokenizer, device = embedding(files)
    import numpy as np
    import lightgbm as lgb
    import pickle
    import torch
    from safetensors.torch import load as tensor_load
    from tokenizers import Tokenizer
    from prepare import window
    from encoders import integers
    from models import scores
    from model_dq import score
    from fusion2 import predict
    from freeze import decide
    import importlib.util
    spec=importlib.util.spec_from_file_location('url_worker',R/'phase4ap/worker.py')
    worker=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(worker)
    worker.torch,worker.F,worker.Tokenizer,worker.load=torch,torch.nn.functional,Tokenizer,tensor_load
    c1=pickle.loads(load(files,'C1'))  # only after exact SHA-256 and local ACL check
    page=lgb.Booster(model_str=load(files,'F-tree').decode())
    tree=json.loads(load(files,'DQ2'))
    lock=json.loads(LOCK.read_bytes())
    models,toks={},{}
    for k in ('v6','v4'):
        bundle={n:load(files,n) for n in files if n.startswith(k+'.')}
        models[k]=worker.tensor_model(k,bundle)
        cfg=json.loads(bundle[k+'.json'])
        if k=='v6':
            cfg['model']['merges']=[' '.join(v) for v in cfg['model']['merges']]
        t=Tokenizer.from_str(json.dumps(cfg))
        t.no_padding()
        t.enable_truncation(max_length=512 if k=='v6' else 64)
        toks[k]=t
    count=0

    def run(u,proj,b,actual):
        nonlocal count
        count+=1
        require(enabled() and count<=20)
        reserve('references')
        ids={k:t.encode(u).ids for k,t in toks.items()}
        ids['gte']=integers(window(tokenizer.encode(b['text'],add_special_tokens=False).ids))
        vec=embed(ids['gte'])
        arr={k:np.asarray(m([u])[0],dtype='f4') for k,m in models.items()}
        arr.update(context=np.asarray([b['features']],dtype='f4'),gte=vec[None,:])
        x=scores(c1,dict(text=[proj['text']],lex=np.asarray([proj['lex']],dtype='f4')))[0]
        y=score('F-tree',arr,page)[0]
        z=predict(tree,np.array([[x,y]]))[0]
        margins=list(map(float,(x,y,z)))
        B,reason=decide(margins,lock['points'],lock['limits'],True)
        out=dict(available=bool(actual),device=device,expected=B,reason=reason)
        if actual:
            require(len(actual['gte'])==384)
            ref=vec.astype('float64')
            obs=np.array(actual['gte'],dtype='float64')
            cosine=float(np.dot(ref,obs)/(np.linalg.norm(ref)*np.linalg.norm(obs)))
            out.update(cosine=cosine,urlDiff={k:abs(float(arr[k][0])-actual[k]) for k in ('v4','v6')},
                       agreement=actual['B']==B,reasonMatch=actual['why']==reason,
                       tokens={k:v==actual['ids'][k] for k,v in ids.items()},
                       maxAbs=float(np.abs(vec-np.array(actual['gte'])).max()),
                       marginDiff=[abs(a-b) for a,b in zip(actual['margins'],margins)])
        return dict(parity=out)
    return run
