"""Public release construction only. Sign-off must pin the resulting hash externally."""
from integrity import HERE,sha
import json
def freeze():
    old=HERE.parent/'coverage1'
    before=json.loads((old/'lock.json').read_bytes())
    parents={**before['public'],**before['dependencies'],**before['sourceOnly']}
    for n in ['inventory','grouping']:
        name='evidence/phase4adq2/'+n+'.json'
        parents[name]=json.loads((HERE.parents[1]/'evidence/phase4adq2/protocol.json').read_bytes())['pins'][name]
    for name in ('research/phase4e/features.mjs','research/deployment1/MODEL_DEPLOYMENT_RIGHTS.md',
        'HTML_FEATURE_AND_DATA_AUDIT.md','DATASET_REGISTRY.md','PHASE4AR_AUDIT.md','PHASE4ADQ3_DATA_AND_MODEL_COMPARISON.md'):
        parents[name]=sha((HERE.parents[1]/name).read_bytes())
    for role in ('E','V','W','Comp'):
        for base in ('phase4adq/validation','phase4adq2/diagnostic'):
            name='evidence/'+base+'-'+role+'.json'
            parents[name]=sha((HERE.parents[1]/name).read_bytes())
    for k,v in parents.items():
        if sha((HERE.parents[1]/k).read_bytes())!=v:raise ValueError(k)
    sources=[p for p in HERE.iterdir() if p.suffix in ('.py','.mjs','.cjs') or p.name in ('PROTOCOL.md','schema.json','B.json','SOURCES.md','browser1.log','reproduce.log','initial-node.log','attempt1.log','attempt2.log','CONTRACT.md')]
    files={p.name:sha(p.read_bytes()) for p in sources}
    for p in old.iterdir():
        if p.suffix in ('.py','.mjs','.json','.csv','.sha256','.cjs') or p.name=='PROTOCOL.md':
            files['../coverage1/'+p.name]=sha(p.read_bytes())
    files.update({'../../'+k:v for k,v in parents.items()})
    for k in ('schema.json','PROTOCOL.md','metrics.py','controls.py'):
        if files[k]!=before['code'][k]:raise ValueError(k)
    fr=json.loads((HERE.parents[1]/'evidence/final_freeze/lock.json').read_bytes())
    if json.loads((HERE/'B.json').read_bytes())!={k:fr[k] for k in ['points','limits']}:raise ValueError('B')
    result=dict(files=files,parent='2b3591e3fe8a70868126413ad42dd1a8b60e5408',access=False,
        recipe=before['recipe'],targets=before['targets'],node_tests=12,representation=before['representation'],
        fitted=None,cutoffs=None,observer='d60d1dbf83a9c3bef44cf41deb608089fad00e7a016ad1ab99c12dd918222d87',
        minimum=2000,draws=10000,rounds=120,runtime=dict(lightgbm='4.6.0',numpy='1.26.3',cryptography='46.0.7'),
        resources=dict(extraction=25,validated=320,backend=300000000))
    data=(json.dumps(result,indent=2,sort_keys=True)+'\n').encode()
    (HERE/'lock.json').write_bytes(data)
    (HERE/'lock.sha256').write_bytes((sha(data)+'\n').encode())
    print(sha(data))
if __name__=='__main__':freeze()
