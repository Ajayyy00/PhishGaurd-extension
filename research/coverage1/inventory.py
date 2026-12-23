"""Supplementary public metadata checks. No row inputs or weights."""
from replay import *
def inspect():
    root=BASE/'evidence'
    d=get(HERE/'lock.json')
    for k,v in {**d['sourceOnly'],**d['dependencies']}.items():
        if (BASE/k).is_file():need(sha(BASE/k)==v)
    ledger=get(root/'phase4adq2/protocol.json')['pins']
    for k in ('inventory','grouping','eligibility'):
        key='evidence/phase4adq2/'+k+'.json'
        need(sha(BASE/key)==ledger[key])
    inv=get(root/'phase4adq2/inventory.json')
    need(inv['hashes']['F-tree']==get(root/'phase4adq/lock.json')['models']['F-tree']['sha256'])
    import ast
    tree=ast.parse((BASE/'research/phase4adq/semantic.py').read_text('utf8'))
    source=next(n for n in tree.body if isinstance(n,ast.Assign) and n.targets[0].id=='FEATURES')
    need(source.value.args[0].func.value.value.split()==get(HERE/'schema.json')['context'])
    if (BASE/'research/phase5g/schema.json').exists():
        schema=get(BASE/'research/phase5g/schema.json')
        contract=get(HERE/'schema.json')
        need(contract['context']==schema['features'] and contract['lexical']==schema['names'])
    checks={}
    for role in ['E','V','W','Comp']:
        f=root/f'phase4adq2/diagnostic-{role}.json'
        diag=get(f)
        need(diag['role']==role and diag['lock']==sha(root/'phase4adq2/lock.json'))
        ac=diag['ablations']
        original=get(root/f'phase4adq2/results-{role}.json')['groups']['overall']['primary']['F-tree']
        for k in ('n','counts','tp','fp','tn','fn'):need(original[k]==ac['full']['rates'][k])
        key='evidence/phase4adq/validation-'+role+'.json'
        prior=get(BASE/key)
        need(sha(BASE/key)==ledger[key] and prior['lock']==sha(root/'phase4adq/lock.json'))
        later=get(root/f'phase4adq2/results-{role}.json')['groups']['overall']['primary']
        for model in ['C1','F-tree','v6','v4']:
            need(model in inv['saved_scores'][role])
            for field in ['tp','fp','tn','fn','missing','counts']:
                need(prior['groups']['overall']['primary'][model][field]==later[model][field])
        checks[role]=dict(hash=sha(f),ablation={k:[v['rates']['tp'],v['rates']['fp'],v['flips'],v['max_margin_diff']] for k,v in ac.items()})
    return checks
if __name__=='__main__':dump(HERE/'diagnostics.json',inspect())
