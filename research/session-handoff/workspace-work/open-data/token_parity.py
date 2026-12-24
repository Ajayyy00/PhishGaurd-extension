import json,subprocess
from pathlib import Path
from tokenizers import Tokenizer
p=Path(__file__).resolve().parent
t=Tokenizer.from_file(str(p.parents[1]/'outputs/PhishGuard-public-model-recovery/v6.json'))
t.no_padding();t.enable_truncation(max_length=512)
urls=['https://example.test/login','http://a.example.test/','https://xn--bcher-kva.example/account','https://example.test/path%20with%20spaces','https://127.0.0.1:18571/verify','https://example.test/A-B_C']
b=json.loads(subprocess.check_output(['node','token_parity.mjs'],cwd=p,input=json.dumps(urls).encode()))
a=[t.encode(u).ids for u in urls]
print('URL tokenizer parity:',sum(x==y for x,y in zip(a,b)),len(a))
assert a==b
