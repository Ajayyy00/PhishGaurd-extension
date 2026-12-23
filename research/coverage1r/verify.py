"""Offline verification. Exit codes and an explicit TAP plan, no prose matching."""
import os,sys,subprocess,json,re
from integrity import HERE,verify
def run(cwd,*args):
    p=subprocess.run(args,cwd=cwd,env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1'),
                     stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
    text=p.stdout.decode('utf8','replace')
    print(text.replace("\r\n","\n"),flush=True)
    p.check_returncode()
    return text
def main(nodes):
    h=(HERE/'lock.sha256').read_text().strip()
    lock=verify(h)
    print('Verified',h,len(lock['files']),'files')
    import importlib.metadata as meta
    for name,version in lock['runtime'].items():
        if meta.version(name)!=version:raise ValueError('runtime drift '+name)
    for folder in [HERE.parent/'coverage1',HERE]:
        run(folder,sys.executable,'-B','-m','unittest','-v')
    run(HERE.parent/'coverage1',sys.executable,'-B','-c','from inventory import *;need(inspect()==get(HERE/"diagnostics.json")); print("historical inventory matched")')
    for node in nodes or ['node']:
        run(HERE,node,'--version')
        s=run(HERE,node,'--test','--test-reporter=tap','check.test.mjs','plain.test.mjs')
        planned=re.findall(r'^1\.\.(\d+)\s*$',s,re.M)
        if planned!=[str(lock['node_tests'])] or re.search(r'^not ok|^ok [^\n]*# (SKIP|TODO)\b',s,re.M|re.I):
            raise ValueError('incomplete TAP run')
if __name__=='__main__':main(sys.argv[1:])
