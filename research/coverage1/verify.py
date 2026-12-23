from replay import *
from inventory import inspect
import tempfile,subprocess,os
def run(*args):
    p=subprocess.run(args,capture_output=True,env=dict(os.environ,PYTHONDONTWRITEBYTECODE='1'))
    log=(p.stdout+p.stderr).decode('utf8','replace')
    if p.returncode:raise RuntimeError(log[-1200:])
    return log
def verify():
    os.chdir(HERE)
    with tempfile.TemporaryDirectory() as folder:
        out=Path(folder)
        replay(out)
        for k in ['summary.json','historical.csv']:need(sha(out/k)==sha(HERE/k))
        need(inspect()==get(HERE/'diagnostics.json'))
    python=run(sys.executable,'-B','-m','unittest','-v')
    node=run('node','--test','check.test.mjs')
    need('Ran 16 tests' in python and '# pass 7' in node and '# fail 0' in node)
    print('16 Python + 7 Node tests passed. Statistics reproduced.')
    return python+node
if __name__=='__main__':verify()
