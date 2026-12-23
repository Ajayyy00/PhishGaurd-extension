"""Build a local review by explicit path. Never traverse private directories."""
from pathlib import Path
import zipfile,datetime,subprocess,io,sys,os,csv,tempfile,re,hashlib
from replay import BASE,HERE,need,get,sha
def git(*args):return subprocess.check_output(['git',*args],cwd=BASE).decode().strip()
def digest(b):return hashlib.sha256(b).hexdigest()
def package():
    need(git('branch','--show-current')=='optimize')
    lock=get(HERE/'lock.json')
    need(git('merge-base',lock['parent'],'HEAD')==lock['parent'])
    need(not git('status','--porcelain','--','research/coverage1'))
    paths=git('ls-files','--','research/coverage1').splitlines()
    paths+=list(lock['public'])
    paths+=[k for k in lock['dependencies'] if k.startswith('research/') and k not in paths]
    paths+=['research/phase4e/features.mjs','research/deployment1/FINAL_DEPLOYMENT_REPORT.md',
        'research/phase4adq2/evaluate2.py','research/phase4adq2/diagnostics2.py','research/phase4adq/roles.py',
        'evidence/phase4adq/roles.json','evidence/phase4adq2/inventory.json','evidence/phase4adq2/grouping.json']
    paths+=['evidence/'+k+'-'+role+'.json' for role in ('E','V','W','Comp') for k in ('phase4adq/validation','phase4adq2/diagnostic')]
    paths+=['research/coverage1/'+name+'.log' for name in ['python-1','python-2','python-3','node-1','node-2','regression','offline-1797996309957']]
    gallery='screenshot/Coverage1_20261223-084700/'
    manifest=get(BASE/gallery/'manifest.json')
    need(len(manifest)==13)
    for r in manifest:
        need(re.fullmatch(r'\d\d\.png',r['file']))
        p=BASE/gallery/r['file']
        need(sha(p)==r['sha256'] and p.stat().st_size==r['bytes'])
    paths+=[gallery+k for k in ['manifest.json','index.html',*[r['file'] for r in manifest]]]
    content={'CHECKPOINT.txt':(git('rev-parse','HEAD')+'\n').encode(),
        'README.md':b'[Report](research/coverage1/REPORT.md) | [Offline evidence gallery](screenshot/Coverage1_20261223-084700/index.html)\n\nRun python -B verify.py from research/coverage1 with NumPy and Node. No weights or private inputs. Original public regression logs are separate from the extracted tests.\n'}
    for k in paths:
        p=BASE/k
        need(p.resolve()==p and p.is_relative_to(BASE) and p.is_file() and k not in content)
        need(p.suffix in {'.js','.mjs','.cjs','.py','.json','.log','.csv','.md','.sha256','.png','.html'} or p.name in {'.gitattributes','.gitignore'})
        need(k=='research/coverage1/profile.mjs' or not re.search(r'(^|/)(grant|approval|private|runtime|dist|profile|authorization)(\.|/|$)',k,re.I))
        b=p.read_bytes()
        if p.suffix=='.png':need(b[:8]==bytes.fromhex('89504e470d0a1a0a'))
        else:
            text=b.decode('utf8')
            need(not re.search(r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----|gh[pousr]_[\w-]{30,}|Bearer [a-zA-Z0-9_.-]{20,}|AKIA[0-9A-Z]{16}',text))
            if k.endswith('.log'):b=text.replace(str(BASE),'<checkout>').encode()
        content[k]=b
    stream=io.StringIO()
    w=csv.writer(stream,lineterminator='\n')
    w.writerow(['path','bytes','sha256'])
    for k,b in sorted(content.items()):w.writerow([k,len(b),digest(b)])
    content['MANIFEST.csv']=stream.getvalue().encode()
    path=BASE.parent/'reviews'/datetime.datetime.now().strftime('phishguard-coverage1-review-%Y%m%d-%H%M%S.zip')
    with zipfile.ZipFile(path,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=7) as z:
        for k,b in sorted(content.items()):z.writestr(k,b)
    with zipfile.ZipFile(path) as z,tempfile.TemporaryDirectory() as td:
        need(z.testzip() is None and len(z.namelist())==len(content) and set(z.namelist())==set(content))
        z.extractall(td)
        root=Path(td)
        need((root/'MANIFEST.csv').read_bytes()==content['MANIFEST.csv'])
        for row in csv.DictReader(stream.getvalue().splitlines()):
            p=root/row['path']
            need(p.stat().st_size==int(row['bytes']) and sha(p)==row['sha256'])
        subprocess.run([sys.executable,'-B','verify.py'],cwd=root/'research/coverage1',check=True)
    print(path,path.stat().st_size,sha(path),'manifest',len(content)-1,'CRC',len(content),'manifest SHA',digest(content['MANIFEST.csv']))
if __name__=='__main__':package()
