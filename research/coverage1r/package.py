from integrity import HERE,verify,sha as digest
from pathlib import Path
import zipfile,datetime,subprocess,io,sys,os,csv,tempfile,re,hashlib,json
BASE=HERE.parents[1]
def need(x):
    if not x:raise ValueError('package check')
def sha(p):return digest(p.read_bytes())
def git(*args):return subprocess.check_output(['git',*args],cwd=BASE).decode().strip()
def package():
    need(git('branch','--show-current')=='optimize')
    lock=verify((HERE/'lock.sha256').read_text().strip())
    need(git('rev-parse','HEAD^')==lock['parent'])
    need(not git('status','--porcelain','--','research/coverage1r'))
    paths=set(git('ls-files','--','research/coverage1r').splitlines())
    for k in lock['files']:
        paths.add((HERE/k).resolve().relative_to(BASE).as_posix())
    paths.update('research/coverage1r/'+name for name in ['attempt2.log','final.log'])
    gallery='screenshot/Coverage1Repair_20261223-092243/'
    images=json.loads((BASE/gallery/'manifest.json').read_bytes())
    need(len(images)==7)
    for r in images:
        need(re.fullmatch(r'\d\d\.png',r['file']))
        p=BASE/gallery/r['file']
        need(sha(p)==r['sha256'] and p.stat().st_size==r['bytes'])
    paths.update(gallery+k for k in ['manifest.json','index.html',*[r['file'] for r in images]])
    content={'CHECKPOINT.txt':(git('rev-parse','HEAD')+'\n').encode(),
       'README.md':('[Repair report](research/coverage1r/REPORT.md) | [Evidence](%sindex.html)\n\nRun python -B verify.py in research/coverage1r. Public checks only. No fitted candidates.\n'%gallery).encode()}
    for k in paths:
        p=BASE/k
        need(p.resolve()==p and p.is_relative_to(BASE) and p.is_file() and k not in content)
        need(p.suffix in {'.js','.mjs','.cjs','.py','.json','.log','.csv','.md','.sha256','.png','.html'} or p.name in {'.gitattributes','.gitignore'})
        need(k.endswith('/profile.mjs') or not re.search(r'(^|/)(grant|approval|private|runtime|dist|profile|authorization)(\.|/|$)',k,re.I))
        b=p.read_bytes()
        if p.suffix=='.png':need(b[:8]==bytes.fromhex('89504e470d0a1a0a'))
        else:
            text=b.decode('utf8')
            need(not re.search(r'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----|gh[pousr]_[\w-]{30,}|Bearer [a-zA-Z0-9_.-]{20,}|AKIA[0-9A-Z]{16}',text))

        content[k]=b
    stream=io.StringIO()
    w=csv.writer(stream,lineterminator='\n')
    w.writerow(['path','bytes','sha256'])
    for k,b in sorted(content.items()):w.writerow([k,len(b),digest(b)])
    content['MANIFEST.csv']=stream.getvalue().encode()
    path=BASE.parent/'reviews'/datetime.datetime.now().strftime('phishguard-coverage1-repair-review-%Y%m%d-%H%M%S.zip')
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
        subprocess.run([sys.executable,'-B','verify.py',*sys.argv[1:]],cwd=root/'research/coverage1r',check=True)
    print(path,path.stat().st_size,sha(path),'manifest',len(content)-1,'CRC',len(content),'manifest SHA',digest(content['MANIFEST.csv']))
if __name__=='__main__':package()
