"""No Windows installation. One private-to-this-process toy proof, immediately discarded."""
import tempfile,os,hmac,time,subprocess,secrets,sys,json,struct
from pathlib import Path
base=Path(__file__).resolve().parents[1]
host=base/'companion/Host.cs'
origin='chrome-extension://'+json.loads((base/'identity.json').read_bytes())['id']
with tempfile.TemporaryDirectory() as d:
    root=Path(d)
    exe=root/'probe.exe'
    subprocess.run([os.environ['WINDIR']+r'\Microsoft.NET\Framework64\v4.0.30319\csc.exe','/nologo','/target:exe','/out:'+str(exe),str(host)],check=True)
    def run(site=origin+'/',data=b'{"op":"session"}'):
        return subprocess.run([str(exe),site],input=struct.pack('<I',len(data))+data,capture_output=True,timeout=4)
    assert run().returncode==2
    seed=secrets.token_bytes(32)
    (root/'seed').write_bytes(seed)
    (root/'clearance').touch()
    (root/'end').write_text(str(int(time.time())+90))
    assert run('https://alder.test/').returncode==1 and run(data=b'{}').returncode==3
    if time.localtime()[:3]<(2027,1,7):
        r=run()
        assert r.returncode==0 and len(r.stdout)==struct.unpack('<I',r.stdout[:4])[0]+4
        t=json.loads(r.stdout[4:])
        assert hmac.compare_digest(t['key'],hmac.digest(seed,(origin+t['exp']).encode(),'sha256').hex())
    (root/'CLOSED').touch()
    assert run().returncode==2
print('Standalone native bridge checks passed. No registry entry created.')
