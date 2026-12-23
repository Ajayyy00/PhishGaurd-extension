import sys,time,tempfile,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'companion'))
import persistent as p
from unittest.mock import patch
class Install(unittest.TestCase):
    def data(self):
        return dict(purpose='persistent-local-v1',independent=True,rights=True,reference='repaired-cuda',
            origins=['https://shop.example'],end=int(time.time())+1000,build=p.sha((p.HERE/'benchmarks/build.json').read_bytes()),
            pins=p.sha((p.R/'run1p/public-pins.json').read_bytes()))
    def test_provision(self):
        d=p.validate(self.data())
        scripts=dict(p.public(d))
        for f in ('worker.js','observer.js'):
            self.assertEqual(scripts[f].count(b'https://shop.example'),1)
            self.assertNotIn(b'alder.test',scripts[f])
    def test_scope(self):
        for k,x in [('purpose','fixture'),('rights',1),('independent',False),('end',0),('pins',''),('build',''),('reference','ort')]:
            with self.assertRaises(PermissionError):p.validate(dict(self.data(),**{k:x}))
        for url in ['*','https://*.example','http://localhost','https://x.test','http://127.0.0.1','http://site.example?a=b']:
            with self.assertRaises(PermissionError):p.validate(dict(self.data(),origins=[url]))
    def test_denied(self):
        with tempfile.TemporaryDirectory() as d,patch.object(p,'PERMIT',Path(d)/'missing'),patch.object(p,'source') as s:
            with self.assertRaises((PermissionError,FileNotFoundError)):p.stage()
            s.assert_not_called()
    def test_bytes_and_expiry(self):
        with self.assertRaises(PermissionError):p.vet('gte-model.safetensors',b'bad')
        with tempfile.TemporaryDirectory() as d,patch.object(p,'BASE',Path(d)),patch.object(p,'PERMIT',Path(d)/'authorization'):
            p.PERMIT.write_bytes(b'test')
            (p.BASE/'clearance').write_text(p.sha(b'test'))
            (p.BASE/'end').write_text(str(int(time.time()+60)))
            self.assertTrue(p.enabled())
            (p.BASE/'REVOKED').touch()
            self.assertFalse(p.enabled())
