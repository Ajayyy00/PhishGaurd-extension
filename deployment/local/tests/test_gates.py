import unittest,os,sys,tempfile,hashlib
from unittest.mock import patch
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'companion'))
import access as a,encoder
class Session(unittest.TestCase):
    def test_denied_first(self):
        with patch.dict(os.environ,{},clear=True):
            with self.assertRaises(PermissionError):encoder.init(lambda *args:None)
            with self.assertRaises(PermissionError):a.count('references')
    def test_corrupt(self):
        with self.assertRaises(PermissionError):a.vet('rules.json',b'garbage')
        with self.assertRaises(PermissionError):a.vet('v6.onnx',bytes(42))
    def test_quota(self):
        with tempfile.TemporaryDirectory() as t,patch.object(a,'HOME',Path(t)),patch.object(a,'enabled',return_value=True),patch.dict(os.environ,OPT_ARM='reference'):
            (Path(t)/'current').write_text('reference')
            (Path(t)/'reference').mkdir()
            for k in ('observations','references','embed'):
                self.assertEqual(list(range(1,19)),[a.count(k) for _ in range(18)])
                with self.assertRaises(PermissionError):a.count(k)
            with self.assertRaises(PermissionError):a.count('extra')
    def test_session_expiry(self):
        with tempfile.TemporaryDirectory() as t,patch.object(a,'HOME',Path(t).resolve()),patch.dict(os.environ,OPT_SESSION='x'*64):
            (a.HOME/'clearance').write_text(a.sha(b'x'*64))
            (a.HOME/'end').write_text('0')
            self.assertFalse(a.enabled())
            (a.HOME/'end').write_text('9999999999')
            for state in ('REVOKED','REVIEWED','CLOSED'):
                p=a.HOME/state;p.touch()
                self.assertFalse(a.enabled());p.unlink()
    def test_isolation(self):
        root=Path(__file__).resolve().parents[1]
        import json
        files=json.loads((root/'benchmarks/build.json').read_bytes())['files']
        for name in files:
            self.assertNotRegex(name,'test|replay|comparison|playwright|runtime/')
            if name.endswith(('js','html')):
                s=(root.parents[1]/'dist/phishguard-final'/name).read_text('utf8')
                for term in ('labTicket','__one','Test doubles','playwright','doubles.txt'):self.assertNotIn(term,s)
