import sys,unittest,json,time,uuid
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'companion'))
from service import *
from server import Lab

class TestService(unittest.TestCase):
    def setUp(self):
        self.seed=secrets.token_bytes(32)
        self.lab=Lab()
        self.app=create(self.seed,ORIGIN,self.lab,self.lab).test_client()
    def send(self,op='health',data=None,n=None,life=75,bad=False,origin=ORIGIN):
        exp=str(int(time.time())+life)
        key=hmac.digest(self.seed,(ORIGIN+exp).encode(),'sha256')
        n=n or str(uuid.uuid4())
        body=json.dumps({} if data is None else data)
        res=self.app.post('/v1/'+op,base_url='http://127.0.0.1:18592',data=body,content_type='application/json',
            headers={'Origin':origin,'X-Nonce':n,'X-Expires':exp,'X-Proof':'x' if bad else proof(key,n+op+body)})
        if res.status_code==200:self.assertEqual(proof(key,n+res.text),res.headers['X-Proof'])
        return res.status_code
    def test_replay(self):
        n=str(uuid.uuid4())
        self.assertEqual(self.send(n=n),200)
        self.assertEqual(self.send(n=n),409)
    def test_origin_and_proof(self):
        self.assertEqual(self.send(origin='https://alder.test'),403)
        self.assertEqual(self.send(bad=True),401)
    def test_expired(self):
        self.assertEqual(self.send(life=0),401)
        self.assertEqual(self.send(life=93),401)
        self.assertEqual(self.send(),200)
    def test_bad_ids(self):
        for ids in [[101,True,102],[1,0,102],[101,30522,102],[101]+[1]*511+[102]]:
            self.assertEqual(self.send('embed',dict(ids=ids)),400)
        self.assertEqual(self.send('embed',dict(ids=[101,1024,102])),200)
    def test_closed(self):
        self.lab.enabled=lambda:False
        self.assertEqual(self.send(),403)
    def test_quotas(self):
        for i in range(18):self.assertEqual(self.send('reserve'),200)
        self.assertEqual(self.send('reserve'),429)
