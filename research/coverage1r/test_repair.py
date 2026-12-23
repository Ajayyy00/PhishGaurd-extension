"""Generated metadata, arithmetic fixtures and ephemeral test keys. Never a fit."""
import unittest,copy,sys,subprocess
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature
import adapter as a
from integrity import HERE,digest,canonical,verify
from candidate import reduce_input,CTX,names,SCHEMA,f32
from review import model_id,operating_point,evaluate_grouped
from training import fit_pair,encode,compare,matrix
H=(HERE/'lock.sha256').read_text().strip()
def corpus():
    dates=['2020-01-01','2020-04-01','2020-07-01']
    source={k:digest(k) for k in 'revision rights provenance label_method historical_clearance pretrain_clearance'.split()}
    plan=dict(windows={k:[d,d] for k,d in zip(a.ROLES,dates)},sources={'fixture':source},as_of='2020-08-01',
        grouping=digest(1),overlap_report=digest(2),representation='rendered-topic-v1')
    rows=[]
    for i in range(12000):
        k=i//4000
        r={f:digest([f,i]) for f in a.PROOF}
        r.update({f:[digest([f,i])] for f in a.LINKS})
        rows.append(dict(r,label=i%2,role=a.ROLES[k],source='fixture',revision=source['revision'],
            representation=plan['representation'],scheme='https',nondefault=False,sensitive=True,root=True,
            base='independent',observed=dates[k],labeled=dates[k],verified='2020-08-01'))
    return rows,plan
def panel(rows):
    return [dict(id=r['id'],input_sha=r['input_sha'],score=1 if r['label'] else -1) for r in rows]
class Repair(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows,cls.plan=corpus()
        cls.cut=cls.rows[4000:8000]
        cls.evaluation=cls.rows[8000:]
    def test_enrollment_floor(self):
        self.assertEqual(a.inspect_manifest(self.rows,self.plan),{k:[2000,2000] for k in a.ROLES})
        with self.assertRaises(ValueError):a.inspect_manifest(self.rows[:-1],self.plan)
    def test_missing_metadata(self):
        for field in a.FIELDS:
            with self.subTest(field=field),self.assertRaises(ValueError):
                a.inspect_manifest([{k:v for k,v in self.rows[0].items() if k!=field}],self.plan)
    def test_dates_representation_and_source(self):
        for k,v in [('observed','2021-02-29'),('observed','2020-01-02'),('labeled','2019-12-31'),
            ('labeled','2020-07-04'),('verified','2020-01-30'),('source','unknown'),('label',True),('base','seen'),
            ('revision',digest('fake')),('representation','static'),('near',[]),('input_sha','')]:
            with self.subTest(k=k),self.assertRaises(ValueError):
                a.inspect_manifest([dict(self.rows[0],**{k:v}),*self.rows[1:]],self.plan)
        q=copy.deepcopy(self.plan)
        q['windows']['cut'][0]='2020-01-31'
        with self.assertRaises(ValueError):a.inspect_manifest(self.rows,q)
        with self.assertRaises(ValueError):a.inspect_manifest(self.rows,dict(self.plan,as_of='2020-07-30'))
    def test_overlap(self):
        for key in ['id','group','source_row','capture',*a.LINKS]:
            with self.subTest(key=key),self.assertRaises(ValueError):
                a.inspect_manifest([self.rows[0],dict(self.cut[0],**{key:self.rows[0][key]}),
                    *self.rows[1:4000],*self.rows[4001:]],self.plan)
        with self.assertRaises(ValueError):
            a.inspect_manifest([self.rows[0],dict(self.rows[1],aliases=self.rows[0]['domains']),*self.rows[2:]],self.plan)
    def test_closed(self):
        with self.assertRaises(PermissionError):a.authenticate({},b'')
        with self.assertRaises(PermissionError):fit_pair({'implementation':H},b'',[],[],b'',None)
        with self.assertRaises(PermissionError):evaluate_grouped({},None,[],[],'compact',b'x',b'y',{'x':1},b'',None)
    def test_changed_review_code(self):
        lock=verify(H)
        self.assertIn('review.py',lock['files'])
        open_bytes=Path.read_bytes
        with patch('pathlib.Path.read_bytes',autospec=True,side_effect=lambda p:
            (p.read_text('utf8')+'#').encode() if p.name=='review.py' else open_bytes(p)):
            with self.assertRaisesRegex(ValueError,'review.py'):verify(H)
        with self.assertRaises(ValueError):verify('0'*64)
    def test_enrollment_join(self):
        p=panel(self.evaluation)
        for wrong in [p[:-1],p+p[:1],p[:1]+p[:-1],[dict(p[0],id=digest('new'))]+p[1:],
                      [dict(p[0],input_sha=digest('new'))]+p[1:],panel(self.cut)]:
            with self.assertRaises(ValueError):a.match(self.evaluation,'eval',wrong,['score'])
    def test_approved_linkage_ephemeral_key(self):
        key=Ed25519PrivateKey.generate()
        sign=lambda d:key.sign(canonical(d))
        with patch.object(a,'AUTHORITY',key.public_key().public_bytes_raw()):
            with patch.object(a,'authenticate'):
                e=a.enroll(self.rows,self.plan,H,None)
            sig=sign(e)
            e=a.enroll(self.rows,self.plan,H,sig)
            model=model_id('plain',b'unit',b'test')
            cuts=panel(self.cut)
            def receipt(role,ledger,point=None):
                return sign(dict(use=role,enrollment=digest(e),model=model,ledger=a.inventory(ledger),
                    point=digest(point) if point else None))
            cut_sig=receipt('cut',cuts)
            point,_=operating_point(e,sig,self.cut,cuts,model,cut_sig)
            self.assertEqual((point['low'],point['high']),(-1,1))
            freeze=sign(dict(use='pre-evaluation-freeze',point=point))
            data=[dict(s,margins=[0,0,0],present=True,v6=None) for s in panel(self.evaluation)]
            data[0]['score']='unavailable'
            ticket=receipt('eval',data,point)
            def run(p=point,rows=self.evaluation,scores=data,native=b'unit'):
                return evaluate_grouped(e,sig,rows,scores,'plain',native,b'test',p,freeze,ticket)
            for k in point:
                with self.subTest(k=k),self.assertRaises(InvalidSignature):run(dict(point,**{k:'substituted'}))
            with self.assertRaises(ValueError):run(native=b'other')
            with self.assertRaises(ValueError):run(rows=self.cut)
            with self.assertRaises(ValueError):run(scores=data[:-1])
            with self.assertRaises(ValueError):run(scores=data+[data[0]])
            with self.assertRaises(ValueError):run(scores=[data[1]]+data[1:])
            with self.assertRaises(ValueError):run(scores=[dict(data[0],id=digest('alien'))]+data[1:])
            with self.assertRaises(ValueError):run(rows=[dict(self.evaluation[0],label=1)]+self.evaluation[1:])
            with self.assertRaises(InvalidSignature):run(scores=[dict(data[0],score=1)]+data[1:])
            with self.assertRaises(InvalidSignature):
                operating_point(e,sig,self.cut,[dict(cuts[0],score=2)]+cuts[1:],model,cut_sig)
            result=run()
            self.assertFalse(result['primary'])
            self.assertEqual(result['descriptive']['v6']['unavailable'],1)
            self.assertEqual(result['candidate']['unavailable'],1/4000)
            self.assertFalse(result['screen']['interval_screen'])
class Arithmetic(unittest.TestCase):
    def test_reduced_and_numerical_checks(self):
        for k in ('compact','plain','fselect'):
            d=reduce_input(k,[1]+[0]*34,[0,9]+[0]*23,.5) if k!='fselect' else dict(
                context=dict.fromkeys(CTX,1),v4=.5,v6=.5,gte=[1.]+[0.]*383)
            self.assertEqual(matrix(k,[d]).shape,(1,len(names(k))))
            n=240 if k=='fselect' else 120
            obj=dict(kind=k,features=names(k),trees=[[0,.65,-1,1]]+[0]*(n-1))
            margin=1 if k=='plain' else -1
            self.assertEqual(compare(k,canonical(obj),[d],[margin],[-1,1]),0)
            with self.assertRaises(ValueError):compare(k,canonical(obj),[d],[margin+.1])
            with self.assertRaises(ValueError):compare(k,canonical(obj),[d],[margin*.999999],[-1,1])
    def test_f_order(self):
        class Fixture:
            def dump_model(self):
                return dict(objective='binary',average_output=False,num_class=1,
                    feature_names=self.columns,tree_info=[{'tree_structure':{'leaf_value':1}}]*240)
        f=Fixture()
        f.columns=['Column_'+str(i) for i in range(422)]
        self.assertEqual(encode(f,'fselect')['features'],names('fselect'))
        f.columns.reverse()
        with self.assertRaises(ValueError):encode(f,'fselect')
    def test_import_isolation(self):
        cmd='from training import runtime;import sys;runtime();assert not set("torch transformers flask onnxruntime".split()).intersection(sys.modules)'
        subprocess.run([sys.executable,'-B','-c',cmd],check=True)
