import unittest,random,subprocess,tempfile,hashlib,math
from candidate import *
from controls import vote
from adapter import authorize,fit_pair,inspect_manifest
from metrics import metrics,paired,select,support
from replay import replay
def example(v=.5):
    return reduce_input('compact',[1]+list(range(1,35)),[0,12,2,3,1]+[0]*20,v)
def toy():
    return dict(kind='compact',features=names('compact'),trees=[[0,0,-2,2]]+[0]*119)
class Contracts(unittest.TestCase):
    def test_golden(self):
        rows=[example(v) for v in [0.,1e-9,.25,.5,.999999,1.]]
        out=json.loads(subprocess.check_output(['node','check.mjs'],input=json.dumps(rows).encode()))
        for x,d in zip(out,rows):
            self.assertEqual(x['features'],vector('compact',d))
            y=raw(toy(),'compact',d)
            self.assertEqual(x['result'],dict(score=y,state=classify(y,-2,2)))
    def test_reject(self):
        for v in (None,True,-1,2,math.nan,math.inf):
            with self.assertRaises(ValueError):vector('compact',example(v))
        for k in ['http_actions','label','source']:
            x=example();x['context'][k]=1
            with self.assertRaises(ValueError):vector('compact',x)
        with self.assertRaises(ValueError):vector('plain',example())
    def test_fselect(self):
        d=dict(context=dict.fromkeys(CTX,1),v6=0.,v4=.9,gte=[1]+[0]*383)
        self.assertEqual(len(vector('fselect',d)),422)
        with self.assertRaises(ValueError):vector('fselect',dict(d,gte=[]))
    def test_unauthorized(self):
        for f in [authorize,fit_pair]:
            with self.assertRaises(PermissionError):f()
    def test_split(self):
        groups=[]
        for role,month in zip(['fit','cut','eval'],[1,4,7]):
            for label in (0,1):
                h=hashlib.sha256((role+str(label)).encode()).hexdigest()
                groups.append(dict(role=role,label=label,observed=f'2028-{month:02}-01',representation='rendered-topic-v1',
                    clearance=True,overlap='excluded',base='independent',**dict.fromkeys(['domain','group','tenant','alias','template','exact','campaign'],h)))
        self.assertEqual(inspect_manifest(groups,(1,1,1))['fit'],[1,1])
        for k,v in [('tenant',groups[0]['tenant']),('observed','2028-04-15'),('base','unknown'),('campaign',None)]:
            with self.assertRaises(ValueError):inspect_manifest(groups[:-1]+[dict(groups[-1],**{k:v})],(1,1,1))
    def test_controls(self):
        p=dict(C1=0,tree=0);p['F-tree']=0
        for z,state in [(1,'phishing'),(.999,'uncertain'),(-1,'no_alert'),(-.999,'uncertain')]:
            self.assertEqual(vote('B',[z,z,z],p,[1,1],True)[0],state)
        self.assertEqual(vote('C',[1,1,-1],p,[1,1],True)[0],'phishing')
        self.assertEqual(vote('D',[1,1,-1],p,[1,1],True)[0],'uncertain')
        self.assertEqual(vote('B',[1,1,1],p,[1,1],False)[0],'unavailable')
    def test_ties(self):
        self.assertEqual([classify(x,0,2) for x in (0,1,2,None)],['no_alert','uncertain','phishing','unavailable'])
        with self.assertRaises(ValueError):classify(0,1,1)
        self.assertIsNone(select([0,1],[1,1],'cut')['primary'])
        with self.assertRaises(ValueError):select([0,1],[0,1],'eval')
    def test_one_percent(self):
        a=select([0]*100+[1]*100,[0]*99+[1]*101,'cut')
        self.assertEqual(a['primary']['fp'],1)
        self.assertIsNone(select([0]*99+[1]*100,[0]*98+[1]*101,'cut')['primary'])
    def test_exhaustive(self):
        rng=random.Random(42)
        for _ in range(30):
            y=[0]*100+[1]*40
            s=[rng.choice([0,0,0,1]) for _ in range(100)]+[rng.choice([1,2,2,3]) for _ in range(40)]
            possible=[math.nextafter(float(min(s)),-math.inf),*sorted(set(s)),math.nextafter(float(max(s)),math.inf)]
            a=select(y,s,'cut')
            for i,name in enumerate(('primary','diagnostic')):
                eligible=[]
                for l in possible[:-1]:
                    for h in possible[1:]:
                        if l>=h:continue
                        x=metrics(y,[classify(v,l,h) for v in s])
                        if x['fpr']>.01 or (x['accuracy'] or 0)<.95 or not i and x['recall']<.9:continue
                        d=x['tp']+x['fp']+x['tn']+x['fn']
                        eligible.append(((-x['tp'],-d) if i else (-d,-x['tp']))+(x['fp'],l,h))
                self.assertEqual((a[name]['low'],a[name]['high']) if a[name] else None,min(eligible)[-2:] if eligible else None)
    def test_missing(self):
        x=metrics([1,0,1,0],['uncertain','unsupported','phishing','unavailable'])
        self.assertEqual((x['coverage'],x['recall'],x['tn'],x['conditional_fpr']),(.25,.5,0,None))
        self.assertIsNone(select([0,1],['unsupported','unavailable'],'cut')['diagnostic'])
    def test_intervals(self):
        b=['uncertain','phishing','no_alert','uncertain']*4
        c=['phishing','no_alert','phishing','no_alert']*4
        args=([1,1,0,0]*4,b,c,[k//2 for k in range(16)])
        r=paired(*args)
        self.assertEqual(r,paired(*args))
        self.assertEqual(r['changes'],{'newly_missed':4,'extra_false_alerts':4,'resolved_correct':8})
        self.assertEqual(r['transitions']['1/uncertain/phishing'],4)
        self.assertEqual(r['transitions']['0/uncertain/no_alert'],4)
        self.assertFalse(support(r)['interval_screen'])
    def test_aggregates(self):
        from pathlib import Path
        with tempfile.TemporaryDirectory() as t:
            result=replay(Path(t))
            self.assertEqual(result['targets']['additional'],1010)
            self.assertIsNone(result['new_results']['risk_curve'])
