import unittest,hashlib
from review import operating_point,evaluate_grouped
from candidate import *
class Safety(unittest.TestCase):
    def test_no_operating_point(self):
        self.assertIsNone(operating_point({'primary':None},'a'*64,'b'*64))
    def test_binding(self):
        lock=operating_point(dict(primary=dict(low=-1,high=1)),'a'*64,'b'*64)
        with self.assertRaises(ValueError):evaluate_grouped([],dict(lock,high=2),'a'*64,'b'*64)
        with self.assertRaises(ValueError):evaluate_grouped([],lock,'c'*64,'b'*64)
        rows=[dict(role='eval',B='uncertain',scheme='https',id=str(i+1),nondefault=False,root=True,
                   sensitive=False,score='unavailable' if i==1 else -1,label=i%2,cluster=i,source_id='unit') for i in range(6)]
        d=evaluate_grouped(rows,lock,'a'*64,'b'*64)
        self.assertEqual(set(d['strata']['HTTPS root']['B']),{'cells'})
        self.assertEqual(d['candidate']['cells'][1]['unavailable'],1)
        self.assertFalse(d['screen']['interval_screen'])
        with self.assertRaises(ValueError):evaluate_grouped(rows+rows,lock,'a'*64,'b'*64)
    def test_export_contract(self):
        class Structure:
            def dump_model(self):
                return dict(objective='binary sigmoid:1',average_output=False,num_class=1,feature_names=names('plain'),
                    tree_info=[dict(tree_structure=dict(decision_type='<=',missing_type='None',split_feature=0,threshold=1,
                          left_child=dict(leaf_value=-1),right_child=dict(leaf_value=1)))]*120)
        self.assertEqual(len(export(Structure(),'plain')['trees']),120)
        with self.assertRaises(ValueError):export(Structure(),'compact')
    def test_support_inventory(self):
        from replay import get,BASE,sha,HERE
        for path,h in get(HERE/'lock.json')['dependencies'].items():
            if (BASE/path).is_file():self.assertEqual(sha(BASE/path),h)
        d=get(BASE/'evidence/phase4adq2/diagnostic-E.json')['matched']['assignment']['cuda']
        self.assertEqual([d[k]['n']-d[k]['with_text'] for k in ('0','1')],[3,0])
