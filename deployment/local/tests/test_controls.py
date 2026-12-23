import sys,unittest,threading,tempfile
from pathlib import Path
from unittest.mock import patch
here=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(here),str(here/'companion')]
from budget import Budget,usage
import ort_encoder as ort
class Controls(unittest.TestCase):
    def test_child_disappears(self):
        with tempfile.TemporaryDirectory() as td:
            root=Path(td)
            (root/'data').write_bytes(b'abc')
            child=root/'cache'
            child.mkdir()
            def enumerate_once(p):
                items=[child,root/'data']
                child.rmdir()
                return items
            self.assertEqual(usage(root,enumerate_once),3)
        with self.assertRaises(FileNotFoundError):usage(root)
    def test_abort(self):
        for failure in ['scan','rights','budget']:
            events=[]
            log={}
            b=Budget(None,32,lambda:failure!='rights',log,lambda:events.append('revoked'))
            with patch('budget.usage',side_effect=OSError(5,'redacted') if failure=='scan' else None,return_value=32):
                with self.assertRaises(OSError):b.measure('busy')
                self.assertEqual(log['code'],failure)
            with self.assertRaises(PermissionError):b.launch(lambda:events.append('bad'))
            self.assertEqual(log['stage'],'busy')
            self.assertEqual(events,['revoked'])
    def test_transition(self):
        entered,done=threading.Event(),threading.Event()
        b=Budget(None,10,lambda:True,{})
        def retire():
            entered.set()
            assert done.wait(3)
        t=threading.Thread(target=lambda:b.transition(retire))
        t.start()
        try:
            self.assertTrue(entered.wait(3))
            self.assertFalse(b.mutex.acquire(False))
        finally:done.set();t.join(4)
        self.assertFalse(t.is_alive())
    def test_closed(self):
        with self.assertRaises(PermissionError):ort.check()
    def test_graph_contract(self):
        from onnx import TensorProto as T,helper as h
        def graph(v):
            c=h.make_node('Constant',[],['out'],value=h.make_tensor('v',T.FLOAT,[1,384],[v]+[0.]*383))
            g=h.make_graph([c],'unit',[h.make_tensor_value_info('ids',T.INT64,[1,'n'])],[h.make_tensor_value_info('out',T.FLOAT,[1,384])])
            return ort.create(h.make_model(g,opset_imports=[h.make_opsetid('',17)]).SerializeToString(),lambda x:None)
        run=graph(1.)
        self.assertEqual(run([101,4,102])[0],1)
        for ids in [[101,True,102],[101]+[4]*511+[102],[101,102]]:
            with self.assertRaises(PermissionError):run(ids)
        for x in [float('nan'),0.]:
            with self.assertRaises(PermissionError):graph(x)([101,2,102])
