import sys, unittest, json
from pathlib import Path
root=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(root/'companion'),str(root.parent/'run1p')]
import access, service, companion, engine, inventory

class Closed(unittest.TestCase):
    def test_unavailable(self):
        self.assertFalse(access.enabled())
        for func in (engine.init,service.run,lambda:inventory.inventory(access.scope),lambda:access.count('embed')):
            self.assertRaises(PermissionError,func)
        self.assertNotIn('torch',sys.modules)
    def test_origin(self):
        extension=json.loads((root/'identity.json').read_bytes())['id']
        self.assertEqual(companion.ORIGIN,'chrome-extension://'+extension)
        for f in ('Host.cs','temporary.ps1'):
            self.assertIn(companion.ORIGIN,(root/'companion'/f).read_text())
        self.assertIs(companion.enabled,access.enabled)
        self.assertEqual(companion.PORT,18572)
    def test_closed_http(self):
        client=companion.app_for(bytes(32),{}).test_client()
        for op in ('health','reserve','embed'):
            self.assertEqual(client.post('/v1/'+op,base_url='http://127.0.0.1:18572',
                headers={'Origin':companion.ORIGIN},json={}).status_code,403)
if __name__=='__main__':unittest.main()
