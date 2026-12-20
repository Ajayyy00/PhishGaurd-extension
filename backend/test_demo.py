import unittest
from threading import Thread
from http.client import HTTPConnection
from demo import HTTPServer, Demo, HTML


class LocalDemo(unittest.TestCase):
    def test_loopback(self):
        with HTTPServer(('127.0.0.1',0),Demo) as srv:
            t=Thread(target=srv.serve_forever,kwargs={'poll_interval':0.03})
            t.start()
            try:
                for method,host,url,status in [('GET','127.0.0.1:18571','/',200),
                                               ('GET','127.0.0.1:18571','/?x',404),
                                               ('GET','localhost','/',404),
                                               ('POST','127.0.0.1:18571','/',501)]:
                    c=HTTPConnection(*srv.server_address,timeout=2)
                    c.request(method,url,headers={'Host':host})
                    v=c.getresponse()
                    self.assertEqual(status,v.status)
                    if status==200:
                        self.assertIn("form-action 'none'",v.headers['Content-Security-Policy'])
                        self.assertEqual(HTML,v.read())
                        self.assertIn(b'readOnly=true',HTML)
                    c.close()
            finally:
                srv.shutdown()
                t.join(2)
