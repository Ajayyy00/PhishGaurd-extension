import unittest
from unittest.mock import patch
from uuid import uuid4
import backend


class Service(unittest.TestCase):
    def setUp(self):
        self.key = uuid4().hex
        self.client = backend.create(self.key).test_client()

    def send(self, op='pair', ticket=None, nonce=None, body=b'{}', host=backend.HOST, origin=backend.ORIGIN):
        auth = 'Pair ' + self.key if ticket is None else 'Bearer ' + ticket
        return self.client.post('/v1/' + op, data=body, content_type='application/json',
                                base_url='http://' + host, headers={'Origin': origin,
                                'X-PG-Request': nonce or str(uuid4()), 'Authorization': auth})

    def test_binding(self):
        for args in [dict(host='localhost'), dict(origin='null'), dict(op='pair?x=1')]:
            self.assertEqual(403, self.send(**args).status_code)
        self.assertEqual(200, self.send().status_code)

    def test_reject_payload_and_inference(self):
        self.assertEqual(400, self.send(body=b'{"page":0}').status_code)
        self.assertEqual(413, self.send(body=b' ' * 513).status_code)
        self.assertEqual(400, self.send('score').status_code)

    def test_lifecycle(self):
        ticket = self.send().json['ticket']
        self.assertEqual(401, self.send().status_code)
        nonce = str(uuid4())
        r = self.send('health', ticket, nonce)
        self.assertEqual(r.json, dict(nonce=nonce, models=False, version='5G.1'))
        self.assertEqual(r.headers['Cache-Control'], 'no-store')
        self.assertEqual(409, self.send('health', ticket, nonce).status_code)
        self.assertEqual(200, self.send('disconnect', ticket).status_code)
        self.assertEqual(401, self.send('health', ticket).status_code)

    def test_expiry(self):
        ticket = self.send().json['ticket']
        with patch('backend.time.monotonic', return_value=backend.time.monotonic()+3601):
            self.assertEqual(401, self.send('health', ticket).status_code)

    def test_pairing_window(self):
        with patch('backend.time.monotonic', return_value=backend.time.monotonic()+601):
            self.assertEqual(401, self.send().status_code)

    def test_failure_cap(self):
        self.key = uuid4().hex
        for _ in range(6):
            self.assertEqual(401, self.send().status_code)
        self.assertEqual(429, self.send().status_code)
