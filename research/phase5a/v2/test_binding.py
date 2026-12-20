"""Contradictory evidence must never earn prevention credit."""
import unittest
from test_evaluate import record
from evaluate import decode


class Cancellation(unittest.TestCase):
    def test_contradictions(self):
        for kind in ['exposed','early','noInsert']:
            with self.subTest(kind=kind):
                r,s=record()
                if kind=='early':
                    next(e for e in r['trace'] if e.get('action')=='beforeinput')['t']=90
                else:
                    r['attempts'][0].update({'exposed':True} if kind=='exposed' else {'insert':False})
                self.assertFalse(decode(r,s,True)[0]['prevented'])
