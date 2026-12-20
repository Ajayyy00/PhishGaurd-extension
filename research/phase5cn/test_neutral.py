"""All inputs are synthetic. No service, model, IDF fitting or browser."""
from collections import Counter
import hashlib
import json
import math
import subprocess
import unittest
from unittest.mock import patch

import numpy as np
import neutral as n


def variants(host, path):
    return [f'{scheme}://{host}{port}{path}' for scheme,port in (
        ('http',''),('https',''),('http',':18642'),('https',':18642'),
        ('http',':80'),('https',':443'))]


def fixture_check():
    n.pinned('phase5c/fixtures.cjs')
    cmd = "const f=require('./fixtures.cjs');process.stdout.write(JSON.stringify(f.follow.map(i=>{const {host,path}=f.spec(i);return [host,path]})))"
    groups = json.loads(subprocess.check_output(['node','-e',cmd],cwd=n.ROOT/'research/phase5c'))
    if len(groups)!=48 or len(set(map(tuple,groups)))!=48:
        raise ValueError('fixture set drift')
    rows = [u for g in groups for u in variants(*g)]
    chars,lex = n.feature_blocks(rows)
    changes = Counter()
    signatures = hashlib.sha256()
    for j in range(0,len(rows),6):
        original = [n.original(u)[0] for u in rows[j:j+6]]
        for a in original:
            if a is None:
                raise ValueError('eligibility drift')
        for i in range(j,j+6):
            text = n.project(rows[i])[0][0]
            # HTTPS default is exactly the retained Phase 1B neutral spelling.
            if text!=original[1][5] or lex[i].tobytes().hex()!=original[1][6]:
                raise ValueError('neutral text or lexical drift')
            block=chars[i]
            sig = text.encode()+b'\0'+lex[i].tobytes()+block.indices.tobytes()+block.data.tobytes()
            if i==j:
                expected = sig
            if expected!=sig:
                raise ValueError('transport drift')
            signatures.update(hashlib.sha256(sig).digest())
        raw = [np.frombuffer(bytes.fromhex(r[6]),'<f4') for r in original[:4]]
        for idx,name in enumerate(n.NAMES):
            if any(r[idx]!=raw[0][idx] for r in raw[1:]):
                changes[name]+=1
    return dict(groups=len(groups),matchedVariants=len(rows),perGroup=6,columns=len(n.NAMES),
                hashedColumns=chars.shape[1],neutralMismatches=0,preNeutralChangedGroups=dict(changes),
                signature=signatures.hexdigest())


class Transport(unittest.TestCase):
    def test_public_schedule(self):
        actual=fixture_check()
        self.assertEqual(actual['matchedVariants'],288)
        self.assertEqual(set(actual['preNeutralChangedGroups']),n.TRANSPORT)
        self.assertEqual(actual['preNeutralChangedGroups']['explicit_port'],48)
        self.assertEqual(actual['preNeutralChangedGroups']['has_https'],48)

    def test_frozen_vectorizer(self):
        v=n.VECTOR
        self.assertEqual((v.analyzer,v.ngram_range,v.n_features,v.alternate_sign,v.norm,v.dtype),
                         ('char',(3,5),262144,False,None,np.float32))
        original=n.original('https://a.test/login')[0][5]
        c,_=n.feature_blocks(['http://a.test:999/login'])
        self.assertEqual((c!=v.transform([original])).nnz,0)
        self.assertTrue((c.data>0).all())

    def test_unicode_percent_query_and_digits(self):
        raw='http://BÜCHER.test.:18642/login/%34x-502?ref=unit#section'
        (masked,x),error=n.project(raw)
        self.assertIsNone(error)
        self.assertEqual(masked,'https://xn--bcher-kva.test/login/seg1')
        target='https://xn--bcher-kva.test/login/%34x-502'
        entropy=-sum((k/len(target))*math.log2(k/len(target)) for k in Counter(target).values())
        ratio=sum(not k.isalnum() for k in target)/len(target)
        np.testing.assert_array_equal(x,np.array([41,18,0,15,2,0,0,0,0,1,5,4,0,4,1,1,0,0,0,1,0,0,
                                                  entropy,ratio,1],dtype='<f4'))
        self.assertEqual(x.dtype.str,'<f4')

    def test_invalid_inputs_before_removal(self):
        for raw,why in [(None,'missing'),('', 'missing'),('ftp://a.test/', 'no_http_identity'),
                        ('http:///path','no_http_identity'),('https://a.test:65536/','syntax'),
                        ('https://a.test:-1','syntax'),('https://a.test:a','syntax'),
                        ('https://a.test\\path','syntax'),('http://@a.test/','userinfo'),
                        ('http://a.test/?x=\n','syntax'),('http://bad_host.test/','syntax'),
                        ('https://[::1','syntax'),('https://x.test/\ud800','syntax')]:
            self.assertEqual(n.project(raw),(None,why))

    def test_eligibility_boundary(self):
        url='http://a.test:65535/?'.ljust(2048,'x')
        self.assertEqual(n.project(url)[0][0],'https://a.test/')
        self.assertEqual(n.project(url+'a'),(None,'length'))
        for port in ('0','1','00080','443','65535'):
            self.assertIsNotNone(n.project('http://a.test:'+port)[0])

    def test_ipv6_and_opaque_paths(self):
        for host,path in [('[2001:db8::1]','//a'),('192.0.2.1',''),('tenant.github.io','/a//b/../login'),
                          ('bücher.test','/登录/über'),('a.test','/a/%2f/%2e'),('a.test','/a:18642/')]:
            x,y=n.feature_blocks(variants(host,path))
            self.assertTrue(all((x[i]!=x[0]).nnz==0 and y[i].tobytes()==y[0].tobytes() for i in range(6)))
            self.assertEqual(y[0,3],len(path or '/'))
        self.assertEqual(n.project('http://[2001:db8::1]:123//a')[0][1][0],len('https://[2001:db8::1]//a'))

    def test_not_recoverable_from_mask(self):
        a,b=('http://q.invalid/'+v for v in ('s','z'))
        self.assertEqual(n.original(a)[0][5:],n.original(b)[0][5:])
        self.assertNotEqual(n.project(a)[0][1][22],n.project(b)[0][1][22])

    def test_batch_rejection(self):
        with self.assertRaisesRegex(ValueError,'row 1'):
            n.feature_blocks(['http://a.test','https://a.test:999999/'])
        with self.assertRaisesRegex(ValueError,'empty'):
            n.feature_blocks([])

    def test_unrelated_changes_rejected(self):
        original=n.PROJECTOR.project
        def changed(url):
            result=original(url)
            result[1][1]+=1
            return result
        with patch.object(n.PROJECTOR,'project',changed):
            with self.assertRaisesRegex(ValueError,'unrelated'):
                n.project('https://a.test:18642/login')

    def test_pin_drift(self):
        with patch.dict(n.PINS,{'phase2/models.py':'0'*64}):
            with self.assertRaisesRegex(ValueError,'drift'):
                n.load_public()


if __name__=='__main__':
    unittest.main()
