"""Synthetic parser and isolation tests only. No detector quality claims."""
import hashlib
import math
import unittest
from unittest.mock import patch

from semantic import FEATURES, MAX_BYTES, MAX_TEXT, parse_page


class SemanticTests(unittest.TestCase):
    def page(self, html, url="https://library.test/books"):
        result = parse_page(url, html)
        self.assertEqual(len(result['features']), len(FEATURES))
        self.assertEqual(len(set(FEATURES)), len(FEATURES))
        self.assertTrue(all(type(f) is float and math.isfinite(f) for f in result['features']))
        return result, dict(zip(FEATURES, result['features']))

    def test_order_title_and_hidden_tails(self):
        markup = """<html><head><title>Library &amp; Arts</title></head>
        <body><h1>Welcome <b>back</b> today</h1>first
        <span hidden>ignored<i>ignored</i></span>second
        <span aria-hidden="TRUE">ignored</span>third
        <div style="display : NONE !important">ignored</div>fourth
        <blockquote style="visibility:hidden">ignored</blockquote>fifth
        <p>¿Dónde <strong>está</strong> el libro? 字</p></body></html>"""
        page, f = self.page(markup)
        self.assertEqual(page['state'], 'ok')
        self.assertEqual(page['text'], 'Library & Arts Welcome back today first second third fourth fifth ¿Dónde está el libro? 字')
        self.assertEqual(f['identity_in_host'], 1)
        self.assertEqual(f['headings'], 1)
        self.assertEqual(page['html'], hashlib.sha256(markup.encode()).hexdigest())

    def test_never_use_field_contents(self):
        page, f = self.page("""<form method="POST">
            <label>Example</label><input type=password value=CANARY name=CANARY placeholder=CANARY>
            <input type=email value=CANARY><input type=hidden value=CANARY>
            <input autocomplete=one-time-code value=CANARY>
            <input autocomplete=cc-number value=CANARY>
            <textarea>CANARY</textarea><select><option>CANARY</option></select>
            <output>CANARY</output><div contenteditable><b>CANARY</b></div>
            <div role=textbox>CANARY</div><button value=CANARY>Submit</button></form>""")
        self.assertNotIn('CANARY', str(page))
        self.assertEqual(page['text'], 'Example password field email field one time code field payment card field Submit')
        for name in ('forms', 'post', 'hidden', 'password', 'email', 'otp', 'card', 'submit'):
            self.assertEqual(f[name], 1)

    def test_inert_external_resources_and_host_evidence(self):
        with patch('socket.socket', side_effect=AssertionError('network')):
            page, f = self.page("""<html><head><title>Library sign in</title>
                <base href="https://outside.test/"></head>
                <body><script src="//sample.test/a.js">CANARY</script>
                <style>CANARY</style><iframe src="file:///none">CANARY</iframe>
                <template>CANARY</template><noscript>CANARY</noscript>
                <form action='send'></form><form action=''></form>
                <form action='http://[invalid'></form>
                <a href='//library.test/path?item=CANARY'>Help</a>
                <img src='data:text/plain,CANARY'></body></html>""", 'https://books.test/')
        self.assertEqual(page['text'], 'Library sign in Help')
        for name in ('foreign_base', 'foreign_actions', 'unknown_actions', 'foreign_links',
                     'identity_absent_from_host', 'identity_in_foreign_host', 'scripts', 'frames'):
            self.assertEqual(f[name], 1)
        self.assertEqual(f['identity_in_host'], 0)

    def test_empty_and_unusable(self):
        for raw, state in [(None, 'absent'), (' ', 'absent'), (b'bytes', 'invalid'),
                           ('\ud800', 'invalid'), ('plain document', 'unrecognized'),
                           ('<p>' + 'ü' * (MAX_BYTES // 2), 'oversize'),
                           ('<div>' * 350 + 'deep' + '</div>' * 350, 'parse_failure')]:
            with self.subTest(state=state):
                page, f = self.page(raw)
                self.assertEqual(page['state'], state)
                self.assertEqual(page['text'], '')
                self.assertFalse(any(f.values()))
                self.assertIsNone(page['template'])
                self.assertIsNone(page['near'])
        shell, features = self.page('<html><script>CANARY</script></html>')
        self.assertEqual(shell['text'], '')
        self.assertEqual(features['parsed'], 1)
        self.assertIsNone(shell['near'])

    def test_exact_size_and_long_text(self):
        full = '<p>opening ' + 'a' * (MAX_BYTES - 25) + ' closing</p>'
        full = full.ljust(MAX_BYTES)
        page, f = self.page(full)
        self.assertEqual(page['state'], 'ok')
        self.assertTrue(page['text'].startswith('opening'))
        self.assertTrue(page['text'].endswith('closing'))
        self.assertLessEqual(f['text_chars'], MAX_TEXT)
        self.assertEqual(self.page(full + 'x')[0]['state'], 'oversize')

    def test_fingerprints(self):
        words = 'one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty twentyone twentytwo'
        raw = '<p id="t1">' + words + ' 2025</p>'
        a, _ = self.page(raw)
        b, _ = self.page(raw.replace('t1', 't2').replace('2025', '2026').upper())
        c, _ = self.page('<p>' + ' '.join(reversed(words.split())) + '</p>')
        self.assertNotEqual(a['html'], b['html'])
        self.assertEqual(a['template'], b['template'])
        self.assertEqual(a['near'], b['near'])
        self.assertNotEqual(a['template'], c['template'])
        self.assertNotEqual(a['near'], c['near'])
        self.assertTrue(0 <= a['near'] < 2**64)
        generic, _ = self.page('<p>Sign in</p><input type=password>' * 20)
        self.assertIsNone(generic['near'])
        self.assertIsNone(generic['template'])


if __name__ == '__main__':
    unittest.main()
