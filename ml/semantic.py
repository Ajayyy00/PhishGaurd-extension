"""Inert publisher HTML only. Text is restricted, never log it or return it to a browser.

Visibility is a static approximation. No CSS cascade, layout, script or subsidiary
resource is requested. Host comparisons are lexical cues, not verified brand identities.
"""
from collections import Counter
from hashlib import sha256
import re
import unicodedata
from urllib.parse import urlsplit

from lxml import etree
import numpy as np


MAX_BYTES = 2 * 1024 * 1024
MAX_TEXT = 128000
FEATURES = tuple((
    "parsed text_chars title headings forms post inputs hidden password email otp card "
    "submit buttons frames scripts images refresh links foreign_links foreign_link_hosts "
    "resources foreign_resources foreign_resource_hosts foreign_base foreign_actions "
    "http_actions unknown_actions auth_terms payment_terms urgency_terms identity_words "
    "identity_in_host identity_absent_from_host identity_in_foreign_host"
).split())
_MARKUP = re.compile(r'<(?:!doctype\s+html|html|body|head|title|main|header|nav|article|section|'
                     r'h[1-6]|div|span|p|a|form|label|input|button|img|iframe|script|table|ul)\b', re.I)
_HIDDEN = re.compile(r'display\s*:\s*none\b|visibility\s*:\s*(?:hidden|collapse)\b', re.I)
_ABS = re.compile(r'^[a-z][a-z0-9+.\-]*:', re.I)
_SKIP = {'script', 'style', 'noscript', 'template', 'textarea', 'select', 'option', 'datalist',
         'svg', 'math', 'canvas', 'iframe', 'object', 'embed', 'output', 'input'}
_HEADINGS = {'h1', 'h2', 'h3', 'h4', 'h5', 'h6'}
_RESOURCES = {'img', 'iframe', 'source', 'script', 'link', 'embed', 'audio', 'video'}
_HINTS = {'password': 'password field', 'email': 'email field', 'submit': 'submit button',
          'tel': 'telephone field', 'search': 'search field'}
_AUTH = re.compile(r'\b(?:sign\s*in|log\s*in|password|authenticate|authentication|connexion|'
                   r'anmelden|acceder|contraseña|senha|passwort|登录|تسجيل الدخول)\b', re.I)
_PAY = re.compile(r'\b(?:checkout|payment|billing|pay|card|wallet|invoice|purchase)\b', re.I)
_URGENCY = re.compile(r'\b(?:urgent|immediately|suspended|expired|blocked|locked|unusual|'
                      r'confirm|verify|verification|security alert)\b', re.I)
_WORD = re.compile(r'[^\W\d_]+', re.UNICODE)
_GENERIC = set(('login log sign secure security account access welcome your online member service '
                'page home customer reset enter confirm verify verification email address '
                'continue submit field button password username search telephone payment card '
                'code one time click here help support with from this that please the and for '
                'our you are new site official website portal web information update').split())


def _url(ref, base=None):
    """Only scheme and hostname. Avoid retaining arbitrary source URLs in urllib's LRU."""
    if not isinstance(ref, str) or len(ref) > 16384:
        return None
    ref = ref.strip()
    if ref.startswith('//'):
        if not base:
            return None
        ref = base[0] + ':' + ref
    elif not _ABS.match(ref):
        return base
    try:
        parsed = getattr(urlsplit, '__wrapped__', urlsplit)(ref)
        host = (parsed.hostname or '').casefold().rstrip('.')
        if parsed.scheme in ('https', 'http') and host and not re.search(r'[\s\\]', host):
            return parsed.scheme, host
    except (ValueError, UnicodeError):
        pass
    return None


def _host_words(host):
    return {w for w in _WORD.findall(host) if len(w) >= 4}


def _window(value, cap):
    """Bound a long sequence while preserving the beginning, middle and end."""
    if len(value) <= cap:
        return value
    third = cap // 3
    mid = (len(value) - third) // 2
    return value[:third], value[mid:mid + third], value[-third:]


def _fingerprint(text):
    # Use content with form hints, excluding volatile numbers/markup identifiers.
    # Common tag sequences and boilerplate-only screens cannot supply a near match.
    words = _WORD.findall(unicodedata.normalize('NFKC', text).casefold())
    unique = {w for w in words if len(w) >= 2} - _GENERIC
    if len(words) < 8 or len(unique) < 4:
        return None, None
    template = sha256(' '.join(words).encode()).hexdigest()
    if len(words) < 20 or len(unique) < 10:
        return template, None
    # Unique five-word shingles. Limit work on long documents to three ordered spans.
    spans = _window(words, 2048)
    if isinstance(spans, list):
        spans = (spans,)
    shingles = {sha256(' '.join(span[i:i + 5]).encode()).digest()[:8]
                for span in spans for i in range(len(span) - 4)}
    if len(shingles) < 16:
        return template, None
    hashes = np.frombuffer(b''.join(shingles), dtype=np.uint8).reshape(-1, 8)
    votes = np.unpackbits(hashes, axis=1).sum(axis=0)
    sketch = np.packbits(2 * votes > len(shingles))
    return template, int.from_bytes(sketch.tobytes(), 'big')


def _empty(state, digest=None):
    return dict(state=state, text='', features=[0.0] * len(FEATURES),
                html=digest, template=None, near=None)


def parse_page(url, html_str_or_None):
    raw = html_str_or_None
    if raw is None:
        return _empty('absent')
    if not isinstance(raw, str):
        return _empty('invalid')
    if len(raw) > MAX_BYTES:
        return _empty('oversize')
    try:
        blob = raw.encode('utf8')
    except UnicodeError:
        return _empty('invalid')
    if len(blob) > MAX_BYTES:
        return _empty('oversize')
    if not raw.strip():
        return _empty('absent')
    digest = sha256(blob).hexdigest()
    if not _MARKUP.search(raw):
        return _empty('unrecognized', digest)
    parser = etree.HTMLParser(encoding='UTF-8', no_network=True, recover=True,
                              remove_comments=True, huge_tree=False)
    try:
        doc = etree.fromstring(blob, parser)
        if doc is None or any('excessive depth' in e.message.lower() for e in parser.error_log):
            return _empty('parse_failure', digest)
        return _reduce(doc, _url(url), digest)
    except (ValueError, UnicodeError, OverflowError, RecursionError, etree.LxmlError):
        return _empty('parse_failure', digest)


def _reduce(doc, current, digest):
    counts = Counter(parsed=1)
    base = current
    for node in doc.iter('base'):
        if 'href' in node.attrib:
            base = _url(node.get('href'), current)
            counts['foreign_base'] = bool(base and current and base[1] != current[1])
            break
    body, titles, headings = [], [], []
    hosts = {'links': set(), 'resources': set()}

    def walk(el):
        tag = el.tag
        if not isinstance(tag, str):
            return
        if tag in ('script', 'img', 'iframe'):
            counts[{'script': 'scripts', 'img': 'images', 'iframe': 'frames'}[tag]] += 1
        if tag == 'a' or tag in _RESOURCES:
            ref = el.get('href' if tag in ('link', 'a') else 'src')
            if ref:
                kind = 'links' if tag == 'a' else 'resources'
                counts[kind] += 1
                dest = _url(ref, base)
                if dest and current and dest[1] != current[1]:
                    counts['foreign_' + kind] += 1
                    hosts[kind].add(dest[1])
        if tag == 'meta' and el.get('http-equiv', '').casefold() == 'refresh':
            counts['refresh'] += 1
        if tag == 'input':
            counts['inputs'] += 1
            kind = el.get('type', 'text').strip().casefold()
            if kind in ('password', 'email', 'hidden', 'submit'):
                counts[kind] += 1
            if kind == 'hidden':
                return
        if tag in _SKIP and tag != 'input':
            return
        if ('hidden' in el.attrib or 'contenteditable' in el.attrib
                or el.get('aria-hidden', '').strip().casefold() == 'true'
                or el.get('role', '').casefold() in ('textbox', 'searchbox', 'combobox')
                or _HIDDEN.search(el.get('style', ''))):
            return
        if tag == 'input':
            # Only fixed descriptors. Never copy values, names, hints or arbitrary attributes.
            complete = el.get('autocomplete', '').casefold().split()
            if 'one-time-code' in complete:
                counts['otp'] += 1
                body.append('one time code field')
            elif any(v.startswith('cc-') for v in complete):
                counts['card'] += 1
                body.append('payment card field')
            elif kind in _HINTS:
                body.append(_HINTS[kind])
            return
        if tag == 'form':
            counts['forms'] += 1
            counts['post'] += el.get('method', '').casefold() == 'post'
            ref = el.get('action', '').strip()
            target = _url(ref, base) if ref else current
            if not current or not target:
                counts['unknown_actions'] += 1
            else:
                counts['foreign_actions'] += target[1] != current[1]
                counts['http_actions'] += target[0] == 'http'
        if tag == 'button':
            counts['buttons'] += 1
            counts['submit'] += el.get('type', 'submit').casefold() == 'submit'
        if tag == 'title':
            if el.text:
                titles.append(el.text)
            return
        start = len(body)
        if el.text and not el.text.isspace():
            body.append(el.text)
        for child in el:
            walk(child)
            # A hidden child's tail belongs to its visible parent.
            if child.tail and not child.tail.isspace():
                body.append(child.tail)
        if tag in _HEADINGS:
            counts['headings'] += 1
            headings.extend(body[start:])

    walk(doc)
    title = ' '.join(' '.join(titles).split())
    text = ' '.join((' '.join([title, *body])).split())
    if len(text) > MAX_TEXT:
        text = ' '.join(_window(text, MAX_TEXT - 2))
    counts.update(text_chars=len(text), title=bool(title), foreign_link_hosts=len(hosts['links']),
                  foreign_resource_hosts=len(hosts['resources']), auth_terms=bool(_AUTH.search(text)),
                  payment_terms=bool(_PAY.search(text)), urgency_terms=bool(_URGENCY.search(text)))
    identity = _host_words((title + ' ' + ' '.join(headings))[:2048].casefold()) - _GENERIC
    counts['identity_words'] = len(identity)
    if identity and current:
        counts['identity_in_host'] = bool(identity & _host_words(current[1]))
        counts['identity_absent_from_host'] = not counts['identity_in_host']
        counts['identity_in_foreign_host'] = any(
            identity & _host_words(host) for host in hosts['links'] | hosts['resources'])
    template, near = _fingerprint(text)
    return dict(state='ok', text=text, features=[float(counts[k]) for k in FEATURES],
                html=digest, template=template, near=near)
