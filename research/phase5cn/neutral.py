"""One offline pre-fit representation. No input reader, credentials, model or fit entry point."""
import ast
import hashlib
import importlib.util
from pathlib import Path
import re
from urllib.parse import urlsplit

import numpy as np
from sklearn.feature_extraction.text import HashingVectorizer

ROOT = Path(__file__).resolve().parents[2]
SCHEME = 'https'
PINS = {
    'phase1b/projection.py': '820abea2367a5d3cba73d1f8d70a64877348b7a865dda6bd74b4a3d0341797b9',
    'phase1b/intake.py': 'a18e1973d87aa8e16a3464ca0f255975a274da139060027a659302542e309d4a',
    'phase2/models.py': '03fbadbaeabef44def28600d0a86d0297c32c090181641800092c83b22be77fc',
    'phase5c/fixtures.cjs': '5b41f2240905582395e8b47a7515759a433f76065f224573ae18d55beca344aa',
}


def pinned(name):
    path = ROOT/'research'/name
    if path.is_symlink() or path.resolve() != path:
        raise ValueError('unexpected source path')
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != PINS[name]:
        raise ValueError('source drift')
    return data


def load_public():
    # Import only the pure projector, including its pinned JDK-derived PSL snapshot.
    path = 'phase1b/projection.py'
    spec = importlib.util.spec_from_file_location('_pg_projection', ROOT/'research'/path)
    module = importlib.util.module_from_spec(spec)
    exec(compile(pinned(path), path, 'exec'), vars(module))
    # Reuse the exact intake functions and stateless vectorizer without loading
    # network clients, private storage modules, trainers or application launchers.
    funcs = [n for n in ast.parse(pinned('phase1b/intake.py')).body
             if isinstance(n, ast.FunctionDef) and n.name in ('sha','hid','project_row')]
    vector, = [n for n in ast.parse(pinned('phase2/models.py')).body
               if isinstance(n, ast.Assign) and getattr(n.targets[0],'id',None)=='VECTOR']
    env = dict(np=np, re=re, hashlib=hashlib, urlsplit=urlsplit, host_info=module.host_info,
               project=module.project, HashingVectorizer=HashingVectorizer)
    exec(compile(ast.Module(funcs+[vector], type_ignores=[]), '<frozen public definitions>', 'exec'), env)
    return module, env['project_row'], env['VECTOR']


PROJECTOR, original, VECTOR = load_public()
NAMES = tuple(PROJECTOR.NAMES)
TRANSPORT = frozenset(('url_chars','digits','has_https','explicit_port','entropy','special_ratio'))


def project(raw):
    """Return (masked text, little-endian lexical array), or None and the original reason.

    Never pass this representation to the browser, original grouping, F-tree or B.
    The validated original determines eligibility, including its raw length and port.
    """
    try:
        before, reason = original(raw)
    except UnicodeError:
        return None, 'syntax'
    if before is None:
        return None, reason
    parts = urlsplit(raw)
    host = PROJECTOR.host_info(parts.hostname)[0]
    authority = '['+host+']' if ':' in host else host
    # Concatenation exactly preserves the original opaque path, including //.
    value = PROJECTOR.project(SCHEME+'://'+authority+(parts.path or '/'))
    if value is None:
        raise ValueError('eligible projection lost')
    text, lex, parent, tenant, _ = value
    base = np.frombuffer(bytes.fromhex(before[6]), dtype='<f4')
    if (lex.dtype.str != '<f4' or lex.shape != (25,) or not np.isfinite(lex).all()
            or text != SCHEME+'://'+before[5].partition('://')[2]
            or [hashlib.sha256(k.encode()).hexdigest() for k in (parent, tenant)] != before[2:4]
            or lex[15] != 1 or lex[16] != 0
            or any(lex[i] != base[i] for i,k in enumerate(NAMES) if k not in TRANSPORT)):
        raise ValueError('unrelated projection drift')
    return (text, lex), None


def feature_blocks(urls):
    """Aligned unsigned sparse counts and unstandardized float32 inputs.

    Refuse partial batches. Callers must account for unavailable rows explicitly.
    IDF, constant selection and scaling are T-only operations outside this public step.
    """
    texts, lexical = [], []
    for i, raw in enumerate(urls):
        value, reason = project(raw)
        if value is None:
            raise ValueError('ineligible row %d (%s)' % (i,reason))
        texts.append(value[0])
        lexical.append(value[1])
    if not texts:
        raise ValueError('empty batch')
    return VECTOR.transform(texts), np.stack(lexical)
