"""Check the public tree against the independently reviewed digest before use."""
import json, hashlib
from pathlib import Path
HERE=Path(__file__).resolve().parent
def sha(b):
    return hashlib.sha256(b).hexdigest()
def canonical(value):
    return json.dumps(value,sort_keys=True,allow_nan=False,separators=(',',':')).encode()
def digest(value):
    return sha(canonical(value))
def verify(expected,root=HERE):
    data=(root/'lock.json').read_bytes()
    if not expected or sha(data)!=expected:
        raise ValueError('unreviewed integrity lock')
    lock=json.loads(data)
    for name,pin in lock['files'].items():
        f=root/name
        if not f.resolve().is_relative_to(root.resolve().parents[1]) or f.is_symlink() or sha(f.read_bytes())!=pin:
            raise ValueError('integrity failure '+name)
    return lock
