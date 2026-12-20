"""Pure URL intake for C1-N. No dataset access."""
import re,hashlib
from urllib.parse import urlsplit
from projection import host_info,project

def sha(b):return hashlib.sha256(b).hexdigest()

def hid(s):return sha(s.encode())

def project_row(url):
    if not isinstance(url,str) or not url:return None,'missing'
    if len(url)>2048:return None,'length'
    if re.search(r'[\x00-\x20\x7f\\]',url):return None,'syntax'
    try:
        u=urlsplit(url)
        if u.scheme not in ('http','https') or not u.hostname:return None,'no_http_identity'
        if u.username is not None:return None,'userinfo'
        host=host_info(u.hostname)[0]
        port=u.port
        # Match Phase 1A's query/fragment omission. Do not preserve raw paths.
        canon=u.scheme+'://'+('['+host+']' if ':' in host else host)
        if port is not None and (u.scheme,port) not in [('https',443),('http',80)]:canon+=':'+str(port)
        canon+=u.path or '/'
        v=project(canon)
        if not v:return None,'projection'
        text,x,parent,tenant,flags=v
        return [hid(url),hid(canon),hid(parent),hid(tenant),hid(text.partition('://')[2].partition('/')[2]),
                text,x.tobytes().hex(),[k for k in ('hosted','root','auth','checkout','unicode') if flags[k]]+(['https'] if u.scheme=='https' else [])],None
    except (ValueError,UnicodeError):return None,'syntax'
