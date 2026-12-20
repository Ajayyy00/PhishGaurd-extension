"""Adapted from V2 phase2a/pilot.py and recovery-r2a-run01/projection.py at a2a4f8f."""
import json, hashlib
from pathlib import Path
from urllib.parse import urlsplit,unquote
import re,unicodedata,math,ipaddress
from collections import Counter
from functools import lru_cache
import numpy as np
def group(host,rules):
    try:ipaddress.ip_address(host);return host
    except ValueError:pass
    parts=host.lower().rstrip('.').split('.'); suffix=1
    for i in range(len(parts)):
        key='.'.join(parts[i:])
        if '!'+key in rules: suffix=len(parts)-i-1;break
        if key in rules or (i+1<len(parts) and '*.'+'.'.join(parts[i+1:]) in rules):suffix=max(suffix,len(parts)-i)
    return '.'.join(parts[-(suffix+1):])

PSL=Path(__file__).resolve().parents[2]/'ml/suffixes.json'
if hashlib.sha256(PSL.read_bytes()).hexdigest()!='1ce52372e92a61c76d1a1f506c7398ee2fba9fa3f6b09fc506b73dcaadfeac13':raise ValueError('suffix drift')
rules=json.loads(PSL.read_bytes())
PUBLIC,PRIVATE=set(rules['public']),set(rules['private'])
BOTH=PUBLIC|PRIVATE
PATH=set('login logon log in sign signin signup auth authentication authorize oauth oauth2 sso saml adfs account accounts password reset recovery recover verify verification security secure update billing payment pay checkout cart bank wallet support webmail mail outlook office microsoft apple google paypal index home help docs documentation api public static assets en fr de es pt cn ru html htm php aspx asp js css com org net www id client confirm validation portal session dashboard access share file drive download error wp admin wordpress'.split())
PARAM=set('lang locale language page sort order view format category redirect redirect_uri return returnurl next url ref id state client_id response_type scope'.split())
NAMES='url_chars host_chars subdomain_labels path_chars path_depth query_chars param_count query_key_chars_max query_value_chars_max percent_count digits hyphens underscores slashes dots has_https explicit_port has_ip unicode_count punycode_labels fragment_length root_only entropy special_ratio redacted_segments'.split()
@lru_cache(maxsize=50000)
def host_info(host):
    a=host.encode('idna').decode('ascii').lower().rstrip('.')
    if not a or len(a)>253:raise ValueError('host')
    try:ipaddress.ip_address(a);ip=True
    except ValueError:
        ip=False
        if any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',v) for v in a.split('.')):raise ValueError('host')
    return a,group(a,PUBLIC),group(a,BOTH),ip
def project(u):
    if not isinstance(u,str) or len(u)>4096 or re.search(r'[\x00-\x20\x7f\\]',u):return None
    try:
        p=urlsplit(u)
        if p.scheme not in ('http','https') or not p.hostname or p.username is not None or p.password is not None:return None
        host,domain,tenant,ip=host_info(p.hostname);port=p.port
    except (ValueError,UnicodeError):return None
    fields=p.query.split('&') if p.query else []
    keys=[v.partition('=')[0] for v in fields]
    path=[x for x in p.path.split('/') if x];tokens=[];masked=0
    for s in path[:64]:
        w=unicodedata.normalize('NFKC',unquote(s)).casefold()
        familiar=[v for v in re.findall(r'[^\W\d_]+',w) if v in PATH]
        if familiar:tokens.append('-'.join(familiar[:6]))
        else:
            tokens.append('num' if w.isdecimal() else 'seg'+str(min(8,len(w)//4)));masked+=1
    hostwords=['label' if len(v)>32 or re.search(r'\d{6}|[a-f0-9]{16}',v) else v for v in host.split('.')]
    text=p.scheme+'://'+'.'.join(hostwords)+'/'+'/'.join(tokens)
    if keys:text+='?'+'&'.join(v.lower() if v.lower() in PARAM else 'key' for v in keys[:32])
    counts=Counter(u);length=len(u)
    vals=[length,len(host),max(0,len(host.split('.'))-len(domain.split('.'))),len(p.path),len(path),len(p.query),len(keys),max(map(len,keys),default=0),max((len(v.partition('=')[2]) for v in fields),default=0),u.count('%'),sum(c.isdigit() for c in u),u.count('-'),u.count('_'),u.count('/'),u.count('.'),p.scheme=='https',port is not None,ip,sum(ord(c)>127 for c in u),host.count('xn--'),len(p.fragment),not path and not fields,-sum((n/length)*math.log2(n/length) for n in counts.values()),sum(not c.isalnum() for c in u)/length,masked]
    words=set('-'.join(tokens).split('-'))
    flags=dict(root=not path and not fields,short=length<=35,auth=bool(words&{'login','signin','auth','sso','oauth','adfs'}),checkout=bool(words&{'checkout','payment','cart'}),hosted=tenant!=domain,unicode=vals[18]>0 or vals[19]>0,encoded='%' in u,long=length>=150)
    return text,np.asarray(vals,dtype='<f4'),domain,tenant,flags
