"""Custodian-side contracts only. No local enrollment, key or execution grant."""
from datetime import date
import re
from integrity import digest,canonical,sha,verify
from candidate import need,number
ROLES=('fit','cut','eval')
LINKS='domains tenants aliases templates campaigns exact near'.split()
PROOF='id group source_row purpose capture render representative_proof representation_check base_proof input_sha'.split()
FLAGS='nondefault sensitive root'.split()
FIELDS=set(PROOF+LINKS+FLAGS+'source revision role scheme representation label observed labeled verified base'.split())
# Independently reviewed external key enrollment and current usage rights required.
# Deliberately no CLI, environment override or bundled key.
AUTHORITY=None
def authenticate(statement,sig):
    if AUTHORITY is None:
        raise PermissionError('independent authority not enrolled')
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    Ed25519PublicKey.from_public_bytes(AUTHORITY).verify(sig,canonical(statement))
def pin(x):
    need(type(x)==str and re.fullmatch('[0-9a-f]{64}',x) and len(set(x))>1)
    return x
def day(s):
    d=date.fromisoformat(s)
    need(d.isoformat()==s)
    return d
def inventory(rows):
    return digest(sorted(rows,key=lambda r:r['id']))
def inspect_manifest(rows,plan):
    """Sanitized custodian metadata, never an approval by itself."""
    need(type(rows)==list and set(plan)=={'sources','windows','as_of','overlap_report','grouping','representation'})
    pin(plan['overlap_report']);pin(plan['grouping'])
    need(plan['representation']=='rendered-topic-v1')
    asof=day(plan['as_of'])
    need(asof<=date.today() and set(plan['windows'])==set(ROLES))
    windows={}
    for k in ROLES:
        a,b=map(day,plan['windows'][k])
        need(a<=b<=asof)
        windows[k]=(a,b)
    for a,b in zip(ROLES,ROLES[1:]):
        need((windows[b][0]-windows[a][1]).days>=31)
    sources=plan['sources']
    need(type(sources)==dict and sources)
    for name,s in sources.items():
        need(re.fullmatch('[A-Za-z0-9][A-Za-z0-9_.-]{1,79}',name) and
             name.lower() not in {'unknown','none','unset','na','null'} and
             set(s)=={'revision','rights','provenance','label_method','historical_clearance','pretrain_clearance'})
        for key in s:pin(s[key])
    seen=set()
    counts={k:[0,0] for k in ROLES}
    def unique(namespace,key):
        pair=(namespace,pin(key))
        need(pair not in seen)
        seen.add(pair)
    for r in rows:
        need(type(r)==dict and set(r)==FIELDS)
        k=r['role'];y=r['label']
        need(k in ROLES and type(y)==int and y in (0,1))
        need(r['source'] in sources and pin(r['revision'])==sources[r['source']]['revision'])
        need(r['representation']==plan['representation'] and r['base'] in ('independent','out-of-fold'))
        need(r['scheme'] in ('http','https') and all(type(r[f])==bool for f in FLAGS))
        a,b=windows[k]
        observed,labeled=day(r['observed']),day(r['labeled'])
        need(a<=observed<=b and observed<=labeled and (asof-labeled).days>=30)
        # The independent maturity record must cover 30 days after labeling.
        # Observation-to-label alone could be a delayed first label.
        verified=day(r['verified'])
        need(verified<=asof and (verified-labeled).days>=30)
        for f in PROOF:pin(r[f])
        for f in ('id','group','source_row','capture'):unique(f,r[f])
        seen_row=set()
        for f in LINKS:
            need(type(r[f])==list and r[f])
            for key in r[f]:
                ns='hosts' if f in ('domains','aliases','tenants') else f
                if (ns,pin(key)) not in seen_row:unique(ns,key)
                seen_row.add((ns,key))
        counts[k][y]+=1
    need(all(min(counts[k])>=2000 for k in ROLES))
    return counts
def enroll(rows,plan,implementation,signature):
    lock=verify(implementation)
    inspect_manifest(rows,plan)
    record=dict(use='coverage1r-enrollment',implementation=implementation,plan=digest(plan),
        protocol=lock['files']['PROTOCOL.md'],schema=lock['files']['schema.json'],
        roles={k:inventory([r for r in rows if r['role']==k]) for k in ROLES})
    authenticate(record,signature)
    return record

def match(rows,role,records,fields):
    expected={r['id']:r for r in rows if r['role']==role}
    need(type(records)==list and len(records)==len(expected)>0)
    result=[]
    for s in records:
        need(type(s)==dict and set(s)=={'id','input_sha'}|set(fields) and s['id'] in expected)
        r=expected.pop(s['id'])
        need(s['input_sha']==r['input_sha'])
        result.append((r,s))
    need(not expected)
    return sorted(result,key=lambda x:x[0]['id'])


def verify_role(enrollment,signature,role,rows):
    authenticate(enrollment,signature)
    lock=verify(enrollment['implementation'])
    need(enrollment['schema']==lock['files']['schema.json'] and
         enrollment['protocol']==lock['files']['PROTOCOL.md'])
    need(enrollment['use']=='coverage1r-enrollment' and role in ROLES)
    need(inventory(rows)==enrollment['roles'][role] and all(r['role']==role for r in rows))
    need(len(set(r['id'] for r in rows))==len(rows) and len(set(r['group'] for r in rows))==len(rows))
    need(min(sum(r['label']==y for r in rows) for y in (0,1))>=2000)
