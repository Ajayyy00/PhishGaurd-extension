"""Fresh authorization namespace only. No import of a previous grant."""
import os,sys,datetime,hashlib,json,time
from pathlib import Path
HERE=Path(__file__).resolve().parents[1]
ROOT=HERE.parents[1]
R=ROOT/'research'
LOCK=ROOT/'evidence/final_freeze/lock.json'
STORE=Path(os.environ.get('LOCALAPPDATA',''))/'PhishGuardResearch'
HOME=STORE/'restoration-f716a73'
def require(ok):
    if not ok:raise PermissionError('Restoration guard')
def sha(raw):return hashlib.sha256(raw).hexdigest()
def pinned(p,digest):
    b=p.read_bytes()
    require(sha(b)==digest)
    return json.loads(b)
scope=pinned(R/'run1p/public-pins.json','d8ca472ce7540f072798a3e1c16f7174f7137532fb75e8e824d0e51f0e229dae')
plan=pinned(R/'run1p/plan.json','464918f1e5ccd7aad3dd2aa77f8197414f7788f942abd7934cdea907f2e3ac92')
def enabled():
    try:
        return (__debug__ and sys.platform=='win32' and datetime.date.today()<datetime.date(2027,1,7)
          and HOME.is_absolute() and HOME==HOME.resolve() and not any(os.path.lexists(HOME/n) for n in ('REVIEWED','REVOKED','CLOSED'))
          and len(os.environ.get('RESTORE_SESSION',''))==64 and sha(os.environ['RESTORE_SESSION'].encode())==(HOME/'clearance').read_text()
          and time.time()<float((HOME/'end').read_text()))
    except (OSError,ValueError):return False
def arm():
    require(enabled())
    name=os.environ.get('RESTORE_ARM')
    require(name in ['reference'] and (HOME/'current').read_text()==name)
    return name
def count(kind):
    require(kind in ['observations','references','embed'])
    folder=HOME/arm()
    for i in range(18):
        try:
            (folder/(kind+str(i))).touch(exist_ok=False)
            return i+1
        except FileExistsError:pass
    raise PermissionError('Observation cap')
def vet(name,b):
    pin=scope['requiredPinsOnly'][name]
    require(len(b)==pin['bytes'] and sha(b)==pin['sha256'])
    return b

PORT=18572
ORIGIN='chrome-extension://cgpglcjipdbjohglbfmlehlgcpkihogc'
