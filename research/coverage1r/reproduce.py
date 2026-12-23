"""Isolated process, original files, fabricated accounting fixtures only."""
import hashlib,json,subprocess,sys
from pathlib import Path
old=Path(__file__).resolve().parent.parent/'coverage1'
sys.path.insert(0,str(old))
import adapter,review
def h(x):return hashlib.sha256(str(x).encode()).hexdigest()
def metadata():
    for i in range(12000):
        r={k:h(k+str(i)) for k in 'group domain tenant alias template campaign exact'.split()}
        yield dict(r,role=adapter.ROLES[i//4000],observed=['2020-01-01','2020-04-01','2020-07-01'][i//4000],
                   label=i%2,representation='rendered-topic-v1',clearance=True,overlap='excluded',base='independent')
def reproduce(node):
    counts=adapter.inspect_manifest(list(metadata()))
    rows=[]
    for i in range(4000):
        y=i%2
        j=i//2
        score=0 if j>=1990 else (2 if (y and j>=15 or not y and j<6) else -2)
        ref='uncertain' if j>=1000 else ('phishing' if y or j<15 else 'no_alert')
        rows.append(dict(role='eval',id='never-enrolled-'+str(i),cluster=h(i),label=y,B=ref,
            scheme='https',nondefault=False,root=True,sensitive=False,source_id='fixture',score=score))
    lock=review.operating_point(dict(primary=dict(low=-1,high=1)),h('arbitrary'),h('unverified'))
    flags=review.evaluate_grouped(rows,lock,h('arbitrary'),h('unverified'))['screen']
    covered='review.py' in json.loads((old/'lock.json').read_bytes())['code']
    results={}
    for reporter in ['default','spec','tap']:
        args=[node,'--test']+([] if reporter=='default' else ['--test-reporter='+reporter])
        p=subprocess.run(args+['check.test.mjs'],cwd=old,capture_output=True,check=True)
        accepted=b'# pass 7' in p.stdout and b'# fail 0' in p.stdout
        results[reporter]=dict(exit=p.returncode,original_parser_accepts=accepted)
    assert all(flags.values()) and not covered and not results['spec']['original_parser_accepts']
    return dict(synthetic_only=True,undated_unversioned=counts,unenrolled_screen=flags,
        review_in_old_lock=covered,node=subprocess.check_output([node,'-v'],text=True).strip(),reporters=results)
if __name__=='__main__':print(json.dumps(reproduce(sys.argv[1]),indent=2))
