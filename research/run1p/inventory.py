"""Run 1-P provisioning and parity only. ACL and pin checks follow the earlier verified path."""
import subprocess, os, json
from access import require, STORE, ROOT, LOCK, enabled, sha
def verify_acl(paths):
    import json
    folder = STORE/'v3-phase4e'
    require(folder.is_absolute() and not folder.parent.stat().st_file_attributes & 1024)
    for p in paths:
        require(p.is_relative_to(folder.parent) and not p.stat().st_file_attributes & 1024)
    subprocess.run(['pwsh','-NoProfile','-Command',r"""
$ErrorActionPreference='Stop'
$me=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
foreach ($p in ($env:PG5_PATHS | ConvertFrom-Json)) {
  $acl=Get-Acl -LiteralPath $p
  $ids=$acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier]) | ForEach-Object {$_.IdentityReference.Value}
  if ($me -notin $ids -or 'S-1-5-18' -notin $ids -or ($ids | Where-Object {$_ -notin @($me,'S-1-5-18')})) {throw 'ACL'}
  if ($p -eq $env:PG5_BASE -and !$acl.AreAccessRulesProtected){throw 'inheritance'}
}
"""],check=True,env={**{k:v for k,v in os.environ.items() if not k.startswith('PHISHGUARD_')},
    'PG5_PATHS':json.dumps(list(map(str,paths))),'PG5_BASE':str(folder)},capture_output=True)


def inventory(scope):
    STAGE=scope['staged']
    GTE=('gte-config.json','gte-tokenizer.json','gte-model.safetensors')
    require(enabled())
    folder = STORE/'v3-phase4e'
    store = folder.parent
    files = {n:folder/'assets'/n for n in STAGE[:5]}
    files.update({'C1':store/'v3-phase1b/phase2/C1.model','DQ2':store/'v3-phase4adq2/tree.json',
                  'F-tree':store/'v3-phase4adq/F-tree.model'})
    for n in (*GTE,'v4.json','v4.encoder','v6.json','v6.encoder','v6.head'):
        files[n] = store/('v3-phase4adq' if n in GTE else 'v3-phase4ap')/n
    verify_acl({*files.values(),*(p.parent for p in files.values()),store/'v3-phase1b',folder})
    for n in STAGE[5:]:
        files[n] = ROOT.parent/'phase1-local-runtime/web/node_modules/onnxruntime-web/dist'/n
    pins = scope['requiredPinsOnly']
    require(set(files) == set(pins) and len(files) == 19)
    return {n:(p,pins[n]) for n,p in files.items()}


def load(files, name):
    require(enabled())
    path, pin = files[name]
    require(path.is_file() and not path.stat().st_file_attributes & 1024 and path.stat().st_size==pin['bytes'])
    b = path.read_bytes()
    require(len(b) == pin['bytes'] and sha(b) == pin['sha256'])
    if name == 'rules.json':
        rules, frozen = json.loads(b), json.loads(LOCK.read_bytes())
        require(all(rules['points'][k] == frozen['points'][k] for k in ('C1','F-tree','tree')))
        widths = rules['limits']
        require(([widths[str(i)] for i in (0,1)] if isinstance(widths,dict) else widths) == frozen['limits'])
    return b
