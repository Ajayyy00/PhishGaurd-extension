"""Public checks only. Run via npm test in an activated Python 3.11 environment."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import json
import os
import re
import subprocess
import sys

root = Path(__file__).resolve().parents[1]
os.chdir(root)


def run(*args, cwd=root):
    subprocess.run(args, cwd=cwd, check=True)


def check_js(path):
    run("node", "--check", str(path))
    source = path.read_text(encoding="utf-8")
    for name in re.findall(r"""(?:require\(\s*|from\s+|import\(\s*)['"]([^'"]+)['"]""", source):
        if name.startswith("node:") or name == "playwright":
            continue
        # The adaptive adapter is assembled alongside features.mjs by the build.
        base = Path("dist/phishguard-v3") if path.as_posix()=="extension/hybrid.mjs" else path.parent
        if not name.startswith(".") or not (base/name).is_file():
            raise ValueError(f"Unresolved {name} in {path}")


def sources():
    for folder in ("extension","ml","backend","tests","scripts","research","dist/phishguard-v3"):
        for path in Path(folder).rglob("*"):
            if "results" in path.parts or any(p.startswith("browser-") for p in path.parts):
                continue
            if path.suffix==".py":
                compile(path.read_bytes(),str(path),"exec")
            elif path.suffix in (".js",".mjs",".cjs"):
                yield path


run("node","scripts/build.cjs","--check")
js = list(sources())
with ThreadPoolExecutor(max_workers=4) as pool:
    list(pool.map(check_js,js))
print("JavaScript syntax and local imports checked:", len(js), flush=True)
lock=json.loads(Path("package-lock.json").read_bytes())
pkg=json.loads(Path("package.json").read_bytes())
if pkg["devDependencies"]!=lock["packages"][""]["devDependencies"]:
    raise ValueError("dependency drift")
run("node","--test",*[str(f) for f in js if ".test." in f.name])
for folder in ["backend","ml","research/phase5cn","research/phase5a/v2"]:
    run(sys.executable,"-B","-m","unittest","discover","-s",folder)
for folder,statement in [
    ("research/phase1b","import intake"),
    ("research/phase2","import models"),
    ("research/phase5fr","import analyze"),
]:
    run(sys.executable,"-B","-c",statement,cwd=root/folder)
print("Public checks complete. Browser launch and protected inference are separate.")
