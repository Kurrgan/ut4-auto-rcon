"""Pack build/stage/AutoRcon and the README:  python3 -B release/make_zip.py   (refuses to overwrite a version)"""
import hashlib
import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
stage = ROOT / "build/stage/AutoRcon"
so = stage / "Binaries/Linux/libUE4Server-AutoRcon-Linux-Shipping.so"
newest = max(p.stat().st_mtime for p in (ROOT / "AutoRcon").rglob("*") if p.is_file())
if not so.is_file() or so.stat().st_mtime < newest:
    sys.exit("build the plugin first: the staged file is missing or older than the source")
out = ROOT / "build/release" / f"AutoRcon-{json.loads((stage / 'AutoRcon.uplugin').read_text())['VersionName']}.zip"
out.parent.mkdir(parents=True, exist_ok=True)
with zipfile.ZipFile(out, "x", zipfile.ZIP_DEFLATED) as z:
    for p in (stage / "AutoRcon.uplugin", so):
        z.write(p, Path("AutoRcon") / p.relative_to(stage))
    z.write(ROOT / "README.md", "AutoRcon/README.md")
for p in (so, out):
    print(hashlib.sha256(p.read_bytes()).hexdigest(), p.name)
