"""One-command release (v1.0): from the committed tree, for each profile
(tool = security only, platform = everything):
  1. a deterministic zip (tools/build_profile.py);
  2. a SHA-256 manifest of every file in that profile, written INTO the
     zip as MANIFEST-v1.0.sha256 and verified inside a fresh unzip;
  3. the code PDF the agents exchange code with (tools/code_pdf.py).

    python code/tools/package_release.py <out_dir> [version]

Run from a clean committed tree; refuses if `git status` is not clean.
"""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "code"))

from tools import build_profile as B  # noqa: E402


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def package(profile: str, out: Path, version: str) -> dict:
    zpath = out / f"umbra-{profile}-{version}.zip"
    files = B.files(profile)
    manifest = "".join(f"{_sha((ROOT / f).read_bytes())}  ./{f}\n" for f in sorted(files))
    mname = f"MANIFEST-{version}.sha256"
    info = B.build(profile, zpath)
    prefix = "umbra-tool/" if profile == "tool" else "umbra-platform/"
    with zipfile.ZipFile(zpath, "a", zipfile.ZIP_DEFLATED) as z:
        zi = zipfile.ZipInfo(prefix + mname, B.FIXED_TIME)
        zi.external_attr = 0o644 << 16
        z.writestr(zi, manifest)
    # verify inside a fresh unzip
    bad = []
    with tempfile.TemporaryDirectory() as td:
        with zipfile.ZipFile(zpath) as z:
            z.extractall(td)
        base = Path(td) / prefix.rstrip("/")
        for ln in (base / mname).read_text(encoding="utf-8").splitlines():
            h, p = ln.split("  ./", 1)
            if not (base / p).is_file() or _sha((base / p).read_bytes()) != h:
                bad.append(p)
    pdf = out / f"umbra-{profile}-{version}-code.pdf"
    code_files = [f[len("code/"):] for f in files if f.startswith("code/")
                  and f.endswith((".py", ".md", ".json", ".txt"))]
    subprocess.run([sys.executable, str(ROOT / "code" / "tools" / "code_pdf.py"), "write", str(pdf), *code_files],
                   cwd=ROOT / "code", check=True, capture_output=True,
                   env={**__import__("os").environ, "UMBRA_PDF_TITLE": f"Umbra {profile} {version} code"})
    return {"profile": profile, "zip": str(zpath), "zip_sha256": _sha(zpath.read_bytes()), "files": len(files),
            "manifest_verified": not bad, "manifest_bad": bad[:10], "pdf": str(pdf),
            "pdf_sha256": _sha(pdf.read_bytes())}


def main(argv: list) -> int:
    out = Path(argv[0])
    version = argv[1] if len(argv) > 1 else "v1.0"
    dirty = subprocess.run(["git", "status", "--porcelain"], cwd=ROOT, capture_output=True, text=True).stdout.strip()
    if dirty and "--allow-dirty" not in argv:
        raise SystemExit("tree not clean; commit first (or --allow-dirty for a dry run)")
    out.mkdir(parents=True, exist_ok=True)
    res = [package(p, out, version) for p in ("tool", "platform")]
    print(json.dumps(res, indent=1))
    return 0 if all(r["manifest_verified"] for r in res) else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
