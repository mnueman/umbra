"""One codebase, two deliverables (Moses, Dec 4 2026): "the tool" is the
platform tree shipped with only the security pack. This builds either
profile from the COMMITTED tree (git ls-files), deterministically (fixed
zip timestamps, sorted entries), and checks the tool profile is
self-contained (no file in it imports umbra_platform).

    python code/tools/build_profile.py tool <out.zip>
    python code/tools/build_profile.py platform <out.zip>
    python code/tools/build_profile.py list tool        (print the file list)
"""
from __future__ import annotations

import ast
import hashlib
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
# Paths that belong to the platform only (relative to the repo root).
PLATFORM_ONLY = ("code/umbra_platform/", "code/platform_bench/", "code/tests/test_platform_",
                 "code/PREREG-PLATFORM-", "code/tools/platform_", "code/tools/real_code_history.py",
                 "code/tools/throughput.py",
                 "PLATFORM-NOTES.md",
                 "docs/PLATFORM-ARCHITECTURE.md")
# Never shipped in either profile.
NEVER = ("handoff/runs/",)
FIXED_TIME = (2026, 12, 4, 0, 0, 0)


def files(profile: str) -> list:
    out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    fs = sorted(f for f in out.splitlines() if f and not f.startswith(NEVER))
    if profile == "tool":
        fs = [f for f in fs if not f.startswith(PLATFORM_ONLY)]
    elif profile != "platform":
        raise ValueError(f"unknown profile {profile!r}; use tool or platform")
    return fs


def imports_platform(path: Path) -> bool:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (SyntaxError, UnicodeDecodeError):
        return False
    for n in ast.walk(tree):
        if isinstance(n, ast.Import) and any(a.name.split(".")[0] in ("umbra_platform", "platform_bench")
                                             for a in n.names):
            return True
        if isinstance(n, ast.ImportFrom) and (n.module or "").split(".")[0] in ("umbra_platform", "platform_bench"):
            return True
    return False


def check_tool_self_contained(fs: list) -> list:
    return [f for f in fs if f.endswith(".py") and imports_platform(ROOT / f)]


def build(profile: str, out: Path) -> dict:
    fs = files(profile)
    if profile == "tool":
        bad = check_tool_self_contained(fs)
        if bad:
            raise SystemExit(f"tool profile imports platform code: {bad}")
    prefix = "umbra-tool/" if profile == "tool" else "umbra-platform/"
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for f in fs:
            zi = zipfile.ZipInfo(prefix + f, FIXED_TIME)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            z.writestr(zi, (ROOT / f).read_bytes())
    return {"profile": profile, "files": len(fs), "zip": str(out),
            "sha256": hashlib.sha256(out.read_bytes()).hexdigest()}


def main(argv: list) -> int:
    if argv[:1] == ["list"]:
        print("\n".join(files(argv[1])))
        return 0
    print(build(argv[0], Path(argv[1])))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
