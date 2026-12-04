"""Release manifest: sha256 of every file in the release, same line format
as the v13 MANIFEST.sha256 ("<sha256>  ./<path>", sorted by path).

usage (from the repository root, the folder holding code/ and docs/):
  python code/tools/release_manifest.py write  MANIFEST-v14.sha256
  python code/tools/release_manifest.py verify MANIFEST-v14.sha256

The file set is `git ls-files` when the folder is a git repository,
otherwise every file under the root except caches, virtualenvs and run
outputs. The manifest never lists itself. verify exits 1 on any missing
or changed file and lists them.
"""
from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path

SKIP_PARTS = {"__pycache__", ".venv", ".git", ".pytest_cache"}
SKIP_NAMES = {"results.json", "ui_data.json"}


def release_files(root: Path, manifest_name: str) -> list[str]:
    try:
        out = subprocess.run(["git", "ls-files"], cwd=root, capture_output=True,
                             text=True, check=True).stdout.splitlines()
        files = [f for f in out if f]
    except (OSError, subprocess.CalledProcessError):
        files = [p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()]
    return sorted(f for f in files
                  if f != manifest_name
                  and not (set(Path(f).parts) & SKIP_PARTS)
                  and Path(f).name not in SKIP_NAMES)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def eol_mismatches(root: Path) -> list[str]:
    """Tracked files whose working copy line endings differ from the
    committed ones (e.g. CRLF on disk, LF in git): the manifest would hash
    bytes the release archive does not contain. Empty outside git."""
    try:
        out = subprocess.run(["git", "ls-files", "--eol"], cwd=root, capture_output=True,
                             text=True, check=True).stdout.splitlines()
    except (OSError, subprocess.CalledProcessError):
        return []
    bad = []
    for line in out:
        parts = line.split(None, 3)
        if len(parts) == 4 and parts[0] == "i/lf" and parts[1] == "w/crlf":
            bad.append(parts[3].split("\t")[-1])
    return bad


def write(root: Path, name: str) -> int:
    bad = eol_mismatches(root)
    if bad:
        print("refusing: working copy line endings differ from the commit for:")
        for f in bad:
            print("  ", f)
        return 1
    lines = [f"{sha256(root / f)}  ./{f}" for f in release_files(root, name)]
    (root / name).write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(lines)} files -> {name}")
    return 0


def verify(root: Path, name: str) -> int:
    bad = []
    rows = [ln.split("  ", 1) for ln in (root / name).read_text(encoding="utf-8").splitlines() if ln]
    for digest, rel in rows:
        p = root / rel.removeprefix("./")
        if not p.is_file():
            bad.append(("missing", rel))
        elif sha256(p) != digest:
            bad.append(("changed", rel))
    print(f"{len(rows)} files checked, {len(rows) - len(bad)} OK")
    for kind, rel in bad:
        print(kind.upper(), rel)
    return 1 if bad else 0


if __name__ == "__main__":
    mode, name = sys.argv[1], sys.argv[2]
    root = Path.cwd()
    sys.exit(write(root, name) if mode == "write" else verify(root, name))
