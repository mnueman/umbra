"""PREREG-REAL-1: fetch the OTRF Security-Datasets Windows atomic host
recordings (MIT licence) and pin them. Data stays OUT of git.

    python code/tools/real_otrf_fetch.py <data_dir> <meta_dir>

meta_dir holds the 113 datasets/atomic/_metadata/*.yaml files. Writes
code/realdata/otrf_manifest.json: per recording id, title, techniques,
tactics, split (dev/test by sha256(id)), url, file sha256 and size.
A second run verifies every existing file against its pinned sha256.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "realdata" / "otrf_manifest.json"


def parse_meta(text: str) -> dict:
    """Minimal YAML reading for the fields used (no yaml dependency)."""
    rid = re.search(r"(?m)^id:\s*(\S+)", text).group(1)
    title = re.search(r"(?m)^title:\s*(.+)$", text).group(1).strip()
    plat = re.findall(r"(?m)^platform:\s*\n((?:\s*-\s*.+\n)+)", text)
    platforms = re.findall(r"-\s*(\S+)", plat[0]) if plat else []
    techs = []
    for m in re.finditer(r"-\s*technique:\s*(T\d{4})\s*\n\s*sub-technique:\s*(?:\"?(\d{3})\"?|null|~)?", text):
        techs.append(m.group(1) + ("." + m.group(2) if m.group(2) else ""))
    for m in re.finditer(r"-\s*technique:\s*(T\d{4})\s*$", text, re.M):
        if not any(t.startswith(m.group(1)) for t in techs):
            techs.append(m.group(1))
    tactics = sorted(set(re.findall(r"\b(TA\d{4})\b", text)))
    hosts = re.findall(r"-\s*type:\s*Host\s*\n\s*link:\s*(\S+)", text)
    return {"id": rid, "title": title, "platforms": platforms, "techniques": sorted(set(techs)),
            "tactics": tactics, "host_urls": hosts}


def split_of(rid: str) -> str:
    return "dev" if hashlib.sha256(rid.encode()).hexdigest()[0] in "01234567" else "test"


def main(argv: list) -> int:
    data, meta = Path(argv[0]), Path(argv[1])
    data.mkdir(parents=True, exist_ok=True)
    old = json.loads(MANIFEST.read_text(encoding="utf-8")) if MANIFEST.exists() else {"recordings": {}}
    recs = {}
    for f in sorted(meta.glob("*.yaml")):
        m = parse_meta(f.read_text(encoding="utf-8-sig"))
        if "Windows" not in m["platforms"] or not m["host_urls"]:
            continue
        files = []
        for url in m["host_urls"]:
            name = url.rsplit("/", 1)[1]
            dest = data / m["id"] / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            if not dest.exists():
                for attempt in range(3):
                    try:
                        urllib.request.urlretrieve(url, dest)
                        break
                    except OSError:
                        time.sleep(2 * (attempt + 1))
            if not dest.exists():
                files.append({"url": url, "error": "download failed"})
                continue
            sha = hashlib.sha256(dest.read_bytes()).hexdigest()
            pinned = next((x.get("sha256") for x in old["recordings"].get(m["id"], {}).get("files", [])
                           if x.get("url") == url), None)
            if pinned and pinned != sha:
                raise SystemExit(f"sha256 mismatch for {dest}: pinned {pinned}, got {sha}")
            files.append({"url": url, "name": name, "sha256": sha, "bytes": dest.stat().st_size})
        recs[m["id"]] = {"title": m["title"], "techniques": m["techniques"], "tactics": m["tactics"],
                         "split": split_of(m["id"]), "files": files}
    out = {"source": "https://github.com/OTRF/Security-Datasets (MIT)", "prereg": "PREREG-REAL-1.md",
           "recordings": dict(sorted(recs.items()))}
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8", newline="\n")
    n = len(recs)
    dev = sum(1 for r in recs.values() if r["split"] == "dev")
    failed = sum(1 for r in recs.values() for x in r["files"] if "error" in x)
    print({"recordings": n, "dev": dev, "test": n - dev, "download_failures": failed,
           "bytes": sum(x.get("bytes", 0) for r in recs.values() for x in r["files"])})
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
