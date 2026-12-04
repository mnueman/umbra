"""PREREG-REAL-3 judge: Splunk attack_data (Apache-2.0), fetched by the
pre-registered rule: every dataset (YAML under datasets/attack_techniques)
listing a Windows Sysmon or Security source file of at most 50 MB, up to
120 datasets in path order. Files are Git LFS objects: the pointer gives
the size; the content comes from media.githubusercontent.com. Data stays
OUT of git; code/realdata/splunk_manifest.json pins URL, sha256, size.

    python code/tools/real_splunk.py fetch <tree_list.txt> <data_dir>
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
MANIFEST = ROOT / "realdata" / "splunk_manifest.json"
RAW = "https://raw.githubusercontent.com/splunk/attack_data/master/"
MEDIA = "https://media.githubusercontent.com/media/splunk/attack_data/master/"
MAX_BYTES, MAX_DATASETS = 50 * 1024 * 1024, 120
WIN_SOURCE = re.compile(r"(?i)xmlwineventlog:(microsoft-windows-sysmon/operational|security)\b|wineventlog:security")


def _get(url: str, tries: int = 3) -> bytes:
    for k in range(tries):
        try:
            with urllib.request.urlopen(url, timeout=60) as r:
                return r.read()
        except OSError:
            time.sleep(2 * (k + 1))
    raise OSError(f"failed: {url}")


def parse_yml(text: str) -> dict:
    techs = re.findall(r"(?m)^\s*-\s*(T\d{4}(?:\.\d{3})?)\s*$", text.split("datasets:")[0])
    ds = []
    for m in re.finditer(r"-\s*name:\s*(\S+)\s*\n\s*path:\s*(\S+)\s*\n\s*sourcetype:\s*([^\n]+)\n\s*source:\s*([^\n]+)", text):
        ds.append({"name": m.group(1), "path": m.group(2).lstrip("/"), "sourcetype": m.group(3).strip(),
                   "source": m.group(4).strip()})
    return {"techniques": techs, "datasets": ds}


def fetch(tree: Path, data_dir: Path) -> None:
    ymls = sorted(p for p in tree.read_text(encoding="utf-8").split() if p.startswith("datasets/attack_techniques/")
                  and p.endswith(".yml"))
    data_dir.mkdir(parents=True, exist_ok=True)
    picked = {}
    for y in ymls:
        if len(picked) >= MAX_DATASETS:
            break
        meta = parse_yml(_get(RAW + y).decode("utf-8", "replace"))
        files = []
        for d in meta["datasets"]:
            if not WIN_SOURCE.search(d["source"]) or not d["path"].endswith(".log"):
                continue
            ptr = _get(RAW + d["path"]).decode("utf-8", "replace")
            size = re.search(r"(?m)^size (\d+)$", ptr)
            n = int(size.group(1)) if size else len(ptr.encode())
            if n <= MAX_BYTES:
                files.append({"path": d["path"], "bytes": n, "source": d["source"]})
        if files and meta["techniques"]:
            picked[y] = {"techniques": meta["techniques"], "files": files}
    for y, rec in picked.items():
        for f in rec["files"]:
            dest = data_dir / f["path"].replace("/", "__")
            try:
                if not dest.exists():
                    dest.write_bytes(_get(MEDIA + f["path"]))
                f["sha256"] = hashlib.sha256(dest.read_bytes()).hexdigest()
                f["local"] = dest.name
            except OSError as ex:
                # the local antivirus may refuse to write attack recordings
                # (text logs of attacks); recorded, never worked around
                f["skipped"] = f"local write refused ({type(ex).__name__}: {ex.errno})"
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(json.dumps({"source": "https://github.com/splunk/attack_data (Apache-2.0)",
                                    "prereg": "PREREG-REAL-3.md", "datasets": picked}, indent=1) + "\n",
                        encoding="utf-8", newline="\n")
    print({"datasets": len(picked), "files": sum(len(r["files"]) for r in picked.values()),
           "bytes": sum(f["bytes"] for r in picked.values() for f in r["files"])})


if __name__ == "__main__":
    if sys.argv[1] == "fetch":
        fetch(Path(sys.argv[2]), Path(sys.argv[3]))


def evaluate(data_dir: Path, out: Path) -> None:
    """Each dataset's Windows files through ocsf.normalise -> detect_events;
    technique recall and off-label findings (same matching as the OTRF
    evaluator, revoked IDs mapped to successors)."""
    sys.path.insert(0, str(ROOT))
    from collections import Counter
    from umbra_core import api, ocsf
    from tools.real_otrf_eval import _base_for, _tech_match
    man = json.loads(MANIFEST.read_text(encoding="utf-8"))
    rows = []
    for y, rec in sorted(man["datasets"].items()):
        texts = [(data_dir / f["local"]).read_text(encoding="utf-8", errors="replace")
                 for f in rec["files"] if f.get("local") and (data_dir / f["local"]).exists()]
        row = {"dataset": y.split("attack_techniques/")[-1], "techniques": rec["techniques"]}
        if not texts:
            rows.append(dict(row, skipped="no local file"))
            continue
        norm = ocsf.normalise("\n".join(texts))
        ev = norm["events"]
        days = sorted({e["day"] for e in ev if e.get("day")})
        row.update({"lines": norm.get("lines", 0), "events": len(ev)})
        if not ev or not days:
            rows.append(dict(row, skipped="no events normalised"))
            continue
        o = api.detect_events(ev, _base_for(days[0]), {})
        found = {t for f in o.findings for t in (f.technique, f.sub_technique) if t}
        off = [f for f in o.findings if not _tech_match({x for x in (f.technique, f.sub_technique) if x},
                                                        rec["techniques"])]
        row.update({"technique_hit": _tech_match(found, rec["techniques"]), "findings": len(o.findings),
                    "off_label": len(off), "off_label_top": Counter(f.detector_id for f in off).most_common(4)})
        rows.append(row)
    scored = [r for r in rows if "technique_hit" in r]
    summ = {"datasets": len(rows), "scored": len(scored),
            "skipped": sum(1 for r in rows if "skipped" in r),
            "technique_recall": round(sum(r["technique_hit"] for r in scored) / max(1, len(scored)), 3),
            "off_label_median": sorted(r["off_label"] for r in scored)[len(scored) // 2] if scored else None,
            "parse_rate_mean": round(sum(r["events"] / max(1, r["lines"]) for r in scored) / max(1, len(scored)), 3)}
    out.write_text(json.dumps({"prereg": "PREREG-REAL-3.md", "summary": summ, "rows": rows}, indent=1) + "\n",
                   encoding="utf-8", newline="\n")
    print("SUMMARY", json.dumps(summ))


if __name__ == "__main__" and sys.argv[1] == "eval":
    evaluate(Path(sys.argv[2]), Path(sys.argv[3]))
