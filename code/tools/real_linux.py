"""PREREG-REAL-LINUX-1: Splunk attack_data (Apache-2.0) LINUX auditd
recordings through the product (ocsf.normalise -> api.detect_events).

    python code/tools/real_linux.py fetch <tree_list.txt> <data_dir>
    python code/tools/real_linux.py eval <data_dir> <out.json> dev|test|all

Selection, fixed: every dataset YAML under datasets/attack_techniques whose
datasets list a file with source or sourcetype "auditd" (or linux:audit),
at most 50 MB per file. Split: sha256(yaml path) first hex digit 0-7 dev,
8-f test. Data stays OUT of git (manifest: code/realdata/linux_manifest.json,
git-ignored with the rest of code/realdata). Labels (the YAML's techniques)
are read only after detection. Measures: technique found in any finding,
technique in a case, off-label findings per dataset.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
MANIFEST = ROOT / "realdata" / "linux_manifest.json"
MAX_BYTES = 50 * 1024 * 1024
AUDITD = re.compile(r"(?i)^(auditd|linux:audit)$")


def split_of(yml: str) -> str:
    return "dev" if hashlib.sha256(yml.encode()).hexdigest()[0] in "01234567" else "test"


def fetch(tree: Path, data_dir: Path) -> None:
    from tools.real_splunk import RAW, MEDIA, _get, parse_yml
    ymls = sorted(p for p in tree.read_text(encoding="utf-8").split()
                  if p.startswith("datasets/attack_techniques/") and p.endswith(".yml"))
    # only YAMLs whose folder holds an auditd-looking log (saves ~1,000 fetches)
    logs = {p.rsplit("/", 1)[0] for p in tree.read_text(encoding="utf-8").split()
            if p.endswith(".log") and "auditd" in p.lower()}
    data_dir.mkdir(parents=True, exist_ok=True)
    picked = {}
    for y in ymls:
        if y.rsplit("/", 1)[0] not in logs:
            continue
        meta = parse_yml(_get(RAW + y).decode("utf-8", "replace"))
        files = []
        for d in meta["datasets"]:
            if not (AUDITD.match(d["source"]) or AUDITD.match(d["sourcetype"])) or not d["path"].endswith(".log"):
                continue
            ptr = _get(RAW + d["path"]).decode("utf-8", "replace")
            size = re.search(r"(?m)^size (\d+)$", ptr)
            n = int(size.group(1)) if size else len(ptr.encode())
            if n <= MAX_BYTES:
                files.append({"path": d["path"], "bytes": n})
        if files and meta["techniques"]:
            picked[y] = {"techniques": meta["techniques"], "files": files, "split": split_of(y)}
    for y, rec in picked.items():
        for f in rec["files"]:
            dest = data_dir / f["path"].replace("/", "__")
            try:
                if not dest.exists():
                    dest.write_bytes(_get(MEDIA + f["path"]))
                f["sha256"] = hashlib.sha256(dest.read_bytes()).hexdigest()
                f["local"] = dest.name
            except OSError as ex:
                f["skipped"] = f"local write refused ({type(ex).__name__})"
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(json.dumps({"source": "https://github.com/splunk/attack_data (Apache-2.0)",
                                    "prereg": "PREREG-REAL-LINUX-1.md", "datasets": picked}, indent=1) + "\n",
                        encoding="utf-8", newline="\n")
    c = Counter(r["split"] for r in picked.values())
    print({"datasets": len(picked), "dev": c["dev"], "test": c["test"],
           "files": sum(len(r["files"]) for r in picked.values())})


def evaluate(data_dir: Path, out: Path, which: str) -> None:
    from umbra_core import api, ocsf
    from tools.real_otrf_eval import _base_for, _tech_match
    man = json.loads(MANIFEST.read_text(encoding="utf-8"))
    rows = []
    for y, rec in sorted(man["datasets"].items()):
        if which != "all" and rec["split"] != which:
            continue
        texts = [(data_dir / f["local"]).read_text(encoding="utf-8", errors="replace")
                 for f in rec["files"] if f.get("local") and (data_dir / f["local"]).exists()]
        row = {"dataset": y.split("attack_techniques/")[-1], "split": rec["split"]}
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
        # ---- labels from here on
        row["techniques"] = rec["techniques"]
        found = {t for f in o.findings for t in (f.technique, f.sub_technique) if t}
        in_case = {t for c in o.cases for t in c.techniques if t}
        off = [f for f in o.findings if not _tech_match({x for x in (f.technique, f.sub_technique) if x},
                                                        rec["techniques"])]
        row.update({"technique_hit": _tech_match(found, rec["techniques"]),
                    "technique_in_case": _tech_match(in_case, rec["techniques"]),
                    "findings": len(o.findings), "cases": len(o.cases), "off_label": len(off),
                    "off_label_top": Counter(f.detector_id for f in off).most_common(3)})
        rows.append(row)
    sc = [r for r in rows if "technique_hit" in r]
    summ = {"split": which, "datasets": len(rows), "scored": len(sc),
            "skipped": sum(1 for r in rows if "skipped" in r),
            "technique_recall": round(sum(r["technique_hit"] for r in sc) / max(1, len(sc)), 3),
            "technique_recall_in_cases": round(sum(r["technique_in_case"] for r in sc) / max(1, len(sc)), 3),
            "off_label_median": sorted(r["off_label"] for r in sc)[len(sc) // 2] if sc else None,
            "parse_rate_mean": round(sum(r["events"] / max(1, r["lines"]) for r in sc) / max(1, len(sc)), 3)}
    out.write_text(json.dumps({"prereg": "PREREG-REAL-LINUX-1.md", "summary": summ, "rows": rows},
                              indent=1) + "\n", encoding="utf-8", newline="\n")
    print("SUMMARY", json.dumps(summ))


if __name__ == "__main__":
    if sys.argv[1] == "fetch":
        fetch(Path(sys.argv[2]), Path(sys.argv[3]))
    elif sys.argv[1] == "eval":
        evaluate(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4] if len(sys.argv) > 4 else "dev")
