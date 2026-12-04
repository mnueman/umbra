"""PREREG-REAL-1 evaluation: OTRF Security-Datasets Windows recordings
through the product's own path (umbra_core.ocsf.normalise, then
api.detect_events), rule-level measures on dev and test separately.

    python code/tools/real_otrf_eval.py <data_dir> <out.json> [dev|test|all]
"""
from __future__ import annotations

import json
import sys
import tarfile
import time
import zipfile
from collections import Counter, defaultdict
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from umbra_core import api, ocsf  # noqa: E402
from umbra_core.config import DEFAULT  # noqa: E402
from umbra_core.detectors import DETECTORS  # noqa: E402

MANIFEST = ROOT / "realdata" / "otrf_manifest.json"
TACTIC_NAME = {"TA0001": "Initial Access", "TA0002": "Execution", "TA0003": "Persistence",
               "TA0004": "Privilege Escalation", "TA0005": "Stealth", "TA0006": "Credential Access",
               "TA0007": "Discovery", "TA0008": "Lateral Movement", "TA0009": "Collection",
               "TA0010": "Exfiltration", "TA0011": "Command and Control", "TA0040": "Impact",
               "TA0043": "Reconnaissance", "TA0042": "Resource Development", "TA0112": "Impair Defenses"}


def _base_for(day: str) -> str:
    b = date.fromisoformat(day) - timedelta(days=DEFAULT.train_days)
    return (b - timedelta(days=b.weekday())).isoformat()


def _known_techniques() -> set:
    out = set()
    for spec in DETECTORS.values():
        if isinstance(spec, tuple) and len(spec) >= 3 and isinstance(spec[2], str):
            out.add(spec[2])
    try:
        from umbra_core import depth4
        out |= set(depth4.DEPTH4_SUBS)
    except ImportError:
        pass
    from umbra_core import agnostic
    for d in getattr(agnostic, "DETECTORS", {}).values() if isinstance(getattr(agnostic, "DETECTORS", None), dict) else []:
        t = d.get("technique") if isinstance(d, dict) else None
        if t:
            out.add(t)
    return out


def _label_ids(labelled: list) -> list:
    """REAL-2 S5: revoked ATT&CK label IDs also count as their successor
    (the product's own revoked-by table, umbra_core.attack_ids)."""
    from umbra_core.attack_ids import successor
    out = []
    for lab in labelled:
        out.append(lab)
        s = successor(lab)
        if s:
            out.append(s)
    return out


def _tech_match(found: set, labelled: list) -> bool:
    for lab in _label_ids(labelled):
        parent = lab.split(".")[0]
        if lab in found or any(f == parent or f.split(".")[0] == parent for f in found):
            return True
    return False


def evaluate(rid: str, rec: dict, data_dir: Path) -> dict:
    t0 = time.time()
    texts = []
    for f in rec["files"]:
        if "error" in f:
            continue
        path = data_dir / rid / f["name"]
        if zipfile.is_zipfile(path):
            zf = zipfile.ZipFile(path)
            for n in zf.namelist():
                if n.lower().endswith((".json", ".log", ".txt", ".csv")):
                    texts.append(zf.read(n).decode("utf-8", "replace"))
        elif tarfile.is_tarfile(path):
            with tarfile.open(path) as tf:
                for m in tf.getmembers():
                    if m.isfile() and m.name.lower().endswith((".json", ".log", ".txt", ".csv")):
                        texts.append(tf.extractfile(m).read().decode("utf-8", "replace"))
    if not texts:
        return {"id": rid, "skipped": "no host file"}
    text = "\n".join(texts)
    norm = ocsf.normalise(text)
    events = norm["events"]
    days = sorted({e["day"] for e in events if e.get("day")})
    if not events or not days:
        return {"id": rid, "title": rec["title"], "split": rec["split"], "events": 0,
                "lines": norm.get("lines", 0), "parse_rate": 0.0, "skipped": "no events normalised"}
    base = _base_for(days[0])
    out = api.detect_events(events, base, {})
    found_t = set()
    for f in out.findings:
        for t in (f.technique, f.sub_technique):
            if t:
                found_t.add(t)
    found_agents = {f.agent for f in out.findings}
    lab_t, lab_a = rec["techniques"], {TACTIC_NAME.get(t, t) for t in rec["tactics"]}
    off = [f for f in out.findings
           if not _tech_match({x for x in (f.technique, f.sub_technique) if x}, lab_t)]
    return {"id": rid, "title": rec["title"], "split": rec["split"], "labelled_techniques": lab_t,
            "labelled_tactics": sorted(lab_a), "lines": norm.get("lines", 0), "events": len(events),
            "parse_rate": round(len(events) / max(1, norm.get("lines", 1)), 3), "days": days,
            "findings": len(out.findings), "cases": len(out.cases),
            "technique_hit": _tech_match(found_t, lab_t), "tactic_hit": bool(found_agents & lab_a),
            "found_techniques": sorted(found_t), "off_label_findings": len(off),
            "off_label_top": Counter(f.detector_id for f in off).most_common(5),
            "seconds": round(time.time() - t0, 1)}


def main(argv: list) -> int:
    data_dir, out_path = Path(argv[0]), Path(argv[1])
    which = argv[2] if len(argv) > 2 else "all"
    man = json.loads(MANIFEST.read_text(encoding="utf-8"))
    known = _known_techniques()
    rows = []
    for rid, rec in man["recordings"].items():
        if which != "all" and rec["split"] != which:
            continue
        r = evaluate(rid, rec, data_dir)
        if "labelled_techniques" in r:
            r["no_detector_for"] = [t for t in r["labelled_techniques"]
                                    if t not in known and t.split(".")[0] not in {k.split(".")[0] for k in known}]
        rows.append(r)
        print(json.dumps({k: r.get(k) for k in ("id", "split", "parse_rate", "findings", "technique_hit",
                                                "tactic_hit", "off_label_findings")}), flush=True)
    summ = {}
    for sp in ("dev", "test"):
        rs = [r for r in rows if r.get("split") == sp and "skipped" not in r]
        if not rs:
            continue
        cov = [r for r in rs if not r.get("no_detector_for") or len(r["no_detector_for"]) < len(r["labelled_techniques"])]
        summ[sp] = {"recordings": len(rs),
                    "skipped": sum(1 for r in rows if r.get("split") == sp and "skipped" in r),
                    "parse_rate_mean": round(sum(r["parse_rate"] for r in rs) / len(rs), 3),
                    "technique_recall": round(sum(r["technique_hit"] for r in rs) / len(rs), 3),
                    "technique_recall_where_a_detector_exists": round(sum(r["technique_hit"] for r in cov) / max(1, len(cov)), 3),
                    "recordings_with_a_detector": len(cov),
                    "tactic_recall": round(sum(r["tactic_hit"] for r in rs) / len(rs), 3),
                    "off_label_findings_median": sorted(r["off_label_findings"] for r in rs)[len(rs) // 2],
                    "off_label_top": Counter(d for r in rs for d, _n in r["off_label_top"]).most_common(10),
                    "gaps": Counter(t for r in rs for t in r.get("no_detector_for", [])).most_common(25)}
    res = {"prereg": "PREREG-REAL-1.md", "summary": summ, "recordings": rows}
    out_path.write_text(json.dumps(res, indent=1, default=str) + "\n", encoding="utf-8", newline="\n")
    print("SUMMARY", json.dumps(summ, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
