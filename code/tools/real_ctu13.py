"""PREREG-REAL-NET-1: CTU-13 botnet flows through the product's own
onboarding (umbra_core.infer, no hand mapping) and api.detect_events.
Labels are read only after detection.

    python code/tools/real_ctu13.py fetch <data_dir>
    python code/tools/real_ctu13.py eval  <data_dir> <out.json>

Data stays OUT of git; code/realdata/ctu13_manifest.json pins URL, sha256
and size of each scenario file. Selection (fixed in the prereg): scenarios
whose labelled .binetflow is at most 150 MB.
"""
from __future__ import annotations

import hashlib
import json
import sys
import time
import urllib.request
from collections import Counter, defaultdict
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
MANIFEST = ROOT / "realdata" / "ctu13_manifest.json"
BASE = "https://mcfp.felk.cvut.cz/publicDatasets/CTU-Malware-Capture-Botnet-{n}/detailed-bidirectional-flow-labels/{f}"
SCENARIOS = {5: (46, "capture20110815-2.binetflow"), 6: (47, "capture20110816.binetflow"),
             7: (48, "capture20110816-2.binetflow"), 11: (52, "capture20110818-2.binetflow"),
             12: (53, "capture20110819.binetflow")}


def fetch(data_dir: Path) -> None:
    data_dir.mkdir(parents=True, exist_ok=True)
    old = json.loads(MANIFEST.read_text(encoding="utf-8")) if MANIFEST.exists() else {"scenarios": {}}
    man = {"source": "CTU-13, Stratosphere Lab, Czech Technical University (Garcia et al. 2014)",
           "prereg": "PREREG-REAL-NET-1.md", "scenarios": {}}
    for sc, (n, f) in sorted(SCENARIOS.items()):
        url = BASE.format(n=n, f=f)
        dest = data_dir / f"scenario{sc}.binetflow"
        if not dest.exists():
            urllib.request.urlretrieve(url, dest)
        sha = hashlib.sha256(dest.read_bytes()).hexdigest()
        pinned = old["scenarios"].get(str(sc), {}).get("sha256")
        if pinned and pinned != sha:
            raise SystemExit(f"sha256 mismatch for scenario {sc}")
        man["scenarios"][str(sc)] = {"url": url, "sha256": sha, "bytes": dest.stat().st_size}
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(json.dumps(man, indent=1) + "\n", encoding="utf-8", newline="\n")
    print({k: v["bytes"] for k, v in man["scenarios"].items()})


def _labels(text: str) -> dict:
    """flow label column -> per source address: botnet / normal / background."""
    lines = text.splitlines()
    hdr = [h.strip() for h in lines[0].split(",")]
    si, li = hdr.index("SrcAddr"), hdr.index("Label")
    kind = defaultdict(Counter)
    for ln in lines[1:]:
        c = ln.split(",")
        if len(c) <= max(si, li):
            continue
        lab = c[li]
        k = "botnet" if "From-Botnet" in lab else "normal" if "From-Normal" in lab else \
            "background" if "Background" in lab else "other"
        kind[c[si]][k] += 1
    out = {}
    for ip, cnt in kind.items():
        out[ip] = "botnet" if cnt["botnet"] else "normal" if cnt["normal"] else "background"
    return out


def evaluate(path: Path) -> dict:
    from umbra_core import infer as I
    from umbra_core.api import detect_events
    from umbra_core.config import DEFAULT
    t0 = time.time()
    raw = path.read_text(encoding="utf-8", errors="replace")
    # the product never sees the label column (it would be a leak)
    lines = raw.splitlines()
    hdr = [h.strip() for h in lines[0].split(",")]
    li = hdr.index("Label")
    stripped = "\n".join(",".join(c for j, c in enumerate(ln.split(",")) if j != li) for ln in lines) + "\n"
    sc = I.scan(stripped, path.stem)
    m = sc["mapping"]
    applied = I.apply_mapping(stripped.splitlines(), m, approval=I.mapping_hash(m))
    ev = applied["events"]
    days = sorted({e["day"] for e in ev if e.get("day")})
    res = {"scenario": path.stem, "lines": len(lines) - 1, "roles": m.get("roles"),
           "classes": [c.get("class_uid") for c in m.get("classes", [])], "needs_review": m.get("needs_review"),
           "events": len(ev), "days": days, "status": applied.get("status")}
    if not ev or not days:
        res["skipped"] = "no events"
        return res
    b = date.fromisoformat(days[0]) - timedelta(days=DEFAULT.train_days)
    base = (b - timedelta(days=b.weekday())).isoformat()
    out = detect_events(ev, base, {})
    # ---- labels from here on
    lab = _labels(raw)

    def host_of(eid: str) -> str:
        return eid[5:] if eid.startswith("host:") else eid
    hit_hosts = defaultdict(set)
    for f in out.findings:
        hit_hosts[host_of(f.entity.id)].add(f.detector_id)
    case_hosts = {host_of(c.entity.id) for c in out.cases}
    bots = sorted(h for h, k in lab.items() if k == "botnet")
    normals = sorted(h for h, k in lab.items() if k == "normal")
    res.update({
        "findings": len(out.findings), "cases": len(out.cases),
        "alerts": sum(1 for i in out.incidents if i.status == "alert"),
        "infected_hosts": len(bots), "infected_with_case": sum(1 for h in bots if h in case_hosts),
        "infected_with_finding": sum(1 for h in bots if h in hit_hosts),
        "normal_hosts": len(normals), "normal_with_case": sum(1 for h in normals if h in case_hosts),
        "background_hosts_with_case": sum(1 for h in case_hosts if lab.get(h) == "background"),
        "unlabelled_entities_with_case": sum(1 for h in case_hosts if h not in lab),
        "detectors_on_infected": Counter(d for h in bots for d in hit_hosts.get(h, ())).most_common(10),
        "detectors_on_normal": Counter(d for h in normals for d in hit_hosts.get(h, ())).most_common(10),
        "detectors_on_background_cases": Counter(
            d for h in case_hosts if lab.get(h) == "background" for d in hit_hosts.get(h, ())).most_common(10),
        "seconds": round(time.time() - t0, 1)})
    return res


def main(argv: list) -> int:
    if argv[0] == "fetch":
        fetch(Path(argv[1]))
        return 0
    data, out = Path(argv[1]), Path(argv[2])
    rows = [evaluate(p) for p in sorted(data.glob("scenario*.binetflow"), key=lambda p: int(p.stem[8:]))]
    for r in rows:
        print(json.dumps({k: r.get(k) for k in ("scenario", "events", "needs_review", "cases", "alerts",
                                                "infected_hosts", "infected_with_case", "infected_with_finding",
                                                "normal_hosts", "normal_with_case", "background_hosts_with_case",
                                                "skipped")}))
    out.write_text(json.dumps({"prereg": "PREREG-REAL-NET-1.md", "scenarios": rows}, indent=1, default=str) + "\n",
                   encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
