"""PREREG-REAL-LANL-1: LANL 2015 enterprise authentication (vague logs:
valid accounts, no malware) through the product, streamed one day at a
time (umbra_core.assemble.EndpointAssembler), labels read after detection.

    python code/tools/real_lanl.py <lanl_dir> <out.json>

lanl_dir holds auth.txt.gz and redteam.txt.gz (Moses registers and
downloads them; never in git). Selection (fixed in the prereg): every auth
event whose SOURCE user is a red-team user or one of 2,000 other users
drawn with random.Random(20261204).sample from the sorted users seen in the
first 10,000,000 lines. Day = time // 86400; train days 0-29, scored 30-57.
"""
from __future__ import annotations

import gzip
import json
import random
import sys
import time
from collections import Counter, defaultdict
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

BASE = "2026-01-05"          # a Monday standing in for LANL day 0 (real dates are withheld)
SAMPLE_SEED, SAMPLE_N, SCAN_LINES = 20261204, 2000, 10_000_000
SKIP_USERS = ("ANONYMOUS LOGON", "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE")


def _user(s: str) -> str:
    return s.split("@", 1)[0]


def redteam(lanl: Path) -> list:
    out = []
    with gzip.open(lanl / "redteam.txt.gz", "rt", encoding="utf-8") as fh:
        for ln in fh:
            t, u, src, dst = ln.strip().split(",")
            out.append({"time": int(t), "day": int(t) // 86400, "user": _user(u), "src": src, "dst": dst})
    return out


def select_users(lanl: Path, red_users: set) -> set:
    seen = set()
    with gzip.open(lanl / "auth.txt.gz", "rt", encoding="utf-8") as fh:
        for i, ln in enumerate(fh):
            if i >= SCAN_LINES:
                break
            u = _user(ln.split(",", 2)[1])
            if u and not u.endswith("$") and u not in SKIP_USERS:
                seen.add(u)
    others = sorted(seen - red_users)
    return red_users | set(random.Random(SAMPLE_SEED).sample(others, min(SAMPLE_N, len(others))))


def _iso(day: int) -> str:
    return (date.fromisoformat(BASE) + timedelta(days=day)).isoformat()


def stream_records(lanl: Path, users: set):
    from umbra_core.assemble import EndpointAssembler
    asm = EndpointAssembler(BASE)
    cur, buf, n_kept = None, [], 0
    with gzip.open(lanl / "auth.txt.gz", "rt", encoding="utf-8") as fh:
        for n, ln in enumerate(fh, 1):
            c = ln.rstrip("\n").split(",")
            if len(c) < 9:
                continue
            u = _user(c[1])
            if u not in users:
                continue
            day = int(c[0]) // 86400
            if day != cur:
                if buf:
                    asm.add_day(buf)
                cur, buf = day, []
            buf.append({"class_uid": 3002, "source_format": "lanl", "line": n, "user": u, "day": _iso(day),
                        "status": "success" if c[8].lower().startswith("succ") else "failure",
                        "logon_type": c[6], "host": c[4].lower(), "src_host": c[3].lower(),
                        "auth_type": c[5], "epoch": int(c[0])})
            n_kept += 1
    if buf:
        asm.add_day(buf)
    return asm.records, n_kept


def main(argv: list) -> int:
    lanl, out = Path(argv[0]), Path(argv[1])
    t0 = time.time()
    rt = redteam(lanl)
    red_users = {r["user"] for r in rt}
    users = select_users(lanl, red_users)
    recs, kept = stream_records(lanl, users)
    from umbra_core import api
    out_run = api.detect_records(recs, {}, base_date=BASE)
    # ---- labels from here on
    red_days = defaultdict(set)
    for r in rt:
        if 30 <= r["day"] <= 57:
            red_days[r["user"]].add(r["day"])
    cases = [(c.entity.id, c.day) for c in out_run.cases]
    case_users = defaultdict(set)
    for u, d in cases:
        case_users[u].add(d)
    hit_user = {u for u, ds in red_days.items() if any(d in case_users[u] or d + 1 in case_users[u] for d in ds)}
    pairs = {(u, d) for u, ds in red_days.items() for d in ds}
    hit_pairs = {(u, d) for u, d in pairs if d in case_users[u] or d + 1 in case_users[u]}
    nonred_cases = [(u, d) for u, d in cases if u not in red_days]
    det = defaultdict(Counter)
    for f in out_run.findings:
        det["red" if f.entity.id in red_days else "other"][f.detector_id] += 1
    res = {"prereg": "PREREG-REAL-LANL-1.md", "users_selected": len(users), "red_users": len(red_users),
           "red_users_active_scored": len(red_days), "events_kept": kept, "records": len(recs),
           "user_recall": round(len(hit_user) / max(1, len(red_days)), 3),
           "pair_recall": round(len(hit_pairs) / max(1, len(pairs)), 3),
           "cases": len(cases), "cases_per_day": round(len(cases) / 28, 2),
           "cases_on_non_red_users_per_day": round(len(nonred_cases) / 28, 2),
           "alerts": sum(1 for i in out_run.incidents if i.status == "alert"),
           "detectors_on_red": det["red"].most_common(12), "detectors_on_other": det["other"].most_common(12),
           "seconds": round(time.time() - t0, 1)}
    out.write_text(json.dumps(res, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(res, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
