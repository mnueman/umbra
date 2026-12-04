"""PREREG-REAL-LANL-1 (+ AMENDMENT): LANL 2015 enterprise authentication
(vague logs: valid accounts, no malware) through the product, streamed one
day at a time (umbra_core.assemble.EndpointAssembler); labels read only
after detection.

    python code/tools/real_lanl.py <lanl_dir> <out.json> [--proc]

--proc (REAL-LANL-3): also stream the selected users' process starts from
proc.txt.gz, pre-filtered into the same two windows.

lanl_dir holds auth.txt.gz and redteam.txt.gz (never in git).
Windows (amendment): the red team operates on days 1-29, so the
red-team-free later month (old days 30-57) is the training window and old
days 0-29 are scored, weekday-aligned: new = old - 30 (old 30-57 -> 0-27),
new = old + 33 (old 0-29 -> 33-62); train_days 28, n_days 63.
Selection: SOURCE user is a red-team user or one of 2,000 other users
(random.Random(20261204).sample of the sorted users in the first 10M lines).
Users split dev / test by sha256(user) first hex digit 0-7 / 8-f.
"""
from __future__ import annotations

import dataclasses
import gzip
import hashlib
import json
import random
import sys
import time
from collections import Counter, defaultdict
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

BASE = "2026-01-05"
SAMPLE_SEED, SAMPLE_N, SCAN_LINES = 20261204, 2000, 10_000_000
SKIP_USERS = ("ANONYMOUS LOGON", "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE")
TRAIN_DAYS, N_DAYS = 28, 63


def new_day(old: int) -> int | None:
    if 30 <= old <= 57:
        return old - 30
    if 0 <= old <= 29:
        return old + 33
    return None


def _user(s: str) -> str:
    return s.split("@", 1)[0]


def split_of(u: str) -> str:
    return "dev" if hashlib.sha256(u.encode()).hexdigest()[0] in "01234567" else "test"


def redteam(lanl: Path) -> list:
    out = []
    with gzip.open(lanl / "redteam.txt.gz", "rt", encoding="utf-8") as fh:
        for ln in fh:
            t, u, src, dst = ln.strip().split(",")
            out.append({"day": int(t) // 86400, "user": _user(u)})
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


def _pass(lanl: Path, users: set, keep_old, asm, counts: Counter) -> None:
    """One pass over auth.txt.gz feeding days whose OLD day satisfies keep_old."""
    cur, buf = None, []
    with gzip.open(lanl / "auth.txt.gz", "rt", encoding="utf-8") as fh:
        for n, ln in enumerate(fh, 1):
            comma = ln.find(",")
            old = int(ln[:comma]) // 86400
            if not keep_old(old):
                continue
            c = ln.rstrip("\n").split(",")
            if len(c) < 9:
                continue
            u = _user(c[1])
            if u not in users:
                continue
            d = new_day(old)
            if d is None:
                continue
            if d != cur:
                if buf:
                    asm.add_day(buf)
                cur, buf = d, []
            buf.append({"class_uid": 3002, "source_format": "lanl", "line": n, "user": u, "day": _iso(d),
                        "status": "success" if c[8].lower().startswith("succ") else "failure",
                        "logon_type": c[6], "host": c[4].lower(), "src_host": c[3].lower(),
                        "auth_type": c[5], "epoch": int(c[0])})
            counts["events"] += 1
    if buf:
        asm.add_day(buf)


def _auth_days(path: Path, counts: Counter):
    """(new day, OCSF 3002 events) groups from one pre-filtered auth window file."""
    cur, buf = None, []
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        for n, ln in enumerate(fh, 1):
            c = ln.rstrip("\n").split(",")
            if len(c) < 9:
                continue
            d = new_day(int(c[0]) // 86400)
            if d is None:
                continue
            if d != cur:
                if buf:
                    yield cur, buf
                cur, buf = d, []
            buf.append({"class_uid": 3002, "source_format": "lanl", "line": n, "user": _user(c[1]),
                        "day": _iso(d), "status": "success" if c[8].lower().startswith("succ") else "failure",
                        "logon_type": c[6], "host": c[4].lower(), "src_host": c[3].lower(),
                        "auth_type": c[5], "epoch": int(c[0])})
            counts["events"] += 1
    if buf:
        yield cur, buf


def _proc_days(path: Path, counts: Counter):
    """REAL-LANL-3: (new day, OCSF 1007 events) from one pre-filtered proc
    window file (time, user@domain, computer, process, Start|End); process
    starts only, the same shape a Linux auditd execve feed gives."""
    cur, buf = None, []
    with gzip.open(path, "rt", encoding="utf-8") as fh:
        for n, ln in enumerate(fh, 1):
            c = ln.rstrip("\n").split(",")
            if len(c) < 5 or c[4] != "Start":
                continue
            d = new_day(int(c[0]) // 86400)
            if d is None:
                continue
            if d != cur:
                if buf:
                    yield cur, buf
                cur, buf = d, []
            buf.append({"class_uid": 1007, "source_format": "lanl_proc", "line": n, "user": _user(c[1]),
                        "day": _iso(d), "host": c[2].lower(), "process": c[3], "epoch": int(c[0])})
            counts["proc_events"] += 1
    if buf:
        yield cur, buf


def _pass_window(auth: Path, proc: Path | None, asm, counts: Counter) -> None:
    """Merge the window's auth (and optional proc) day groups by day; every
    event of a day reaches the assembler in one add_day call."""
    streams = [_auth_days(auth, counts)] + ([_proc_days(proc, counts)] if proc else [])
    heads = [next(s, None) for s in streams]
    while any(h is not None for h in heads):
        d = min(h[0] for h in heads if h is not None)
        day_events = []
        for i, h in enumerate(heads):
            if h is not None and h[0] == d:
                day_events += h[1]
                heads[i] = next(streams[i], None)
        asm.add_day(day_events)


def _pass_file(path: Path, users: set, asm, counts: Counter) -> None:
    """Stream one pre-filtered auth window file into the assembler, day by day."""
    _pass_window(path, None, asm, counts)


def main(argv: list) -> int:
    lanl, out = Path(argv[0]), Path(argv[1])
    t0 = time.time()
    from umbra_core import api
    from umbra_core.assemble import EndpointAssembler
    from umbra_core.config import DEFAULT
    cfg = dataclasses.replace(DEFAULT, train_days=TRAIN_DAYS, n_days=N_DAYS)
    rt = redteam(lanl)
    red_users = {r["user"] for r in rt}
    users = select_users(lanl, red_users)
    asm, counts = EndpointAssembler(BASE), Counter()
    # one full read: the selected users' lines go to two local files (one
    # per window, outside git), then each window is streamed in day order
    early, late = lanl / "_sel_old_0_29.txt.gz", lanl / "_sel_old_30_57.txt.gz"
    if not (early.exists() and late.exists()):
        with gzip.open(lanl / "auth.txt.gz", "rt", encoding="utf-8") as fh, \
                gzip.open(early, "wt", encoding="utf-8") as fe, gzip.open(late, "wt", encoding="utf-8") as fl:
            for ln in fh:
                c1 = ln.find(",")
                c2 = ln.find(",", c1 + 1)
                if _user(ln[c1 + 1:c2]) not in users:
                    continue
                old = int(ln[:c1]) // 86400
                (fe if old <= 29 else fl).write(ln)
    # REAL-LANL-3: --proc adds the selected users' process starts (pre-filtered
    # by the same windows into _proc_sel_old_*.txt.gz, outside git)
    proc = "--proc" in argv
    p_early, p_late = lanl / "_proc_sel_old_0_29.txt.gz", lanl / "_proc_sel_old_30_57.txt.gz"
    if proc and not (p_early.exists() and p_late.exists()):
        raise SystemExit("--proc needs _proc_sel_old_0_29.txt.gz and _proc_sel_old_30_57.txt.gz in lanl_dir")
    _pass_window(late, p_late if proc else None, asm, counts)     # training month first (new 0-27)
    _pass_window(early, p_early if proc else None, asm, counts)   # scored month (new 33-62)
    recs = asm.records
    run = api.detect_records(recs, {}, cfg, base_date=BASE)
    # ---- labels from here on
    red_days = defaultdict(set)
    for r in rt:
        d = new_day(r["day"])
        if d is not None and d >= TRAIN_DAYS:
            red_days[r["user"]].add(d)
    alerted = defaultdict(set)          # entity -> alert days (what a human is shown)
    for inc in run.incidents:
        if inc.status == "alert":
            for e in inc.entities:
                alerted[e.id].update(range(inc.first_day, inc.last_day + 1))
    case_days, watch_days = defaultdict(set), defaultdict(set)
    for c in run.cases:
        case_days[c.entity.id].add(c.day)
    for w in run.watchlist:
        watch_days[w.entity.id].add(w.day)

    def measure(sp: str) -> dict:
        reds = {u: ds for u, ds in red_days.items() if split_of(u) == sp}
        sel = {u for u in users if split_of(u) == sp}
        hit = {u for u, ds in reds.items() if any(d in case_days[u] or d + 1 in case_days[u] for d in ds)}
        watch = {u for u, ds in reds.items() if any(d in watch_days[u] or d + 1 in watch_days[u] for d in ds)}
        nonred = [(u, d) for u in sel - set(red_days) for d in case_days[u]]
        pairs = [(u, d) for u, ds in reds.items() for d in ds]
        pair_hit = sum(1 for u, d in pairs if d in case_days[u] or d + 1 in case_days[u])
        alert_hit = {u for u, ds in reds.items() if any(d in alerted[u] or d + 1 in alerted[u] for d in ds)}
        nonred_alerts = sum(len(alerted[u]) for u in sel - set(red_days))
        return {"red_users_scored": len(reds), "red_users_with_case": len(hit),
                "user_recall": round(len(hit) / max(1, len(reds)), 3),
                "red_user_days": len(pairs), "red_user_days_with_case": pair_hit,
                "user_day_recall": round(pair_hit / max(1, len(pairs)), 3),
                "red_users_alerted": len(alert_hit),
                "user_recall_alerted": round(len(alert_hit) / max(1, len(reds)), 3),
                "alert_days_on_non_red_users": nonred_alerts,
                "red_users_on_watchlist": len(watch - hit),
                "users_selected": len(sel), "cases_on_non_red_users": len(nonred),
                "non_red_cases_per_day": round(len(nonred) / 30, 2)}
    det = defaultdict(Counter)
    for f in run.findings:
        det["red" if f.entity.id in red_days else "other"][f.detector_id] += 1
    res = {"prereg": "PREREG-REAL-LANL-1.md + AMENDMENT + PREREG-P-AUTHGRAPH.md + PREREG-REAL-LANL-2.md",
           "events_kept": counts["events"], "proc_events_kept": counts["proc_events"], "with_proc": proc, "records": len(recs), "users_selected": len(users),
           "red_users_total": len(red_users),
           "min_channels_used": api.capability_gate(recs, cfg, TRAIN_DAYS).min_channels,
           "source_channels": sorted(api.source_channels(recs, cfg, TRAIN_DAYS)),
           "dev": measure("dev"), "test": measure("test"),
           "cases_total": len(run.cases), "alerts": sum(1 for i in run.incidents if i.status == "alert"),
           "detectors_on_red": det["red"].most_common(12), "detectors_on_other": det["other"].most_common(12),
           "seconds": round(time.time() - t0, 1)}
    out.write_text(json.dumps(res, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(res, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
