"""PREREG-REAL-K8S-1: Kubernetes API-server audit logs from a real k3s
cluster (lab), through the product (ocsf.normalise -> api.detect_events).

    python code/tools/real_k8s.py <lab_dir> <out.json>

lab_dir (outside git) holds audit.log (audit.k8s.io/v1 Event lines, level
Metadata, written by kube-apiserver), rounds.txt ("round start end" epochs,
one round = one simulated day) and attacks.txt ("round epoch step
technique", the ground truth, read only after detection).

Time compression (stated in the prereg): each round's events are re-timed
to day BASE + round, keeping their offset inside the round, from 09:00.
Events before round 0 (cluster bootstrap and lab setup) are dropped.
Train days 0-27, scored days 28-41.
"""
from __future__ import annotations

import bisect
import dataclasses
import json
import sys
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

BASE = datetime(2026, 1, 5, 9, 0, tzinfo=timezone.utc)      # a Monday
TRAIN_DAYS, N_DAYS = 28, 42
ATTACKER = "system:serviceaccount:ci:deployer"
PLANTED = ("T1552.007", "T1609", "T1611", "T1098.006", "T1528")


def _epoch(ts: str) -> float:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def retime(lab: Path) -> tuple:
    rounds = []
    for ln in (lab / "rounds.txt").read_text().split("\n"):
        if ln.strip():
            r, a, b = ln.split()
            rounds.append((float(a), int(r), float(b)))
    rounds.sort()
    starts = [x[0] for x in rounds]
    out, dropped = [], 0
    for ln in (lab / "audit.log").read_text(encoding="utf-8", errors="replace").split("\n"):
        if not ln.strip():
            continue
        try:
            d = json.loads(ln)
        except ValueError:
            dropped += 1
            continue
        t = _epoch(d.get("requestReceivedTimestamp") or d["stageTimestamp"])
        i = bisect.bisect_right(starts, t) - 1
        if i < 0:
            dropped += 1
            continue
        start, r, _end = rounds[i]
        new = BASE + timedelta(days=r, seconds=t - start)
        for k in ("requestReceivedTimestamp", "stageTimestamp"):
            if k in d:
                d[k] = new.strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        out.append(json.dumps(d, sort_keys=True))
    return "\n".join(out), dropped, len(rounds)


def main(argv: list) -> int:
    lab, outp = Path(argv[0]), Path(argv[1])
    t0 = time.time()
    from umbra_core import api, ocsf
    from umbra_core.config import DEFAULT
    text, dropped, n_rounds = retime(lab)
    norm = ocsf.normalise(text)
    cfg = dataclasses.replace(DEFAULT, train_days=TRAIN_DAYS, n_days=N_DAYS)
    run = api.detect_events(norm["events"], BASE.date().isoformat(), {}, cfg=cfg)
    # ---- ground truth from here on
    attacks = defaultdict(set)
    for ln in (lab / "attacks.txt").read_text().split("\n"):
        if ln.strip():
            r, _e, _step, tech = ln.split()
            attacks[int(r)].add(tech)
    alert_days, case_days = defaultdict(set), defaultdict(set)
    for inc in run.incidents:
        if inc.status == "alert":
            for e in inc.entities:
                alert_days[e.id].update(range(inc.first_day, inc.last_day + 1))
    for c in run.cases:
        case_days[c.entity.id].add(c.day)
    found = defaultdict(set)
    for f in run.findings:
        if f.entity.id == ATTACKER:
            found[f.day].update(x for x in (f.technique, f.sub_technique) if x)
    per_attack = {}
    for r, techs in sorted(attacks.items()):
        got = {t for t in techs if t in found[r] or t.split(".")[0] in found[r]}
        per_attack[r] = {"alerted": r in alert_days[ATTACKER] or r + 1 in alert_days[ATTACKER],
                         "case": r in case_days[ATTACKER] or r + 1 in case_days[ATTACKER],
                         "techniques_found": sorted(got), "techniques_missed": sorted(techs - got)}
    attack_keys = {(ATTACKER, r + k) for r in attacks for k in (0, 1)}
    scored = range(TRAIN_DAYS, N_DAYS)
    false_cases = sorted((e, d) for e, ds in case_days.items() for d in ds
                         if d in scored and (e, d) not in attack_keys)
    false_alert_days = sorted((e, d) for e, ds in alert_days.items() for d in ds
                              if d in scored and e != ATTACKER)
    attacker_other_alert_days = sorted(d for d in alert_days[ATTACKER]
                                       if d in scored and (ATTACKER, d) not in attack_keys)
    identities = sorted({e["user"] for e in norm["events"] if e.get("user")})
    res = {"prereg": sys.argv[3] if len(sys.argv) > 3 else "PREREG-REAL-K8S-1.md", "rounds": n_rounds, "audit_events": len(norm["events"]),
           "dropped_before_round0": dropped, "unparsed_lines": len(norm["unparsed_lines"]),
           "identities": len(identities), "attack_rounds": per_attack,
           "false_cases": [list(x) for x in false_cases], "false_alert_days": [list(x) for x in false_alert_days],
           "false_alerts_per_scored_day": round(len(false_alert_days) / len(scored), 2),
           "attacker_other_alert_days": attacker_other_alert_days,
           "alerts_total": sum(1 for i in run.incidents if i.status == "alert"),
           "seconds": round(time.time() - t0, 1)}
    outp.write_text(json.dumps(res, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(res, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
