"""P-ALERTECON measurement (PREREG-v14-ADDENDUM-16). From code/:

    python tools/alert_economy_eval.py <out.json> [--platform-code <platform code dir>]

Worlds: the endpoint scored world, the perimeter scored world, the crawler
benchmark test seeds (3 seeds x 3 layouts), and (with --platform-code) the
reliability world seeds 20261233-35, plus a combined pool of all of them on
one day axis under ONE global cap. Cases come from the frozen engines;
labels are read only after incidents are built.

Retention is measured strictly: an attack episode counts as alerted only if
one of its cases was already in an incident on the day that incident
alerted (an attack that joins an incident a human saw earlier is NOT
counted as alerted). The lenient number (any of its cases in an alerted
incident) is reported beside it.
"""
from __future__ import annotations

import dataclasses
import json
import subprocess
import sys
import time
from collections import defaultdict
from datetime import date, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from umbra_core import alerting as AL  # noqa: E402

SCORED_START, SCORED_DAYS = 30, 30
RELIABILITY_SEEDS = (20261233, 20261234, 20261235)
RELIABILITY_HELDOUT = (20261242, 20261243, 20261244)   # ADDENDUM-20 verdict seeds
CRAWL_HELDOUT = (20261220, 20261221, 20261222)         # ADDENDUM-20 verdict seeds
RELIABILITY_PREV_HELDOUT = (20261236, 20261237, 20261238, 20261239, 20261240, 20261241)
CRAWL_PREV_HELDOUT = (20261214, 20261215, 20261216, 20261217, 20261218, 20261219)


# ---------------------------------------------------------------- generic
def evaluate(name: str, cases: list, truth: dict, findings: dict, base_date: str,
             start: int, n_days: int, episodes: set | None = None) -> dict:
    """truth: case_id -> frozenset of episode ids (empty = not an attack case)."""
    t0 = time.time()
    attack_cases = [c for c in cases if truth.get(c.case_id)]
    eps = set(episodes) if episodes is not None else {e for c in attack_cases for e in truth[c.case_id]}
    eps_with_case = {e for c in attack_cases for e in truth[c.case_id]}
    inc = AL.build_incidents(cases, base_date, findings=findings)
    inc2 = AL.build_incidents(list(reversed(cases)), base_date, findings=findings)
    alerted = [i for i in inc if i.status == "alert"]
    by_id = {c.case_id: c for c in cases}
    strict, lenient = set(), set()
    for i in alerted:
        events = (i.alert_day,) + tuple(i.escalation_days)
        for cid in i.case_ids:
            d = by_id[cid].day
            for e in truth.get(cid, ()):
                lenient.add(e)
                if any(d <= ev <= d + AL.QUEUE_MAX_WAIT for ev in events):   # ADDENDUM-17 strict
                    strict.add(e)
    inc_tp = sum(1 for i in alerted if any(truth.get(cid) for cid in i.case_ids))
    dropped = sorted(eps_with_case - strict)
    dropped_rows = []
    for e in dropped:
        where = [(i.status, i.alert_day, i.escalation_days, i.first_day) for i in inc
                 if any(e in truth.get(cid, ()) for cid in i.case_ids)]
        dropped_rows.append({"episode": str(e), "incidents": [list(map(str, w)) for w in where]})
    # ---- feedback simulation: first half dispositioned by ground truth
    mid = start + n_days // 2
    first = [i for i in alerted if start <= i.alert_day < mid]
    disp = [AL.Disposition(i.incident_id, "malicious" if any(truth.get(cid) for cid in i.case_ids) else "benign",
                           i.alert_day) for i in first]
    rules = AL.suppressions_from(disp, inc, cases, findings)
    demoted = AL.demoted_detectors(disp, inc, cases, findings)
    second_cases = [c for c in cases if c.day >= mid]
    base2 = AL.build_incidents(second_cases, base_date, findings=findings)
    fb2 = AL.build_incidents(second_cases, base_date, findings=findings, suppressions=rules, demoted=demoted)
    held = [i for i in fb2 if i.status in ("suppressed", "demoted")]
    attack_held = sorted({cid for i in held for cid in i.case_ids if truth.get(cid)})
    a2 = AL.alert_summary(base2)
    f2 = AL.alert_summary(fb2)
    n = len(cases)
    summ = AL.alert_summary(inc)
    res = {
        "world": name,
        "before": {"cases": n, "cases_per_day": round(n / n_days, 2),
                   "case_precision": round(len(attack_cases) / n, 3) if n else None,
                   "attack_episodes_total": len(eps), "attack_episodes_with_case": len(eps_with_case)},
        "after": {"incidents": len(inc), "by_status": summ["by_status"], "alerts": summ["alerts"],
                  "escalations": summ["escalations"], "alert_events": summ["alert_events"],
                  "alerts_per_day": round(summ["alert_events"] / n_days, 2),
                  "max_alerts_per_day": summ["max_alerts_per_day"],
                  "max_non_malicious_per_day": summ["max_non_malicious_per_day"], "over_cap": summ["over_cap"],
                  "incident_precision": round(inc_tp / len(alerted), 3) if alerted else None,
                  "multi_entity_alerts": sum(1 for i in alerted if i.multi_entity),
                  "retention_strict": round(len(strict & eps_with_case) / len(eps_with_case), 4)
                  if eps_with_case else None,
                  "retention_lenient": round(len(lenient & eps_with_case) / len(eps_with_case), 4)
                  if eps_with_case else None,
                  "episodes_not_alerted": dropped_rows},
        "feedback": {"dispositioned_incidents": len(disp),
                     "benign": sum(1 for d in disp if d.verdict == "benign"),
                     "suppression_rules": len(rules), "demoted_detectors": sorted(demoted),
                     "second_half_alerts_without_feedback": a2["alert_events"],
                     "second_half_alerts_with_feedback": f2["alert_events"],
                     "second_half_cases_held": sum(len(i.case_ids) for i in held),
                     "attack_cases_suppressed_or_demoted": attack_held},
        "deterministic": inc == inc2,
        "seconds": round(time.time() - t0, 2)}
    return res


def _criteria(r: dict, budget: int) -> dict:
    a, b, f = r["after"], r["before"], r["feedback"]
    return {
        "c1_alerts_reduced_and_capped": a["max_non_malicious_per_day"] <= budget and a["alerts_per_day"] <= b["cases_per_day"]
        and (a["alerts_per_day"] < b["cases_per_day"] or b["cases_per_day"] == 0),
        "c2_retention_ge_0.95": a["retention_strict"] is None or a["retention_strict"] >= 0.95,
        "c3_no_attack_suppressed": not f["attack_cases_suppressed_or_demoted"],
        "c4_incident_precision_ge_case": a["incident_precision"] is None or b["case_precision"] is None
        or a["incident_precision"] >= b["case_precision"],
        "c5_deterministic": r["deterministic"]}


# ---------------------------------------------------------------- worlds
def endpoint_world():
    from umbra_core import api
    from umbra_core.config import DEFAULT
    from umbra_val.generate import generate
    _e, recs, regs = generate(DEFAULT)
    out = api.detect_records(recs, regs, DEFAULT)
    out2 = api.detect_records(recs, regs, DEFAULT)
    rb = {(r.user_id, r.day): r for r in recs}
    # episodes: (user, attack_type, contiguous run of known-bad days)
    eps_of = {}
    for u in sorted({r.user_id for r in recs}):
        run, prev = 0, None
        for d in range(DEFAULT.n_days):
            r = rb.get((u, d))
            if r is not None and r.known_bad and d >= DEFAULT.train_days:
                if prev != (r.attack_type, d - 1):
                    run += 1
                eps_of[(u, d)] = f"{u}|{r.attack_type}|{run}"
                prev = (r.attack_type, d)
    truth = {c.case_id: frozenset({eps_of[(c.entity.id, c.day)]}) if (c.entity.id, c.day) in eps_of else frozenset()
             for c in out.cases}
    fs = {f.finding_id: f for f in out.findings}
    return list(out.cases), truth, fs, api.DEFAULT_BASE_DATE, set(eps_of.values()), \
        out.incidents == out2.incidents and out.cases == out2.cases


def perimeter_world():
    from umbra_core.api import detect_perimeter
    from umbra_core.perim_assemble import PerimeterAssembler
    from umbra_core.perimeter import build_cases, score_findings
    from umbra_val.perimeter import generate_perimeter
    from umbra_val.render_perimeter import BASE_DATE, perimeter_inputs, projected_world
    gen = generate_perimeter(20261130)
    pw = projected_world(gen)
    inputs = perimeter_inputs(gen)

    class _Projected(PerimeterAssembler):          # the P0-parity world, no 5.1M-event render
        def world(self):
            from umbra_core.perimeter import N_DAYS, TRAIN_DAYS
            return dict(pw, train_days=pw.get("train_days", TRAIN_DAYS), n_days=pw.get("n_days", N_DAYS))
    out = detect_perimeter(_Projected(BASE_DATE, inputs), BASE_DATE, inputs)
    raw = build_cases(pw, score_findings(pw))
    assert len(raw) == len(out.cases)
    recs = {(r.key, r.day): r for r in gen["records"]}          # labelled harness records
    bad = {(r.key, r.day) for r in gen["records"] if r.known_bad and r.day >= SCORED_START}
    truth = {}
    for c, rc in zip(out.cases, raw):
        assert c.day == rc["day"]
        truth[c.case_id] = frozenset(recs[(rc["key"], f[3])].campaign for f in rc["findings"]
                                     if (rc["key"], f[3]) in bad)
    eps = {recs[k].campaign for k in bad}
    return list(out.cases), truth, {f.finding_id: f for f in out.findings}, BASE_DATE, eps, True


def _crawl_episodes(labels: list) -> dict:
    """label row -> episode id: (worker, variant, maximal run of consecutive
    labelled days), the ADDENDUM-16 definition (ADDENDUM-19 harness fix)."""
    days = defaultdict(set)
    for lb in labels:
        days[(lb["worker"], lb["variant"])].add(date.fromisoformat(lb["day"]))
    out = {}
    for i, lb in enumerate(labels):
        k, d = (lb["worker"], lb["variant"]), date.fromisoformat(lb["day"])
        while d - timedelta(days=1) in days[k]:
            d -= timedelta(days=1)
        out[i] = f"{lb['worker']}|{lb['variant']}|{d.isoformat()}"
    return out


def crawl_world(seeds=None):
    """Pooled crawler benchmark: every (test seed, layout) run's agnostic
    cases, entities namespaced by run, days mapped onto the scored axis."""
    from umbra_core import infer as I
    from umbra_core.api import detect_events
    from umbra_val import crawl_bench as CB
    from umbra_val.agnostic_eval import _ent_match
    from tools.crawl_bench_eval import _base_for
    cases, truth, fs, eps = [], {}, {}, set()
    first = CB.day_iso(CB.SCORED[0])
    for s in (seeds or CB.TEST_SEEDS):
        fetches, labels = CB.generate(s)
        ep_of = _crawl_episodes(labels)
        for lay in CB.LAYOUTS:
            text = CB.render(fetches, lay)
            m = I.scan(text, f"crawl-{lay}")["mapping"]
            ev = I.apply_mapping(text.splitlines(), m, approval=I.mapping_hash(m))["events"]
            base = _base_for(first)
            out = detect_events(ev, base, {})
            d0 = (date.fromisoformat(first) - date.fromisoformat(base)).days
            tag = f"{s}/{lay}/"
            for c in out.cases:
                if c.engine != "agnostic":
                    continue
                nc = dataclasses.replace(c, case_id=tag + c.case_id, day=SCORED_START + c.day - d0,
                                         entity=dataclasses.replace(c.entity, id=tag + c.entity.id),
                                         finding_ids=tuple(tag + f for f in c.finding_ids))
                cases.append(nc)
                ids = set()
                for i, lb in enumerate(labels):
                    if lay not in lb["repr_in"]:
                        continue
                    if _ent_match(CB.entity_in(lay, int(lb["worker"])), c.entity.id) and c.date == lb["day"]:
                        ids.add(f"{tag}{ep_of[i]}")
                truth[nc.case_id] = frozenset(ids)
            for f in out.findings:
                fs[tag + f.finding_id] = dataclasses.replace(f, finding_id=tag + f.finding_id)
            eps |= {f"{tag}{ep_of[i]}" for i, lb in enumerate(labels) if lay in lb["repr_in"]}
    return cases, truth, fs, "", eps, True


def reliability_world(platform_code: str, seeds=RELIABILITY_SEEDS):
    """Runs in a child process with the platform tree on the path after this
    tree (so umbra_core.alerting comes from here); returns pickled cases."""
    script = r'''
import json, pickle, sys
sys.path[:0] = [sys.argv[1], sys.argv[2]]
from umbra_core.config import DEFAULT
from umbra_platform.api import _reliability_output
from platform_bench.reliability_world import generate
out = []
for k, seed in enumerate(json.loads(sys.argv[3])):
    rows, labels, _tw = generate(seed)
    r = _reliability_output(rows, "2026-11-02", DEFAULT)
    out.append((seed, r.cases, r.findings, labels))
sys.stdout.buffer.write(pickle.dumps(out))
'''
    here = str(Path(__file__).resolve().parents[1])
    p = subprocess.run([sys.executable, "-c", script, here, platform_code, json.dumps(list(seeds))],
                       capture_output=True, cwd=platform_code)
    if p.returncode:
        raise RuntimeError(p.stderr.decode()[-2000:])
    import pickle
    cases, truth, fs, eps = [], {}, {}, set()
    for seed, cs, fds, labels in pickle.loads(p.stdout):
        tag = f"{seed}/"
        for c in cs:
            nc = dataclasses.replace(c, case_id=tag + c.case_id,
                                     entity=dataclasses.replace(c.entity, id=tag + c.entity.id),
                                     finding_ids=tuple(tag + f for f in c.finding_ids))
            cases.append(nc)
            truth[nc.case_id] = frozenset(f"{tag}{i}" for i, lb in enumerate(labels)
                                          if c.entity.id == lb["service"] and lb["start"] <= c.day <= lb["end"] + 2)
        for f in fds:
            fs[tag + f.finding_id] = dataclasses.replace(f, finding_id=tag + f.finding_id)
        eps |= {f"{tag}{i}" for i in range(len(labels))}
    return cases, truth, fs, "", eps, True


def main(argv: list) -> int:
    out_path = Path(argv[0])
    plat = argv[argv.index("--platform-code") + 1] if "--platform-code" in argv else ""
    t0 = time.time()
    worlds = {"endpoint": endpoint_world, "perimeter": perimeter_world, "crawler": crawl_world}
    worlds["crawler_prev_heldout"] = lambda: crawl_world(CRAWL_PREV_HELDOUT)
    worlds["crawler_heldout"] = lambda: crawl_world(CRAWL_HELDOUT)
    if plat:
        worlds["reliability"] = lambda: reliability_world(plat)
        worlds["reliability_prev_heldout"] = lambda: reliability_world(plat, RELIABILITY_PREV_HELDOUT)
        worlds["reliability_heldout"] = lambda: reliability_world(plat, RELIABILITY_HELDOUT)
    if "--worlds" in argv:
        keep = argv[argv.index("--worlds") + 1].split(",")
        worlds = {k: v for k, v in worlds.items() if k in keep}
    res, pool_cases, pool_truth, pool_fs = {"prereg": "PREREG-v14-ADDENDUM-16.md", "worlds": {}}, [], {}, {}
    for name, fn in worlds.items():
        w0 = time.time()
        cases, truth, fs, bd, eps, det = fn()
        n_days = 4 if name.startswith("crawler") else SCORED_DAYS
        r = evaluate(name, cases, truth, fs, bd, SCORED_START, n_days, eps)
        r["deterministic"] = r["deterministic"] and det
        r["criteria"] = _criteria(r, AL.DAILY_ALERT_BUDGET)
        r["world_seconds"] = round(time.time() - w0, 1)
        res["worlds"][name] = r
        print(name, json.dumps({k: r[k] for k in ("before", "criteria")}), flush=True)
        print("   after", json.dumps({k: v for k, v in r["after"].items() if k != "episodes_not_alerted"}), flush=True)
        for c in cases:
            nc = dataclasses.replace(c, case_id=name + ":" + c.case_id,
                                     entity=dataclasses.replace(c.entity, id=name + ":" + c.entity.id),
                                     finding_ids=tuple(name + ":" + f for f in c.finding_ids))
            pool_cases.append(nc)
            pool_truth[nc.case_id] = frozenset(name + ":" + e for e in truth.get(c.case_id, ()))
        for k, f in fs.items():
            pool_fs[name + ":" + k] = dataclasses.replace(f, finding_id=name + ":" + k)
    comb = evaluate("combined", pool_cases, pool_truth, pool_fs, "", SCORED_START, SCORED_DAYS)
    comb["criteria"] = _criteria(comb, AL.DAILY_ALERT_BUDGET)
    res["combined"] = comb
    print("combined", json.dumps({k: comb[k] for k in ("before", "criteria")}), flush=True)
    print("   after", json.dumps({k: v for k, v in comb["after"].items() if k != "episodes_not_alerted"}), flush=True)
    allc = [comb["criteria"]] + [w["criteria"] for w in res["worlds"].values()]
    res["verdict"] = {k: all(c[k] for c in allc) for k in allc[0]}
    res["all_pass"] = all(res["verdict"].values())
    res["alerting_version"] = AL.ALERTING_VERSION
    res["seconds"] = round(time.time() - t0, 1)
    out_path.write_text(json.dumps(res, indent=1, default=str) + "\n", encoding="utf-8", newline="\n")
    print("VERDICT", json.dumps(res["verdict"]), "ALL PASS" if res["all_pass"] else "FAIL")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
