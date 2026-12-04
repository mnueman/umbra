"""umbra_platform.core.engine: the domain-neutral scoring and case engine.

Generalised from the tool's perimeter engine (umbra_core.perimeter
score_findings / build_cases), which already ran a table of detectors over
free-form feature records. The algorithm is unchanged; every constant and
every domain rule comes from the PackSpec. Acceptance for P0: with the
security perimeter pack it reproduces the tool's perimeter findings and
cases exactly (tests/test_platform_p0.py, tools/platform_p0_parity.py).
"""
from __future__ import annotations

import bisect
import itertools
from collections import defaultdict

from .spec import Finding, GateSpec, PackSpec



RAW_LIMIT = 1e12   # v1.0: a raw score outside +-1e12 (or NaN / inf / an error) is input garbage


def _safe_raw(d, r, ctx, errors=None) -> float:
    """A detector's raw value, bounded: one malformed record can never
    crash or dominate a run. Valid inputs are far inside the bound, so
    results on them cannot move. Every replaced value is COUNTED per
    detector in `errors` (reported in the run manifest notes), so a real
    detector bug cannot hide behind the 0.0."""
    try:
        x = float(d.raw(r, ctx))
    except (TypeError, ValueError, ZeroDivisionError, OverflowError, KeyError, AttributeError):
        if errors is not None:
            errors[d.id] = errors.get(d.id, 0) + 1
        return 0.0
    if x != x or x in (float("inf"), float("-inf")):
        if errors is not None:
            errors[d.id] = errors.get(d.id, 0) + 1
        return 0.0
    return max(-RAW_LIMIT, min(RAW_LIMIT, x))

def windows(world: dict) -> tuple:
    """(train_days, n_days) of a world."""
    return int(world["train_days"]), int(world["n_days"])


def score(pack: PackSpec, world: dict) -> dict:
    """Records -> {(key, day): [Finding]} sorted by key, each list by (day,
    detector id). Per detector: raw on every record of its kinds; optional
    novelty and fleet damping; percentile against the detector's own
    train-window values (zeros included); findings at pct >= min_pct."""
    ctx = pack.context(world)
    sc = pack.scoring
    train, _n = windows(world)
    recs = world["records"]
    by_kd = defaultdict(list)
    raws = {}
    for d in pack.detectors:
        vals = [(r, _safe_raw(d, r, ctx, world.setdefault("raw_errors", {})))
                for r in recs if not d.kinds or r.kind in d.kinds]
        if d.novelty:
            hist = defaultdict(list)
            for r, x in vals:
                if r.day < train:
                    hist[r.key].append(x)
            base = {}
            for k, v in hist.items():
                if len(v) >= sc.baseline_min_days:
                    m = sum(v) / len(v)
                    sd = (sum((y - m) ** 2 for y in v) / len(v)) ** 0.5
                    base[k] = m + sc.novelty_sd * sd
            vals = [(r, max(0.0, x - base.get(r.key, 0.0))) for r, x in vals]
        if d.fleet_damp:
            ref = sorted(x for r, x in vals if r.day < train)
            p99 = ref[int(0.99 * (len(ref) - 1))] if ref else 0.0
            cnt = defaultdict(int)
            for r, x in vals:
                if x > p99 and x > 0:
                    cnt[r.day] += 1
            vals = [(r, x * min(1.0, sc.fleet_prevalence / cnt[r.day]) if cnt[r.day] else x)
                    for r, x in vals]
        raws[d.id] = vals
    for d in pack.detectors:
        vals = raws[d.id]
        ref = sorted(x for r, x in vals if r.day < train)
        n = len(ref)
        if n == 0:
            continue
        for r, x in vals:
            if x <= 0:
                continue
            pct = bisect.bisect_right(ref, x) / n
            if x > ref[-1]:
                pct = 1.0
            if pct < sc.min_pct:
                continue
            label = d.label(r, ctx)
            by_kd[(r.key, r.day)].append(Finding(d.id, d.family, d.channel, pack.group_of(label), label,
                                                 round(pct, 6), d.weight, r.day, r.key, round(x, 6)))
    if pack.post_score is not None:
        pack.post_score(world, by_kd, ctx)
    return {k: sorted(v, key=lambda f: (f.day, f.detector_id)) for k, v in sorted(by_kd.items())}


def min_cover_span(day_lists: list) -> int:
    """Smallest (max - min) window holding one day from each sorted list."""
    pts = sorted((d, i) for i, ds in enumerate(day_lists) for d in ds)
    n = len(day_lists)
    counts = [0] * n
    covered, best, left = 0, None, 0
    for right in range(len(pts)):
        if counts[pts[right][1]] == 0:
            covered += 1
        counts[pts[right][1]] += 1
        while covered == n:
            span = pts[right][0] - pts[left][0]
            if best is None or span < best:
                best = span
            counts[pts[left][1]] -= 1
            if counts[pts[left][1]] == 0:
                covered -= 1
            left += 1
    return best if best is not None else 10 ** 9


def span_channels(findings: list, gate: GateSpec) -> set:
    """The largest subset of qualifying channels (pct >= channel_min_pct)
    whose minimum covering span is <= span_days; a lead channel's day also
    stands for the next lead days. Channels tried in sorted order."""
    by_chan = defaultdict(list)
    for f in findings:
        if f.pct >= gate.channel_min_pct:
            by_chan[f.channel].append(f.day)
    chans = sorted(by_chan)
    if gate.span_days is None or len(chans) <= 1:
        return set(chans)
    days = {c: sorted(set(by_chan[c])) for c in chans}
    for c, lead in gate.lead_days:
        if lead and c in days:
            days[c] = sorted({d + k for d in days[c] for k in range(lead + 1)})
    for k in range(len(chans), 0, -1):
        for combo in itertools.combinations(chans, k):
            if min_cover_span([days[c] for c in combo]) <= gate.span_days:
                return set(combo)
    return set()


def risk(pack: PackSpec, findings: list, now: int):
    """Decayed, per-detector-capped risk; families; span-gated channels."""
    sc = pack.scoring
    per = defaultdict(float)
    fams = set()
    for f in findings:
        decay = 0.5 ** (max(0, now - f.day) / sc.half_life_days)
        pts = f.weight * 10 * (f.pct - sc.min_pct) / (1 - sc.min_pct) * decay
        per[f.detector_id] = min(sc.pack_cap, per[f.detector_id] + pts)
        fams.add(f.family)
    return sum(per.values()), fams, span_channels(findings, pack.gate)


def build_cases(pack: PackSpec, world: dict, findings: dict) -> list:
    """Findings -> served cases (see build_cases_and_watchlist)."""
    return build_cases_and_watchlist(pack, world, findings)[0]


def build_cases_and_watchlist(pack: PackSpec, world: dict, findings: dict) -> tuple:
    """Findings -> (served cases, watchlist). Candidates per (key, day) in
    the scored window over the trailing window_days; one case per key per
    resurface_days; then a fixed daily budget with a queue of
    queue_max_wait days (served_day - day = the wait). The watchlist
    (platform P2) holds near misses: risk over the bar but too few
    independent families or channels; one entry per key per resurface_days,
    no budget, never a playbook."""
    g, sc = pack.gate, pack.scoring
    train, n_days = windows(world)
    by_key = defaultdict(list)
    for (k, _d), fs in findings.items():
        by_key[k].extend(fs)
    cands, near = [], []
    for k in sorted(by_key):
        fs = sorted(by_key[k], key=lambda f: (f.day, f.detector_id))
        last_cand = None
        for day in sorted({f.day for f in fs if f.day >= train}):
            win = [f for f in fs if day - sc.window_days < f.day <= day]
            score_, fams, chans = risk(pack, win, day)
            need, need_fam = g.min_channels, g.min_families
            if g.rule_anchor and any(
                    (f.family == g.anchor_family or f.family in g.anchor_families) and f.pct >= g.anchor_min_pct
                    and f.detector_id not in g.anchor_exclude
                    and (g.anchor_channels is None or f.channel in g.anchor_channels)
                    for f in win):
                need = 1
                if g.anchor_waives_families:
                    need_fam = 1
            if score_ >= g.t_surface:
                cand = {"key": k, "day": day, "risk": round(score_, 3),
                        "families": sorted(fams), "channels": sorted(chans),
                        "subs": sorted({f.label for f in win}),
                        "findings": [(f.detector_id, f.label, f.pct, f.day) for f in win]}
                fresh_ok = True
                if g.fresh_evidence and last_cand is not None:
                    fresh_ok = len({f.family for f in win if f.day > last_cand}) >= need_fam
                if len(fams) >= need_fam and len(chans) >= need and fresh_ok:
                    cands.append(cand)
                    last_cand = day
                else:
                    near.append(cand)
    cases, last = [], {}
    for c in sorted(cands, key=lambda c: (c["day"], -c["risk"], c["key"])):
        if c["key"] in last and c["day"] - last[c["key"]] < sc.resurface_days:
            continue
        cases.append(c)
        last[c["key"]] = c["day"]
    out, pending = [], []
    for day in range(train, n_days):
        pending.extend(c for c in cases if c["day"] == day)
        pending = [c for c in pending if day - c["day"] <= sc.queue_max_wait]
        pending.sort(key=lambda c: (-c["risk"], c["day"], c["key"]))
        for c in pending[:sc.daily_budget]:
            out.append(dict(c, served_day=day))
        pending = pending[sc.daily_budget:]
    served = {(c["key"], c["day"]) for c in out}
    dropped = [c for c in cases if (c["key"], c["day"]) not in served]
    for c in out:
        c["dropped_by_budget_total"] = len(dropped)
    case_keys = {c["key"] for c in out}
    watch, wlast = [], {}
    for c in sorted(near, key=lambda c: (c["day"], -c["risk"], c["key"])):
        if c["key"] in case_keys and any(o["key"] == c["key"] and abs(o["day"] - c["day"]) < sc.resurface_days
                                         for o in out):
            continue
        if c["key"] in wlast and c["day"] - wlast[c["key"]] < sc.resurface_days:
            continue
        watch.append(c)
        wlast[c["key"]] = c["day"]
    return out, watch


def run(pack: PackSpec, world: dict) -> dict:
    """score + cases + watchlist + the pack's verdict per case."""
    findings = score(pack, world)
    cases, watch = build_cases_and_watchlist(pack, world, findings)
    verdicts = [pack.verdict(c, world) for c in cases] if pack.verdict else []
    return {"findings": findings, "cases": cases, "verdicts": verdicts, "watchlist": watch}
