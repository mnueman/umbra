"""Security pack, perimeter part: the tool's perimeter engine expressed as a
PackSpec run by umbra_platform.core.engine.

Ported, not rewritten: the detector table, context, sequence rules and
verdict are the tool's (umbra_core.perimeter), handed to the generic core.
Acceptance (PREREG-PLATFORM-P0): findings, cases and verdicts identical to
the tool's perimeter engine on every synthetic perimeter world.
"""
from __future__ import annotations

from collections import defaultdict

from umbra_core import perimeter as P

from ...core.spec import DetectorSpec, Finding, GateSpec, PackSpec, ScoringSpec

PACK_VERSION = "security-perimeter-0.1.0"


def _detectors() -> tuple:
    return tuple(DetectorSpec(id=d["id"], family=d["family"], channel=d["channel"], raw=d["raw"],
                              label=d["sub"], kinds=tuple(d["kinds"] or ()), weight=d["weight"],
                              novelty=d["novelty"], fleet_damp=(d["kinds"] == ("host",)))
                 for d in P._det_table())


def _sequence_rules(world: dict, by_kd: dict, ctx: dict) -> None:
    """The tool's two cross-record rules, unchanged: a domain resolving into
    a /24 that probed the org within 14 days (P_SEQ_INFRA); >= 3 sibling
    /24s of one ASN with findings the same day (P_SEQ_SIBLING)."""
    recs = world["records"]
    probe_days = defaultdict(list)
    for (k, day), fs in by_kd.items():
        if k.startswith("net:") and any(f.channel in ("net", "dns_auth") for f in fs):
            probe_days[k.split(":", 1)[1]].append(day)
    for r in recs:
        rn = r.s.get("resolved_net")
        if r.kind != "dom" or not rn or rn not in probe_days:
            continue
        if any(0 <= r.day - pd <= 14 for pd in probe_days[rn]):
            subs = [f.label for f in by_kd.get((r.key, r.day), [])]
            sub = subs[0] if subs else "T1583.001"
            by_kd[(r.key, r.day)].append(Finding("P_SEQ_INFRA", "SEQ", "net", P.tactic_of(sub), sub,
                                                 1.0, 2.0, r.day, r.key, 1.0))
    asn_day = defaultdict(set)
    for r in recs:
        if r.kind == "net" and r.day >= 0 and r.s.get("asn") and (r.key, r.day) in by_kd \
                and r.s["asn"] != "AS-research":
            asn_day[(r.s["asn"], r.day)].add(r.key)
    for (asn, day), ks in sorted(asn_day.items()):
        if len(ks) >= 3:
            for k in sorted(ks):
                fs = by_kd[(k, day)]
                sub = fs[0].label
                fs.append(Finding("P_SEQ_SIBLING", "SEQ", "dns_auth" if fs[0].channel == "net" else "net",
                                  P.tactic_of(sub), sub, 1.0, 1.5, day, k, float(len(ks))))


def _world_windows(world: dict) -> dict:
    """Worlds built before the v14.1 OrgProfile change carry no windows."""
    if "train_days" not in world:
        world = dict(world, train_days=P.TRAIN_DAYS, n_days=P.N_DAYS)
    return world


def pack() -> PackSpec:
    """The perimeter part of the security pack, with the tool's frozen gate."""
    return PackSpec(
        id="security.perimeter", version=PACK_VERSION, detectors=_detectors(),
        gate=GateSpec(t_surface=P.PERIM_GATE["t_surface"], min_channels=P.PERIM_GATE["min_channels"],
                      channel_min_pct=P.PERIM_GATE["channel_min_pct"],
                      span_days=P.PERIMETER_COOCCURRENCE_SPAN_DAYS,
                      lead_days=(("ct", P.PERIMETER_CT_LEAD_DAYS),),
                      rule_anchor=bool(P.PERIMETER_RULE_ANCHOR_POSITIVE),
                      anchor_channels=tuple(P.PERIMETER_ANCHOR_CHANNELS)),
        scoring=ScoringSpec(min_pct=P.MIN_PCT, baseline_min_days=P.BASELINE_MIN_DAYS,
                            novelty_sd=P.NOVELTY_SD, fleet_prevalence=P.FLEET_PREVALENCE,
                            window_days=P.WINDOW_DAYS, half_life_days=P.HALF_LIFE_D,
                            pack_cap=P.PACK_CAP, resurface_days=3, daily_budget=P.PERIM_DAILY_BUDGET,
                            queue_max_wait=P.QUEUE_MAX_WAIT),
        context=P._context, group_of=P.tactic_of, post_score=_sequence_rules,
        verdict=lambda case, world: P.explain(case, world, None),
        entity_kinds=("net", "dom", "snd", "acct", "host"))


def prepare(world: dict) -> dict:
    """The world as the core engine expects it (explicit windows)."""
    return _world_windows(world)
