"""umbra_core.alerting: the alert economy (PREREG-v14-ADDENDUM-16, P-ALERTECON).

Engines produce cases; this layer decides what reaches a human. It is
domain neutral (security engines and platform packs alike) and pure:
the same cases, dispositions and parameters give the same incidents.

1. Incidents (deduplication). Cases on the same normalised entity (kind
   and id; a "host:" prefix and letter case ignored) whose days lie within
   WINDOW_DAYS of the previous case form one incident, across engines and
   days. Incidents on >= CAMPAIGN_MIN_ENTITIES different entities that
   share a technique and start within CAMPAIGN_START_DAYS of each other
   merge into one campaign incident.
2. One global daily cap. At most DAILY_ALERT_BUDGET incidents become alerts
   per day, ranked by verdict severity (malicious > suspicious >
   needs_human), then max risk, then id. An incident not served waits up
   to QUEUE_MAX_WAIT days, then expires (status "expired", counted). An
   incident whose every case is benign_explained (a verified registry
   explanation) is "explained" and uses no budget. An incident alerts once,
   on its first serving day; later cases join it instead of re-alerting.
3. Suppression from analyst dispositions (an explicit input). A benign
   disposition on an incident suppresses later cases on the same entity
   whose techniques are a SUBSET of the dispositioned incident's, for
   SUPPRESS_DAYS. A case with any technique the analyst did not see is
   never suppressed. Suppressed cases form "suppressed" incidents (kept in
   the output, never alerts).
4. Detector demotion from dispositions. A detector seen in at least
   DEMOTE_MIN_CASES dispositioned cases with precision below
   DEMOTE_MAX_PRECISION is demoted; a case that keeps fewer than 2
   detector families once the demoted detectors' findings are removed is
   "demoted" (watchlist, never an alert).
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, replace
from datetime import date, timedelta
from typing import Iterable, Mapping, Sequence

from .schemas import CaseV1, EntityRef, FindingV1, IncidentV1, content_id, sorted_unique

ALERTING_VERSION = "alerting-1.0.0"
WINDOW_DAYS = 7
CAMPAIGN_MIN_ENTITIES = 3
CAMPAIGN_START_DAYS = 1
DAILY_ALERT_BUDGET = 10
QUEUE_MAX_WAIT = 2
SUPPRESS_DAYS = 30
DEMOTE_MIN_CASES = 20
DEMOTE_MAX_PRECISION = 0.10
SEVERITY = {"malicious": 3, "suspicious": 2, "needs_human": 1, None: 1, "benign_explained": 0}


@dataclass(frozen=True)
class Disposition:
    """An analyst's decision on an alerted incident: verdict "benign" or
    "malicious", decided on day `day` (day index)."""
    incident_id: str
    verdict: str
    day: int


@dataclass(frozen=True)
class Suppression:
    """Later cases on (entity_kind, entity_id) whose techniques are a subset
    of `techniques`, on days from_day..until_day, are suppressed."""
    entity_kind: str
    entity_id: str
    techniques: tuple
    from_day: int
    until_day: int
    source_incident: str


def entity_key(e: EntityRef) -> tuple:
    """Normalised (kind, id): the same machine named "host:WS-01" by one
    engine and "ws-01" by another is one entity."""
    eid = (e.id or "").strip().lower()
    if eid.startswith("host:"):
        eid = eid[5:]
    kind = "host" if eid and e.kind in ("host", "user") and (e.id or "").lower().startswith("host:") else e.kind
    return kind, eid


def _sev(c: CaseV1) -> int:
    return SEVERITY.get(c.verdict.verdict if c.verdict else None, 1)


def suppressions_from(dispositions: Iterable[Disposition], incidents: Sequence[IncidentV1]) -> tuple:
    """Benign dispositions -> Suppression rules (one per entity of the incident)."""
    by_id = {i.incident_id: i for i in incidents}
    out = []
    for d in sorted(dispositions, key=lambda x: (x.day, x.incident_id)):
        inc = by_id.get(d.incident_id)
        if inc is None or d.verdict != "benign":
            continue
        for e in inc.entities:
            k, i = entity_key(e)
            out.append(Suppression(k, i, tuple(inc.techniques), d.day + 1, d.day + SUPPRESS_DAYS, inc.incident_id))
    return tuple(out)


def demoted_detectors(dispositions: Iterable[Disposition], incidents: Sequence[IncidentV1],
                      cases: Sequence[CaseV1], findings: Mapping[str, FindingV1]) -> frozenset:
    """Detectors with >= DEMOTE_MIN_CASES dispositioned cases and precision
    below DEMOTE_MAX_PRECISION (a case is a true positive when its
    incident was dispositioned malicious)."""
    verdict = {d.incident_id: d.verdict for d in dispositions}
    by_case = {c.case_id: c for c in cases}
    seen, good = defaultdict(int), defaultdict(int)
    for inc in incidents:
        v = verdict.get(inc.incident_id)
        if v not in ("benign", "malicious"):
            continue
        for cid in inc.case_ids:
            c = by_case.get(cid)
            if c is None:
                continue
            dets = {findings[f].detector_id for f in c.finding_ids if f in findings}
            for det in dets:
                seen[det] += 1
                good[det] += v == "malicious"
    return frozenset(d for d, n in seen.items()
                     if n >= DEMOTE_MIN_CASES and good[d] / n < DEMOTE_MAX_PRECISION)


def _demoted(c: CaseV1, demoted: frozenset, findings: Mapping[str, FindingV1]) -> bool:
    if not demoted:
        return False
    fs = [findings[f] for f in c.finding_ids if f in findings]
    if not fs or not any(f.detector_id in demoted for f in fs):
        return False
    return len({f.family for f in fs if f.detector_id not in demoted}) < 2


def _suppressed(c: CaseV1, rules: Sequence[Suppression]) -> str:
    k, i = entity_key(c.entity)
    tech = set(c.techniques)
    for s in rules:
        if s.entity_kind == k and s.entity_id == i and s.from_day <= c.day <= s.until_day \
                and tech and tech <= set(s.techniques):
            return s.source_incident
    return ""


def _make(cases: list, status: str, base_date: str, multi: bool = False) -> IncidentV1:
    cs = sorted(cases, key=lambda c: (c.day, c.case_id))
    first, last = cs[0].day, max(c.day for c in cs)
    ents = sorted({entity_key(c.entity): c.entity for c in cs}.items())
    return IncidentV1(
        incident_id=content_id("i", sorted(c.case_id for c in cs)),
        entities=tuple(e for _k, e in ents), case_ids=tuple(c.case_id for c in cs),
        engines=sorted_unique(c.engine for c in cs), techniques=sorted_unique(t for c in cs for t in c.techniques),
        families=sorted_unique(f for c in cs for f in c.families),
        first_day=first, last_day=last, first_date=_date(base_date, first), last_date=_date(base_date, last),
        max_risk=round(max(float(c.risk) for c in cs), 6),
        severity=max((c for c in cs), key=lambda c: (_sev(c), c.case_id)).verdict.verdict
        if any(c.verdict for c in cs) else "needs_human",
        multi_entity=multi, status=status, alert_day=None, alert_date="")


def _date(base_date: str, day: int) -> str:
    return (date.fromisoformat(base_date) + timedelta(days=day)).isoformat() if base_date else ""


def build_incidents(cases: Sequence[CaseV1], base_date: str = "", *,
                    findings: Mapping[str, FindingV1] | None = None,
                    suppressions: Sequence[Suppression] = (), demoted: frozenset = frozenset(),
                    daily_budget: int = DAILY_ALERT_BUDGET, window_days: int = WINDOW_DAYS,
                    campaign_min_entities: int = CAMPAIGN_MIN_ENTITIES,
                    queue_max_wait: int = QUEUE_MAX_WAIT) -> tuple:
    """All cases of a run (any engines, any packs) -> incidents, sorted by
    (first_day, incident_id), each with status alert / expired / explained /
    suppressed / demoted and, for alerts, the serving day."""
    findings = findings or {}
    held, active = defaultdict(list), []
    for c in sorted(cases, key=lambda c: (c.day, c.case_id)):
        src = _suppressed(c, suppressions)
        if src:
            held[("suppressed", src)].append(c)
        elif _demoted(c, demoted, findings):
            held[("demoted", entity_key(c.entity))].append(c)
        else:
            active.append(c)
    # 1a. per-entity chains
    by_ent = defaultdict(list)
    for c in active:
        by_ent[entity_key(c.entity)].append(c)
    groups = []
    for k in sorted(by_ent):
        cur = []
        for c in sorted(by_ent[k], key=lambda c: (c.day, c.case_id)):
            if cur and c.day - max(x.day for x in cur) > window_days:
                groups.append(cur)
                cur = []
            cur.append(c)
        if cur:
            groups.append(cur)
    # 1b. campaigns: groups sharing a technique, starting within
    # CAMPAIGN_START_DAYS, on >= campaign_min_entities entities (union-find)
    parent = list(range(len(groups)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i
    start = [min(c.day for c in g) for g in groups]
    ent = [entity_key(g[0].entity) for g in groups]
    by_tech = defaultdict(list)
    for gi, g in enumerate(groups):
        for t in sorted({t for c in g for t in c.techniques}):
            by_tech[t].append(gi)
    for t in sorted(by_tech):
        idx = sorted(by_tech[t], key=lambda gi: (start[gi], gi))
        lo = 0
        for hi in range(len(idx)):
            while start[idx[hi]] - start[idx[lo]] > CAMPAIGN_START_DAYS:
                lo += 1
            window = idx[lo:hi + 1]
            if len({ent[gi] for gi in window}) >= campaign_min_entities:
                for gi in window[1:]:
                    a, b = find(window[0]), find(gi)
                    if a != b:
                        parent[max(a, b)] = min(a, b)
    merged = defaultdict(list)
    for gi in range(len(groups)):
        merged[find(gi)].append(gi)
    incidents = []
    for root in sorted(merged):
        cs = [c for gi in merged[root] for c in groups[gi]]
        multi = len({ent[gi] for gi in merged[root]}) > 1
        status = "explained" if all(c.verdict and c.verdict.verdict == "benign_explained" for c in cs) else "pending"
        incidents.append(_make(cs, status, base_date, multi=multi))
    for (status, _k), cs in sorted(held.items(), key=lambda kv: (kv[0][0], str(kv[0][1]))):
        incidents.append(_make(cs, status, base_date))
    # 2. one global daily cap with a bounded queue
    pending = sorted((i for i in incidents if i.status == "pending"), key=lambda i: (i.first_day, i.incident_id))
    final = {i.incident_id: i for i in incidents if i.status != "pending"}
    if pending:
        queue = []
        day = pending[0].first_day
        k = 0
        last_day = max(i.first_day for i in pending) + queue_max_wait
        while day <= last_day:
            while k < len(pending) and pending[k].first_day == day:
                queue.append(pending[k])
                k += 1
            alive = []
            for i in queue:
                if day - i.first_day > queue_max_wait:
                    final[i.incident_id] = replace(i, status="expired")
                else:
                    alive.append(i)
            alive.sort(key=lambda i: (-SEVERITY.get(i.severity, 1), -i.max_risk, i.incident_id))
            for i in alive[:daily_budget]:
                final[i.incident_id] = replace(i, status="alert", alert_day=day, alert_date=_date(base_date, day))
            queue = alive[daily_budget:]
            day += 1
        for i in queue:
            final[i.incident_id] = replace(i, status="expired")
    return tuple(sorted(final.values(), key=lambda i: (i.first_day, i.incident_id)))


def alert_summary(incidents: Sequence[IncidentV1]) -> dict:
    """Counts by status and alerts per serving day."""
    by_status = defaultdict(int)
    per_day = defaultdict(int)
    for i in incidents:
        by_status[i.status] += 1
        if i.status == "alert":
            per_day[i.alert_day] += 1
    return {"by_status": dict(sorted(by_status.items())),
            "alerts": by_status.get("alert", 0),
            "max_alerts_per_day": max(per_day.values()) if per_day else 0,
            "days_with_alerts": len(per_day)}
