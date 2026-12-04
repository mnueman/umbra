"""umbra_core.assemble: OCSF events -> endpoint DayRecords.

The endpoint engine (detectors.py, pipeline.score_all) reads one
DayRecord per entity per day. This module is the only path from the
package's declared input (normalised OCSF events, the ocsf.py `_ev`
shape) to those records. Pure and deterministic: events are put in one
canonical order first, entity-days are processed in (day, entity)
order, and history (first-seen state) is carried forward explicitly.

Rules (fixed in PREREG-v14-ADDENDUM-1 P-ASSEMBLE before any parity
measurement; stated here so an integrator can audit them):

Calendar
  day index = (event date - base_date) in days. base_date MUST be a
  Monday: the core buckets seasonality with day % 7 < 5 as weekdays, so
  a Monday epoch makes that true calendar weekdays.

Entity
  the event's user; else "host:<host>"; else its src_ip; else "?" (the
  same rule as ocsf.aggregate and catseq.sequences).

Counts (from ocsf.aggregate, same keys)
  logons = successful non-RDP logons (aggregate.logons minus
  failed_logons minus rdp_logons, the round-trip convention);
  failed_logons, rdp_logons, off_hours_logons, proc_execs, powershell,
  cloud_api_calls, distinct_apis, distinct_egress_dests, file_reads,
  file_mods, archive_events, persist_events, lsass_access (bool);
  egress_mb = egress_bytes / 1e6.

Counts computed here
  discovery_queries: process events whose command line matches the
  catseq discovery pattern. uac_events: process events with
  elevated=True. log_clears: class 1008 events with activity "clear".
  distinct_hosts: distinct `host` values on the entity's logon (3002)
  events (0 when the source carries none). distinct_accounts: distinct
  users seen on the entity's logon events when the entity is not itself
  a user (an IP or host), else 1 when it logged on at all, else 0.
  authorized_keys_write: file events (not reads) on a path ending in
  authorized_keys. tcc_modify: any file event (not a read) on TCC.db.

Notable values (one per field per day)
  process (with its cmd_line), dest_host, api_name, egress_dest,
  persist_artifact (1006 job_name), elev_process: among the day's
  values, the one this entity has seen on the FEWEST earlier days
  (history carried here, every value of every day counts), ties broken
  by the value itself (lexicographic). egress_dest prefers a value on the
  threat-intel list when one is present (that day's intel_hit). Empty
  when the day has no such event.

First-seen flags (history, never random)
  new_host / new_api / new_egress_dest: the notable value was never seen
  by this entity on an earlier day. cmdline_seen_before: the chosen
  command line was seen on an earlier day.

Context and registries (adapters.ContextSource, the registries dict)
  team, privileged, critical from the context source. change_ticket:
  (dest_host, day) in registries["change_tickets"]; approved_tool:
  process in registries["approved_tools"]; intel_hit: any egress
  destination of the day in registries["intel_dests"]. benign_change:
  the reason a change system claims for (entity, day), from `claims`.

Sequence
  categories: catseq.sequences over the entity-day's events, repeats
  collapsed, capped at SEQ_CAP (the generator's sequences are at most
  60 long; a busy real host emits hundreds).

LOGGING channel
  vol_log_events / seq_gap_max / fwd_log_events / recon_missing_interior
  come from ocsf.receipt_metrics streams, mapped to an entity only
  through an explicit stream_owner map; unmapped entities get 0.

Source health (PREREG-v14-ADDENDUM-3 P-ASSEMBLE-2)
  health={(entity, day): {field: value}} carries the LOGGING-channel
  fields (HEALTH_FIELDS) from collector / agent / forwarder monitoring.
  A health value overrides the event-derived value for that field. The
  endpoint engine's recall depends on this feed: measured on the scored
  world, without it recall_entity fell 0.855 -> 0.770 (the logging
  channel is the third corroborating channel on many attack days).

NOT derivable from today's parsers (always the neutral default, listed
in NOT_DERIVED, never guessed): new_country (no geo attribute),
heartbeat_missed, auditd_lost_delta, tamper_104, tamper_1100,
tamper_7036, tamper_6006_no_6005, log_full_event, recon_missing_head,
parent_process, auth_dll_load, user_agent on non-web events.
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import TYPE_CHECKING
from datetime import date

from .catseq import _DISCOVERY, sequences
from .ocsf import aggregate
from .records import DayRecord

if TYPE_CHECKING:  # annotations only
    from .adapters import ContextSource

ASSEMBLE_VERSION = "assemble-1.0.0"
SEQ_CAP = 60
NOT_DERIVED = ("new_country", "heartbeat_missed", "auditd_lost_delta",
               "tamper_104", "tamper_1100", "tamper_7036",
               "tamper_6006_no_6005", "log_full_event", "recon_missing_head",
               "parent_process", "auth_dll_load")
HEALTH_FIELDS = ("vol_log_events", "seq_gap_max", "heartbeat_missed",
                 "auditd_lost_delta", "tamper_event", "tamper_1102", "tamper_104",
                 "tamper_1100", "tamper_7036", "tamper_6006_no_6005",
                 "clear_tombstone_written", "log_full_event", "fwd_log_events",
                 "recon_missing_interior", "recon_missing_head")
_TCC = re.compile(r"(?i)tcc\.db$")
_AUTH_KEYS = re.compile(r"(?i)authorized_keys2?$")


def entity_of(e: dict) -> str:
    """Entity key of one event (same rule as ocsf.aggregate)."""
    return (e.get("user") or (("host:" + e["host"]) if e.get("host") else "")
            or e.get("src_ip", "") or "?")


def _canon_key(e: dict):
    return (str(e.get("day", "")), entity_of(e), str(e.get("source_format", "")),
            int(e.get("line", 0) or 0), int(e.get("class_uid", 0) or 0),
            repr(sorted((k, str(v)) for k, v in e.items())))


def canonical_order(events: list) -> list:
    """One fixed order for any permutation of the same events."""
    return sorted(events, key=_canon_key)


VIEW_ONLY_ACTIVITIES = ("service_install", "wmi_consumer")   # REAL-3 P1 / P4
MAX_CMD_VIEWS = 2000     # REAL-2 S1: distinct commands kept per entity-day (overflow counted)


def _pick(values, history: dict, prefer=None) -> str:
    """Notable value: preferred values first, then the one seen on the
    fewest earlier days, then lexicographic."""
    vals = sorted({v for v in values if v})
    if not vals:
        return ""
    if prefer:
        pv = [v for v in vals if v in prefer]
        if pv:
            vals = pv
    return min(vals, key=lambda v: (history.get(v, 0), v))


def assemble(events: list, base_date: str, context: ContextSource | None = None,
             registries: dict | None = None,
             claims: dict | None = None, stream_owner: dict | None = None,
             receipt: dict | None = None,
             health: dict | None = None, _hist: dict | None = None) -> list[DayRecord]:
    """Build DayRecords, sorted by (day, entity), from OCSF events.

    events: normalised OCSF events (ocsf.normalise(...)["events"] or
    infer.apply_mapping output). base_date: ISO date of day index 0, a
    Monday. context: an adapters.ContextSource (None: every entity gets
    the default context). registries: change_tickets {(host, day)},
    approved_tools {process}, intel_dests {ip}. claims: {(entity, day):
    reason} from a change system. stream_owner / receipt:
    ocsf.receipt_metrics output keyed "stream|ISO date" and the
    stream -> entity map that attributes it. health: {(entity, day):
    {field: value}} for HEALTH_FIELDS from pipeline monitoring."""
    health = health or {}
    bad = sorted({f for v in health.values() for f in v} - set(HEALTH_FIELDS))
    if bad:
        raise ValueError(f"not source-health fields: {bad}")
    b = date.fromisoformat(base_date)
    if b.weekday() != 0:
        raise ValueError(f"base_date {base_date} is not a Monday")
    reg = registries or {}
    tickets = set(reg.get("change_tickets", ()))
    approved = set(reg.get("approved_tools", ()))
    intel = set(reg.get("intel_dests", ()))
    claims = claims or {}
    # P-SIGMA: rule-view records (ocsf.RULE_VIEW_CLASS) are for the rule
    # engine only; they never build an endpoint record
    evs = canonical_order([e for e in events if e.get("class_uid") != 99])
    agg = aggregate(evs)
    seqs = sequences(evs, {}, collapse=True)
    by_key: dict = defaultdict(list)
    for e in evs:
        by_key[(str(e.get("day", "")), entity_of(e))].append(e)
    rec_by_ent: dict = {}
    if receipt and stream_owner:
        for k, m in receipt.items():
            stream, d = k.rsplit("|", 1)
            ent = stream_owner.get(stream)
            if ent:
                rec_by_ent[(d, ent)] = m

    # (ent, field) -> value -> days; P-STREAM: a streaming caller passes its
    # own history so day N sees days 0..N-1 exactly as in one batch call
    hist: dict = _hist if _hist is not None else defaultdict(lambda: defaultdict(int))
    out: list[DayRecord] = []
    # P-PIVOT: per source host, the accounts it served before today (fleet
    # history, kept in hist under the source host with field SRC_SERVED)
    # and the accounts it serves for the first time today. Computed once
    # per day from the state at the START of the day; today's accounts
    # join the history when the day ends, so batch and streaming agree.
    pivot_day, pivot_new, pivot_pending = None, {}, []

    def _pivot_flush():
        for key, v in pivot_pending:
            hist[key][v] += 1
        pivot_pending.clear()

    src_users: dict = defaultdict(lambda: defaultdict(set))   # day -> src -> accounts
    day_edges: dict = defaultdict(set)                        # day -> {(src, dst)}
    dst_users: dict = defaultdict(lambda: defaultdict(set))   # day -> dst -> accounts
    for (d2, ent2), es2 in by_key.items():
        if _is_user_entity(ent2):
            for e in es2:
                if e.get("class_uid") == 3002:
                    s = e.get("src_host") or e.get("src_ip") or ""
                    t = e.get("host") or ""
                    if s:
                        src_users[d2][s].add(ent2)
                    if s and t:
                        day_edges[d2].add((s, t))
                    if t:
                        dst_users[d2][t].add(ent2)

    def _pivot_open(dd):
        """Fleet state at the start of day dd is read; today's facts are
        queued and join the history at the end of the day."""
        today = src_users.get(dd, {})
        new = {}
        for s, us in today.items():
            seen = hist.get((s, SRC_SERVED), {})
            new[s] = {u for u in us if seen.get(u, 0) == 0}
            pivot_pending.extend(((s, SRC_SERVED), u) for u in sorted(us))
        pivot_pending.extend((FLEET_EDGES, ed) for ed in sorted(day_edges.get(dd, ())))
        for t, us in sorted(dst_users.get(dd, {}).items()):
            pivot_pending.extend(((t, DST_SERVED), u) for u in sorted(us))
        return new

    for (d, ent) in sorted(by_key, key=lambda k: (k[0], k[1])):
        if d != pivot_day:
            _pivot_flush()
            pivot_day, pivot_new = d, _pivot_open(d)
        es = by_key[(d, ent)]
        day = (date.fromisoformat(d) - b).days
        g = agg.get(f"{ent}|{d}", {})
        ctx = context.context(ent) if context is not None else None
        procs = [e for e in es if e.get("class_uid") == 1007
                 and e.get("activity") not in ("open",) + VIEW_ONLY_ACTIVITIES]
        # REAL-3: service installs and WMI consumers are rule views only
        # (they are not executions of the day and never win the pick)
        extra_views = [e for e in es if e.get("class_uid") == 1007
                       and e.get("activity") in VIEW_ONLY_ACTIVITIES]
        logon_ev = [e for e in es if e.get("class_uid") == 3002]
        files_w = [e for e in es if e.get("class_uid") == 1001 and e.get("activity") != "read"]
        net = [e for e in es if e.get("class_uid") in (4001, 4002) and e.get("dst_ip")]
        api = [e for e in es if e.get("class_uid") == 6003 and e.get("api_operation")]
        persist = [e for e in es if e.get("class_uid") == 1006 and e.get("job_name")]
        elev = [e for e in procs if e.get("elevated")]

        def H(f):
            return hist[(ent, f)]
        process = _pick([e.get("process", "") for e in procs], H("process"))
        cmd_cands = sorted({e.get("cmd_line", "") for e in procs
                            if e.get("process", "") == process and e.get("cmd_line")})
        cmdline = _pick(cmd_cands, H("cmdline"))
        # REAL-2 S1: keep every distinct command of the day for the rules
        views_all = sorted({(e.get("process", ""), e.get("cmd_line", ""),
                             e.get("activity") if e.get("activity") in ("script",) + VIEW_ONLY_ACTIVITIES
                             else "process")
                            for e in procs + extra_views if e.get("cmd_line")})
        cmd_views = tuple(views_all[:MAX_CMD_VIEWS])
        dest_host = _pick([e.get("host", "") for e in logon_ev], H("dest_host"))
        # P-AUTHGRAPH: every destination / source host and auth protocol of the day
        ag_dst = {e.get("host", "") for e in logon_ev} - {""}
        ag_src = {e.get("src_host") or e.get("src_ip") or "" for e in logon_ev} - {""}
        ag_typ = {str(e.get("auth_type", "")) for e in logon_ev} - {"", "?"}
        api_name = _pick([e["api_operation"] for e in api], H("api_name"))
        dsts = [e["dst_ip"] for e in net]
        egress_dest = _pick(dsts, H("egress_dest"), prefer=intel)
        persist_artifact = _pick([e["job_name"] for e in persist], H("persist_artifact"))
        elev_process = _pick([e.get("elev_process") or e.get("process", "") for e in elev],
                             H("elev_process"))
        users_seen = {e.get("user") for e in logon_ev if e.get("user")}
        is_user = not (ent.startswith("host:") or ent == "?" or re.match(r"^[0-9a-fA-F:.]+$", ent))
        rm = rec_by_ent.get((d, ent), {})
        fails = int(g.get("failed_logons", 0))
        rdp = int(g.get("rdp_logons", 0))
        rec = DayRecord(
            user_id=ent, day=day,
            team=ctx.team if ctx else 0,
            privileged=bool(ctx.privileged) if ctx else False,
            critical=bool(ctx.critical) if ctx else False,
            logons=max(0, int(g.get("logons", 0)) - fails - rdp),
            failed_logons=fails,
            distinct_accounts=(1 if users_seen else 0) if is_user else len(users_seen),
            distinct_hosts=len({e["host"] for e in logon_ev if e.get("host")}),
            new_host=bool(dest_host) and H("dest_host").get(dest_host, 0) == 0,
            dest_host=dest_host, rdp_logons=rdp,
            off_hours_logons=int(g.get("off_hours_logons", 0)),
            new_country=False,
            proc_execs=int(g.get("proc_execs", 0)),
            distinct_processes=len({e.get("process", "") for e in procs} - {""}),
            powershell=int(g.get("powershell", 0)),
            process=process,
            lsass_access=bool(g.get("lsass_access", 0)),
            cloud_api_calls=int(g.get("cloud_api_calls", 0)),
            distinct_apis=int(g.get("distinct_apis", 0)),
            new_api=bool(api_name) and H("api_name").get(api_name, 0) == 0,
            api_name=api_name,
            egress_mb=float(g.get("egress_bytes", 0)) / 1_000_000,
            distinct_egress_dests=int(g.get("distinct_egress_dests", 0)),
            new_egress_dest=bool(egress_dest) and H("egress_dest").get(egress_dest, 0) == 0,
            egress_dest=egress_dest,
            archive_process=int(g.get("archive_events", 0)) > 0,
            discovery_queries=sum(1 for e in procs if _DISCOVERY.search(e.get("cmd_line", "") or "")),
            categories=list(seqs.get(f"{ent}|{d}", []))[:SEQ_CAP],
            cmdline=cmdline,
            cmd_views=cmd_views, cmd_views_dropped=max(0, len(views_all) - MAX_CMD_VIEWS),
            dest_hosts=len(ag_dst),
            new_dest_hosts=sum(1 for h in ag_dst if H("dest_host").get(h, 0) == 0),
            new_src_hosts=sum(1 for h in ag_src if H("src_host").get(h, 0) == 0),
            new_auth_types=sum(1 for a in ag_typ if H("auth_type").get(a, 0) == 0),
            **_pivot_fields(ent, ag_src, H("src_host"), pivot_new, src_users.get(d, {})),
            **(_fleet_fields(ent, logon_ev, ag_dst, H("dest_host"), hist) if _is_user_entity(ent) else {}),
            user_agent=next((e["user_agent"] for e in es if e.get("user_agent")), ""),
            benign_change=claims.get((ent, day), ""),
            change_ticket=(dest_host, day) in tickets,
            approved_tool=process in approved,
            intel_hit=any(x in intel for x in dsts),
            file_reads=int(g.get("file_reads", 0)),
            archive_events=int(g.get("archive_events", 0)),
            persist_events=int(g.get("persist_events", 0)),
            persist_artifact=persist_artifact,
            uac_events=len(elev),
            elev_process=elev_process,
            log_clears=sum(1 for e in es if e.get("class_uid") == 1008
                           and e.get("activity") == "clear"),
            file_mods=int(g.get("file_mods", 0)),
            vol_log_events=int(rm.get("vol_log_events", 0)),
            seq_gap_max=int(rm.get("seq_gap_max", 0)),
            tamper_event=any(e.get("class_uid") == 1008 and e.get("activity") == "clear" for e in es),
            tamper_1102=any(e.get("class_uid") == 1008 and e.get("activity") == "clear" for e in es),
            clear_tombstone_written=any(e.get("class_uid") == 1008 and e.get("activity") == "clear" for e in es),
            fwd_log_events=int(rm.get("fwd_log_events", 0)),
            recon_missing_interior=int(rm.get("recon_missing_interior", 0)),
            tcc_modify=any(_TCC.search(e.get("file_name", "") or "") for e in files_w),
            authorized_keys_write=sum(1 for e in files_w if _AUTH_KEYS.search(e.get("file_name", "") or "")),
            cmdline_seen_before=(H("cmdline").get(cmdline, 0) > 0) if cmdline else None,
        )
        hv = health.get((ent, day))
        if hv:
            import dataclasses as _dc
            rec = _dc.replace(rec, **hv)
        out.append(rec)
        # history update AFTER the record: today's values count from tomorrow
        for f, vals in (("process", {e.get("process", "") for e in procs}),
                        ("cmdline", {e.get("cmd_line", "") for e in procs}),
                        ("dest_host", {e.get("host", "") for e in logon_ev}),
                        ("src_host", ag_src),
                        ("auth_type", ag_typ),
                        ("api_name", {e["api_operation"] for e in api}),
                        ("egress_dest", set(dsts)),
                        ("persist_artifact", {e["job_name"] for e in persist}),
                        ("elev_process", {e.get("elev_process") or e.get("process", "") for e in elev})):
            for v in vals:
                if v:
                    H(f)[v] += 1
    _pivot_flush()
    return out


SRC_SERVED = "\x00src_served"   # P-PIVOT history field (never a DayRecord field)


FLEET_EDGES = ("\x00fleet", "\x00edges")   # P-FLEETGRAPH history key: (src, dst) -> days
DST_SERVED = "\x00dst_served"               # P-FLEETGRAPH history field: dst -> accounts
RARE_DST_MAX_ACCOUNTS = 2                   # a destination at most 2 other accounts ever used


def _fleet_fields(ent: str, logon_ev: list, ag_dst: set, own_dst_hist: dict, hist: dict) -> dict:
    """P-FLEETGRAPH: novelty against the WHOLE fleet's history (start of
    day), not the entity's own: (source, destination) logon edges no
    account ever used, and destinations new to the entity that at most
    RARE_DST_MAX_ACCOUNTS other accounts ever used."""
    edges = hist.get(FLEET_EDGES, {})
    mine = {(e.get("src_host") or e.get("src_ip") or "", e.get("host") or "") for e in logon_ev}
    new_edges = sum(1 for s, t in mine if s and t and edges.get((s, t), 0) == 0)
    rare = 0
    for t in ag_dst:
        if own_dst_hist.get(t, 0):
            continue
        served = hist.get((t, DST_SERVED), {})
        if len(served) - (1 if ent in served else 0) <= RARE_DST_MAX_ACCOUNTS:
            rare += 1
    return {"fleet_new_edges": new_edges, "fleet_rare_dests": rare}


def _pivot_fields(ent: str, ag_src: set, own_src_hist: dict, pivot_new: dict, today: dict) -> dict:
    """P-PIVOT: among the source hosts the entity used today for the FIRST
    time, and that served the entity for the first time, the one with the
    highest new^2 / total (accounts new to that host today, all accounts it
    served today). A busy server adding a few accounts scores low; a
    machine where nearly every account is new scores high."""
    best = (0.0, 0, 0)
    for s in sorted(ag_src):
        if own_src_hist.get(s, 0) or ent not in pivot_new.get(s, ()):
            continue
        n_new, n_all = len(pivot_new[s]), len(today.get(s, ()))
        if n_all:
            best = max(best, (n_new * n_new / n_all, n_new, n_all))
    return {"pivot_src_new_accounts": best[1], "pivot_src_accounts": best[2]}


def _is_user_entity(ent: str) -> bool:
    return not (ent.startswith("host:") or ent == "?" or re.match(r"^[0-9a-fA-F:.]+$", ent))


class EndpointAssembler:
    """P-STREAM (billions of logs): build DayRecords one day at a time with
    bounded memory. Feed each day's events with add_day(events) in
    increasing day order; only the per-entity first-seen history is kept
    between days, never the events. Identical records to one assemble()
    call over all the events (tests/test_stream_assemble.py), as long as
    every event of a day arrives in that day's call."""

    def __init__(self, base_date: str, context: ContextSource | None = None,
                 registries: dict | None = None, claims: dict | None = None):
        self.base_date, self.context = base_date, context
        self.registries, self.claims = registries, claims
        self.hist: dict = defaultdict(lambda: defaultdict(int))
        self.records: list = []
        self._last_day = None

    def add_day(self, events: list) -> list:
        """Add every event of ONE day (days in increasing order) and return
        that day's DayRecords; they are also appended to self.records.
        Raises ValueError for events of several days or a day out of order."""
        days = {str(e.get("day", "")) for e in events}
        if len(days) > 1:
            raise ValueError(f"add_day takes one day's events, got {sorted(days)}")
        if days and self._last_day is not None and min(days) <= self._last_day:
            raise ValueError("days must be added in increasing order")
        recs = assemble(events, self.base_date, context=self.context, registries=self.registries,
                        claims=self.claims, _hist=self.hist)
        if days:
            self._last_day = min(days)
        self.records.extend(recs)
        return recs
