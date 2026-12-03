"""v10 (Claude, Day 4 3 PM continuation): raw round-trip parity.

The onboarding path (ocsf.normalise -> aggregate) must produce the same
DayRecord fields the scored pipeline reads, or the scored numbers say
nothing about a real deployment. This module renders scored-world
DayRecords as raw Elastic Common Schema JSON lines (one line per event:
authentication, process start, network connection), re-ingests them
through the real parser and aggregator, and compares field by field.

Deterministic: event order and synthetic IPs derive from the record
only. What is NOT round-tripped (no ECS category in the parser yet):
cloud API calls, file events, scheduled jobs, receipt metrics. Those are
listed in the result, not silently skipped."""

from __future__ import annotations

import json

from umbra_core.ocsf import aggregate, normalise

ROUNDTRIP_FIELDS = ("logons", "failed_logons", "proc_execs", "powershell",
                    "distinct_egress_dests", "egress_mb", "file_reads", "file_mods",
                    "archive_events", "persist_events", "cloud_api_calls", "distinct_apis", "rdp_logons",
                    "lsass_access", "off_hours_logons")
NOT_ROUNDTRIPPED = ("receipt metrics (LOGGING channel; see ocsf.receipt_metrics)",
                    "categories order")
_BASE = "2026-11-01"


def _day_iso(day: int) -> str:
    from datetime import date, timedelta
    return (date(2026, 11, 1) + timedelta(days=int(day))).isoformat()


def _is_ps(name: str) -> bool:
    import re
    return bool(re.match(r"(?i)(pwsh|powershell)", name or ""))


def _exec_plan(rec):
    """(process events, powershell events among them, notable first?).
    The notable process event (rec.process / rec.cmdline) is one of the
    day's executions and is rendered first; a command line implies at
    least one execution. PowerShell events fill the rest up to the
    record's count, never beyond the execution total."""
    notable = bool(rec.process)
    total = max(int(rec.proc_execs), 1 if notable and rec.cmdline else 0)
    if notable and _is_ps(rec.process):
        n_ps = max(1, min(int(rec.powershell), total))
    else:
        n_ps = min(int(rec.powershell), total - (1 if notable and total else 0))
    return total, n_ps, notable and total > 0


def _file_plan(rec):
    """(archive creations, other modifications). An archive creation is
    a file modification too, so modifications below the archive count
    cannot be represented; those days are counted, not hidden."""
    n_arch = int(rec.archive_events)
    return n_arch, max(0, int(rec.file_mods) - n_arch)


def _api_plan(rec):
    """(calls, distinct operation names). The record's api_name, when
    set, is the first operation. distinct_apis above the call count is
    not representable."""
    calls = int(rec.cloud_api_calls)
    nd = min(int(rec.distinct_apis), calls)
    ops = ([rec.api_name.split(":", 1)[-1]] if rec.api_name and nd else [])
    ops += [f"Op{i}" for i in range(nd - len(ops))]
    return calls, ops or ["Op0"]


def _off_plan(rec) -> int:
    """Off-hours logons are a subset of the day's successful logons (RDP
    included); more than that is not representable and is counted."""
    return min(int(rec.off_hours_logons), int(rec.logons) + int(rec.rdp_logons))


def render_ecs(rec) -> list:
    """DayRecord -> ECS JSON lines. Successful logons and failed logons
    are separate events (a failure is an authentication event with
    outcome failure)."""
    ts = _day_iso(rec.day) + "T12:00:00.000Z"
    night = _day_iso(rec.day) + "T02:00:00.000Z"
    u = {"name": rec.user_id}
    out = []
    n_off = _off_plan(rec)
    for i in range(int(rec.logons)):
        out.append({"@timestamp": night if i < n_off else ts,
                    "event": {"category": ["authentication"], "outcome": "success"}, "user": u})
    for i in range(int(rec.rdp_logons)):
        j = int(rec.logons) + i
        out.append({"@timestamp": night if j < n_off else ts,
                    "event": {"category": ["authentication"], "outcome": "success"},
                    "user": u, "winlog": {"event_data": {"LogonType": "10"}}})
    if rec.lsass_access:
        out.append({"@timestamp": ts, "event": {"code": "10", "provider": "Microsoft-Windows-Sysmon"},
                    "user": u, "winlog": {"event_data": {
                        "SourceImage": "C:\\Windows\\System32\\" + (rec.process or "unknown.exe"),
                        "TargetImage": "C:\\Windows\\System32\\lsass.exe"}}})
    for _ in range(int(rec.failed_logons)):
        out.append({"@timestamp": ts, "event": {"category": ["authentication"], "outcome": "failure"}, "user": u})
    total, n_ps, notable = _exec_plan(rec)
    for i in range(total):
        if notable and i == 0:
            name, cmd = rec.process, rec.cmdline or rec.process
        elif i < n_ps + (1 if notable and not _is_ps(rec.process) else 0):
            name, cmd = "powershell.exe", "powershell.exe -NoProfile"
        else:
            name, cmd = "svchost.exe", "svchost.exe -k netsvcs"
        out.append({"@timestamp": ts, "event": {"category": ["process"]}, "user": u,
                    "process": {"name": name, "command_line": cmd}})
    # Files: reads; archive creations (each also a file modification,
    # as Sysmon 11 / ECS creation is); the remaining modifications.
    for i in range(int(rec.file_reads)):
        out.append({"@timestamp": ts, "event": {"category": ["file"], "type": ["access"]}, "user": u,
                    "file": {"path": f"C:\\data\\r{i}.docx"}})
    n_arch, n_mod = _file_plan(rec)
    for i in range(n_arch):
        out.append({"@timestamp": ts, "event": {"category": ["file"], "type": ["creation"]}, "user": u,
                    "file": {"path": f"C:\\tmp\\a{i}.zip"}})
    for i in range(n_mod):
        out.append({"@timestamp": ts, "event": {"category": ["file"], "type": ["change"]}, "user": u,
                    "file": {"path": f"C:\\data\\m{i}.docx"}})
    for i in range(int(rec.persist_events)):
        name = rec.persist_artifact if (i == 0 and rec.persist_artifact) else f"\\Updater{i}"
        out.append({"@timestamp": ts, "event": {"action": "scheduled-task-created", "code": "4698"},
                    "user": u, "winlog": {"event_data": {"TaskName": name}}})
    calls, ops = _api_plan(rec)
    for i in range(calls):
        out.append({"@timestamp": ts, "event": {"module": "aws", "provider": "iam.amazonaws.com",
                                                "action": ops[i % len(ops)], "outcome": "success"},
                    "cloud": {"provider": "aws"}, "user": u})
    nd = int(rec.distinct_egress_dests)
    total = int(round(float(rec.egress_mb) * 1_000_000))
    for i in range(nd):
        b = total // nd + (1 if i < total % nd else 0)
        out.append({"@timestamp": ts, "event": {"category": ["network"]}, "user": u,
                    "source": {"bytes": b}, "destination": {"ip": f"198.18.{i // 250}.{i % 250 + 1}"}})
    return [json.dumps(e, sort_keys=True) for e in out]


def parity(records) -> dict:
    """Render, re-ingest, aggregate, compare. Returns per-field match
    counts and the first mismatches."""
    lines = []
    for r in records:
        lines += render_ecs(r)
    norm = normalise("\n".join(lines))
    agg = aggregate(norm["events"])
    per = {f: 0 for f in ROUNDTRIP_FIELDS}
    mism = []
    # Synthetic-world inconsistency, counted not hidden: the notable
    # process is PowerShell but the day's powershell count is 0.
    incons = sum(1 for r in records if r.process and _is_ps(r.process) and int(r.powershell) == 0)
    for r in records:
        got = agg.get(f"{r.user_id}|{_day_iso(r.day)}", {})
        want = {"logons": int(r.logons) + int(r.failed_logons) + int(r.rdp_logons),
                "rdp_logons": int(r.rdp_logons), "lsass_access": int(bool(r.lsass_access)),
                "off_hours_logons": _off_plan(r), "failed_logons": int(r.failed_logons),
                "proc_execs": _exec_plan(r)[0], "powershell": _exec_plan(r)[1],
                "distinct_egress_dests": int(r.distinct_egress_dests),
                "egress_mb": round(float(r.egress_mb), 6),
                "file_reads": int(r.file_reads), "archive_events": _file_plan(r)[0],
                "file_mods": sum(_file_plan(r)), "persist_events": int(r.persist_events),
                "cloud_api_calls": _api_plan(r)[0],
                "distinct_apis": len(set(_api_plan(r)[1])) if _api_plan(r)[0] else 0}
        have = {"logons": got.get("logons", 0), "rdp_logons": got.get("rdp_logons", 0),
                "lsass_access": got.get("lsass_access", 0),
                "off_hours_logons": got.get("off_hours_logons", 0), "failed_logons": got.get("failed_logons", 0),
                "proc_execs": got.get("proc_execs", 0), "powershell": got.get("powershell", 0),
                "distinct_egress_dests": got.get("distinct_egress_dests", 0),
                "egress_mb": round(got.get("egress_bytes", 0) / 1_000_000, 6),
                **{k: got.get(k, 0) for k in ("file_reads", "file_mods", "archive_events",
                                              "persist_events", "cloud_api_calls", "distinct_apis")}}
        for f in ROUNDTRIP_FIELDS:
            if want[f] == have[f]:
                per[f] += 1
            elif len(mism) < 10:
                mism.append({"key": f"{r.user_id}|{r.day}", "field": f, "want": want[f], "have": have[f]})
    # Rule parity: the raw path's rule pass against the scored rules on
    # the DayRecord itself (same command line, same tables).
    from types import SimpleNamespace
    from .exec_cred import cred_subs, exec_subs
    from .impair import impair_subs
    from umbra_core.ocsf import rule_pass
    raw_hits = {}
    for h in rule_pass(norm["events"]):
        if h["detector"] in ("rule_impair_defense", "rule_exec", "rule_cred"):
            raw_hits.setdefault((h["user"], h["day"]), set()).add(h["sub"])
    rule_days = rule_match = 0
    rule_mism = []
    for r in records:
        if not r.cmdline:
            continue
        x = SimpleNamespace(cmdline=r.cmdline, process=r.process, lsass_access=r.lsass_access)
        want = set(impair_subs(x)) | set(exec_subs(x)) | set(cred_subs(x))
        if not want and not raw_hits.get((r.user_id, _day_iso(r.day))):
            continue
        rule_days += 1
        got_h = raw_hits.get((r.user_id, _day_iso(r.day)), set())
        if want == got_h:
            rule_match += 1
        elif len(rule_mism) < 10:
            rule_mism.append({"key": f"{r.user_id}|{r.day}", "process": r.process,
                              "cmdline": r.cmdline, "want": sorted(want), "raw": sorted(got_h)})
    ps_over = sum(1 for r in records if int(r.powershell) > _exec_plan(r)[1])
    file_over = sum(1 for r in records if int(r.archive_events) > int(r.file_mods))
    api_over = sum(1 for r in records if int(r.distinct_apis) > int(r.cloud_api_calls)
                   or (int(r.cloud_api_calls) and not int(r.distinct_apis)))
    off_over = sum(1 for r in records if int(r.off_hours_logons) > _off_plan(r))
    noexec = sum(1 for r in records if r.process and r.cmdline and int(r.proc_execs) == 0)
    incons_bad = sum(1 for r in records if r.process and _is_ps(r.process)
                     and int(r.powershell) == 0 and r.known_bad)
    return {"entity_days": len(records), "rule_days": rule_days, "rule_match": rule_match,
            "rule_mismatches": rule_mism,
            "generator_ps_inconsistent_known_bad": incons_bad,
            "generator_cmdline_with_zero_execs": noexec,
            "powershell_count_not_representable": ps_over,
            "file_mods_below_archives": file_over,
            "off_hours_above_logons": off_over,
            "api_counts_not_representable": api_over, "lines": norm["lines"], "unparsed": len(norm["unparsed_lines"]),
            "per_field_match": per, "mismatches": mism,
            "generator_ps_inconsistent_days": incons,
            "semantics": "aggregate counts every authentication event as a logon, so "
                         "aggregate.logons = DayRecord.logons + failed_logons + rdp_logons",
            "not_roundtripped": list(NOT_ROUNDTRIPPED)}
