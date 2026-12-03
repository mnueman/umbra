"""Harness: render generator DayRecords as normalised OCSF events (the
ocsf.py `_ev` shape), for the P-ASSEMBLE parity measurement
(PREREG-v14-ADDENDUM-1). The raw-text parsers are tested separately
(roundtrip.py, onboarding tests); this renderer measures the assembler.

NOT REPRESENTABLE (committed before the first parity run; the parity
report excludes exactly these and counts every other core-read field):
  new_country        no geo attribute on any event
  new_host, new_api  generator draws them at random (generate.py:465,
                     :479); the assembler derives first-seen from history.
                     Neither is read by any core module.
  new_egress_dest    generator draw (generate.py:483), not history
  distinct_accounts  generator draw independent of the logons
                     (generate.py:501); one user entity logs on as itself
  categories         generator Markov walk (generate.py:491), not a
                     sequence of the day's events
  heartbeat_missed, auditd_lost_delta, tamper_1100, tamper_7036,
  tamper_6006_no_6005, log_full_event, recon_missing_head: no parser
                     emits them
  vol_log_events, seq_gap_max, fwd_log_events, recon_missing_interior:
                     receipt streams are host streams, not rendered per
                     user here
  parent_process, auth_dll_load: not parsed
  team, privileged, critical, benign_change: context, passed through the
                     context source and claims map (checked separately)
  tamper_event, tamper_1102, clear_tombstone_written: the generator sets
                     these from scenario branches that are not all a 1102
                     event; the renderer writes a clear event per log_clears
  cmdline_seen_before: assembler-only (None on generator records)

Everything else a core module reads is rendered so that a faithful
assembler recovers it. Conventions: notable values are rendered on the
day's events next to fixed filler values that repeat every day (so a
history-rarest pick prefers the notable value whenever it is rarer for
that entity than the fillers); discovery, elevation and lsass-access
events use activities ocsf.aggregate does not count as executions.
"""
from __future__ import annotations

from umbra_core.api import day_to_date

NOT_REPRESENTABLE = (
    "new_country", "new_host", "new_api", "new_egress_dest",
    "distinct_accounts", "categories", "heartbeat_missed",
    "auditd_lost_delta", "tamper_1100", "tamper_7036", "tamper_6006_no_6005",
    "log_full_event", "recon_missing_head", "vol_log_events", "seq_gap_max",
    "fwd_log_events", "recon_missing_interior", "parent_process",
    "auth_dll_load", "team", "privileged", "critical", "benign_change",
    "tamper_event", "tamper_1102", "clear_tombstone_written",
    "cmdline_seen_before")

PS = "powershell.exe"


def render(rec, base_date: str) -> list[dict]:
    """One DayRecord -> its OCSF events, in a fixed order."""
    d = day_to_date(rec.day, base_date)
    u = rec.user_id
    out: list[dict] = []
    n = [0]

    def ev(cls, **kw):
        n[0] += 1
        e = {"class_uid": cls, "source_format": "render", "line": rec.day * 100000 + n[0],
             "user": u, "day": d}
        e.update(kw)
        out.append(e)

    # 3002 logons: successful (non-RDP), failed, RDP. Hosts: dest_host plus
    # fixed fillers up to distinct_hosts.
    hosts = ([rec.dest_host] if rec.dest_host else []) + \
        [f"filler-host-{u}-{i}" for i in range(max(0, rec.distinct_hosts - 1))]
    off = min(int(rec.off_hours_logons), int(rec.logons) + int(rec.rdp_logons))
    k = 0
    for i in range(int(rec.logons)):
        ev(3002, status="success", logon_type="2", host=hosts[i % len(hosts)] if hosts else "",
           hour=3 if k < off else 10)
        k += 1
    for i in range(int(rec.rdp_logons)):
        ev(3002, status="success", logon_type="10", host=hosts[0] if hosts else "",
           hour=3 if k < off else 10)
        k += 1
    for _ in range(int(rec.failed_logons)):
        ev(3002, status="failure", logon_type="3", hour=10)
    # 1007 executions: the notable process first (its cmdline on every one
    # of its events), powershell, then a fixed filler process.
    total = max(int(rec.proc_execs), 1 if rec.process else 0)
    n_ps = min(int(rec.powershell), total)
    notable = rec.process if rec.process and rec.process != PS else ""
    if rec.process == PS:
        n_ps = max(n_ps, 1)
    n_notable = 1 if notable else 0
    n_fill = max(0, total - n_ps - n_notable)
    if notable:
        ev(1007, activity="launch", process=notable, cmd_line=rec.cmdline)
    for _ in range(n_ps):
        ev(1007, activity="launch", process=PS,
           cmd_line=rec.cmdline if rec.process == PS else "powershell.exe -NoProfile")
    for _ in range(n_fill):
        ev(1007, activity="launch", process="filler.exe", cmd_line="filler.exe")
    for _ in range(int(rec.discovery_queries)):
        ev(1007, activity="script", process="", cmd_line="net group /domain")
    for _ in range(int(rec.uac_events)):
        ev(1007, activity="script", process="", elevated=True,
           elev_process=rec.elev_process or "consent.exe")
    if rec.lsass_access:
        ev(1007, activity="open", process=rec.process or "unknown.exe",
           target_process="lsass.exe", granted_access="0x1010")
    # 6003 API calls: api_name first, then Op fillers up to distinct_apis.
    calls = int(rec.cloud_api_calls)
    nd = min(int(rec.distinct_apis), calls)
    ops = ([rec.api_name] if rec.api_name and nd else []) + \
        [f"svc:Op{i}" for i in range(max(0, nd - (1 if rec.api_name and nd else 0)))]
    for i in range(calls):
        ev(6003, api_operation=ops[i % len(ops)] if ops else "svc:Op0", status="success")
    # 4001 egress: egress_dest plus fillers up to distinct_egress_dests,
    # bytes split so the total is egress_mb.
    nd = int(rec.distinct_egress_dests)
    dsts = ([rec.egress_dest] if rec.egress_dest else []) + \
        [f"198.51.100.{i}" for i in range(max(0, nd - (1 if rec.egress_dest else 0)))]
    total_b = int(round(float(rec.egress_mb) * 1_000_000))
    for i, dst in enumerate(dsts):
        share = total_b // len(dsts) + (total_b % len(dsts) if i == 0 else 0)
        ev(4001, dst_ip=dst, bytes_out=share, direction="outbound")
    # 1001 files
    for _ in range(int(rec.file_reads)):
        ev(1001, activity="read", file_name="C:\\data\\doc.txt")
    # Every non-read file event is a modification to ocsf.aggregate, so
    # archive creations, the TCC.db write and authorized_keys writes all
    # sit INSIDE the file_mods budget; fillers make up the rest.
    n_arch = int(rec.archive_events)
    special = ((["/Library/Application Support/com.apple.TCC/TCC.db"] if rec.tcc_modify else [])
               + [f"/home/{u}/.ssh/authorized_keys"] * int(rec.authorized_keys_write))
    for _ in range(n_arch):
        ev(1001, activity="update", file_name="C:\\data\\out.zip", archive=True)
    for path in special:
        ev(1001, activity="update", file_name=path)
    for _ in range(max(0, int(rec.file_mods) - n_arch - len(special))):
        ev(1001, activity="update", file_name="C:\\data\\doc.txt")
    # 1006 persistence
    for _ in range(int(rec.persist_events)):
        ev(1006, job_name=rec.persist_artifact or "filler-task", persist_kind="scheduled_task")
    # 1008 log clears
    for _ in range(int(rec.log_clears)):
        ev(1008, activity="clear")
    # 4002 web event carrying the user agent
    if rec.user_agent:
        ev(4002, direction="outbound", user_agent=rec.user_agent, http_method="GET")
    return out


def render_all(records, base_date: str) -> list[dict]:
    ev = []
    for r in sorted(records, key=lambda r: (r.day, r.user_id)):
        ev.extend(render(r, base_date))
    return ev
