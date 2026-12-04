"""Core record types (umbra_core).

DayRecord is the per (entity, day) feature record every endpoint detector
reads. It holds telemetry aggregates and enrichment context only (asset
criticality, privilege, change-ticket and approved-tool registry lookups,
threat-intel hits, and the benign reason a change system CLAIMS, which an
attacker can forge). It holds no ground-truth label: labels live in the
harness subclass umbra_val.generate.DayRecord, and a static test asserts no
core module reads them. Production builds DayRecords from OCSF events with
umbra_core.ocsf.aggregate.
"""
from __future__ import annotations

from dataclasses import dataclass, field

# Semantic event categories (Markov detector alphabet).
CATEGORIES = ["logon", "logon_fail", "exec", "ps", "cloud_api", "file_read",
              "egress", "discovery", "cred_access", "lateral",
              # v2
              "persist", "privesc", "log_clear"]


@dataclass
class DayRecord:
    user_id: str
    day: int
    team: int
    privileged: bool
    critical: bool
    logons: int
    failed_logons: int
    distinct_accounts: int
    distinct_hosts: int
    new_host: bool
    dest_host: str
    rdp_logons: int
    off_hours_logons: int
    new_country: bool
    proc_execs: int
    powershell: int
    process: str
    lsass_access: bool
    cloud_api_calls: int
    distinct_apis: int
    new_api: bool
    api_name: str
    egress_mb: float
    distinct_egress_dests: int
    new_egress_dest: bool
    egress_dest: str
    archive_process: bool
    discovery_queries: int
    categories: list = field(default_factory=list)
    cmdline: str = ""
    user_agent: str = ""
    benign_change: str = ""  # change_ticket | approved_admin_tool | scheduled_job | travel | new_joiner | reorg | ""
    change_ticket: bool = False
    approved_tool: bool = False
    intel_hit: bool = False
    # v2 telemetry (defaults keep v1 records valid)
    file_reads: int = 0
    archive_events: int = 0
    persist_events: int = 0
    persist_artifact: str = ""
    uac_events: int = 0
    elev_process: str = ""
    log_clears: int = 0
    file_mods: int = 0
    # v3 telemetry-gap fields (LOGGING channel input)
    vol_log_events: int = 0
    seq_gap_max: int = 0
    # v5: the heartbeat is modelled as an agent dead-man's switch on a
    # channel independent of the Windows EventLog pipeline (separate draw
    # and separate scenario branches in _v3_extend; never derived from
    # volume, seq or tamper). silent_suppression depends on this: if a
    # real deployment routes the heartbeat through the same EventLog /
    # WEF / collector path, disable that component (see config
    # GAP_SILENT_SUPPRESSION_ENABLED) and record the blind spot.
    heartbeat_missed: bool = False
    auditd_lost_delta: int = 0
    tamper_event: bool = False
    # v5: tamper tombstones, split out so the act (a clear happened) and
    # the tombstone (a 1102/104 was written) are separate facts. Widened
    # definition: 1102 / 104 / 1100 / 7036 / 6006-without-6005.
    # tamper_event is the OR of the five per-ID booleans.
    tamper_1102: bool = False
    tamper_104: bool = False
    tamper_1100: bool = False
    tamper_7036: bool = False
    tamper_6006_no_6005: bool = False
    # True when a clear actually wrote its tombstone. A mimikatz-drop day
    # has log_clears >= 1 with this False: the clear was attempted, the
    # 1102 was never written because event::drop silenced the service.
    clear_tombstone_written: bool = False
    # v5: 1104 (log full, do-not-overwrite) or 1105 (auto backup) present.
    log_full_event: bool = False
    # v4 cross-source reconciliation fields (off-host forwarded copy)
    fwd_log_events: int = 0  # records the off-host forwarder received
    recon_missing_interior: int = 0  # forwarded IDs absent locally, interior
    recon_missing_head: int = 0  # forwarded IDs absent locally, oldest end
    # v11 P-COV (ranks 15-17): new evidence fields, all neutral by
    # default so no generated day fires a cov detector. Only the cov
    # depth world writes them (variant days and planted benign twins).
    # auth_dll_load: "hook:dll" for a DLL registered into the auth path
    # (P9). parent_process: claimed parent process name (E7 T1134.004).
    # tcc_modify: macOS TCC database write (E7 T1548.006).
    # authorized_keys_write: ~/.ssh/authorized_keys writes (P8 T1098.004).
    auth_dll_load: str = ""
    parent_process: str = ""
    tcc_modify: bool = False
    authorized_keys_write: int = 0
    # v14: set by umbra_core.assemble from the entity's own command-line
    # history (True: this exact command line was seen on an earlier day).
    # None (the synthetic generator) keeps the v5 shape rule in
    # detectors._cmdline_first_seen.
    cmdline_seen_before: bool | None = None
    # REAL-2 S1: every distinct (process, command line, kind) of the day,
    # kind "process" or "script" (PowerShell script text). Built from real
    # events by umbra_core.assemble; empty for records built directly, which
    # are scored exactly as before. Command-line RULE detectors run on
    # every view (detectors.DetectorBank.score_day).
    cmd_views: tuple = ()
    # P-AUTHGRAPH: authentication graph novelty, from 3002 events (records
    # built directly keep 0 and score as before)
    dest_hosts: int = 0
    new_dest_hosts: int = 0
    new_src_hosts: int = 0
    new_auth_types: int = 0
    # P-PIVOT: the most accounts that one source host the entity logged on
    # FROM for the first time today also served for the first time today
    # (the entity itself counted), and all accounts that host served today.
    # A machine that starts using many accounts it never used before is
    # credential reuse / pivoting.
    pivot_src_new_accounts: int = 0
    pivot_src_accounts: int = 0
    # P-FLEETGRAPH: novelty against the whole fleet's history: logon edges
    # (source host, destination host) no account ever used, and
    # destinations new to the entity that at most 2 other accounts used
    fleet_new_edges: int = 0
    fleet_rare_dests: int = 0
    # REAL-LANL-3: distinct process names of the day (the notable `process`
    # is the rarest of them); 0 for records built directly
    distinct_processes: int = 0
    cmd_views_dropped: int = 0

    def key(self) -> str:
        return f"{self.user_id}:{self.day}"
