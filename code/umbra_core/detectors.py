"""Detector families - all code, all calibrated to percentiles.

Every detector emits a score calibrated to a percentile of its own frozen
reference distribution (scores the detector produced on the train window),
so scores from different detectors are comparable (proposal §Anomaly
scoring). A detector that cannot say what it catches for a TTP is not
registered for that TTP.

Families (methods note §1):
  FSR   first-seen / rare - smoothed rarity, partitioned by entity
  VOL   volume / time series - seasonal robust z (median/MAD, hour-of-week)
  PEER  peer-group outlier - entity vs peer distribution
  MULTI multivariate outlier - Isolation Forest, pinned seed, frozen snapshot
  SEQ   sequence - first-order Markov over semantic categories
  v2:
  TREND long-vs-short - trailing-7-day sum vs the entity's own frozen
        distribution of 7-day sums (catches low-and-slow ramps that no
        single day reveals)
  RULE  known-bad rules (Sigma-style): binary, not percentile-calibrated;
        a rule hit counts as pct 1.0. This is layer 1 of the Day 1
        hybrid funnel, which v1 did not have in code.

v2 also gives every detector an evidence CHANNEL (its data source).
Corroboration counts channels, not family labels (see risk.py).

Each finding: (detector_id, family, tactic, technique, percentile, weight,
evidence_ids). The LLM never sees a raw score and never sets one.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field, replace

import numpy as np
from sklearn.ensemble import IsolationForest

from .config import (COMPILE_PS_MIN, DEFAULT, ELEV_PROMPT_MIN_UAC,
                     FILELESS_EXEC_Z, FILELESS_FILEMODS_Z_MAX, FILELESS_PS_Z,
                     LOLBIN_GATE_OFF_HOURS, LOLBIN_GATE_PS,
                     RECON_INTERIOR_MIN, REF_HOLDOUT_DAYS, SEQ_BURST_WIDTH,
                     SYSCHECK_PROC_Z_MAX, TOKEN_UAC_Z, Config)
from .coverage_maps import (ACCESSIBILITY_BINARIES, API_MAP,
                            COMPILE_BINARIES, ELEV_MAP, LOLBIN_MAP,
                            MASQUERADE_DOUBLE_EXT_RE,
                            MASQUERADE_FILETYPE_SUFFIXES,
                            MASQUERADE_KNOWN_BINARIES,
                            MASQUERADE_LOCATION_BINARIES,
                            MASQUERADE_TASK_NAMES,
                            OBFUSCATION_TOKENS, PERSIST_MAP)
from .exec_cred import cred_subs, exec_subs
from .impair import impair_subs
from .depth4 import TACTIC_OF_DETECTOR as _D4_TACTIC, depth4_subs
from .cov1517 import (auth_dll_subs, cov_subs, parent_spoof_subs,
                      ssh_keys_subs, tcc_subs, webshell_subs)
from .lsass_tool import lsass_tool_hit
from .multiday import MULTIDAY_DETECTORS, compute_multiday
from .features import (FEATURE_NAMES, Baselines, feature_vector,
                       long_short_disagreement, rarity, short_window_z)
from .records import CATEGORIES, DayRecord

# detector_id -> (family, tactic, technique, weight)
DETECTORS = {
    "rare_dest_host": ("FSR", "Lateral Movement", "T1021", 1.0),
    "rare_process": ("FSR", "Credential Access", "T1003", 1.0),
    "rare_api": ("FSR", "Discovery", "T1087", 0.8),
    "rare_egress_dest": ("FSR", "Exfiltration", "T1048", 1.0),
    "vol_failed_logons": ("VOL", "Initial Access", "T1110", 1.0),
    "vol_egress": ("VOL", "Exfiltration", "T1041", 1.0),
    "vol_powershell": ("VOL", "Execution", "T1059", 0.9),
    "vol_discovery": ("VOL", "Discovery", "T1018", 0.9),
    "peer_egress": ("PEER", "Exfiltration", "T1041", 0.8),
    "peer_failed_logons": ("PEER", "Initial Access", "T1110", 0.8),
    "peer_discovery": ("PEER", "Discovery", "T1018", 0.8),
    "multi_entity_day": ("MULTI", "Credential Access", "T1003", 1.0),
    "seq_cred_then_lat": ("SEQ", "Lateral Movement", "T1021", 1.0),
    "seq_anomaly": ("SEQ", "Credential Access", "T1003", 0.9),
    # v2 anomaly detectors
    "rare_persist_artifact": ("FSR", "Persistence", "T1053", 1.0),
    "peer_persist": ("PEER", "Persistence", "T1547", 0.8),
    "rare_elev_process": ("FSR", "Privilege Escalation", "T1548", 1.0),
    "vol_uac": ("VOL", "Privilege Escalation", "T1548", 0.9),
    "vol_file_reads": ("VOL", "Collection", "T1005", 0.9),
    "peer_archive": ("PEER", "Collection", "T1560", 0.9),
    "seq_burst": ("SEQ", "Execution", "T1059", 0.9),
    "vol_rdp": ("VOL", "Lateral Movement", "T1021", 0.9),
    # P-AUTHGRAPH: authentication-graph novelty against the entity's own history
    "vol_new_dest_hosts": ("FSR", "Lateral Movement", "T1021", 1.0),
    "vol_dest_breadth": ("VOL", "Lateral Movement", "T1021", 0.9),
    "vol_new_src_hosts": ("FSR", "Stealth", "T1078", 1.0),
    "vol_new_auth_types": ("FSR", "Lateral Movement", "T1550", 1.0),
    # P-PIVOT: logged on from a source host that, the same day, also
    # served many accounts it never served before (credential reuse /
    # pass-the-hash pivot). A fleet fact, independent of the user's own
    # volume history; reads pivot_src_new_accounts only.
    "pivot_src_fanout": ("GRAPH", "Lateral Movement", "T1550", 1.0),
    # P-FLEETGRAPH: raw counts calibrated against the fleet reference (the
    # seasonal z of vol_new_* floors MAD at 1.0, so 1 to 3 new hosts on an
    # entity whose median is 0 never reached the channel bar on LANL)
    "graph_new_src_hosts": ("GRAPH", "Stealth", "T1078", 1.0),
    "graph_new_dest_hosts": ("GRAPH", "Lateral Movement", "T1021", 1.0),
    "graph_fleet_new_edges": ("GRAPH", "Lateral Movement", "T1021", 1.0),
    "graph_rare_dests": ("GRAPH", "Lateral Movement", "T1021", 1.0),
    "vol_proc_execs": ("VOL", "Execution", "T1059", 0.8),
    "vol_file_mods": ("VOL", "Impact", "T1486", 1.0),
    "trend_failed_logons": ("TREND", "Credential Access", "T1110", 1.0),
    "trend_egress": ("TREND", "Exfiltration", "T1030", 1.0),
    # v3: long_short_disagreement (research §B.1/B.2) - long_z (30d
    # baseline) minus short_z (trailing 7d). > +2 sustained = slow-ramp
    # suspect. Weight 0.5: it feeds the ledger at HALF weight (the note's
    # rule) and feeds the quarantine builder at full weight.
    "trend_disagreement": ("TREND", "Initial Access", "T1110", 0.5),
    # v2 known-bad rules (Sigma-style)
    "rule_lsass_access": ("RULE", "Credential Access", "T1003", 1.5),
    # v3: T1070.001 revoked in v19 -> T1685.005, owned by the Defense
    # Impairment agent (TA0112). See attack_ids.py / config.py.
    "rule_log_clear": ("RULE", "Impair Defenses", "T1685", 1.5),
    "rule_uac_bypass_binary": ("RULE", "Privilege Escalation", "T1548", 1.5),
    "rule_intel_dest": ("RULE", "Command and Control", "T1071", 1.5),
    # v4: Stealth agent's first live detector (T1070 Indicator Removal).
    "rule_log_unreferenced": ("RULE", "Stealth", "T1070", 1.5),
    # v5: coverage depth ranks 1-12 (coverage spec). Map detectors carry
    # their parent technique here as a placeholder; the map-hit step in
    # score_day replaces the finding with the mapped technique/sub.
    # rule_lolbin S1: parent T1218 is the largest family in the map.
    "rule_lolbin": ("RULE", "Stealth", "T1218", 1.5),
    "rule_accessibility_binary": ("RULE", "Persistence", "T1546", 1.5),
    "rule_masquerade": ("RULE", "Stealth", "T1036", 1.5),
    "seq_token_manip": ("SEQ", "Stealth", "T1134", 1.0),
    "rule_cmdline_obfuscation": ("RULE", "Stealth", "T1027", 1.5),
    "vol_system_checks": ("VOL", "Stealth", "T1497", 0.9),
    "multi_fileless": ("MULTI", "Stealth", "T1027", 1.0),
    # v9 (Claude, Day 4 reply): Execution / Credential Access depth.
    # Cmdline-pattern RULEs, one regex per exploit variant
    # (exec_cred.py); the map step sets the sub-technique.
    "rule_interp_exec": ("RULE", "Execution", "T1059", 1.5),
    "rule_cred_dump": ("RULE", "Credential Access", "T1003", 1.5),
    # v10 (Claude, Day 4 3 PM continuation, PREREG-v10 R1/R2).
    "rule_lsass_tool": ("RULE", "Credential Access", "T1003", 1.5),
    "rule_impair_defense": ("RULE", "Impair Defenses", "T1685", 1.5),
    # v11 P-COV (Day 4 PM): coverage ranks 15-17 (P9, E7, P8).
    # Map step sets the sub-technique; parent technique here is the
    # largest family per detector.
    "rule_cov_auth_dll": ("RULE", "Persistence", "T1556", 1.5),
    "rule_cov_parent_spoof": ("RULE", "Privilege Escalation", "T1134", 1.5),
    "rule_cov_tcc": ("RULE", "Privilege Escalation", "T1548", 1.5),
    "rule_cov_ssh_keys": ("RULE", "Persistence", "T1098", 1.5),
    "rule_cov_webshell": ("RULE", "Persistence", "T1505", 1.5),
    # v14 P-DEPTH4 (PREREG-v14-ADDENDUM-4): one cmdline RULE per tactic
    # that claimed 0 sub-technique pairs in v13. The technique here is a
    # placeholder; the emission step sets technique and sub per match.
    "rule_discovery_cmd": ("RULE", "Discovery", "T1087", 1.5),
    "rule_lateral_cmd": ("RULE", "Lateral Movement", "T1021", 1.5),
    "rule_collection_cmd": ("RULE", "Collection", "T1560", 1.5),
    "rule_impact_cmd": ("RULE", "Impact", "T1561", 1.5),
    # v14 P-DEPTH5 (PREREG-v14-ADDENDUM-8)
    "rule_c2_cmd": ("RULE", "Command and Control", "T1090", 1.5),
    # v14 P-DEPTH6 (PREREG-v14-ADDENDUM-21)
    "rule_credaccess_cmd": ("RULE", "Credential Access", "T1552", 1.5),
    # REAL-3 P1 / P4 (PREREG-REAL-3): fire only on their own view kinds
    "rule_service_install": ("RULE", "Persistence", "T1543", 1.5),
    "rule_wmi_subscription": ("RULE", "Persistence", "T1546", 1.5),
    # P-MULTIDAY (Day 5 AM, prereg-v13, research D11): cumulative-volume
    # multi-day detectors. TREND family (long-window trend), emitted by
    # DetectorBank.multiday_findings, never by score_day (they read the
    # ordered stream, not one day). pct is 1.0: the bar test is binary.
    "multiday_exfil": ("TREND", "Exfiltration", "T1048", 1.0),
    "multiday_scan": ("TREND", "Discovery", "T1046", 1.0),
    "multiday_clone": ("TREND", "Collection", "T1213", 1.0),
}

# v2: evidence channel = the data source a detector reads. Two findings
# on the same channel are NOT independent corroboration (they read the
# same numbers). "multi" reads every feature, so it never corroborates.
CHANNEL = {
    "rare_dest_host": "host", "rare_process": "exec", "vol_powershell": "exec",
    "rare_api": "api", "rare_egress_dest": "egress_dest",
    "vol_failed_logons": "auth", "peer_failed_logons": "auth",
    "trend_failed_logons": "auth",
    "vol_egress": "egress_vol", "peer_egress": "egress_vol",
    "trend_egress": "egress_vol",
    "vol_discovery": "discovery", "peer_discovery": "discovery",
    "multi_entity_day": "multi", "seq_burst": "seq",
    "vol_rdp": "rdp", "vol_proc_execs": "exec", "vol_file_mods": "files",
    "vol_new_dest_hosts": "host_new", "vol_dest_breadth": "host_breadth",
    "vol_new_src_hosts": "auth_src", "vol_new_auth_types": "auth_proto",
    "pivot_src_fanout": "pivot",
    "graph_new_src_hosts": "auth_src", "graph_new_dest_hosts": "host_new",
    "graph_fleet_new_edges": "edge_fleet", "graph_rare_dests": "dst_fleet",
    "seq_cred_then_lat": "seq", "seq_anomaly": "seq",
    "rare_persist_artifact": "persistence", "peer_persist": "persistence",
    "rare_elev_process": "elevation", "vol_uac": "elevation",
    "rule_uac_bypass_binary": "elevation",
    "vol_file_reads": "files", "peer_archive": "files",
    "rule_lsass_access": "proc_access", "rule_log_clear": "eventlog",
    "rule_intel_dest": "intel",  # external list: independent error source
    "trend_disagreement": "auth",
    # v4: same evidence as the LOGGING gap component -> same channel, so
    # the rule and the gap can never corroborate each other.
    "rule_log_unreferenced": "logging",
    # v5: coverage detectors. rule_masquerade's default channel is exec;
    # the T1036.004 finding overrides it to persistence in the map step.
    "rule_lolbin": "exec",
    "rule_accessibility_binary": "exec",
    "rule_masquerade": "exec",
    "seq_token_manip": "seq",
    "rule_cmdline_obfuscation": "exec",
    "vol_system_checks": "discovery",
    "multi_fileless": "multi",
    # v9: both read the process-creation command line -> exec channel,
    # so neither corroborates rare_process / vol_powershell / lolbin.
    "rule_interp_exec": "exec",
    "rule_cred_dump": "exec",
    "rule_lsass_tool": "proc_access",
    "rule_impair_defense": "exec",
    # v11 P-COV: each new field is its own evidence channel, except
    # the web shell, which reads the files channel (file_mods) and so
    # never corroborates vol_file_mods.
    "rule_cov_auth_dll": "auth_config",
    "rule_cov_parent_spoof": "proc_tree",
    "rule_cov_tcc": "tcc",
    "rule_cov_ssh_keys": "ssh_keys",
    "rule_cov_webshell": "files",
    # v14 P-DEPTH4: command-line rules read process-creation telemetry.
    "rule_discovery_cmd": "exec",
    "rule_lateral_cmd": "exec",
    "rule_collection_cmd": "exec",
    "rule_impact_cmd": "exec",
    "rule_c2_cmd": "exec",
    "rule_credaccess_cmd": "exec",
    "rule_service_install": "persistence",
    "rule_wmi_subscription": "persistence",
    # P-MULTIDAY: each multi-day finding shares its channel with the
    # daily volume finding on the same evidence, so it can never be a
    # second channel (the ancestry rule, research D11). It adds risk
    # points and a TREND family on the firing day only.
    "multiday_exfil": "egress_vol",
    "multiday_scan": "discovery",
    "multiday_clone": "files",
}
NON_CORROBORATING = {"multi"}

# v8 P1 (research B6): root-evidence ancestry. The raw DayRecord fields
# each detector reads. Two findings corroborate only if their ancestries
# are disjoint, where a finding's ancestry is {(day, field)} over these
# fields: findings on different days read different raw records, so the
# day is part of the ancestry. A detector that reads a derived boolean
# names the raw field behind it: rule_intel_dest reads the egress
# destination (the intel list is an external lookup on that destination,
# not raw telemetry), so it shares ancestry with rare_egress_dest, which
# reads the same destination. seq_token_manip names lsass_access and
# uac_events as well as categories because its token gate reads them: a
# seq_token_manip finding and a rule_lsass_access finding are two views
# of the same lsass access, not two observations. Statistical detectors
# also read frozen train baselines, but the check is about co-derivation
# within the scoring window, so only the scored record's fields count.
# multi_entity_day reads the whole feature vector; it never corroborates
# (channel "multi" is excluded from the channel set), so its ancestry
# never participates in a pair.
DETECTOR_ROOT_EVIDENCE = {
    "rare_dest_host": frozenset({"dest_host"}),
    "rare_process": frozenset({"process"}),
    "rare_api": frozenset({"api_name"}),
    "rare_egress_dest": frozenset({"egress_dest"}),
    "vol_failed_logons": frozenset({"failed_logons"}),
    "vol_egress": frozenset({"egress_mb"}),
    "vol_powershell": frozenset({"powershell"}),
    "vol_discovery": frozenset({"discovery_queries"}),
    "peer_egress": frozenset({"egress_mb"}),
    "peer_failed_logons": frozenset({"failed_logons"}),
    "peer_discovery": frozenset({"discovery_queries"}),
    "multi_entity_day": frozenset(FEATURE_NAMES),
    "seq_cred_then_lat": frozenset({"categories"}),
    "seq_anomaly": frozenset({"categories"}),
    "seq_burst": frozenset({"categories"}),
    "rare_persist_artifact": frozenset({"persist_artifact", "persist_events"}),
    "peer_persist": frozenset({"persist_events"}),
    "rare_elev_process": frozenset({"elev_process", "uac_events"}),
    "vol_uac": frozenset({"uac_events", "elev_process"}),
    "vol_file_reads": frozenset({"file_reads"}),
    "peer_archive": frozenset({"archive_events"}),
    "vol_rdp": frozenset({"rdp_logons"}),
    "vol_new_dest_hosts": frozenset({"new_dest_hosts"}),
    "vol_dest_breadth": frozenset({"dest_hosts"}),
    "vol_new_src_hosts": frozenset({"new_src_hosts"}),
    "vol_new_auth_types": frozenset({"new_auth_types"}),
    "pivot_src_fanout": frozenset({"pivot_src_new_accounts", "pivot_src_accounts"}),
    "graph_new_src_hosts": frozenset({"new_src_hosts"}),
    "graph_new_dest_hosts": frozenset({"new_dest_hosts"}),
    "graph_fleet_new_edges": frozenset({"fleet_new_edges"}),
    "graph_rare_dests": frozenset({"fleet_rare_dests"}),
    "vol_proc_execs": frozenset({"proc_execs"}),
    "vol_file_mods": frozenset({"file_mods"}),
    "trend_failed_logons": frozenset({"failed_logons"}),
    "trend_egress": frozenset({"egress_mb"}),
    "trend_disagreement": frozenset({"failed_logons"}),
    "rule_lsass_access": frozenset({"lsass_access"}),
    "rule_log_clear": frozenset({"log_clears"}),
    "rule_uac_bypass_binary": frozenset({"elev_process"}),
    "rule_intel_dest": frozenset({"egress_dest"}),
    "rule_log_unreferenced": frozenset({"recon_missing_interior"}),
    "rule_lolbin": frozenset({"process", "powershell", "off_hours_logons",
                              "categories"}),
    "rule_accessibility_binary": frozenset({"process"}),
    "rule_masquerade": frozenset({"process", "cmdline", "persist_artifact"}),
    "seq_token_manip": frozenset({"categories", "lsass_access",
                                  "uac_events"}),
    "rule_cmdline_obfuscation": frozenset({"cmdline", "process",
                                           "powershell"}),
    "vol_system_checks": frozenset({"discovery_queries", "proc_execs"}),
    "multi_fileless": frozenset({"proc_execs", "powershell", "file_mods"}),
    "rule_interp_exec": frozenset({"cmdline", "process"}),
    "rule_cred_dump": frozenset({"cmdline", "process"}),
    "rule_lsass_tool": frozenset({"lsass_access", "cmdline", "process"}),
    "rule_impair_defense": frozenset({"cmdline", "process"}),
    # v11 P-COV: the new DayRecord fields (see source_map.FIELD_MAP).
    "rule_cov_auth_dll": frozenset({"auth_dll_load"}),
    "rule_cov_parent_spoof": frozenset({"parent_process", "process"}),
    "rule_cov_tcc": frozenset({"tcc_modify"}),
    "rule_cov_ssh_keys": frozenset({"authorized_keys_write"}),
    "rule_cov_webshell": frozenset({"file_mods", "powershell", "process"}),
    # v14 P-DEPTH4
    "rule_discovery_cmd": frozenset({"cmdline", "process"}),
    "rule_lateral_cmd": frozenset({"cmdline", "process"}),
    "rule_collection_cmd": frozenset({"cmdline", "process"}),
    "rule_impact_cmd": frozenset({"cmdline", "process"}),
    "rule_c2_cmd": frozenset({"cmdline", "process"}),
    "rule_credaccess_cmd": frozenset({"cmdline", "process"}),
    "rule_service_install": frozenset({"cmdline", "process"}),
    "rule_wmi_subscription": frozenset({"cmdline", "process"}),
    # P-MULTIDAY: the multi-day finding shares its root evidence field
    # with the daily volume finding (egress_mb / discovery_queries /
    # file_reads), so the two can never corroborate each other. The
    # channel assignment above is what enforces this at surfacing time;
    # the ancestry entry is what the RULE-anchor check reads.
    "multiday_exfil": frozenset({"egress_mb"}),
    "multiday_scan": frozenset({"discovery_queries"}),
    "multiday_clone": frozenset({"file_reads"}),
}

# v5: binary detectors whose pct is the raw 0.0/1.0 (like a RULE) even
# though their family is not RULE. multi_fileless is MULTI so it never
# lands in EXPLAINS and never corroborates, but calibrating a binary
# raw against a reference that is 0.0 on ~97% of days would make the
# 0.95 bar depend on the benign fire rate instead of the test itself.
BINARY_DETECTORS = {"multi_fileless"}

UAC_BYPASS_BINARIES = {"fodhelper.exe", "eventvwr.exe", "computerdefaults.exe",
                       "sdclt.exe", "slui.exe"}


def _has_exec_ps_adjacency(cats: list[str]) -> bool:
    """S1 LOLBin gate leg: an exec immediately followed by ps in the
    day's categories (a proxy binary spawning PowerShell)."""
    return any(a == "exec" and b == "ps" for a, b in zip(cats, cats[1:]))


def _levenshtein(a: str, b: str) -> int:
    """Deterministic edit distance (S3 T1036.003). No new dependency."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _cmdline_first_seen(rec: DayRecord) -> bool:
    """S3 T1036.005 / T1036.011 first-seen gate: the benign cmdline shape
    is exactly "{process} --user {user_id}", so any other shape is a
    cmdline the entity has never produced. The process value itself is a
    known binary for these two patterns, so a process first-seen gate
    would wrongly block them.

    v14: records built from real events (umbra_core.assemble) carry
    cmdline_seen_before from the entity's command-line history; the shape
    rule above only holds for the synthetic generator, and on real
    command lines it would call every day first-seen."""
    seen = getattr(rec, "cmdline_seen_before", None)
    if seen is not None:
        return not seen
    return rec.cmdline != f"{rec.process} --user {rec.user_id}"


def _obfuscation_subs(rec: DayRecord) -> list[str]:
    """S2 T1027 subs whose test holds on this record (may be both)."""
    subs: list[str] = []
    cmd = rec.cmdline.lower()
    if any(tok.lower() in cmd for tok in OBFUSCATION_TOKENS):
        subs.append("T1027.010")
    if ((rec.process in COMPILE_BINARIES or rec.process == "msbuild.exe")
            and rec.powershell >= COMPILE_PS_MIN):
        subs.append("T1027.004")
    return subs


RULES = {
    "rule_lsass_access": lambda r: r.lsass_access,
    "rule_log_clear": lambda r: r.log_clears > 0,
    "rule_uac_bypass_binary": lambda r: r.elev_process in UAC_BYPASS_BINARIES,
    "rule_intel_dest": lambda r: r.intel_hit,
    "rule_log_unreferenced": lambda r: r.recon_missing_interior >= RECON_INTERIOR_MIN,
    # v5 coverage RULES (gates are part of the signal, frozen in config).
    "rule_lolbin": lambda r: (r.process.lower() in LOLBIN_LC
                              and (r.off_hours_logons >= LOLBIN_GATE_OFF_HOURS
                                   or r.powershell >= LOLBIN_GATE_PS
                                   or _has_exec_ps_adjacency(r.categories)
                                   or bool(LOLBIN_ARG_GATE.search(r.cmdline or "")))),
    "rule_accessibility_binary": lambda r: r.process in ACCESSIBILITY_BINARIES,
    "rule_cmdline_obfuscation": lambda r: bool(_obfuscation_subs(r)),
    # v9 depth RULES: the cmdline must match a frozen variant regex.
    "rule_interp_exec": lambda r: bool(exec_subs(r)),
    "rule_cred_dump": lambda r: bool(cred_subs(r)),
    "rule_lsass_tool": lambda r: lsass_tool_hit(r),
    "rule_impair_defense": lambda r: bool(impair_subs(r)),
    # v11 P-COV: frozen-set / conjunction RULEs over the new fields.
    "rule_cov_auth_dll": lambda r: bool(auth_dll_subs(r)),
    "rule_cov_parent_spoof": lambda r: bool(parent_spoof_subs(r)),
    "rule_cov_tcc": lambda r: bool(tcc_subs(r)),
    "rule_cov_ssh_keys": lambda r: bool(ssh_keys_subs(r)),
    "rule_cov_webshell": lambda r: bool(webshell_subs(r)),
    # v14 P-DEPTH4
    "rule_discovery_cmd": lambda r: bool(depth4_subs(r, "Discovery")),
    "rule_lateral_cmd": lambda r: bool(depth4_subs(r, "Lateral Movement")),
    "rule_collection_cmd": lambda r: bool(depth4_subs(r, "Collection")),
    "rule_impact_cmd": lambda r: bool(depth4_subs(r, "Impact")),
    "rule_c2_cmd": lambda r: bool(depth4_subs(r, "Command and Control")),
    "rule_credaccess_cmd": lambda r: bool(depth4_subs(r, "Credential Access")),
    # REAL-3: never fire on a whole-day record; evaluated per view of their
    # kind in DetectorBank._view_findings (VIEW_KIND_RULES)
    "rule_service_install": lambda r: False,
    "rule_wmi_subscription": lambda r: False,
}
TREND_FEATURE = {"trend_failed_logons": "failed_logons", "trend_egress": "egress_mb"}
# v3: disagreement detector reads failed_logons (same feature as the ramp).
DISAGREEMENT_FEATURE = "failed_logons"

# Which raw score each detector reads, for the percentile calibration.
VOL_FEATURE = {
    "vol_failed_logons": "failed_logons",
    "vol_egress": "egress_mb",
    "vol_powershell": "powershell",
    "vol_discovery": "discovery_queries",
    "vol_uac": "uac_events",
    "vol_file_reads": "file_reads",
    "vol_rdp": "rdp_logons",
    "vol_new_dest_hosts": "new_dest_hosts",
    "vol_dest_breadth": "dest_hosts",
    "vol_new_src_hosts": "new_src_hosts",
    "vol_new_auth_types": "new_auth_types",
    "vol_proc_execs": "proc_execs",
    "vol_file_mods": "file_mods",
    # v5 S8-A: reads discovery_queries like vol_discovery; _raw_scores
    # gates it to 0.0 when proc_execs is not flat (SYSCHECK_PROC_Z_MAX).
    "vol_system_checks": "discovery_queries",
}
# P-FLEETGRAPH: count detectors, raw = the count, fleet-calibrated
GRAPH_COUNT_FEATURE = {
    "graph_new_src_hosts": "new_src_hosts",
    "graph_new_dest_hosts": "new_dest_hosts",
    "graph_fleet_new_edges": "fleet_new_edges",
    "graph_rare_dests": "fleet_rare_dests",
}
GRAPH_OWN_HISTORY = frozenset({"graph_new_src_hosts", "graph_new_dest_hosts"})
PEER_FEATURE = {
    "peer_egress": "egress_mb",
    "peer_failed_logons": "failed_logons",
    "peer_discovery": "discovery_queries",
    "peer_persist": "persist_events",
    "peer_archive": "archive_events",
}
RARE_FIELD = {
    "rare_dest_host": "dest_host",
    "rare_process": "process",
    "rare_api": "api_name",
    "rare_egress_dest": "egress_dest",
    "rare_persist_artifact": "persist_artifact",
    "rare_elev_process": "elev_process",
}
# v2: these rarity detectors only score when the event happened at all
# (an empty artifact/process field is "nothing happened", not "rare").
RARE_REQUIRES = {"rare_persist_artifact": "persist_events",
                 "rare_elev_process": "uac_events"}
# REAL-LANL-3: rarity detectors whose notable value is the rarest of k
# distinct values of the day (Sidak-corrected by k; k from this field)
RARE_MULTIPLICITY = {"rare_process": "distinct_processes"}


@dataclass
class Finding:
    detector_id: str
    family: str
    tactic: str
    technique: str
    pct: float  # calibrated percentile of today's raw score
    weight: float
    day: int
    user_id: str
    evidence_ids: list = field(default_factory=list)
    raw: float = 0.0
    channel: str = ""
    # v5: sub-technique the finding evidences ("" = parent-level only).
    # Map detectors set this from the frozen maps; every pre-v5 finding
    # keeps "" and is unaffected.
    sub_technique: str = ""
    # v10 R9: for seq findings only, the channels that own the event
    # categories in the scored window (empty unless
    # cfg.seq_category_ancestry is on).
    burst_channels: tuple = ()


# v10 R9: event category -> the channel that already counts those events.
CATEGORY_CHANNEL = {
    "logon": "auth", "logon_fail": "auth", "exec": "exec", "ps": "exec",
    "cloud_api": "api", "file_read": "files", "egress": "egress_vol",
    "discovery": "discovery", "cred_access": "proc_access",
    "lateral": "rdp", "persist": "persistence", "privesc": "elevation",
    "log_clear": "eventlog",
}


def _calibrate(ref_sorted: np.ndarray, score: float) -> float:
    """Percentile = fraction of the frozen reference STRICTLY BELOW score.

    v2 fix (Day 2): v1 used searchsorted(side="right"), i.e. the fraction
    at-or-below. Any reference with a >= MIN_PCT mass point (a sparse
    count that is 0 on 98.5% of days, a rarity value most days share)
    then maps the common value itself to >= 0.95 and the detector fires
    on every record. Day 1 fixed only the all-identical special case.
    Strictly-below makes the general case right: a score is anomalous
    only if it EXCEEDS the reference mass, and the all-identical case
    falls out (equal -> 0.0, greater -> 1.0) with no special branch.
    """
    if len(ref_sorted) == 0:
        return 0.0
    return float(np.searchsorted(ref_sorted, score, side="left") / len(ref_sorted))


class DetectorBank:
    """Fits all detectors on the frozen train window; scores test days."""

    def __init__(self, baselines: Baselines, cfg: Config = DEFAULT):
        self.baselines = baselines
        self.cfg = cfg
        self.ref: dict[str, np.ndarray] = {}
        self.iforest: IsolationForest | None = None
        self.iforest_ref: np.ndarray = np.array([])
        self.history: dict = {}  # v2: user -> day -> record (past reads only)

    def set_history(self, records: list[DayRecord]):
        h: dict = {}
        for r in records:
            h.setdefault(r.user_id, {})[r.day] = r
        self.history = h
        return self

    def fit(self, records: list[DayRecord], quarantine=None,
            confirmed_bad: frozenset = frozenset()):
        """v7 (Claude, Day 3 reply 2): the calibration reference and the
        Isolation Forest snapshot honour the retrain QUARANTINE, not only
        the known_bad label. Before v7 they filtered on the ground-truth
        label alone, which a deployed system does not have; measured with
        a label-blind challenger, attack days entered the calibration
        reference and the retrain gate fell from 9/11 to 4/11."""
        if not self.history:
            self.set_history(records)
        self._qkeys = quarantine.keys() if quarantine is not None else set()
        self._confirmed_bad = frozenset(confirmed_bad)
        train = [r for r in self._train_records(records)]
        # v2: SPLIT (out-of-sample) calibration for every non-MULTI
        # detector. v1 built each reference from scores of the train days
        # against a baseline fitted on those same days (in-sample), which
        # understates the tails; out-of-sample test scores then exceed
        # the 95th percentile far more often than 5% of the time. Now: a
        # calibration baseline is fitted on the train window minus its
        # last REF_HOLDOUT_DAYS, and the reference is that baseline's
        # scores on the held-out days. Scoring still uses the full-window
        # baseline. Same idea as split conformal calibration.
        hold = REF_HOLDOUT_DAYS
        lo, hi = self.cfg.train_start, self.cfg.train_days
        if hold and hi - lo > hold + 14:
            from dataclasses import replace
            from .features import Baselines as _B
            cal_cfg = replace(self.cfg, train_days=hi - hold)
            cal_b = _B(cal_cfg).fit(records, confirmed_bad=self._confirmed_bad)
            cal_bank = DetectorBank(cal_b, cal_cfg)
            cal_bank.history = self.history
            ref_recs = [r for r in records
                        if hi - hold <= r.day < hi
                        and (r.user_id, r.day) not in self._confirmed_bad
                        and (r.user_id, r.day) not in self._qkeys]
            self.calibration = f"split: fit {lo}-{hi - hold - 1}, ref {hi - hold}-{hi - 1}"
        else:
            cal_bank, ref_recs = self, train
            self.calibration = "in-sample"
        raw: dict[str, list[float]] = {d: [] for d in DETECTORS}
        for r in ref_recs:
            for det_id, score in cal_bank._raw_scores(r, multi_raw=0.0).items():
                raw[det_id].append(score)
        for det_id, vals in raw.items():
            self.ref[det_id] = np.sort(np.asarray(vals, dtype=float))
        # Multivariate: Isolation Forest on frozen train snapshot, pinned seed.
        # REAL-1 (first real recording): a source with NO baseline days (a
        # new source, a short capture) used to crash here (fit on an empty
        # array). No baseline -> no multivariate model; the per-detector
        # path and the rule detectors still run (iforest None is handled).
        if not train:
            self.iforest, self.iforest_ref = None, np.array([])
            return self
        X = np.asarray([feature_vector(r) for r in train])
        mu, sd = X.mean(axis=0), X.std(axis=0) + 1e-9
        self._mu, self._sd = mu, sd
        self.iforest = IsolationForest(
            n_estimators=self.cfg.iforest_trees, max_samples=256,
            contamination="auto", random_state=self.cfg.iforest_seed)
        self.iforest.fit((X - mu) / sd)
        scores = -self.iforest.score_samples((X - mu) / sd)
        self.iforest_ref = np.sort(scores)
        return self

    def _train_records(self, records):
        return [r for r in records
                if self.cfg.train_start <= r.day < self.cfg.train_days
                and (r.user_id, r.day) not in getattr(self, "_confirmed_bad", frozenset())
                and (r.user_id, r.day) not in getattr(self, "_qkeys", set())]

    # --- v5 coverage helpers -------------------------------------------
    def _is_first_seen(self, user_id: str, field: str, value: str) -> bool:
        """S3 first-seen gate: the value never appeared for this entity
        in the train window (same rarity_counts the FSR detectors read)."""
        counts = self.baselines.rarity_counts.get((user_id, field), {})
        return counts.get(value, 0) == 0

    @staticmethod
    def _persist_lookup(artifact: str, user_id: str) -> dict | None:
        """PERSIST_MAP lookup with {user_id} template substitution: the
        generator writes the real user id into T1546.013 / T1137.001
        artifacts, so a record-side lookup must re-template first."""
        entry = PERSIST_MAP.get(artifact)
        if entry is not None:
            return entry
        templated = artifact.replace(user_id, "{user_id}")
        return PERSIST_MAP.get(templated)

    @staticmethod
    def _e1_gate_holds(rec: DayRecord) -> bool:
        """E1 elevation gate (persist maps): the artifact was installed
        with elevation, so it evidences Privilege Escalation as well as
        Persistence. Hard gate, not a score modifier."""
        return (rec.uac_events > 0 or bool(rec.elev_process)
                or "privesc" in rec.categories)

    def _e4_gate_holds(self, rec: DayRecord) -> bool:
        """E4 use gate (api maps): the created credential was used the
        same day. cloud_api_calls seasonal-z at or above its 95th
        percentile is read as z >= 1.645 (standard-normal 95th pct);
        the off-hours leg is what fires on variant days."""
        if rec.off_hours_logons >= 1:
            return True
        z = self.baselines.seasonal_z(rec, "cloud_api_calls")
        if z is None:
            z = self.baselines.peer_z(rec, "cloud_api_calls")
        return z is not None and z >= 1.645

    def _masquerade_hits(self, rec: DayRecord) -> list[tuple[str, str]]:
        """S3 T1036 pattern tests. Returns [(sub, channel)] for every
        pattern that hits AND passes its first-seen gate. A day can hit
        more than one pattern; each hit is its own finding."""
        hits: list[tuple[str, str]] = []
        proc = rec.process
        if "\u202e" in proc and self._is_first_seen(rec.user_id, "process", proc):
            hits.append(("T1036.002", "exec"))
        if self._is_first_seen(rec.user_id, "process", proc):
            # REAL-2 S2: a known binary is not masquerading as another known
            # binary by name (csrss.exe is 2 edits from lsass.exe; both real)
            if proc.lower() not in _KNOWN_BINARIES_LC and any(
                    1 <= _levenshtein(proc, ref) <= 2 for ref in MASQUERADE_KNOWN_BINARIES):
                hits.append(("T1036.003", "exec"))
            if proc != proc.strip():
                hits.append(("T1036.006", "exec"))
            if re.search(MASQUERADE_DOUBLE_EXT_RE, proc, re.IGNORECASE):
                hits.append(("T1036.007", "exec"))
            elif (proc.lower().endswith(MASQUERADE_FILETYPE_SUFFIXES)
                    and rec.proc_execs > 0):
                hits.append(("T1036.008", "exec"))
        if (proc in MASQUERADE_LOCATION_BINARIES
                and rec.cmdline.startswith("C:\\Users\\")
                and _cmdline_first_seen(rec)):
            hits.append(("T1036.005", "exec"))
        art = rec.persist_artifact
        if (art in MASQUERADE_TASK_NAMES
                and self._is_first_seen(rec.user_id, "persist_artifact", art)):
            hits.append(("T1036.004", "persistence"))
        cl = (rec.cmdline or "").lstrip()
        if cl.startswith('"'):
            # REAL-2 S2: a quoted argv0 may contain spaces ("C:\Program Files\...")
            argv0 = cl[1:].split('"', 1)[0]
        else:
            argv0 = cl.split()[0] if cl else ""
        # REAL-2 S2: real command lines start with a full or quoted path
        # (C:\Windows\system32\cmd.exe); compare its FILE NAME with the
        # process name, case-insensitively; PID-only lines are not commands.
        a0 = argv0.replace("/", "\\").rsplit("\\", 1)[-1].lower()
        if a0 and not a0.isdigit() and a0 != proc.lower() and a0 + ".exe" != proc.lower() \
                and _cmdline_first_seen(rec):
            hits.append(("T1036.011", "exec"))
        return hits

    def _raw_scores(self, rec: DayRecord, multi_raw: float | None = None) -> dict[str, float]:
        b = self.baselines
        out: dict[str, float] = {}
        for det_id, field in RARE_FIELD.items():
            req = RARE_REQUIRES.get(det_id)
            if req is not None and getattr(rec, req) <= 0:
                out[det_id] = 0.0
                continue
            if not getattr(rec, field):
                # REAL-LANL-2: an empty value is "nothing happened", never
                # "rare" (the same rule RARE_REQUIRES states for two of
                # these). Measured on LANL dev users: a source with no
                # process / API / egress data made rare_process, rare_api
                # and rare_egress_dest fire together on every entity with
                # a short history, 34 of 85 false cases.
                out[det_id] = 0.0
                continue
            counts = b.rarity_counts.get((rec.user_id, field), {})
            out[det_id] = rarity(counts, getattr(rec, field))
            k_field = RARE_MULTIPLICITY.get(det_id)
            k = int(getattr(rec, k_field, 0) or 0) if k_field else 0
            if k > 1:
                # REAL-LANL-3: the notable value is the RAREST of k distinct
                # values, so its rarity is a minimum over k draws. Sidak:
                # p' = 1 - (1 - p)^k. k <= 1 (one value, or a record built
                # directly) leaves the score unchanged.
                p = math.exp(-out[det_id])
                out[det_id] = -math.log(max(1e-300, -math.expm1(k * math.log1p(-min(p, 1 - 1e-15)))))
        for det_id, feat in VOL_FEATURE.items():
            z = b.seasonal_z(rec, feat)
            if z is None:  # cold start: peer baseline takes over
                z = b.peer_z(rec, feat)
            out[det_id] = z
        for det_id, feat in PEER_FEATURE.items():
            out[det_id] = b.peer_z(rec, feat)
        out["multi_entity_day"] = self._multi_raw(rec) if multi_raw is None else multi_raw
        n_new, n_all = rec.pivot_src_new_accounts, rec.pivot_src_accounts
        out["pivot_src_fanout"] = float(n_new * n_new / n_all) if n_all > 0 else 0.0
        for det_id, feat in GRAPH_COUNT_FEATURE.items():
            # novelty against the entity's OWN history needs a history: an
            # entity with no baseline day sees everything as new (fleet
            # novelty, pivot and rare destinations still apply to it)
            own = det_id in GRAPH_OWN_HISTORY and rec.user_id not in b.trained_users
            out[det_id] = 0.0 if own else float(getattr(rec, feat))
        out["seq_cred_then_lat"] = self._seq_raw(rec, ("cred_access", "lateral"))
        out["seq_anomaly"] = self._seq_raw(rec, None)
        out["seq_burst"] = self._seq_burst(rec)
        hist = self.history.get(rec.user_id, {})
        for det_id, feat in TREND_FEATURE.items():
            out[det_id] = b.trend_z(rec, feat, hist)
        # v3: long-vs-short disagreement (research §B.2). long_z is the
        # seasonal robust z vs the frozen baseline; short_z is the same
        # value vs the trailing 7 days before today. A slow ramp shows
        # up here first: the long baseline still says "anomalous" while
        # the short baseline has already absorbed the ramp.
        long_z = b.seasonal_z(rec, DISAGREEMENT_FEATURE)
        if long_z is None:
            long_z = b.peer_z(rec, DISAGREEMENT_FEATURE)
        out["trend_disagreement"] = long_short_disagreement(
            long_z, short_window_z(hist, rec.day, DISAGREEMENT_FEATURE))
        for det_id, fn in RULES.items():
            out[det_id] = 1.0 if fn(rec) else 0.0
        # --- v5 coverage raw scores (not expressible as RULES lambdas) ---
        # S8-A vol_system_checks: discovery z gated to 0.0 when proc_execs
        # is not flat (the system-check shape is discovery without exec).
        proc_z = b.seasonal_z(rec, "proc_execs")
        if proc_z is None:
            proc_z = b.peer_z(rec, "proc_execs")
        if proc_z is not None and proc_z >= SYSCHECK_PROC_Z_MAX:
            out["vol_system_checks"] = 0.0
        # E3/S6 seq_token_manip: summed pair NLL for the token-manip
        # pairs, gated on lsass access or a strong uac z, and never on
        # approved-tool days (admin runas/psexec is the benign confuser).
        if rec.approved_tool:
            out["seq_token_manip"] = 0.0
        else:
            uac_z = out.get("vol_uac")
            token_gate = rec.lsass_access or (
                uac_z is not None and uac_z >= TOKEN_UAC_Z)
            if token_gate:
                out["seq_token_manip"] = (
                    self._seq_raw(rec, ("cred_access", "privesc"))
                    + self._seq_raw(rec, ("privesc", "exec")))
            else:
                out["seq_token_manip"] = 0.0
        # S8-B multi_fileless: binary ratio test (high exec + high ps
        # with flat file_mods = fileless execution shape).
        def _z(feat: str) -> float | None:
            z = b.seasonal_z(rec, feat)
            return z if z is not None else b.peer_z(rec, feat)

        exec_z, ps_z, fm_z = _z("proc_execs"), _z("powershell"), _z("file_mods")
        out["multi_fileless"] = 1.0 if (
            exec_z is not None and ps_z is not None and fm_z is not None
            and exec_z >= FILELESS_EXEC_Z and ps_z >= FILELESS_PS_Z
            and fm_z <= FILELESS_FILEMODS_Z_MAX) else 0.0
        # S3 rule_masquerade: pattern hits from _masquerade_hits (needs
        # baselines for the first-seen gates, so it cannot be a RULES
        # lambda). Raw is binary; score_day treats it as a RULE.
        out["rule_masquerade"] = 1.0 if self._masquerade_hits(rec) else 0.0
        # P-MULTIDAY: the multi-day detectors read the ordered stream,
        # not one day; their per-day raw is 0.0 and score_day skips them
        # (see multiday_findings). The entries exist so the calibration
        # reference is built, not KeyErrored, for every DETECTORS id.
        out["multiday_exfil"] = 0.0
        out["multiday_scan"] = 0.0
        out["multiday_clone"] = 0.0
        return out

    def multi_raw_batch(self, records: list[DayRecord]) -> list[float]:
        """Vectorised Isolation Forest scoring for a batch of records.
        Single-row score_samples calls are ~100x slower per row; the
        batch call is what makes the harness runnable."""
        if self.iforest is None:
            return [0.0] * len(records)
        if not records:
            # v14.1: a batch with no scored records (an input whose events
            # all fall in the baseline window, e.g. a newly onboarded
            # source) used to crash numpy broadcasting here.
            return []
        X = np.asarray([feature_vector(r) for r in records])
        scores = -self.iforest.score_samples((X - self._mu) / self._sd)
        return [float(s) for s in scores]

    def _multi_raw(self, rec: DayRecord) -> float:
        if self.iforest is None:
            return 0.0
        x = (feature_vector(rec) - self._mu) / self._sd
        return float(-self.iforest.score_samples(x.reshape(1, -1))[0])

    def _seq_raw(self, rec: DayRecord, pair: tuple | None) -> float:
        """-log probability of the day's transitions under the entity's
        own train transition table. Unseen transitions are penalised, not
        ignored (an unseen order of actions is itself the signal)."""
        trans = self.baselines.transitions.get(rec.user_id, {})
        total_out: dict[str, float] = {}
        for (a, _), c in trans.items():
            total_out[a] = total_out.get(a, 0) + c
        nll, n = 0.0, 0
        seq = rec.categories
        for a, b in zip(seq, seq[1:]):
            if pair is not None and (a, b) != pair:
                continue
            # v2: smooth over the real alphabet size (was a literal 10)
            denom = total_out.get(a, 0) + float(len(CATEGORIES))
            p = (trans.get((a, b), 0) + 1.0) / denom
            nll += -np.log(p)
            n += 1
        if pair is not None:
            return nll if n else 0.0
        return nll / max(n, 1)

    def _seq_burst(self, rec: DayRecord, width: int = SEQ_BURST_WIDTH) -> float:
        """v2: max summed -log p over any `width` consecutive transitions.
        seq_anomaly averages over the whole day, so a short burst (12
        failed logons, persist -> exec) is diluted by ~60 normal
        transitions; the burst view is not."""
        trans = self.baselines.transitions.get(rec.user_id, {})
        total_out: dict[str, float] = {}
        for (a, _), c in trans.items():
            total_out[a] = total_out.get(a, 0) + c
        seq = rec.categories
        nll = []
        for a, b in zip(seq, seq[1:]):
            p = (trans.get((a, b), 0) + 1.0) / (total_out.get(a, 0) + float(len(CATEGORIES)))
            nll.append(-float(np.log(p)))
        if not nll:
            return 0.0
        w = min(width, len(nll))
        best = cur = sum(nll[:w])
        for i in range(w, len(nll)):
            cur += nll[i] - nll[i - w]
            best = max(best, cur)
        return best

    def _make_finding(self, det_id: str, family: str, tactic: str,
                      technique: str, pct: float, weight: float,
                      rec: DayRecord, ev_counter: list, raw: float,
                      channel: str, sub_technique: str = "") -> Finding:
        ev_counter[0] += 1
        return Finding(
            detector_id=det_id, family=family, tactic=tactic,
            technique=technique, pct=pct, weight=weight, day=rec.day,
            user_id=rec.user_id, evidence_ids=[f"ev_{ev_counter[0]}"],
            raw=raw, channel=channel, sub_technique=sub_technique)

    def _expand_findings(self, det_id: str, rec: DayRecord, pct: float,
                         raw: dict[str, float],
                         ev_counter: list) -> list[Finding] | None:
        """v5 map-hit step (coverage spec section 6.1). Returns the
        findings that REPLACE the default single finding for this
        detector-day, or None to keep the default. A map hit replaces
        the fallback; a day whose value is in no map keeps the fallback
        (the default path). Multi-tactic map hits emit one Finding per
        tactic, same channel, same pct, same weight. Two findings from
        one event on the same channel do not add corroboration; that is
        correct, it is one piece of evidence."""
        family, _tactic, tech, weight = DETECTORS[det_id]
        cfg = self.cfg
        if det_id == "rare_persist_artifact":
            entry = self._persist_lookup(rec.persist_artifact, rec.user_id)
            if entry is None:
                return None  # fallback T1053 finding, sub_technique ""
            gate = entry.get("gate")
            if gate is not None and gate[0] == "process" \
                    and rec.process not in gate[1]:
                return None  # P7 process gate failed: fallback only
            out: list[Finding] = []
            for tactic in entry["tactics"]:
                if tactic == "Privilege Escalation":
                    if not cfg.coverage_e1_gate_enabled:
                        continue
                    if not self._e1_gate_holds(rec):
                        continue
                out.append(self._make_finding(
                    det_id, family, tactic, entry["technique"], pct,
                    entry["weight"], rec, ev_counter, raw[det_id],
                    CHANNEL[det_id], sub_technique=entry["sub"]))
            return out
        if det_id == "rare_api":
            entry = API_MAP.get(rec.api_name)
            if entry is None:
                return None  # fallback T1087 finding, sub_technique ""
            gate = entry.get("gate")
            out = []
            for tactic in entry["tactics"]:
                if tactic == "Privilege Escalation" and gate == ("e4",):
                    if not cfg.coverage_e4_gate_enabled:
                        continue
                    if not self._e4_gate_holds(rec):
                        continue
                out.append(self._make_finding(
                    det_id, family, tactic, entry["technique"], pct,
                    entry["weight"], rec, ev_counter, raw[det_id],
                    CHANNEL[det_id], sub_technique=entry["sub"]))
            # T1548.005 is PrivEsc-only and E4-gated: with the gate
            # closed there is no finding at all, which is the correct
            # reading (creation without use is not the escalation).
            return out
        if det_id == "rare_elev_process":
            entry = ELEV_MAP.get(rec.elev_process)
            if entry is None:
                return None  # fallback T1548 finding, sub_technique ""
            return [self._make_finding(
                det_id, family, entry["tactics"][0], entry["technique"],
                pct, entry["weight"], rec, ev_counter, raw[det_id],
                CHANNEL[det_id], sub_technique=entry["sub"])]
        if det_id == "vol_uac":
            # E2 T1548.004: sub attribution on the existing VOL finding.
            if (rec.elev_process in {"consent.exe", "mmc.exe"}
                    and rec.uac_events >= ELEV_PROMPT_MIN_UAC):
                return [self._make_finding(
                    det_id, family, _tactic, tech, pct, weight, rec,
                    ev_counter, raw[det_id], CHANNEL[det_id],
                    sub_technique="T1548.004")]
            return None
        if det_id == "vol_system_checks":
            # S8-A T1497.001: sub attribution on the VOL finding.
            return [self._make_finding(
                det_id, family, _tactic, tech, pct, weight, rec,
                ev_counter, raw[det_id], CHANNEL[det_id],
                sub_technique="T1497.001")]
        if det_id == "multi_fileless":
            # S8-B T1027.011: sub attribution on the MULTI finding.
            return [self._make_finding(
                det_id, family, _tactic, tech, pct, weight, rec,
                ev_counter, raw[det_id], CHANNEL[det_id],
                sub_technique="T1027.011")]
        if det_id == "rule_lolbin":
            entry = LOLBIN_LC[rec.process.lower()]
            return [self._make_finding(
                det_id, family, entry["tactics"][0], entry["technique"],
                pct, entry["weight"], rec, ev_counter, raw[det_id],
                CHANNEL[det_id], sub_technique=entry["sub"])]
        if det_id == "rule_accessibility_binary":
            return [self._make_finding(
                det_id, family, _tactic, tech, pct, weight, rec,
                ev_counter, raw[det_id], CHANNEL[det_id],
                sub_technique="T1546.008")]
        if det_id == "rule_masquerade":
            return [self._make_finding(
                det_id, family, _tactic, tech, pct, weight, rec,
                ev_counter, raw[det_id], channel,
                sub_technique=sub)
                for sub, channel in self._masquerade_hits(rec)]
        if det_id == "seq_token_manip":
            # E3/S6: one footprint, three subs, two tactics = 6 findings
            # (partial attribution, labelled in RESULTS.md). One pack of
            # risk points (entity_risk keys by detector_id), both tactics
            # count toward the multi-tactic bonus at pct >= 0.99.
            out = []
            for sub in ("T1134.001", "T1134.002", "T1134.003"):
                for tactic in ("Stealth", "Privilege Escalation"):
                    out.append(self._make_finding(
                        det_id, family, tactic, "T1134", pct, weight,
                        rec, ev_counter, raw[det_id], CHANNEL[det_id],
                        sub_technique=sub))
            return out
        if det_id == "rule_cmdline_obfuscation":
            return [self._make_finding(
                det_id, family, _tactic, tech, pct, weight, rec,
                ev_counter, raw[det_id], CHANNEL[det_id],
                sub_technique=sub)
                for sub in _obfuscation_subs(rec)]
        if det_id == "rule_lsass_tool":
            return [self._make_finding(
                det_id, family, _tactic, tech, pct, weight, rec,
                ev_counter, raw[det_id], CHANNEL[det_id],
                sub_technique="T1003.001")]
        if det_id in _D4_TACTIC:
            # v14 P-DEPTH4: one finding per matched sub, under the
            # detector's tactic, technique = the sub's parent.
            tactic4 = _D4_TACTIC[det_id]
            return [self._make_finding(
                det_id, family, tactic4, sub.split(".")[0],
                pct, weight, rec, ev_counter, raw[det_id], CHANNEL[det_id],
                sub_technique=sub) for sub in depth4_subs(rec, tactic4)]
        if det_id == "rule_impair_defense":
            from .impair import TACTIC_OF_IMPAIR
            return [self._make_finding(
                det_id, family, TACTIC_OF_IMPAIR[sub], sub.split(".")[0],
                pct, weight, rec, ev_counter, raw[det_id], CHANNEL[det_id],
                sub_technique=sub) for sub in impair_subs(rec)]
        if det_id in ("rule_interp_exec", "rule_cred_dump"):
            subs = exec_subs(rec) if det_id == "rule_interp_exec" else cred_subs(rec)
            return [self._make_finding(
                det_id, family, _tactic, tech, pct, weight, rec,
                ev_counter, raw[det_id], CHANNEL[det_id],
                sub_technique=sub) for sub in subs]
        if det_id in ("rule_cov_auth_dll", "rule_cov_tcc",
                      "rule_cov_ssh_keys", "rule_cov_webshell"):
            # v11 P-COV: one sub per detector-day, under its tactic.
            from .cov1517 import TACTIC_OF_COV
            return [self._make_finding(
                det_id, family, TACTIC_OF_COV[sub], sub.split(".")[0],
                pct, weight, rec, ev_counter, raw[det_id], CHANNEL[det_id],
                sub_technique=sub) for sub in cov_subs(rec, det_id)]
        if det_id == "rule_cov_parent_spoof":
            # v11 P-COV: T1134.004 sits in two tactics; emit one finding
            # per tactic, like seq_token_manip does.
            from .cov1517 import TACTIC_OF_COV, TACTIC_OF_COV_EXTRA
            out = []
            for sub in parent_spoof_subs(rec):
                for tactic in (TACTIC_OF_COV[sub],
                               ) + tuple(TACTIC_OF_COV_EXTRA[sub]):
                    out.append(self._make_finding(
                        det_id, family, tactic, sub.split(".")[0], pct,
                        weight, rec, ev_counter, raw[det_id],
                        CHANNEL[det_id], sub_technique=sub))
            return out
        return None

    def _view_findings(self, det_id, rec, views, raw, ev_counter) -> list:
        """REAL-2 S1: a command-line RULE on every (process, command line,
        kind) view of the day; findings of every view that fires, one per
        (detector, tactic, technique, sub). Script-text views are not
        commands: masquerade and obfuscation skip them (S2, S3)."""
        family, tactic, tech, weight = DETECTORS[det_id]
        out, seen = [], set()
        for rv, kind in views:
            if kind != "process" and det_id in VIEW_PROCESS_ONLY:
                continue
            if det_id in VIEW_KIND_RULES:
                want, sub, test = VIEW_KIND_RULES[det_id]
                if kind != want or not test(rv.cmdline or ""):
                    continue
                f = self._make_finding(det_id, family, tactic, tech, 1.0, weight, rv, ev_counter, 1.0,
                                       CHANNEL[det_id], sub_technique=sub)
                key = (f.detector_id, f.tactic, f.technique, sub)
                if key not in seen:
                    seen.add(key)
                    out.append(f)
                continue
            if det_id == "rule_masquerade":
                fire = bool(self._masquerade_hits(rv))
            else:
                fire = bool(RULES[det_id](rv))
            if not fire:
                continue
            rawv = dict(raw)
            rawv[det_id] = 1.0
            exp = self._expand_findings(det_id, rv, 1.0, rawv, ev_counter)
            if exp is None:
                ev_counter[0] += 1
                exp = [Finding(detector_id=det_id, family=family, tactic=tactic, technique=tech, pct=1.0,
                               weight=weight, day=rec.day, user_id=rec.user_id,
                               evidence_ids=[f"ev_{ev_counter[0]}"], raw=1.0, channel=CHANNEL[det_id])]
            for f in exp:
                key = (f.detector_id, f.tactic, f.technique, getattr(f, "sub_technique", None))
                if key not in seen:
                    seen.add(key)
                    out.append(f)
        return out

    def score_day(self, rec: DayRecord, ev_counter: list,
                  multi_raw: float | None = None) -> list[Finding]:
        raw = self._raw_scores(rec, multi_raw=multi_raw)
        findings = []
        cv = getattr(rec, "cmd_views", ()) or ()
        views = [(replace(rec, process=p, cmdline=c), kind) for p, c, kind in cv] if cv else []
        for det_id, (family, tactic, tech, weight) in DETECTORS.items():
            if views and det_id in VIEW_RULES:
                findings.extend(self._view_findings(det_id, rec, views, raw, ev_counter))
                continue
            # P-MULTIDAY: stream detectors, emitted by multiday_findings
            # below, never by the per-day scorer.
            if det_id in MULTIDAY_DETECTORS:
                continue
            if family == "RULE":
                pct = raw[det_id]  # binary known-bad rule
            elif det_id in BINARY_DETECTORS:
                pct = raw[det_id]  # binary, like a RULE (see the set)
            elif det_id == "multi_entity_day":
                pct = _calibrate(self.iforest_ref, raw[det_id])
            else:
                pct = _calibrate(self.ref[det_id], raw[det_id])
            if pct < self.cfg.min_pct:
                continue
            expanded = self._expand_findings(det_id, rec, pct, raw,
                                             ev_counter)
            if expanded is not None:
                findings.extend(expanded)
                continue
            ev_counter[0] += 1
            ev_id = f"ev_{ev_counter[0]}"
            findings.append(Finding(
                detector_id=det_id, family=family, tactic=tactic,
                technique=tech, pct=pct, weight=weight, day=rec.day,
                user_id=rec.user_id, evidence_ids=[ev_id], raw=raw[det_id],
                channel=CHANNEL[det_id]))
        if self.cfg.seq_category_ancestry:
            for f in findings:
                if f.channel == "seq":
                    cats = (self._seq_burst_window(rec) if f.detector_id == "seq_burst"
                            else list(rec.categories))
                    f.burst_channels = tuple(sorted({CATEGORY_CHANNEL.get(c, c) for c in cats}))
        return findings

    def multiday_findings(self, records: list[DayRecord],
                          ev_counter: list) -> dict:
        """P-MULTIDAY: run the multi-day layer over the ordered stream
        and convert its findings to Finding objects (pct 1.0, the bar
        test is binary). Returns {(user_id, day): [Finding, ...]}.
        The caller (validate.score_all) merges this into
        findings_by_key when cfg.multiday_enabled. A finding is emitted
        once, on its firing day; its channel is the daily volume
        finding's channel, so it adds risk but never a second channel."""
        out: dict = {}
        if not self.cfg.multiday_enabled:
            return out
        by_key: dict[tuple, DayRecord] = {(r.user_id, r.day): r
                                          for r in records}
        for md in compute_multiday(records, self.cfg):
            det_id = md["detector_id"]
            family, tactic, tech, weight = DETECTORS[det_id]
            rec = by_key[(md["user_id"], md["day"])]
            ev_counter[0] += 1
            out.setdefault((md["user_id"], md["day"]), []).append(Finding(
                detector_id=det_id, family=family, tactic=tactic,
                technique=tech, pct=1.0, weight=weight, day=md["day"],
                user_id=md["user_id"],
                evidence_ids=[f"ev_{ev_counter[0]}"],
                raw=md["cumulative"], channel=CHANNEL[det_id]))
        return out

    def _seq_burst_window(self, rec: DayRecord, width: int = None) -> list:
        """v10 R9: the categories inside the best-scoring burst window
        (same arithmetic as _seq_burst, first maximum wins)."""
        width = SEQ_BURST_WIDTH if width is None else width
        trans = self.baselines.transitions.get(rec.user_id, {})
        total_out: dict[str, float] = {}
        for (a, _), c in trans.items():
            total_out[a] = total_out.get(a, 0) + c
        seq = rec.categories
        nll = [-float(np.log((trans.get((a, b), 0) + 1.0)
                             / (total_out.get(a, 0) + float(len(CATEGORIES)))))
               for a, b in zip(seq, seq[1:])]
        if not nll:
            return list(seq)
        w = min(width, len(nll))
        best = cur = sum(nll[:w])
        start = 0
        for i in range(w, len(nll)):
            cur += nll[i] - nll[i - w]
            if cur > best:
                best, start = cur, i - w + 1
        return list(seq[start:start + w + 1])


# REAL-2 S1: command-line RULE detectors evaluated on every command view
# of a day (records built from real events); S2/S3: these two read the
# COMMAND, so script-block text views are skipped.
VIEW_RULES = frozenset(d for d, spec in DETECTORS.items()
                       if spec[0] == "RULE" and (d in RULES or d == "rule_masquerade")
                       and DETECTOR_ROOT_EVIDENCE.get(d, frozenset()) & {"cmdline", "process"})
VIEW_PROCESS_ONLY = frozenset({"rule_masquerade", "rule_cmdline_obfuscation"})

# REAL-2 F2 (OTRF dev diagnosis): a LOLBin also fires on its own ARGUMENTS
# (remote payload, script protocol, a proxy-executed script / help / control
# panel file, scrobj or regsvr32 /i:, /u <dll>, a file in a user-writable or
# staging path, comsvcs MiniDump). The day-level gates stay for records
# without arguments (the synthetic generator's command lines never match).
LOLBIN_ARG_GATE = re.compile(
    r"(https?://|javascript:|vbscript:|\.(sct|hta|chm|cpl)\b|scrobj\.dll|\s[/-]i:|\s/u\s+\S+\.dll|"
    r"\\programdata\\|\\users\\public\\|\\appdata\\|\\temp\\|\\downloads\\|\\desktop\\|"
    r"\\windows\\tasks\\|comsvcs(\.dll)?[\s,]+#?\d*\s*minidump)", re.IGNORECASE)
# REAL-2 F2: case-insensitive LOLBin lookup (real images are InstallUtil.exe,
# SyncAppvPublishingServer.exe ...; one map key is mixed case)
LOLBIN_LC = {k.lower(): v for k, v in LOLBIN_MAP.items()}
# REAL-2 S2: lowercase index of the known binaries (masquerade by name)
_KNOWN_BINARIES_LC = frozenset(b.lower() for b in MASQUERADE_KNOWN_BINARIES)

# REAL-3 P1: a service whose image runs a shell or script host, an encoded
# command, or a binary in a user-writable path (Defender's own driver
# paths excluded: they live under ProgramData\Microsoft\Windows Defender).
SERVICE_RISKY = re.compile(
    r"(%comspec%|\bcmd(\.exe)?\s+/[ck]\b|\b(powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32)(\.exe)?\b"
    r"|\s-e(nc|ncodedcommand)?\s|\\\\\.\\pipe\\|\\(users|temp|appdata|public)\\)", re.IGNORECASE)
SERVICE_SAFE = re.compile(r"\\programdata\\microsoft\\windows defender\\", re.IGNORECASE)
# kind-scoped view rules: detector -> (view kind, sub-technique, test)
VIEW_KIND_RULES = {
    "rule_service_install": ("service_install", "T1543.003",
                             lambda c: bool(SERVICE_RISKY.search(c)) and not SERVICE_SAFE.search(c)),
    "rule_wmi_subscription": ("wmi_consumer", "T1546.003", lambda c: bool(c.strip())),
}
