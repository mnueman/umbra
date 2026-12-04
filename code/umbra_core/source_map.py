"""v10 (Claude, Day 4 3 PM continuation): source capability map, the
first step toward log-source-agnostic agents (Moses, Dec 2 4:03 PM: "I
could hook in whatever log source ... and it would work").

What this is, stated plainly. Today every detector reads named fields of
Umbra's synthetic DayRecord. Nothing maps a real log source in. This
module makes that dependency explicit and checkable:

  1. FIELD_MAP: every DayRecord field a detector reads (its root
     evidence, detectors.DETECTOR_ROOT_EVIDENCE, plus the LOGGING gap
     fields) -> the OCSF event class and attribute it would be derived
     from after normalisation. OCSF class ids from the OCSF 1.x schema
     (Process Activity 1007, Authentication 3002, Network Activity 4001,
     HTTP Activity 4002, DNS Activity 4003, File System Activity 1001,
     Scheduled Job Activity 1006, Event Log Activity 1008, API Activity
     6003). Some fields are pipeline receipt metrics, not event content
     (Bromiley: "wrap metrics around the actual receipt of logs"); those
     map to the pseudo-class RECEIPT.
  2. SOURCE_PROFILES: which OCSF classes (and which optional attributes)
     a typical source emits once normalised. These are the documented
     mappings (AWS Security Lake: CloudTrail -> API Activity /
     Authentication, VPC Flow -> Network Activity, Route 53 -> DNS
     Activity) plus the usual Sysmon / Windows Security / auditd / Zeek
     / proxy event types. The command line attribute is optional per
     source (4688 carries it only with the audit policy enabled).
  3. capability(sources): per detector, runnable or not (all its
     evidence fields derivable); per agent, live detectors and which
     currently claimed (tactic, sub) pairs survive. Detectors whose
     evidence is missing are reported as coverage GAPS, never silently
     dropped and never scored.

What it is NOT. It does not ingest data. The adapters (raw source ->
OCSF -> DayRecord aggregation) are the next build step; this module is
the contract they must satisfy, and the test that tells you, before any
data flows, what a given source set can and cannot detect.
"""

from __future__ import annotations

RECEIPT = "RECEIPT"  # pipeline receipt metric, not an OCSF event class

# DayRecord field -> (OCSF class_uid or RECEIPT, attribute path, note)
FIELD_MAP = {
    "logons": (3002, "activity_id=1 count by user", ""),
    "failed_logons": (3002, "status_id=2 count by user", ""),
    "distinct_accounts": (3002, "distinct user.uid per src_endpoint", ""),
    "distinct_hosts": (3002, "distinct dst_endpoint.hostname", ""),
    "dest_host": (3002, "dst_endpoint.hostname", ""),
    "rdp_logons": (3002, "logon_type_id=10 count", ""),
    # P-AUTHGRAPH: authentication-graph novelty against the entity's history
    "dest_hosts": (3002, "distinct dst_endpoint.hostname per user per day", ""),
    "new_dest_hosts": (3002, "distinct dst_endpoint.hostname never used by the user before", ""),
    "new_src_hosts": (3002, "distinct src_endpoint.hostname never used by the user before", ""),
    "new_auth_types": (3002, "distinct auth_protocol never used by the user before", ""),
    # P-PIVOT / P-FLEETGRAPH: novelty against the whole fleet's logon history
    "pivot_src_new_accounts": (3002, "accounts a source host the user first used today also served "
                                     "for the first time today", ""),
    "pivot_src_accounts": (3002, "all accounts that source host served today", ""),
    "fleet_new_edges": (3002, "(src_endpoint, dst_endpoint) pairs no account used before", ""),
    "fleet_rare_dests": (3002, "destinations new to the user that at most 2 other accounts used", ""),
    "off_hours_logons": (3002, "time outside entity work hours", "needs HR/work-hours context"),
    "proc_execs": (1007, "activity_id=1 count", ""),
    "powershell": (1007, "process.name in powershell/pwsh count", ""),
    "process": (1007, "process.name", ""),
    "cmdline": (1007, "process.cmd_line", "optional on Windows 4688"),
    "lsass_access": (1007, "activity_id=3 (Open) where target process.name=lsass.exe", "Sysmon EID 10 class"),
    "elev_process": (1007, "process.name where actor elevated", ""),
    "uac_events": (1007, "elevation prompt count", ""),
    "discovery_queries": (1007, "process.cmd_line matches discovery verbs, count", "needs cmd_line"),
    "cloud_api_calls": (6003, "count by actor.user", ""),
    "distinct_apis": (6003, "distinct api.operation", ""),
    "api_name": (6003, "api.operation", ""),
    "egress_mb": (4001, "traffic.bytes_out sum, dst outside org", ""),
    "distinct_egress_dests": (4001, "distinct dst_endpoint.ip outside org", ""),
    "egress_dest": (4001, "dst_endpoint.ip / hostname", ""),
    "file_reads": (1001, "activity_id=2 (Read) count", ""),
    "file_mods": (1001, "activity_id in (3 Update, 5 Rename) count", ""),
    "archive_events": (1001, "file.type archive created", ""),
    "persist_events": (1006, "activity_id=1 (Create) count", ""),
    "persist_artifact": (1006, "job.name", ""),
    "log_clears": (1008, "activity_id=Clear", "Windows 1102 / journal vacuum"),
    "categories": ("DERIVED", "ordered event categories from all classes", "needs >= 2 classes"),
    "recon_missing_interior": (RECEIPT, "record-id gaps vs forwarded copy", "needs a forwarded copy"),
    # LOGGING channel (risk.GAP_ROOT_EVIDENCE)
    "vol_log_events": (RECEIPT, "events received per source per day", ""),
    "fwd_log_events": (RECEIPT, "events received on the forwarded copy", ""),
    "heartbeat_missed": (RECEIPT, "agent heartbeat gaps", ""),
    "auditd_lost_delta": (RECEIPT, "auditd lost counter delta", "Linux only"),
    "seq_gap_max": (RECEIPT, "record sequence gap", ""),
    "tamper_event": (1008, "logging config change", ""),
    "log_full_event": (1008, "log full event", ""),
    # v11 P-COV (ranks 15-17): new DayRecord fields.
    "auth_dll_load": (1006, "registry value LSA Notification Packages / PAM config / network provider DLL", "auth hook point + DLL name"),
    "parent_process": (1007, "process.parent_process.name", "claimed parent, from process tree"),
    "tcc_modify": (1001, "file.path TCC.db write", "macOS TCC database"),
    "authorized_keys_write": (1001, "file.path authorized_keys write", "SSH authorized_keys file"),
}

# Source -> OCSF classes it emits once normalised, plus optional attrs.
SOURCE_PROFILES = {
    "sysmon": {"classes": {1007, 1001, 4001, 4003}, "attrs": {"process.cmd_line", "process_access"}},
    "windows_security": {"classes": {3002, 1007, 1006, 1008}, "attrs": set()},
    "windows_security_cmdline": {"classes": {3002, 1007, 1006, 1008}, "attrs": {"process.cmd_line"}},
    "linux_auditd": {"classes": {1007, 1001, 3002, 1008}, "attrs": {"process.cmd_line"}},
    "edr": {"classes": {1007, 1001, 4001, 4003, 1006}, "attrs": {"process.cmd_line", "process_access"}},
    "zeek": {"classes": {4001, 4003, 4002}, "attrs": set()},
    "web_proxy": {"classes": {4002, 4001}, "attrs": set()},
    "cloudtrail": {"classes": {6003, 3002}, "attrs": set()},
    "idp_signin": {"classes": {3002}, "attrs": set()},
    "forwarder_metrics": {"classes": {RECEIPT}, "attrs": set()},
}


def _field_ok(field: str, classes: set, attrs: set) -> bool:
    cls, attr, _note = FIELD_MAP[field]
    if cls == "DERIVED":
        return len(classes - {RECEIPT}) >= 2
    if cls not in classes:
        return False
    if field in ("cmdline", "discovery_queries"):
        return "process.cmd_line" in attrs
    if field == "lsass_access":
        # v10 fix: Process Activity alone does not carry handle-open
        # events (auditd, 4688, k8s exec do not); only sources that emit
        # process-access (Sysmon EID 10, EDR) can supply it.
        return "process_access" in attrs
    return True


def capability(sources) -> dict:
    """What a set of normalised sources can run. Returns per detector
    (runnable, missing fields) and per agent (live detectors, surviving
    claimed pairs). Deterministic: sorted everywhere."""
    classes, attrs = set(), set()
    for s in sources:
        classes |= SOURCE_PROFILES[s]["classes"]
        attrs |= SOURCE_PROFILES[s]["attrs"]
    out = capability_from(classes, attrs)
    out["sources"] = sorted(sources)
    return out


def capability_from(classes: set, attrs: set) -> dict:
    """capability() for a MEASURED profile (ocsf.profile output) rather
    than a named source list. Same rules, same output shape."""
    from .config import TACTICS
    from .detectors import DETECTOR_ROOT_EVIDENCE, DETECTORS
    from .risk import GAP_ROOT_EVIDENCE
    det = {}
    for d in sorted(DETECTORS):
        fields = sorted(DETECTOR_ROOT_EVIDENCE[d])
        missing = [f for f in fields if not _field_ok(f, classes, attrs)]
        det[d] = {"runnable": not missing, "missing": missing,
                  "tactic": DETECTORS[d][1]}
    gap_missing = sorted(f for f in GAP_ROOT_EVIDENCE if not _field_ok(f, classes, attrs))
    agents = {}
    for t, _tid, _techs, subs in TACTICS:
        ds = [d for d, v in det.items() if v["tactic"] == t]
        live = [d for d in ds if det[d]["runnable"]]
        agents[t] = {"detectors": len(ds), "live": len(live),
                     "gaps": sorted(d for d in ds if not det[d]["runnable"])}
    return {"sources": [], "classes": sorted(map(str, classes)),
            "detectors_runnable": sum(v["runnable"] for v in det.values()),
            "detectors_total": len(det), "per_detector": det,
            "logging_channel_missing": gap_missing,
            "logging_channel_live": not gap_missing, "per_agent": agents}


SCENARIOS = {
    "network_only": ["zeek", "web_proxy"],
    "windows_no_cmdline": ["windows_security"],
    "windows_plus_sysmon": ["windows_security_cmdline", "sysmon", "forwarder_metrics"],
    "cloud_only": ["cloudtrail", "idp_signin"],
    "full_stack": ["windows_security_cmdline", "sysmon", "edr", "linux_auditd",
                   "zeek", "web_proxy", "cloudtrail", "idp_signin", "forwarder_metrics"],
}


def scenario_table() -> dict:
    out = {}
    for name, srcs in SCENARIOS.items():
        c = capability(srcs)
        out[name] = {"sources": srcs,
                     "detectors": f"{c['detectors_runnable']}/{c['detectors_total']}",
                     "logging_channel_live": c["logging_channel_live"],
                     "agents_with_live_detector": sum(1 for a in c["per_agent"].values() if a["live"]),
                     "per_agent_live": {t: f"{a['live']}/{a['detectors']}"
                                        for t, a in c["per_agent"].items() if a["detectors"]}}
    return out
