"""Diagnostic (not scored, not a ship decision): which DayRecord field
groups carry the recall loss of the assembled path?

Start from the generator records; replace ONE group of fields with the
assembled values; score; report backtest metrics. Also the reverse (all
assembled, restore one group from the generator).
usage: python -I tools/diag/assemble_ablation.py <code_root>
"""
import dataclasses
import json
import sys

sys.path.insert(0, sys.argv[1])
from umbra_core.adapters import EntityContext, StaticContextSource  # noqa: E402
from umbra_core.assemble import assemble  # noqa: E402
from umbra_core.records import DayRecord as CoreRec  # noqa: E402
from umbra_val.config import DEFAULT  # noqa: E402
from umbra_val.generate import generate  # noqa: E402
from umbra_val.render_ocsf import render_all  # noqa: E402
from umbra_val.validate import backtest, score_all  # noqa: E402

GROUPS = {
    "notable": ("process", "cmdline", "dest_host", "api_name", "egress_dest",
                "persist_artifact", "elev_process", "cmdline_seen_before"),
    "categories": ("categories",),
    "flags": ("new_host", "new_api", "new_egress_dest", "new_country",
              "change_ticket", "approved_tool", "archive_process", "intel_hit"),
    "distinct": ("distinct_accounts", "distinct_hosts"),
    "logging": ("vol_log_events", "seq_gap_max", "heartbeat_missed", "auditd_lost_delta",
                "tamper_event", "tamper_1102", "tamper_104", "tamper_1100", "tamper_7036",
                "tamper_6006_no_6005", "clear_tombstone_written", "log_full_event",
                "fwd_log_events", "recon_missing_interior", "recon_missing_head"),
    "cov": ("parent_process", "auth_dll_load", "tcc_modify", "authorized_keys_write"),
}
core = [f.name for f in dataclasses.fields(CoreRec)]
GROUPS["counts"] = tuple(f for f in core if f not in sum(GROUPS.values(), ())
                         and f not in ("user_id", "day", "team", "privileged", "critical",
                                       "benign_change", "user_agent"))
BASE = "2026-11-02"
_e, recs, regs = generate(DEFAULT)
ctx = StaticContextSource({r.user_id: EntityContext(r.team, r.privileged, r.critical) for r in recs})
claims = {(r.user_id, r.day): r.benign_change for r in recs if r.benign_change}
asm = {(r.user_id, r.day): r for r in
       assemble(render_all(recs, BASE), BASE, context=ctx, registries=regs, claims=claims)}
KEYS = ("cases", "precision_day", "recall_entity", "recall_day", "false_benign")


def measure(rs):
    return {k: backtest(score_all(rs, regs, DEFAULT), rs, DEFAULT)[k] for k in KEYS}


def mix(base_from_gen: bool, group):
    out = []
    for r in recs:
        a = asm[(r.user_id, r.day)]
        src_main, src_grp = (r, a) if base_from_gen else (a, r)
        kw = {f: getattr(src_grp if f in group else src_main, f) for f in core}
        out.append(dataclasses.replace(r, **kw))   # keeps the labels of r
    return out


res = {"generator": measure(recs), "assembled_all": measure(mix(False, ()))}
for name, grp in GROUPS.items():
    res[f"gen+asm[{name}]"] = measure(mix(True, grp))
    res[f"asm+gen[{name}]"] = measure(mix(False, grp))
print(json.dumps(res, indent=1))
