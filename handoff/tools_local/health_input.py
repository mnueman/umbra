import pathlib
def edit(path, pairs):
    p = pathlib.Path(path); s = p.read_text(encoding="utf-8")
    for old, new, n in pairs:
        assert s.count(old) == n, (path, old[:70], s.count(old)); s = s.replace(old, new)
    p.write_text(s, encoding="utf-8", newline="\n")
edit("umbra_core/assemble.py", [
("""NOT derivable from today's parsers""",
"""Source health (PREREG-v14-ADDENDUM-3 P-ASSEMBLE-2)
  health={(entity, day): {field: value}} carries the LOGGING-channel
  fields (HEALTH_FIELDS) from collector / agent / forwarder monitoring.
  A health value overrides the event-derived value for that field. The
  endpoint engine's recall depends on this feed: measured on the scored
  world, without it recall_entity fell 0.855 -> 0.770 (the logging
  channel is the third corroborating channel on many attack days).

NOT derivable from today's parsers""", 1),
("""_TCC = re.compile""",
"""HEALTH_FIELDS = ("vol_log_events", "seq_gap_max", "heartbeat_missed",
                 "auditd_lost_delta", "tamper_event", "tamper_1102", "tamper_104",
                 "tamper_1100", "tamper_7036", "tamper_6006_no_6005",
                 "clear_tombstone_written", "log_full_event", "fwd_log_events",
                 "recon_missing_interior", "recon_missing_head")
_TCC = re.compile""", 1),
("""             receipt: dict | None = None) -> list[DayRecord]:""",
"""             receipt: dict | None = None,
             health: dict | None = None) -> list[DayRecord]:""", 1),
("""    ocsf.receipt_metrics output keyed "stream|ISO date" and the
    stream -> entity map that attributes it.\"\"\"""",
"""    ocsf.receipt_metrics output keyed "stream|ISO date" and the
    stream -> entity map that attributes it. health: {(entity, day):
    {field: value}} for HEALTH_FIELDS from pipeline monitoring.\"\"\"
    health = health or {}
    bad = sorted({f for v in health.values() for f in v} - set(HEALTH_FIELDS))
    if bad:
        raise ValueError(f"not source-health fields: {bad}")""", 1),
("""        out.append(rec)
        # history update""",
"""        hv = health.get((ent, day))
        if hv:
            import dataclasses as _dc
            rec = _dc.replace(rec, **hv)
        out.append(rec)
        # history update""", 1),
])
edit("tools/assemble_parity.py", [
("""claims = {(r.user_id, r.day): r.benign_change for r in recs if r.benign_change}
events = render_all(recs, BASE)
asm = assemble(events, BASE, context=ctx, registries=regs, claims=claims)""",
"""claims = {(r.user_id, r.day): r.benign_change for r in recs if r.benign_change}
from umbra_core.assemble import HEALTH_FIELDS  # noqa: E402
USE_HEALTH = "--no-health" not in sys.argv
health = ({(r.user_id, r.day): {f: getattr(r, f) for f in HEALTH_FIELDS} for r in recs}
          if USE_HEALTH else None)
events = render_all(recs, BASE)
asm = assemble(events, BASE, context=ctx, registries=regs, claims=claims, health=health)""", 1),
("""cmp_fields = [f for f in core_fields if f not in NOT_REPRESENTABLE]""",
"""cmp_fields = [f for f in core_fields if f not in NOT_REPRESENTABLE
              or (USE_HEALTH and f in HEALTH_FIELDS)]""", 1),
("""    again = assemble(ev, BASE, context=ctx, registries=regs, claims=claims)""",
"""    again = assemble(ev, BASE, context=ctx, registries=regs, claims=claims, health=health)""", 1),
])
print("ok")
