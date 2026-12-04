import pathlib
p = pathlib.Path("umbra_core/signals.py"); s = p.read_text(encoding="utf-8")
old = "def source_health_for_day(rec, gap, degraded_days) -> dict:"
new = ("def source_health_for_day(rec, gap, degraded_days=frozenset(), *,\n"
       "                          outage_day: int | None = None) -> dict:")
assert s.count(old) == 1; s = s.replace(old, new)
old2 = "    if isinstance(degraded_days, int):\n        degraded_days = (degraded_days,)\n"
new2 = ("    outage_day: pre-v14 keyword for a single degraded day, kept for\n"
        "    compatibility; merged into degraded_days.\n" if False else "") + \
       "    if isinstance(degraded_days, int):\n        degraded_days = (degraded_days,)\n" \
       "    if outage_day is not None:\n        degraded_days = tuple(degraded_days) + (outage_day,)\n"
assert s.count(old2) == 1; s = s.replace(old2, new2)
s = s.replace("    synthetic collector outage day). An int is accepted as one day.\n",
              "    synthetic collector outage day). An int is accepted as one day;\n"
              "    outage_day is the pre-v14 keyword for one day, still accepted.\n")
p.write_text(s, encoding="utf-8", newline="\n"); print("ok")
