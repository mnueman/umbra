import pathlib
import sys

p = pathlib.Path(sys.argv[1])
t = p.read_text(encoding="utf-8")
new5e = pathlib.Path(r"C:\Users\okori\umbra\tools_local\sec5e.md").read_text(encoding="utf-8")
s = t.index("## 5e. The perimeter engine: an integration task")
e = t.index("## 6. Configuration")
t = t[:s] + new5e + "\n" + t[e:]

old = """api.detect_events runs the ENDPOINT and AGNOSTIC engines. The PERIMETER
engine is reachable through umbra_core.perimeter with a world you build
(section 5e); it is not behind detect_events yet."""
assert t.count(old) == 1, "front-door paragraph"
t = t.replace(old, """api.detect_events runs the ENDPOINT and AGNOSTIC engines, and the
PERIMETER engine when it is given PerimeterInputs (section 5e).""")

oldbox = """     │   features.Baselines.fit (train window)          │ PERIMETER ENGINE         │
     │   detectors.DetectorBank.fit/score_day           │ (PRec via ocsf.web_to_   │
     │   multiday windows                               │  perimeter /             │
     │   logging_channel.GapModel                       │  auth_to_perimeter)      │"""
assert t.count(oldbox) == 1, "diagram"
t = t.replace(oldbox, """     │   features.Baselines.fit (train window)          │ PERIMETER ENGINE         │
     │   detectors.DetectorBank.fit/score_day           │ perim_assemble (events   │
     │   multiday windows                               │  -> PRec per actor-day)  │
     │   logging_channel.GapModel                       │ perimeter.score / build  │""")

row = "| `perimeter.py` | Perimeter engine: Reconnaissance / Resource Development / network-side detectors over per (key, day) `PRec`s, span cases. |"
assert t.count(row) == 1, "module row"
t = t.replace(row, row + "\n| `perim_assemble.py` | Perimeter events to the perimeter engine's `PRec` records (`assemble_perimeter`, streaming `PerimeterAssembler`), `PerimeterInputs`, `ServiceCatalog` (public defaults), the frozen DGA / entropy / beacon definitions. |")
p.write_text(t, encoding="utf-8", newline="\n")
print("ok")
