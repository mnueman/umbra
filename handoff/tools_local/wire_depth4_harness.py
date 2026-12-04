"""Thread P-DEPTH4 measured claims through the scorecard and run.py."""
import pathlib


def edit(path, pairs):
    p = pathlib.Path(path)
    s = p.read_text(encoding="utf-8")
    for old, new, n in pairs:
        c = s.count(old)
        assert c == n, (path, old[:80], c)
        s = s.replace(old, new)
    p.write_text(s, encoding="utf-8", newline="\n")


edit("umbra_val/scorecard.py", [
    ("def coverage_pairs(perimeter_claims=(), depth_claims=(), cov_claims=()) -> dict:",
     "def coverage_pairs(perimeter_claims=(), depth_claims=(), cov_claims=(),\n"
     "                   depth4_claims=()) -> dict:", 1),
    ("    the function body.\"\"\"",
     "    the function body.\n"
     "    depth4_claims (v14, PREREG-v14-ADDENDUM-4 P-DEPTH4): Discovery,\n"
     "    Lateral Movement, Collection and Impact subs CLAIMED by the depth4\n"
     "    world's measured C3 rule (umbra_val.depth4.measure). Each depth4 sub\n"
     "    belongs to exactly one tactic (umbra_core.depth4.TACTIC_OF_DEPTH4).\"\"\"", 1),
    ("    depth |= {(t, sub) for sub, ts in TACTIC_OF_COV_EXTRA.items()\n"
     "              if sub in cov_claims for t in ts}\n",
     "    depth |= {(t, sub) for sub, ts in TACTIC_OF_COV_EXTRA.items()\n"
     "              if sub in cov_claims for t in ts}\n"
     "    from umbra_core.depth4 import TACTIC_OF_DEPTH4\n"
     "    depth |= {(TACTIC_OF_DEPTH4[sub], sub) for sub in depth4_claims}\n", 1),
    ("def score_coverage(perimeter_claims=(), depth_claims=(), cov_claims=()) -> tuple[float, str]:",
     "def score_coverage(perimeter_claims=(), depth_claims=(), cov_claims=(),\n"
     "                   depth4_claims=()) -> tuple[float, str]:", 1),
    ("    cp = coverage_pairs(perimeter_claims, depth_claims, cov_claims)\n    tactic_part",
     "    cp = coverage_pairs(perimeter_claims, depth_claims, cov_claims, depth4_claims)\n"
     "    tactic_part", 1),
    ("                    cov: dict | None = None,\n                    onboarding: dict | None = None) -> dict:",
     "                    cov: dict | None = None,\n                    onboarding: dict | None = None,\n"
     "                    depth4: dict | None = None) -> dict:", 1),
    ("                                      (cov or {}).get(\"claims\", ()))\n",
     "                                      (cov or {}).get(\"claims\", ()),\n"
     "                                      (depth4 or {}).get(\"claims\", ()))\n", 1),
])

edit("umbra_val/run.py", [
    ("def agent_table(bt, perim, run=None, depth=None, impair=None, cov=None) -> list:",
     "def agent_table(bt, perim, run=None, depth=None, impair=None, cov=None,\n"
     "                depth4=None) -> list:", 1),
    ("                        (cov or {}).get(\"claims\", ()))\n    rows = {t:",
     "                        (cov or {}).get(\"claims\", ()),\n"
     "                        (depth4 or {}).get(\"claims\", ()))\n    rows = {t:", 1),
    ("    depth_scored = dict(depth)\n",
     "    # v14 P-DEPTH4 (PREREG-v14-ADDENDUM-4): Discovery / Lateral Movement /\n"
     "    # Collection / Impact depth world, measured twice (the canonical dumps\n"
     "    # must match), plus the evasion table. Its claims travel separately.\n"
     "    from umbra_val.depth4 import evasion_table as d4_evasion\n"
     "    from umbra_val.depth4 import measure as d4_measure\n"
     "    depth4 = d4_measure(cfg, worlds=_worlds)\n"
     "    depth4_2 = d4_measure(cfg, worlds=_worlds)\n"
     "    depth4[\"hash\"] = _dj(depth4)\n"
     "    det_checks[\"depth4_identical_rerun\"] = depth4[\"hash\"] == _dj(depth4_2)\n"
     "    depth4[\"evasion\"] = d4_evasion()\n"
     "    depth_scored = dict(depth)\n", 1),
    ("                           cov=cov,\n                           onboarding=onboarding)",
     "                           cov=cov,\n                           onboarding=onboarding,\n"
     "                           depth4=depth4)", 1),
    ("        \"cov_world\": cov,\n",
     "        \"cov_world\": cov,\n        \"depth4_world\": depth4,\n", 1),
    ("        \"agents\": agent_table(bt, perim, run, depth, impair, cov),",
     "        \"agents\": agent_table(bt, perim, run, depth, impair, cov, depth4),", 1),
])
print("harness wired")
