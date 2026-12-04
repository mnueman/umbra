"""P-PERIMWIRE criterion 4 (PREREG-v14-ADDENDUM-10): api.detect_events on
the rendered scored perimeter world returns the perimeter cases that
build_cases gives on P(world). The world renders to ~5.1M events, so they
reach detect_events through a PerimeterAssembler fed day by day (the
streaming entry point declared in ADDENDUM-11). Also checked: engines_run,
schemas.validate_case on every perimeter case, and that two runs with
different within-day event orders give the same output_sha256.

Usage, from code/:  python tools/perim_api_parity.py <out.json>
"""
from __future__ import annotations

import json
import random
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from umbra_core.api import detect_events, perimeter_entity  # noqa: E402
from umbra_core.perim_assemble import PerimeterAssembler  # noqa: E402
from umbra_core.perimeter import build_cases, score_findings  # noqa: E402
from umbra_core.schemas import validate_case  # noqa: E402
from umbra_val.perimeter import generate_perimeter  # noqa: E402
from umbra_val.render_perimeter import (BASE_DATE, Renderer, perimeter_inputs,  # noqa: E402
                                        projected_world)

SEED = 20261130


def run_api(gen: dict, shuffle_seed: int):
    inputs = perimeter_inputs(gen)
    asm = PerimeterAssembler(BASE_DATE, inputs)
    for d, evs in Renderer(gen).days():
        random.Random(shuffle_seed * 100003 + d).shuffle(evs)
        asm.add_day(d, evs)
    return detect_events([], BASE_DATE, {}, perimeter=inputs, perimeter_events=asm)


def main(argv: list) -> int:
    t0 = time.time()
    gen = generate_perimeter(SEED)
    pw = projected_world(gen)
    exp = build_cases(pw, score_findings(pw))
    exp_view = [(perimeter_entity(c["key"]).id, perimeter_entity(c["key"]).kind, c["day"],
                 float(c["risk"]), tuple(c["channels"]), tuple(c["families"])) for c in exp]
    out1 = run_api(gen, 1)
    out2 = run_api(gen, 2)
    pc = [c for c in out1.cases if c.engine == "perimeter"]
    got_view = [(c.entity.id, c.entity.kind, c.day, c.risk, c.channels, c.families) for c in pc]
    problems = {c.case_id: validate_case(c) for c in pc if validate_case(c)}
    res = {
        "prereg": "PREREG-v14-ADDENDUM-10.md criterion 4 (+ ADDENDUM-11 streaming)",
        "seed": SEED, "cases_expected": len(exp_view), "cases_api": len(got_view),
        "cases_equal": exp_view == got_view,
        "first_differences": [list(map(str, x)) for x in
                              [p for p in zip(exp_view, got_view) if p[0] != p[1]][:5]],
        "engines_run": list(out1.manifest.engines_run),
        "perimeter_in_engines_run": "perimeter" in out1.manifest.engines_run,
        "validate_case_problems": problems,
        "output_sha256_order1": out1.manifest.output_sha256,
        "output_sha256_order2": out2.manifest.output_sha256,
        "order_independent_output": out1.manifest.output_sha256 == out2.manifest.output_sha256,
        "verdicts": dict(sorted({v: sum(1 for c in pc if c.verdict and c.verdict.verdict == v)
                                 for v in {c.verdict.verdict for c in pc if c.verdict}}.items())),
        "surfaced_via": dict(sorted({s: sum(1 for c in pc if c.surfaced_via == s)
                                     for s in {c.surfaced_via for c in pc}}.items())),
        "perimeter_findings": sum(1 for f in out1.findings if f.engine == "perimeter"),
        "seconds": round(time.time() - t0, 1)}
    res["pass"] = (res["cases_equal"] and res["perimeter_in_engines_run"] and not problems
                   and res["order_independent_output"])
    Path(argv[1]).write_text(json.dumps(res, indent=1, sort_keys=True) + "\n", encoding="utf-8",
                             newline="\n")
    print(json.dumps({k: res[k] for k in ("cases_expected", "cases_api", "cases_equal",
                                          "order_independent_output", "pass", "seconds")}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
