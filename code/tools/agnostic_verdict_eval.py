"""P-AGNVERDICT measurement (PREREG-v14-ADDENDUM-12). From code/:

    python tools/agnostic_verdict_eval.py <out.json>

Criterion 1: every agnostic case api.detect_events returns (on every
evaluation source, events from the approved mapping) carries a VerdictV1
that passes validate_case with auto_clear "disabled".
Criterion 2: no case on a labelled attack entity-day is benign_explained.
Reported: verdict x truth over every case of the evaluation. Labels are
read only after the verdicts are computed.
"""
from __future__ import annotations

import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from umbra_core import agnostic as A  # noqa: E402
from umbra_core import infer as I  # noqa: E402
from umbra_core.api import detect_events  # noqa: E402
from umbra_core.schemas import validate_case  # noqa: E402
from umbra_val import sources_synth as S  # noqa: E402
from umbra_val.agnostic_eval import _ent_match  # noqa: E402

SEED = 20261205


def main(argv: list) -> int:
    src = S.all_sources(SEED)
    first = S._day(S.TEST_DAYS[0])
    table, per_source, c1_problems, n_api_cases = Counter(), {}, {}, 0
    benign_on_attack = 0
    for name, (text, labels) in sorted(src.items()):
        m = I.scan(text, name)["mapping"]
        ev = I.apply_mapping(text.splitlines(), m, approval=I.mapping_hash(m))["events"]
        mt = A.match(ev)
        cs = A.cases(A.run(ev, first, mt["on"]))
        verdicts = [A.verdict(c, frozenset(), None) for c in cs]       # no registries here
        lab = {(l["entity"], l["day"]) for l in labels}                 # labels read after
        rows = Counter()
        for c, v in zip(cs, verdicts):
            truth = "attack" if any(_ent_match(e, c["entity"]) and d == c["day"] for e, d in lab) else "other"
            rows[(v["verdict"], truth)] += 1
            table[(v["verdict"], truth)] += 1
            if truth == "attack" and v["verdict"] == "benign_explained":
                benign_on_attack += 1
        per_source[name] = {f"{k[0]}|{k[1]}": n for k, n in sorted(rows.items())}
        # base_date: the Monday at or before (first scored day - train_days),
        # so the API's scored window (train_days ..) covers the source's
        # test days (trial 1 used 2026-11-02 and scored nothing).
        from datetime import date, timedelta
        from umbra_core.config import DEFAULT
        b0 = date.fromisoformat(first) - timedelta(days=DEFAULT.train_days)
        base = (b0 - timedelta(days=b0.weekday())).isoformat()
        out = detect_events(ev, base, {})
        for c in out.cases:
            if c.engine != "agnostic":
                continue
            n_api_cases += 1
            probs = validate_case(c)
            if c.verdict is None:
                probs.append("no verdict")
            elif c.verdict.auto_clear != "disabled":
                probs.append("auto_clear " + c.verdict.auto_clear)
            if probs:
                c1_problems[c.case_id] = probs
    mal = {t: table[("malicious", t)] for t in ("attack", "other")}
    res = {"prereg": "PREREG-v14-ADDENDUM-12.md", "seed": SEED,
           "criterion1": {"agnostic_cases_via_api": n_api_cases, "problems": c1_problems,
                          "pass": n_api_cases > 0 and not c1_problems},
           "criterion2": {"benign_explained_on_attack": benign_on_attack, "pass": benign_on_attack == 0},
           "reported_verdict_by_truth": {f"{k[0]}|{k[1]}": n for k, n in sorted(table.items())},
           "reported_per_source": per_source,
           "reported_malicious_on_attack_share": round(mal["attack"] / (mal["attack"] + mal["other"]), 3)
           if sum(mal.values()) else None}
    Path(argv[1]).write_text(json.dumps(res, indent=1, sort_keys=True) + "\n", encoding="utf-8",
                             newline="\n")
    print(json.dumps({k: res[k] for k in ("criterion1", "criterion2", "reported_verdict_by_truth",
                                          "reported_malicious_on_attack_share")}, default=str)[:1500])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
