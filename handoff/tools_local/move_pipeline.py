import pathlib, re
v = pathlib.Path("umbra_val/validate.py"); s = v.read_text(encoding="utf-8")
L = s.split("\n")
a = next(i for i, l in enumerate(L) if l.startswith("def score_all("))
b = next(i for i, l in enumerate(L) if l.startswith("def _cfg_with_train("))
c = next(i for i in range(b + 1, len(L)) if L[i].startswith("def "))
# include trailing blank lines up to next def
score_src = "\n".join(L[a:b]).rstrip() + "\n"
cfg_src = "\n".join(L[b:c]).rstrip() + "\n"

def rep(src, old, new, n=1):
    assert src.count(old) == n, (old, src.count(old)); return src.replace(old, new)

core = score_src
core = rep(core, "              warm_start: bool = False):\n",
           "              warm_start: bool = False,\n              confirmed_bad: frozenset = frozenset()) -> dict:\n")
core = rep(core, '''    entry_point is unaffected.
''' if "entry_point is unaffected" in core else '''    is unaffected."""
''', '''    is unaffected.

    confirmed_bad: (entity, day) keys an analyst confirmed malicious. They
    never train a baseline, a calibration reference or the gap model, and
    they seed the quarantine's confirmed source. The core reads no label;
    a deployment passes its case dispositions here."""
''')
core = rep(core, '''        quarantine = build_quarantine(records, cfg_fit, cfg_fit.train_start,
                                      cfg_fit.train_days)''',
'''        quarantine = build_quarantine(records, cfg_fit, cfg_fit.train_start,
                                      cfg_fit.train_days,
                                      confirmed_bad=confirmed_bad)''')
core = rep(core, '''    baselines = Baselines(cfg_fit).fit(records, prior=prior,''',
'''    baselines = Baselines(cfg_fit).fit(records, confirmed_bad=confirmed_bad,
                                       prior=prior,''')
core = rep(core, "    bank = DetectorBank(baselines, cfg_fit).fit(records, quarantine=quarantine)",
           "    bank = DetectorBank(baselines, cfg_fit).fit(records, quarantine=quarantine,\n"
           "                                                confirmed_bad=confirmed_bad)")
core = rep(core, "    gap_model = GapModel(cfg_fit).fit(records, cfg_fit.baseline_version)",
           "    gap_model = GapModel(cfg_fit).fit(records, cfg_fit.baseline_version,\n"
           "                                      confirmed_bad=confirmed_bad)")
core = rep(core, "    from umbra_core.triage import reevaluate_triage_queue\n",
           "    from .triage import reevaluate_triage_queue\n")
header = '''"""umbra_core.pipeline: the end-to-end endpoint scoring pipeline.

score_all fits frozen baselines, detectors and the LOGGING gap model on
the train window, scores every test entity-day, aggregates per-entity
risk, applies the corroboration gate and the daily case budget, and
triages each surfaced case. Pure function of its inputs: same records,
registries, config and confirmed_bad give the same output, byte for byte
(wall-clock elapsed_s aside).

Moved here from umbra_val.validate in v14 (P-SPLIT); the harness keeps a
wrapper of the same name that supplies generator labels for its oracle
arms and attaches labels to the returned cases.
"""
from __future__ import annotations

import time
from collections import Counter, defaultdict

from .config import DEFAULT, Config
from .detectors import DetectorBank
from .features import Baselines
from .logging_channel import (GapModel, clears_last_7d_by_key,
                              fleet_gap_fractions, fleet_tamper_by_day)
from .quarantine import build_quarantine
from .risk import build_cases
from .triage import triage_case

AUTO = "auto"  # score_all default: build the window quarantine itself


'''
pathlib.Path("umbra_core/pipeline.py").write_text(header + core + "\n\n" + cfg_src, encoding="utf-8", newline="\n")

wrapper = '''def score_all(records, registries, cfg: Config = DEFAULT,
              train_days: int | None = None, train_start: int | None = None,
              prior: Baselines | None = None, quarantine=AUTO,
              warm_start: bool = False, confirmed_bad=None):
    """Harness wrapper around umbra_core.pipeline.score_all.

    confirmed_bad None (every pre-v14 caller) means the oracle arm: every
    labelled known-bad record counts as analyst-confirmed, exactly the
    pre-v14 behaviour. Returned cases (and the shadow and triage-queue
    lists) carry known_bad / attack_type for the scorers."""
    from umbra_core import pipeline as _pipeline
    from .labels import confirmed_from_labels
    from .risk import label_case
    if confirmed_bad is None:
        confirmed_bad = confirmed_from_labels(records)
    run = _pipeline.score_all(records, registries, cfg, train_days=train_days,
                              train_start=train_start, prior=prior,
                              quarantine=quarantine, warm_start=warm_start,
                              confirmed_bad=confirmed_bad)
    rbk = {(r.user_id, r.day): r for r in records}
    for k in ("cases", "shadow", "triage_queue"):
        run[k] = [label_case(c, rbk) for c in run[k]]
    return run


from umbra_core.pipeline import _cfg_with_train  # noqa: E402,F401  (re-export)
'''
L2 = L[:a] + wrapper.split("\n") + [""] + L[c:]
v.write_text("\n".join(L2), encoding="utf-8", newline="\n")
print("moved", b - a, "+", c - b, "lines")
