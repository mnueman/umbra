"""v10 diagnostic (not scored): endpoint detection on the scored world
with ONLY the detectors a source set can run (source_map.capability).
Non-runnable detectors' findings are dropped; the LOGGING channel is
off when its receipt inputs are missing. Same world, same gates, same
budget. Answers: what does onboarding a given source set actually buy?"""
import json, sys
from types import SimpleNamespace
sys.path.insert(0, sys.argv[1])
from umbra_val import validate as V
from umbra_val.config import DEFAULT as cfg
from umbra_val.detectors import DetectorBank
from umbra_val.generate import generate
from umbra_val.source_map import SCENARIOS, capability

names = sys.argv[2:] or ["all_detectors"] + list(SCENARIOS)
_e, recs, reg = generate(cfg)
orig_score_day, orig_gap = DetectorBank.score_day, V.GapModel.score
out = {}
for name in names:
    if name == "all_detectors":
        keep, gap_live = None, True
    else:
        cap = capability(SCENARIOS[name])
        keep = {d for d, v in cap["per_detector"].items() if v["runnable"]}
        gap_live = cap["logging_channel_live"]
    def sd(self, rec, ev, multi_raw=None, _k=keep):
        fs = orig_score_day(self, rec, ev, multi_raw=multi_raw)
        return fs if _k is None else [f for f in fs if f.detector_id in _k]
    DetectorBank.score_day = sd
    V.GapModel.score = orig_gap if gap_live else (lambda self, *a, **k: SimpleNamespace(score=0.0))
    run = V.score_all(recs, reg, cfg)
    bt = V.backtest(run, recs, cfg)
    out[name] = {k: bt[k] for k in ("cases", "cases_per_day", "precision_day",
                                     "recall_entity", "recall_day", "false_benign")}
    out[name]["recall_by_attack_type"] = {k: v for k, v in bt["recall_by_attack_type"].items() if not k.startswith("cov_")}
    out[name]["detectors_on"] = "all" if keep is None else len(keep)
    out[name]["logging_channel"] = gap_live
    print(name, json.dumps(out[name], sort_keys=True), flush=True)
print(json.dumps(out, sort_keys=True))
