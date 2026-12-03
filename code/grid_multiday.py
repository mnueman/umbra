"""P-MULTIDAY grid + baselines (range world only).

1. Evasive-set baseline on the base detectors (multiday OFF): fit the
   bank on the range world + evasive records and score each evasive
   instance's final day with score_day. Counts instances with any
   base-detector finding on the final day.
2. Multiplier grid on the range world: compute_multiday fire counts
   split by the firing day's ground truth (known_bad test day or not).
"""

import sys
from dataclasses import replace

sys.path.insert(0, ".")

from umbra_val.config import DEFAULT
from umbra_val.detectors import DetectorBank
from umbra_val.features import Baselines
from umbra_val.generate import generate
from umbra_val.multiday import compute_multiday
from umbra_val.quarantine import build_quarantine
from measure_multiday import (RANGE_SEED, build_evasive, build_bait,
                              EVASIVE_EXPECT)


def evasive_baseline():
    cfg = replace(DEFAULT, seed=RANGE_SEED)
    _, records, _ = generate(cfg)
    ev = build_evasive()
    all_recs = records + [r for rs in ev.values() for r in rs]
    q = build_quarantine(all_recs, cfg, cfg.train_start, cfg.train_days)
    base = Baselines(cfg).fit(all_recs, quarantine=q)
    bank = DetectorBank(base, cfg).fit(all_recs, quarantine=q)
    final_day = {"EV-SCAN-V": 36, "EV-SCAN-V2": 36, "EV-EXFIL-SLOW": 34,
                 "EV-EXFIL-CHUNK": 34, "EV-CLONE-SLOW": 34,
                 "EV-CLONE-ZIP": 34, "EV-BRUTE-SLOW": 34, "EV-BEACON-JIT": 34}
    user_of = {"EV-SCAN-V": "u911", "EV-SCAN-V2": "u912",
               "EV-EXFIL-SLOW": "u913", "EV-EXFIL-CHUNK": "u914",
               "EV-CLONE-SLOW": "u915", "EV-CLONE-ZIP": "u916",
               "EV-BRUTE-SLOW": "u917", "EV-BEACON-JIT": "u918"}
    by_key = {(r.user_id, r.day): r for r in all_recs}
    out = {}
    for name in EVASIVE_EXPECT:
        rec = by_key[(user_of[name], final_day[name])]
        fs = bank.score_day(rec, [0])
        out[name] = sorted({f.detector_id for f in fs})
    caught = sum(1 for v in out.values() if v)
    print("evasive baseline (base detectors, final day):", out)
    print("evasive baseline caught:", caught, "/8")
    return out


def grid():
    cfg0 = replace(DEFAULT, seed=RANGE_SEED)
    _, records, _ = generate(cfg0)
    by_key = {(r.user_id, r.day): r for r in records}
    print("triple exfil/scan/clone: total fires, on known-bad test days,"
          " on benign test days, distinct benign entities")
    rows = []
    for e in (5, 10, 20):
        for s in (2, 3, 5):
            for c in (3, 5, 10):
                cfg = replace(cfg0, multiday_enabled=True,
                              multiday_exfil_mult=float(e),
                              multiday_scan_mult=float(s),
                              multiday_clone_mult=float(c))
                fs = compute_multiday(records, cfg)
                bad = sum(1 for f in fs
                          if by_key[(f["user_id"], f["day"])].known_bad)
                benign = len(fs) - bad
                ben_ent = len({f["user_id"] for f in fs
                               if not by_key[(f["user_id"], f["day"])].known_bad})
                det = {}
                for f in fs:
                    det[f["detector_id"]] = det.get(f["detector_id"], 0) + 1
                rows.append((e, s, c, len(fs), bad, benign, ben_ent, det))
                print(f"  {e}/{s}/{c}: total {len(fs)} bad {bad} "
                      f"benign {benign} benign_entities {ben_ent} {det}")
    return rows


if __name__ == "__main__":
    mode = sys.argv[1] if len(sys.argv) > 1 else "grid"
    if mode == "baseline":
        evasive_baseline()
    else:
        grid()
