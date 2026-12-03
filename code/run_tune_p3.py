"""P3 range re-freeze: run the full gate grid with the P3 change in
place and save every row. Compare against the frozen RANGE_TUNED.
"""
import json

from umbra_val.config import DEFAULT, RANGE_GRID_HASH, RANGE_TUNED
from umbra_val.tune_range import tune

if __name__ == "__main__":
    out = tune(DEFAULT)
    with open("tune_p3.json", "w") as f:
        json.dump(out, f, indent=2, sort_keys=True)
    print("old RANGE_TUNED:", RANGE_TUNED)
    print("old grid hash:", RANGE_GRID_HASH)
    print("new best:", out["best"])
    print("new grid hash:", out["grid_hash"])
    print("n_configs:", out["n_configs"], "n_feasible:", out["n_feasible"])
    print("frozen values still win:",
          {k: out["best"][k] for k in RANGE_TUNED} == RANGE_TUNED)
    print("grid hash identical:", out["grid_hash"] == RANGE_GRID_HASH)
    rows = sorted(out["rows"], key=lambda r: (-r["precision_day"], -r["recall_entity"]))
    print("top 8 rows:")
    for r in rows[:8]:
        print(" ", r)
    old_row = [r for r in out["rows"]
               if all(r[k] == v for k, v in RANGE_TUNED.items())]
    print("old frozen row under P3:", old_row)
