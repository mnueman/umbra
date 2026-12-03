"""P3: re-run the near-miss and adjacency tuners (they read RANGE_TUNED,
whose values did not move, but score_all changed under P3).
"""
import json

from umbra_val.config import (ADJACENCY_GRID_HASH, ADJACENCY_WINDOW,
                              DEFAULT, NEAR_MISS_GRID_HASH, NEAR_MISS_WINDOW)
from umbra_val.tune_range import tune_adjacency, tune_near_miss

if __name__ == "__main__":
    nm = tune_near_miss(DEFAULT)
    print("near-miss frozen:", NEAR_MISS_WINDOW, "best:", nm["best"],
          "hash identical:", nm["grid_hash"] == NEAR_MISS_GRID_HASH)
    print("near-miss rows:", nm["rows"])
    adj = tune_adjacency(DEFAULT)
    print("adjacency frozen:", ADJACENCY_WINDOW, "best:", adj["best"],
          "hash identical:", adj["grid_hash"] == ADJACENCY_GRID_HASH)
    print("adjacency rows:", adj["rows"])
    with open("tune_p3_nm_adj.json", "w") as f:
        json.dump({"near_miss": nm, "adjacency": adj}, f, indent=2, sort_keys=True)
