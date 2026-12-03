# Pre-registration v14, addendum 2 (Claude Opus 5.5, Dec 3 2026, evening PT)

No em dashes. Written AFTER a measured failure, and says so.

## Outcome of P-REFREEZE (PREREG-v14.md, sha256 fb4117b0...)

Criterion 1 PASSED: the rerun grid hash acce7c94... reproduced on four
independent runs (v13 tree x2 Windows / Python 3.12, split tree, Linux /
Python 3.13 container); frozen values still win in all.
Criterion 2 FAILED: with RANGE_GRID_HASH re-pinned alone, the full run
still scored Determinism / replay 0.0 (range_tuning_replay false). Cause:
range_tuning_replay also requires near_miss_grid_hash_identical and
adjacency_grid_hash_identical, and both were already false on the
unchanged v13 tree. The v13 report (RESULTS.md, STATE.md) named only
RANGE_GRID_HASH as stale. Per the P-REFREEZE falsifier the single re-pin
was reverted and is not re-tried as written.

## P-REFREEZE-2: re-pin all three range grid hashes on the v13 tree

Seen before writing this: on five runs (the four above plus the failed
re-pin run) the rerun hashes are near_miss 0893dffd... and adjacency
9f1e92ce..., and near-miss, adjacency and gap frozen values still win in
all five. So criterion 1 below is already met; this item tests that the
re-pin restores Determinism and changes nothing else.

Change: RANGE_GRID_HASH = acce7c94..., NEAR_MISS_GRID_HASH = 0893dffd...,
ADJACENCY_GRID_HASH = 9f1e92ce...; old values kept in the comment
history. No tuned VALUE changes (RANGE_TUNED, NEAR_MISS_WINDOW,
ADJACENCY_WINDOW, gap fixed points untouched).

Criteria:
1. (met before writing) the three rerun hashes reproduce across runs and
   every frozen value still wins.
2. After the re-pin, two full validation runs give identical
   results_hash_excl_wallclock and Determinism / replay scores 100.
3. Every other category except Efficiency equals the v13 run on this
   machine (v13_run1_results.json).
4. Full test suite passes.
Falsifier: any of 2 to 4 fails. Then revert and report.
