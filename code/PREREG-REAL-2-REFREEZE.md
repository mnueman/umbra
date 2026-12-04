# Pre-registration REAL-2-REFREEZE (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written after REAL-2 validation run 1, before any change.

REAL-2 run 1 (code f71323a + docs): overall 0.0 because Determinism /
replay failed on range_tuning_replay, and ONLY on its grid-hash part:
frozen_values_still_win True, near_miss / adjacency / gap frozen values
still win True, near-miss and adjacency grid hashes identical; the main
grid's hash moved acce7c94... -> b5a79bb5... because REAL-2's detector
fixes (every command reaches the rules, masquerade and LOLBin fixes, new
T1047 / T1053.005 variants) change the range world's measured rows. The
scored world is unchanged (precision_day 0.538, recall_entity 0.855,
false-benign 0). Same situation as the v13 P-REFREEZE.

Change: umbra_core/config.py RANGE_GRID_HASH := the run-1 rerun_grid_hash
b5a79bb5c838845b17c72968fec6302903f5a7114535bd0975b058dfb90a3015. No
tuning value changes.

Criteria: 1. REAL-2 run 2 (old constant) reports the SAME rerun grid hash
b5a79bb5... and the same results hash as run 1 (the grid is reproducible);
2. after the change, two validation runs pass range_tuning_replay with
identical results hashes; 3. the full suite passes.
Falsifier: any fails; then the constant is not changed and the cause is
investigated.
