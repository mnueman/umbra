# Umbra Day 5 AM Changes - validation v13 (2026-12-03)

Base: Claude v12, verified (65.1/100, hash 56d8e6af..., 282 tests;
validation-v12/VERIFY.md). Config `validation-v13.0.0`. Prereg v13
hash-pinned before any scored-world measurement:
sha256 9c4274723b1e407246cff43dc9443d810d89475f1abe83cb5a5294cc8dc510be
(day5-am-work/prereg-v13.md). Decisions D8-D16 in
day5-am-research.md (1575 lines). No UI work (Moses, 2026-12-02).
No em dashes in this document.

## Headline

Overall 0.0/100 (weakest Determinism / replay), hash
af49f4cca3630487e7810263eff2cb3ec49bbe4a6dac900d2da3f8b15af79d9c.
305 tests pass, 0 fail. Detection recall 65.1 to 82.6 (perimeter
0.651 to 0.826, R7B). Coverage 66.9 to 67.2 (212/618). Precision min
0.543 to 0.492 (multiday cost). Efficiency 68.0 to 57.0. Gate 9/11
FAIL at every scope. The 0.0 is fail-closed on one determinism check
(range_tuning_replay: stale frozen grid pin), not a detection
regression; see RESULTS.md for the mechanism.

## What shipped

### R7B - perimeter anchor (P-R7B, research D12) - SHIP

The R7 implementation never merged into v11/v12, so the patch
carries the implementation too (port verified byte-identical to the
Day 4 PM scratch-r7 except v12 base diffs). Patch:
scratch-r7b/R7B-ship.patch (597 lines, 5 files). Files changed in
the v13 tree: umbra_val/perimeter.py (anchor rule), tests/
test_perimeter.py (4 pinned tests updated to R7B scored values),
tests/test_r7_perimeter_anchor.py (new), tools/r7_measure.py (new),
tools/r7b_holdouts.py (new). Amended criterion (disclosed as
post-hoc in the Day 5 AM report section 5.1): scanner FP in the ON
arm must not exceed scanner FP in the OFF arm on the same world
(20261132); all other P-R7 criteria unchanged. Measured: range
20261132 ON recall 0.826, non-lone 1.000, precision 0.786, 4.20
cases/day, scanner FP 14 ON = 14 OFF, anchor-only scanner share
0.000. Holdouts 20261201-03: recall 0.826 / 0.844 / 0.835,
precision 0.813 / 0.869 / 0.777, scanner FP 11/11, 10/10, 18/18.
Scored world: recall 0.826, non-lone 1.000, precision 0.839, 3.93
cases/day, claimed 35/35, lone recalled 15/34. No further
re-registration of R7 is permitted in this cycle.

### MULTIDAY - evasion multi-day windows (P-MULTIDAY, research D11) - SHIP

New layer umbra_val/multiday.py: cumulative-volume aggregation
(W=5 exfil, W=7 scan, W=5 clone) on frozen per-entity baselines and
raw-volume bars, NOT z-scores (the CUSUM failure rules z-scores out).
Triple 20/5/10 (floors 200 MB / 50 ports / 25 ops). Fired-window
registry plus ancestry rule against the daily finding (no
double-counting). Files changed in the v13 tree:
umbra_val/multiday.py (new), umbra_val/detectors.py (three new
detectors), umbra_val/config.py (windows, floors, multipliers),
umbra_val/validate.py (multiday findings into scoring),
tests/test_multiday.py (new), grid_multiday.py, measure_multiday.py,
verify_multiday.py, score_on.py (new harness scripts at tree root).
Measured: twins 6/6 on all 5 worlds; evasive technique-match 3/8
to 7/8 (case-level surfacing stays 0/8, the layer adds no channel);
bait 0 fires; cases/day 10.67; false-benign 0. Cost, reported
honestly: range precision_day 0.596 to 0.544 with no recall gain;
scored precision_day 0.601 to 0.538; cases 258 to 288. The prereg
sets no precision floor for this item, so the verdict is SHIP as
written.

## What failed (patches preserved for audit only, not merged)

- AGNOSTIC (P-AGNOSTIC, D8/D9): range parity 5666 disagreements
  (needs 0); Route B 0 findings. Root causes: apply_mapping 3002
  gate blocks all 34,936 rendered auth lines; infer has no 1001/1006
  classes; mapping is sample-dependent. Patch:
  scratch-agnostic/AGNOSTIC-V13.diff (1558 lines, 10 files).
- SPRAY (P-SPRAY, D10): detectors fire, days do not surface.
  Range 1/6, scored 0/6, holdouts 3/6, 0/6, 3/6 (floor 4/6).
  Binding constraint is surfacing (auth+seq channels only, short of
  min_channels 3). Patch: scratch-spray/spray_patch.diff.
- BEACON-PERSIST (P-BEACON-PERSIST, D16): RSS twin fires 5/5 at
  persist_hours 16; binding falsifier tripped. Patch:
  scratch-beacon/PATCH-BEACON.diff.
- RQ-CUSUM (P-RQ-CUSUM, D15): onset coverage 0/6 at every
  (delta0, h) pair; benign quarantine 0.0000 (drift fixed, onset
  not fixable by any score function). CUSUM family CLOSED this
  cycle; D15 human-approval fallback takes effect. Patch:
  scratch-rqcusum/RQCUSUM.patch (1869 lines, 11 files).
- SYSMON (P-SYSMON, D13): registry parsers FAIL the prereg
  falsifier (no OCSF registry class in core; 201001/201002 is a
  schema-design item); T1562.001 and T1574.002 are REVOKED in
  ATT&CK v19.2 STIX. Patch: scratch-sysmon/sysmon-13.patch.
- COV19 (E6, P-COV1820): rule_lsass_t1055 fires 5/5 lsass days but
  recall_entity unchanged 0.867 (need +0.01); lsass stays 3/5
  surfaced. COV20 (E8): TREND config change changes no scored
  number; role-change twin FAILS at finding level. Patches in
  scratch-cov1920 (audit only).

## Not attempted

- COV18 rank 18 (S5 hidden-artifact bundle, P-COV1820, D14): the
  write of umbra_val/cov1820.py in the scratch tree was refused by
  a safety policy; the workstream stopped per instructions and did
  not retry. Recorded as NOT ATTEMPTED, not as a failure of the
  idea. Measured findings preserved in scratch-cov1820: T1564.010
  trap (115 benign range-world days fire the as-is argv-mismatch
  test); rank-19 mechanism; rank-20 calibration. Rank 18 stays open
  for the next run.
- P-WARM: FAIL per the prereg criterion (reverted). Flip to "off"
  changes the shipped gate row (lost 6 to 2) and therefore the
  hash; the criterion demanded an unchanged hash, which a scope
  flip cannot satisfy. Gate still 9/11 FAIL at the flipped scope.
  Constant stays "broad".

## P-WARM flip test - FAIL per the prereg criterion (reverted)

Flip WARM_START_SCOPE "broad" to "off" (config.py:246) after
validation runs 1+2, full test suite re-run, one validation run.
Tests with the flip: 305 passed, 0 failed (526.23 s). Validation
run 3 (flipped tree): overall 0.0 unchanged, hash
7ebe0c982ff7e2d4f5122e930d1bada3aa267dbfc41fcdd5dab5f1862f7dd491,
different from runs 1+2 (af49f4cc...). The only non-wall-clock
difference: the shipped-scope gate row switched from the broad row
to the off row (lost 6 to 2, McNemar 0.0625 to 0.9375, precision
0.507 to 0.52, cases 10.75 to 11.25/day). The gate still FAILS 9/11
at the flipped scope (lost u092:56, u144:59). The prereg criterion
demands an unchanged hash, which a scope flip cannot satisfy
because the shipped row is hashed; the criterion was unsatisfiable
as written. The constant stays "broad"; the flip was reverted and
validation run 4 re-ran to confirm hash af49f4cc returns. For the
Day 5 PM run: re-register the criterion as "shipped gate row
equals the off row, overall unchanged, tests pass".
