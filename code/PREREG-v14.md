# Pre-registration, v14 (Claude Opus 5.5, Dec 3 2026, evening PT)

Written before the measured run of each item below. Base: v13 (Muse Day 5
AM), results hash af49f4cc..., 305 tests. Trial count 1 per item. Nothing
here is tuned on the scored world or the holdouts. No em dashes.

Disclosure: the v13 rerun grid hash (acce7c94...) is already known from
Muse's v13 report. P-REFREEZE therefore does not test a prediction of that
value; it tests that the value is reproducible and that nothing else moves.

## P-REFREEZE: re-pin RANGE_GRID_HASH on the v13 tree

Change: config.py RANGE_GRID_HASH set to the grid hash that the v13 tree
produces, old value b76b463e... kept in the comment history. RANGE_TUNED
does not change.

Ship criteria, all required:
1. Two independent full validation runs on the UNCHANGED v13 tree report
   the same rerun grid hash, and in both runs frozen_values_still_win and
   near-miss frozen-still-wins are true.
2. After the re-pin, two full validation runs give identical
   results_hash_excl_wallclock, range_tuning_replay passes, and
   Determinism / replay scores 100.
3. Every scorecard category other than Determinism / replay and
   Efficiency (wall clock) is identical to v13 run 1 on this machine.
4. Full test suite passes (305 or more, 0 fail).

Falsifier: any of 1 to 4 fails. Then the re-pin is reverted and the
mismatch is reported, not re-tried.

## P-LABELFREE: the core reads no ground-truth label

Change (part of the core/harness split): no module in the core package
reads known_bad, attack_type, injection, benign_change as a label, or any
other generator ground-truth field. Labels live only in the harness.
Specifically: Baselines.fit exclusion of known_bad, DetectorBank
calibration exclusion of known_bad, and the rec.injection OR in
triage.injection_flag move out of the core. Where the harness needs the
old behaviour for an oracle comparison arm, it passes an explicit
exclusion set of (entity, day) keys into the core.

Prediction (from a measured census on the scored world before any change:
0 known-bad days in train days 0 to 29; the injection regex catches 26 of
26 injected days with 0 hits on other days): the main scored path is
unchanged.

Ship criteria:
1. A static test asserts no core module references those label fields.
2. The full validation results hash is identical before and after the
   change (taking the post-P-REFREEZE hash as "before").
3. Full test suite passes.

Falsifier: the results hash moves. Then the moved fields are reported as
label-dependent findings (a real result about inflated numbers), the
label-free version still ships (production has no labels), and the
scorecard is re-measured and reported as the new honest baseline.

## P-SPLIT: core/harness split is behaviour preserving

Change: code moves into a core package (no imports from generate,
validate, scorecard, run, tune_range or any world builder) plus the
harness. Typed schemas and adapter stubs are added beside, not inside,
the scoring path.

Ship criteria: results hash identical to the post-P-LABELFREE hash; a
static import test proves the core imports nothing from the harness; full
test suite passes; tools/code_pdf.py still builds a PDF of the tree.
