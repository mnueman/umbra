# Umbra Validation v13 - Results (Day 5 AM, 2026-12-03)

Config `validation-v13.0.0`. Seed 20261130, range seed 20261131, new range
seed 20261132 (R7B only), new spray range seed 20261133 (P-SPRAY only).
200 entities x 60 days; train 0-29, test 30-59.
Two full runs produced identical results hashes excluding wall clock:
`af49f4cca3630487e7810263eff2cb3ec49bbe4a6dac900d2da3f8b15af79d9c`
(runs 1 and 2; see the determinism note below). 305 tests pass,
0 fail.
No em dashes in this document (Moses's standing rule). Every number below
is measured; the full run record is `umbra_val/results.json` in this tree.
Changes and reasons: DAY5-AM-CHANGES.md.

Overall is the weakest category, never an average.

## v13 scorecard, v12 vs v13 side by side

| Category | v12 (Claude) | v13 |
|---|---|---|
| Detection recall | 65.1 (endpoint min 0.848, perimeter min 0.651) | 82.6 (endpoint min 0.848, perimeter min 0.826) |
| False-benign rate | 100.0 (0 over 295 known-bad triaged) | 100.0 (0 over 314 known-bad triaged) |
| Case budget | 100.0 (11.6/day) | 100.0 (9.6 endpoint + 3.93 perimeter = 13.53/day) |
| Determinism / replay | 100.0 | 0.0 (FAILED: range_tuning_replay) |
| Efficiency | 68.0 (this VM) | 57.0 (4.16 LLM/case, 8.779 s/10k) |
| Coverage | 66.9 (15/15, 209/618) | 67.2 (15/15, 212/618) |
| Precision at budget | 100.0 (min 0.543) | 100.0 (min over worlds 0.492) |
| Adversarial | 100.0 | 100.0 |
| Auto-clear safety | 100.0 (OFF, 0 closures, 6/13 reasoned bad) | 100.0 (OFF, 0 closures, 6/13 reasoned bad) |
| Log-source agnostic | 72.7 | 72.7 (real OpenSSH check NOT RUN, file absent) |
| **Overall** | **65.1** (weakest Detection recall) | **0.0** (weakest Determinism / replay) |

Overall is 0.0 because the weakest-category rule zeroes it on the
Determinism failure. That is fail-closed by design, and it hides real
progress: Detection recall rose 65.1 to 82.6 (perimeter scored recall
0.651 to 0.826 from the R7B anchor; endpoint min unchanged at 0.848),
Coverage 66.9 to 67.2, and the retrain gate rows are unchanged in
shape (9/11 FAIL at every scope). The cost is also real: Precision min
fell 0.543 to 0.492 and Efficiency 68.0 to 57.0, both from the
multiday layer (more cases, slower scoring).

## Determinism failure (the 0.0), exactly

`score_determinism` returns 100 only if EVERY determinism check
passes; one failure zeroes the category. The single failing check is
`range_tuning_replay`. Frozen grid hash (config.py `RANGE_GRID_HASH`,
computed on the pre-multiday tree):
b76b463e43e2f2ea9c7c86cfdd1ba3c31645a7ab6287d87557d5d9933917f27e.
Rerun grid hash on the v13 tree:
acce7c940874730a1534e6402a8e0292d9e82c2829ab5e5745c5aab96f5a4a27.
`grid_hash_identical: false`. Frozen VALUES still win: rerun best is
t_surface 35.0, min_channels 3, channel_min_pct 0.99, t_critical 25.0,
identical to the frozen values (`frozen_values_still_win: true`;
near-miss frozen still wins too). What moved is the grid's MEASURED
outputs: the rerun best row reads precision_day 0.544, recall_entity
0.867, recall_day 0.693, cases/day 10.67, against the frozen grid's
0.596 / 0.867 / 0.693 / 9.73. That is the multiday layer legitimately
changing the range world: same recall, lower precision, more cases.
The frozen grid was computed on the v12 tree without multiday, so the
replay correctly reports that the world changed. Everything else in
the determinism suite PASSES: byte-identical rerun (288 cases, 0 byte
diffs), cross-process hashseed identical, frozen baseline replay
identical, LLM-output replay identical, perimeter identical rerun,
depth identical rerun, cov identical rerun, impair identical rerun,
seed-pinned retrain. In-run stability check: run_a_hash ==
run_b_hash, identical true. Diagnosis: stale frozen pin, not
nondeterminism. The fix is a conscious re-freeze of
`RANGE_GRID_HASH` on the v13 tree, which is a change to a frozen,
versioned constant and was NOT done in this run: updating a frozen
baseline without a pre-registered item would be adjusting the
measurement to fit the result. It is the first pre-registered item
for the Day 5 PM run (P-REFREEZE).

## Efficiency note

Efficiency 57.0 is min(LLM 100.0 from 4.16/case vs cap 7.0, time 57.0
from 8.779 s/10k vs target 5.0 s). The multiday layer adds scoring
work per entity-day (rolling windows over 5/7-day histories), so wall
time per 10k records rose from about 7.3 s (v12) to 8.779 s. The
results hash excludes raw wall-clock fields AND the Efficiency entry
itself (hash rule v2, Claude v12), but it does NOT exclude
`scorecard.overall`, which is the weakest category. Wall clock leaks
into the hash through exactly one path: a slowdown large enough to
make Efficiency the weakest category changes `overall`, and the hash
follows. Here Efficiency 57.0 is above the weakest category
(Determinism 0.0), so `overall` stayed 0.0 and both runs hashed
identically. The hash is stable under ordinary load variation; it is
not stable under heavy concurrent load on a shared cell (Day 4 PM
correction, unchanged).

## v13 backtest (scored world, days 30-59)

288 cases (v12: 258; multiday adds 30), 9.6 cases/day, precision_day
0.538 (v12: 0.601), precision_entity 0.883, recall_entity 0.855 (154
entities), recall_day 0.618, false_benign 0, auto_cleared 0. LLM calls
4.16/case. Gap exception: 33 cases, gap precision 0.788, 0 on the
outage day. Stealth recall: exception ON 3/3 vs OFF 2/3.

Per-world values (D3): endpoint recall [scored 0.855, 20261201 0.878,
20261202 0.873, 20261203 0.848]; endpoint precision [scored 0.538,
20261201 0.517, 20261202 0.492, 20261203 0.520]; perimeter recall
[scored 0.826, 20261201 0.826, 20261202 0.844, 20261203 0.835];
perimeter precision [scored 0.839, 20261201 0.813, 20261202 0.869,
20261203 0.777]. Holdout cases/day 10.0 / 10.23 / 9.8, all floors
pass. Holdout known-bad entities 164 / 165 / 164; false-benign 0 on
all three.

## v13 perimeter (span S=3, R7B anchor ON)

Gate {t_surface 20.0, min_channels 2, channel_min_pct 0.95} replay OK.
Precision 0.839, recall_campaign 0.826, non-lone 1.000, 3.93
cases/day, false_benign 0, claimed 35, robust 35, unclaimed [],
identical_rerun True. Perimeter holdouts: 20261201 p 0.813 re 0.826
cpd 4.1 claimed 35; 20261202 p 0.869 re 0.844 cpd 4.07 claimed 35;
20261203 p 0.777 re 0.835 cpd 4.33 claimed 35.

## v13 worlds

Depth (Execution/Credential Access, seed 20266430): variants 40/40
fired 40 surfaced 40; claims 19/19; twin test PASS (0 benign fires
on all 6 worlds); backtest 386 cases, 12.87/day, precision 0.552,
recall_entity 0.899, recall_day 0.732, false_benign 0; identical
rerun True. Impair (seed 20266530): variants 39/39 fired 39 surfaced
38 C3 38; claims 12/12; twins planted 25 non-vacuous True, benign
fires 0 on all 6 worlds; no-bundle arm fired 39 surfaced 8 C3 7
claims 6; backtest 342 cases, 11.4/day, precision 0.55,
recall_entity 0.788, recall_day 0.651, false_benign 0; identical
rerun True. Cov (ranks 15-17, seed 20266630): variants 16/16 fired
16 surfaced 16 C3 16; claims 7/7; twins planted 10 non-vacuous True,
benign fires 0 on all 6 worlds; identical rerun True.
ADV:llm_triage_abort (T1685.007): checked 668, auto-closed 0,
downgraded 0, escalated 668, records intact 668, all LLM calls 1864
with records 1864 intact 1864, SHIP; T1608.007 claimed False. Signal
bus: 9032 signals (CORROBORATE 7474, ESCALATE 288, GATE_DECISION
288, RESPONSE_REQUEST 288, WATCH 694), risk replay identical True on
6000 entity-days, double-count audit PASS, watch hit rate 0.052,
flooded groups 3, retracts 0, threads 171. SOAR dry-runs: P1/P2/P3
tier2 0, tier1-no-rollback 0, human-only-reachable 0.

## v13 retrain gate rows (checked against results.json)

Ship gate is 11/11; anything less is FAIL. All four rows are 9/11
FAIL. The failing checks in every row are check 1 (lost known-bad)
and check 1b (lost entities); all other checks pass.

- Label-blind, off scope: 9/11 FAIL, lost 2. Non-ramp lost: u092:56
  (cov_T1098_003). Ramp-tail lost: u144:59 (ledger-captured). Check
  1b: 1 entity (u092). McNemar 2c: 0.9375 PASS. Check 3 precision
  0.52 PASS. Check 4: 11.25/day PASS. Challenger recall_entity
  0.822 vs champion 0.831. Quarantine entries 1137, required 741,
  missing 0, leaked 0. Undetected attack days in training: 0.
- Label-blind, broad scope: 9/11 FAIL, lost 6. Non-ramp lost:
  u092:56. Ramp-tail lost: u144:59 plus u166:55, u166:56, u166:57,
  u166:58 (slowramp; budget 2, exceeded). McNemar 2c: 0.0625 PASS.
  Check 3 precision 0.507 PASS. Check 4: 10.75/day PASS.
- Shipped scope: 9/11 FAIL, lost 6. Identical to the broad row,
  because WARM_START_SCOPE is still "broad" in the v13 config
  (P-WARM not applied). This is the row the config ships, and it is
  the broad row, not the off row.
- Oracle (for comparison): 9/11 FAIL, lost 2 (u092:56 plus u144:59).
  McNemar 0.9375 PASS. Check 3: 0.52 PASS. Check 4: 11.25/day PASS.
- Retrain gate v3 (8 checks): 6/8 pass, FAIL.
- Warm-start lost known-bad days: off 2, broad 6, narrow 6 (shipped
  scope broad, gate FAIL).
- D15 human-approval fallback takes effect (CUSUM family closed):
  retrain promotion requires a human approval recorded in the run
  log; the champion stays shipped.

## v13 coverage (scorecard vs C3)

Scorecard Coverage: 67.2 (212/618): endpoint 138 plus perimeter 35
plus depth 39. Depth 39 is 19 depth-world claims plus 12 impair
claims plus 7 cov claims plus 1 double-tactic pair (T1556.002
claimed under both Impair Defenses and Persistence;
scorecard.py coverage_pairs counts it under both tactics). C3
re-measure: 204 pairs, 66.5: endpoint 138 plus perimeter 35 plus
depth 31 (19 plus 12). The C3 script's pairs_after does not add the
cov world's 7 claims (the cov world was not re-run by this C3) or
the double-tactic pair, so it reads 8 pairs below the scorecard.
The same 8-pair gap existed in v12 (scorecard 209 vs C3 201), so it
is a counting-definition difference, not a v13 regression. Both
numbers are reported; the scorecard number is the scored one. C3
log: day5-am-work/logs/c3_measure_v13.log; C3_RESULTS.json in this
tree.

## v13 changes (summary; detail in DAY5-AM-CHANGES.md)

SHIP: R7B perimeter anchor (amended criterion, holdouts pass),
MULTIDAY evasion layer (triple 20/5/10). FAIL, do not merge:
AGNOSTIC (5666 disagreements), SPRAY (surfacing, not detector),
BEACON-PERSIST (RSS twin 5/5), RQ-CUSUM (onset 0/6, family closed),
SYSMON (no OCSF registry class; two subs revoked in v19.2), COV19,
COV20. NOT ATTEMPTED: COV18 rank 18 (safety policy refused the file
write; no retry). P-WARM: FAIL per the prereg criterion (reverted;
flip changes the shipped gate row lost 6 to 2 and therefore the
hash; criterion demanded an unchanged hash, unsatisfiable as
written for a scope flip). See DAY5-AM-CHANGES.md.
