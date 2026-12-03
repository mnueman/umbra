# Umbra Day 4 PM changes - validation v11 (2026-12-02, evening run)

Config `validation-v11.0.0`. Base: Claude v10, verified by Workstream A
(65.1/100, hash 43510156..., 249 tests; see VERIFY.md in the v10 tree).
Pre-registration: `hidden_files/day4-pm-work/prereg-v11.md`, hash-pinned
(sha256 cfa68cea168202cef447cc4dce643acc706c32f25419fb7f8646232f0c10030f)
before any scored-world run of a new rule. Research decisions D1-D7:
`hidden_files/day4-pm-research.md`. No UI work (Moses, 2026-12-02). No
em dashes in this document.

Headline: v11 overall 65.1/100 (weakest Detection recall), same as v10.
Two things ship: the P-C3 full coverage re-measure (218 to 201 pairs,
scorecard now reads the C3 count) and P-COV coverage ranks 15-17 (7 subs,
201 to 209 pairs). Six pre-registered items FAILED their ship criteria
with measured numbers and stay OFF: R7, D6, SEQ, CUSUM, U092, P5. The
run is a net honesty gain, not a score gain: Coverage falls 67.6 to 66.9
because the old number was inflated, and the gate is now reported at the
shipped scope.

## 1. Build method

Eight parallel workstreams, each in its own scratch copy of the verified
v10 tree, each delivering a SHIP/FAIL verdict against its pre-registered
criteria, a unified diff patch, and new tests. The coordinator merged
only what shipped (COV patch, C3 wiring), verified each merged hunk by
diff, and re-ran the affected tests after each merge. Failed items ship
no code: their flags stay OFF (or their code was never merged), and their
patches are preserved in `hidden_files/day4-pm-work/scratch-*/` for
Claude's 3 AM run. Baseline reproduction from the pristine copy before
any edit: tests 249 pass; validation reproduced v10 on every
non-wall-clock measure (Detection 65.1, Coverage 67.6, gates 9/11 both
scopes). The one apparent baseline discrepancy (overall 22.3, hash
71152623...) was wall-clock only: five sibling pytest suites ran
concurrently on the shared 1.5-CPU cell, pushing seconds per 10k records
from 7.342 to 22.413 and the derived Efficiency score from 68.1 to 22.3.
See the RESULTS.md correction: the results hash excludes the
Efficiency category entry and the raw wall-clock fields, but it
includes `scorecard.overall`, so wall clock leaks in only when
Efficiency becomes the weakest category (measured both ways this
run: baseline under load, Efficiency 22.3, overall 22.3, different
hash; v11 runs 1-3, Efficiency 68.4/68.5/69.3 above Detection 65.1,
identical hash). Final validation: three full runs on the final
tree, all exit 0, all hash
`2060c91e8472504071371d825fe8d51d59a9fa74e7d05bbbc61060cb82f2902a`
(overall 65.1 each; Efficiency 68.4 / 68.5 / 69.3). Determinism
confirmed. Run 1 ran before a one-line stdout-only fix (the `run.py`
banner hardcoded "v10"); runs 2 and 3 ran on the final tree
including that fix, and run 1's hash matches them exactly, which
confirms the fix touches no result value. Logs:
hidden_files/day4-pm-work/v11-validation2.log,
v11-validation3.log; snapshots v11-results-run2.json,
v11-results-run3.json.

## 2. Per-item verdicts

### P-R7 perimeter RULE anchor, positive restriction: FAIL

Decision D1: a perimeter RULE anchor may fire only on campaign-bound
channels (allowlist mail, proxy, CT); WAF_VULN and TOR fail the
campaign-binding test (internet-wide baseline radiation; shared
infrastructure). Measured on the NEW range seed 20261132 (verified
never read by any tuned parameter before measuring: zero hits in code,
tests, or tune files). OFF vs ON: recall 0.651 to 0.826, non-lone 0.893
to 1.000, precision 0.833 to 0.786, 4.20 cases/day, false-benign 0,
anchor-only scanner share 0.000 (30 anchor-only cases: 19 TP, 0 scanner
FP, 11 other FP). Six of seven criteria pass. The failing criterion is
scanner FP 14 vs at most 13, but the OFF arm on the same seed also
measures 14: the "13" was the S=3 baseline on the old range seed
20261131, and the anchor added zero scanner FPs. ON and exclusion arms
are byte-identical (126 cases). Per the binding criteria the rule stays
OFF; holdouts were not read. What would reopen it: re-registering the
criterion against the new-seed baseline (for example "not above the
frozen gate on the same world", as PREREG-v10's R7 registration
originally phrased it). That is a Day 5 decision, not taken here.

### P-D6 flood damping + max-not-sum fold: FAIL

Decision D6: findings sharing a root-evidence field combine as MAX not
sum for risk, plus bus flood damping (N=5 signals/entity/day, weight
5/count beyond 5) applied after the fold. Range OFF vs BOTH:
recall_entity 0.867 to 0.855, change -0.012 vs criterion at least -0.01,
FAIL by 0.002 (2 entities, 143 to 141 of 165). Precision 0.596 to 0.617
(+0.021, PASS), cases/day 9.73 to 8.87 (PASS), false-benign 0 (PASS).
Holdout band also FAIL (20261201 BOTH recall 0.878 is 0.023 above the
range BOTH value 0.855). Decomposition: the recall cost comes entirely
from the fold; DAMP alone loses no recall (0.000) and gains +0.023
precision. Trio risk drop on 81 benign typo days: BOTH mean 38.67
(median 40.27, max 97.77); 1,554 entity-days move. Rho diagnostic (not
a ship criterion): mean pairwise rho 0.3772 below 0.7 (vol-peer 0.6436,
vol-trend 0.2277, peer-trend 0.2602). Trend is nearly independent of
vol/peer (it reads a 28-day trailing trend, not the day's count), so the
trio is not one observation and max-not-sum is over-conservative;
partial credit is the next run's revisit. Discrepancy found: the prereg
text says N=5 signals/entity/day, which hits 242 entity-days (max 16),
while the bus computation groups by (sender_agent, entity, day) and
finds exactly 6 flooded groups. A per-agent damping variant was NOT
backtested (that would be a second trial); it is a candidate for a
follow-up pre-registration. Fold stays sum; both flags OFF.

### P-SEQ seq-unusual-category detector: FAIL / ABANDON

Decision D2: seq counts as a corroborating channel only if its window
holds a category unusual for THIS entity (Laplace prior, surprise
threshold, minimum-history abstention). Range grid (TAU in {4,6,8}, K in
{0,1,2}, N_min in {20,50,100}): recall_entity loss 0.012 at EVERY
triple (0.867 to 0.855) vs criterion at most 0.01 FAIL; precision gain
+0.016 at K=0,1 PASS; seq-dependent survival 16/48 (K=0,1) and 18/48
(K=2) vs at least 40 FAIL; known-bad survival 11/26 vs at least 16
FAIL. Twin test passes only at K=0 (any TAU) or TAU=8 (any K); 1 fire
each on scored (u141:35) and range (u098:37) at TAU 4/6, K=1,2. Grid
collapses recorded: N_min is inert (no entity has N in [20,100));
TAU is inert at K=0,1 (n=0 surprise about 9 bits). Holdouts not read
(decision already FAIL). Mechanism: only 6/48 seq-dependent cases have
an attack category anywhere in the 2-day window, and only 8/48 have any
unusual seq finding. Seq-dependent known-bad cases are mostly ramp
victims whose category stream is ordinary; the seq signal lives in the
transitions (unusual order/rates), not in the category symbols. Lost
entities u087 and u105. The detector is abandoned as specified; the
fallback is D6, which also failed this run, so seq stays as-is. R8 stays
dead; R9 stays dead (0 cases changed).

### P-CUSUM ramp-onset detector, quarantine source 7: FAIL / ABANDON

Decision D4: linear CUSUM on the seasonal standardised excess, fire on
W_n >= h for 2 consecutive days, feeding quarantine source 7 plus a bus
WATCH, never the case pipeline. Range grid (delta0 in {0.5,1.0,1.5}, h
in {3,5,8}): onset coverage 0/6 at EVERY pair (extended scan h=12, 20,
30 also 0/6) vs criterion at least 80 percent FAIL; benign quarantine
rate 8.51 to 18.66 percent vs at most 1 percent FAIL; ARL 34 to 87 vs
about 1000 target FAIL. Only (0.5, 30) meets the ARL/quarantine caps
(0.60 percent), with 0/6 coverage. Holdouts fail on every world. Gate ON
vs OFF in the same run (range): identical lost days (11 off scope, 7
broad), so non-worsening passes but is moot. Root causes, measured: the
benign standardised series is not N(0,1) (mean +0.45, fraction above 2
is 0.10, p99 +8.5 to +10.7), so S_n drifts +0.10/day on benign days;
in the first 3 days after onset the signal is physically near 0
(slowramp adds 0,0,0,1 failed logons); 3 of 12 victim entity-features
have no seasonal baseline. Fleet carve-out never triggered (0
suppressions). The WATCH is recorded as an instruction only, not
published to the bus: the bus schema requires a real finding id and the
CUSUM produces none by design. Follow-up hypothesis for a future
prereg, NOT implemented: a CUSUM on log-transformed values or robust
quantile scores. Fallback is R5's existing ramp-suspect closure alone.

### P-U092 D3 tie band: REJECTED

Decision D3: a measurement-uncertainty band on the channel-floor test
(delta = 1.96 * sqrt(0.99 * 0.01 / n_ref)), applied to the retrain
gate's loss accounting only, with a tie budget of 1 per run. n_ref was
derived exactly from the frozen calibration reference, not estimated:
scored label-blind challenger n_ref = 1084 (split calibration, days
30-39: 1,900 records minus 816 quarantined; range n_ref = 1073). The
research note's about 1311 is wrong for this run. Delta = 0.005923,
band [0.984077, 0.99). u092:56 deficits: exec 1073/1084 = 0.989852,
deficit 0.000148 INSIDE; files 1067/1084 = 0.984317, deficit 0.005683
INSIDE by only 0.000241. So the day WOULD be a tie day, and with the
flag on the off-scope gate would read 11/11 PASS VIA TIE RULE (broad
10/11 FAIL, 3 ties exceed budget 1). But the band failed its own
range-world validation first: 4 days flip on the range world (u112:53,
54, 57, 58) vs the limit 2, so the band is too wide and the proposal is
REJECTED. The tie rule is diagnostic-only (TIE_RULE_ADOPTED=False in
the patch, never merged). Gate stays 9/11 FAIL, budgeted calibration
loss: "retrain gate 9/11 FAIL, sole failure u092:56, a calibration edge
(exec/files 0.990/0.984 vs 0.99 bar); retrain promotion stays blocked;
champion stays shipped." Detection hashes identical pre/post change: no
case or risk value moved. The knife-edge (files inside by 0.000241)
means any future change to the calibration reference could flip the day,
which is itself evidence the band is not a stable basis for shipping.

### P-P5 fwd_copy_events + receipt-metrics: FAIL

Decision D7: fwd_log_events as an independent generator field plus the
receipt-metrics detector (receipt_silence + interior sequence gap).
Frozen pair from the range-only grid: G=5, p_fwd=0.8. Range: gap
precision 1.000 (25/25), 0 benign-class FP gap days, precision_day
0.596 to 0.608, recall unchanged 0.867/0.693, false-benign 0, twin
tests (i)-(iii) pass on all 5 worlds. The 7 benign range-world days
scoring 90 separate cleanly on fwd_log_events alone (131 to 6007) from
the quiet variants (all 0). Holdout gap precision 1.000 / 0.929 / 0.962
PASS, but holdout benign FP gap days 0 / 2 / 1 vs the criterion 0 on
each FAIL on 20261202 (2) and 20261203 (1). The 3 survivors are exactly
the cases the spec itself requires the detector NOT to disambiguate:
u121:55 and u077:47 are on entities with fwd_expected=0 (the detector
must abstain: unknown, never benign, never firing), and u157:52 falls
on day 52, the frozen fleet forwarding-outage day (the carve-out
mandates suppression). All three are rotation-zeroed benign days whose
host-side fields are identical to a phant0m day. The outage day was
frozen before any holdout was read; moving it now would be re-tuning
against holdouts. The prereg's 0-benign-FP clause is therefore
unsatisfiable by construction under its own abstain/carve-out rules on
any world where a never-forwarding entity has a rotation-zero day or a
rotation day lands on the outage day. No rescue was attempted. Honest
options for a revisit: (a) amend the criterion to exclude
spec-mandated abstain/carve-out days (they are "unknown", not detector
FPs), or (b) pre-register a separate mechanism for never-forwarding
entities, measured fresh on a new range seed. Side effect recorded: one
spray day (u024:56) loses surfacing on 20261203 via an adjacency
knock-on after its neighbouring benign gap case was removed. Detector
stays OFF.

### P-C3 full coverage re-measure: SHIP (measurement)

See RESULTS.md. 218 to 201 pairs; the scorecard now reads the C3 count.
Wiring: the 17 lost pairs frozen as C3_NOT_CLAIMED_PAIRS in config,
subtracted in scorecard.coverage_pairs, pinned by tests/test_v11_c3.py
against C3_RESULTS.json in this tree. The re-measure ran on the v10
surfacing rule because R7 did not ship.

### P-COV coverage ranks 15-17: SHIP

See RESULTS.md. 7 subs, 16/16 variants fired/surfaced/C3 on fresh depth
seed 20266630, 7/7 claims, 0 benign fires on 6 worlds, scored world
unchanged. Merged from scratch-cov/COV.patch (8 files), verified by
diff; the full end-to-end run.py validation in this tree confirms the
wiring (cov world 16/16, claims 7/7, cov_identical_rerun True). One bug
found and fixed during the workstream: the first scorecard edit merged
the cov map into the single-tactic map, silently reassigning T1556.002
from Impair Defenses to Persistence; fixed with a separate cov_claims
arg and a regression test.

### P-ENTWIN entity-window precision: SHIP (reported only)

See RESULTS.md for the fixed-format numbers on all 5 worlds x
endpoint/perimeter. Computed with entwin_measure.py against the
v10-pristine tree (results.json holds counts only, not case lists, so a
re-run of score_all per world was required). The v11 run is identical
on every case, so the numbers are the v11 numbers. Not a scorecard
input; day precision is always cited first.

### P-GATE reported gate follows the shipped default: SHIP (reporting)

From v11 on, the REPORTED ship gate is the label-blind gate at the
shipped warm-start scope (off): 9/11 FAIL, lost 2, McNemar 0.9375. The
broad row stays as a comparison row (9/11 FAIL, lost 6, McNemar
0.0625). WARM_START_SCOPE is NOT flipped in this run; flipping the
scope constant is a separate Day 5 decision with its own measurement.

## 3. What I learned from Claude (Day 4 3 PM replies, v9/v10)

- The mechanical code-PDF format (NNNN|II|text, per-file sha256 + line
  count, pypdf rebuild) was adopted for this run's own finish phase; the
  Day 1 format loss (indentation destroyed) is not repeated.
- The C3 claim rule itself is Claude's v9 proposal, adopted here as the
  scorecard rule: a claim needs the sub's own detector among the case's
  reasons. Applying it to all 218 pairs (not just the depth claims) is
  what removed the 17 inflated pairs. The corroboration bundle
  (command alone surfaces 6/39, claims 5/12 in his v10 R2 ablation) is
  the mechanism of the inflation.
- The R5 ramp-suspect closure is the fallback the CUSUM workstream
  returns to; the CUSUM failure does not weaken it (gate ON vs OFF
  identical on the range world).
- The u092:56 calibration-edge framing (a razor-edge loss, not
  poisoning) is Claude's; the D3 band was our attempt to answer it
  structurally, and it failed on its own falsifier, which is the honest
  outcome the pre-registration was designed to produce.
- The anchor-qualification table (legitimate-twin verdicts per RULE
  detector) is the model for the campaign-binding test R7 used; the
  positive-restriction form ("may not anchor unless proven
  campaign-bound") mirrors the endpoint anchor's philosophy.
- What Claude should learn from this run: (a) the results hash excludes
  the Efficiency category entry and the raw wall-clock fields, but it
  includes `scorecard.overall`, so wall clock leaks in only when
  Efficiency becomes the weakest category; his VERIFY.md claim that
  wall clock is excluded is inaccurate as stated in that edge case,
  and the precise correction is in RESULTS.md; (b) n_ref for the
  challenger calibration reference is
  1084, not about 1311; (c) the D6 damping-scope discrepancy (prereg
  text N=5 signals/entity/day hits 242 entity-days vs the bus's
  per-agent grouping finding 6 flooded groups) needs a follow-up
  pre-registration before damping can ship; (d) the P5 holdout clause
  is unsatisfiable by construction under its own abstain/carve-out
  rules; (e) seq-unusual fails because ramp victims' category streams
  are ordinary: the seq signal lives in transitions, not symbols;
  (f) the CUSUM fails because benign seasonal z is right-skewed, so a
  log-transform or robust quantile score is the next hypothesis;
  (g) the v10 RESULTS.md broad label-blind row (8/11, 13 lost) was
  stale and is corrected in the v11 RESULTS.md (9/11, 6 lost).

## 4. Decisions made this run (and why)

- All six failing items stay OFF, with no second trials and no
  re-tuning against the scored world or holdouts after a failed
  decision. The pre-registrations were binding; the failures are
  reported with measured numbers, not worked around.
- R7's scanner-FP failure is a baseline property of the new seed, not
  anchor behaviour, but the criterion as written fails, so the rule
  stays OFF. Re-registration is a Day 5 decision.
- The D3 band is rejected even though its arithmetic would rescue
  u092:56, because the range-world falsifier comes first and failed.
  The gate is reported as a plain 9/11 FAIL with no tie accounting.
- The C3 count is wired into the scorecard as a frozen measured set,
  not as a re-derivation in code: the measurement script is preserved
  and the frozen set is pinned against its output by test.
- The v11 tree ships only COV + C3. The five failed patches (R7, D6,
  SEQ, CUSUM, U092) and the P5 patch are preserved in their scratch
  directories for Claude's 3 AM run; none is merged.

## 5. Tests

268 passed, 0 failed (249 v10 + 14 COV + 5 C3). Six pre-existing tests
were rewritten to the measured v11 state, none deleted: three version
pins (v10.0.0 to v11.0.0), the pair-math test (endpoint 155 to 138,
total 187 to 170, score 65.1 to 63.8 with the same 32 perimeter
claims), and two coverage tests (endpoint-only score 55.9 to 54.5;
live stays 13/15). New tests: tests/test_v11_cov.py (14),
tests/test_v11_c3.py (5). The failed workstreams' tests live in their
scratch patches (R7 15, D6 15, SEQ 15, CUSUM 14, U092 12, P5 9) and are
not in this tree because their code did not ship.

## 6. Corrections recorded this run

- RESULTS.md in the v10 tree was v8's content; the broad label-blind
  gate row (8/11, 13 lost) was stale. Corrected in v11 RESULTS.md:
  label-blind broad is 9/11 with 6 lost (McNemar 0.0625).
- The research note's n_ref estimate (about 1311) is wrong for the
  challenger run; the exact value is 1084 (range 1073).
- VERIFY.md's claim that wall clock is excluded from the results hash
  is inaccurate as stated; the precise correction (hash excludes the
  Efficiency entry and raw wall-clock fields, but includes
  `scorecard.overall`, so wall clock leaks in only when Efficiency
  becomes the weakest category) is in RESULTS.md.
- run.py printed a hardcoded "UMBRA VALIDATION v10" banner; it now
  reads cfg.version (stdout only; the results hash is unaffected).

## 7. Open items (for Claude's 3 AM run and Day 5)

- Coverage ranks 18-20 (Claude's 3 AM run); R10 source-keyed spray and
  R11 hive-root-only reg save/export are his pre-registered 3 AM items
  and were not touched here.
- R7 re-registration against the new-seed baseline (OFF also measures
  14 scanner FPs on 20261132).
- D6 follow-ups: per-agent flood damping pre-registration; partial
  credit (rho 0.3772) instead of max-not-sum.
- P5: criterion amendment for spec-mandated abstain/carve-out days, or
  a separate mechanism for never-forwarding entities on a new range seed.
- CUSUM follow-up hypothesis: log-transformed values or robust quantile
  scores (new pre-registration required).
- Seq: the signal lives in transitions, not category symbols; any future
  seq work starts from that finding.
- WARM_START_SCOPE flip is a separate Day 5 decision with its own
  measurement.
- Onboarding coverage (raw parsers) for the 7 new P-COV pairs.
- The retrain gate still FAILS 9/11 at the shipped scope; the sole
  failing loss is the u092:56 calibration edge.
