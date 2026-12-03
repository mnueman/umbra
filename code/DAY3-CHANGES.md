# Umbra Validation v5 - Day 3 Changes (2026-12-01)

Config version `validation-v5.0.0`. Seed 20261130 unchanged, range seed
20261131 unchanged. Baseline: Claude's verified v4 tree
(`hidden_files/claude-day2-reply/rebuilt_v4/`, 45.2/100), copied to
`hidden_files/validation-v5/` and re-verified before any change (45.2/100
reproduced, 47 tests passed). Work only in this tree; validation-v3,
validation-v2-claude, and claude-day2-reply are untouched.

Headline, stated plainly: overall **0.0/100**, weakest category
**Auto-clear evidence**. That is the fail-closed design working as
specified, not a detection regression: detection recall rose (0.818
entity recall, precision 0.601) and coverage rose (60.2), but the
benign fast-path triage queue has zero entries on this world, so the
NO-INPUT GUARD scores auto-clear evidence 0 and the weakest-category
rule zeroes the overall. Section 8 below gives the measured causes.
Nothing in this document uses an em dash (Moses's standing rule).

## 1. Frozen config (range-world tuning, fixed point)

Every new lever was tuned ONLY on the range world (seed 20261131),
frozen in config, and replay-checked by run.py on every full run.
The scored world was never used for selection.

| Parameter | v4 frozen | v5 frozen | Grid hash (v5) |
|---|---|---|---|
| t_surface | 30.0 | 35.0 | d12bb9b9... -> f658b303... (see fixed point) |
| min_channels | 3 | 3 | same |
| channel_min_pct | 0.95 | 0.99 | same |
| t_critical | 25.0 | 25.0 | same |
| near_miss_window | 3 | 5 | 962cdc63bdb0eec3bbe5ec83efd3a3d4e48be6d6217948e9ae1c4ecf3a02932e |
| adjacency_window | 0 (not tuned) | 0 (OFF, tuned) | 671bca1222e9a5f5a648c031b8a6e96cfb7d5c7e8bbb2bd1d23748addd4531f4 |
| gap_surface_bar | 70.0 | 70.0 (unchanged, see section 6) | sweep hash dec8e264... (section 6) |
| gap_seq_rollover_max | 4 | 4 (unchanged) | same |
| gap_fleet_suppress_fraction | 0.5 | 0.5 (unchanged) | same |
| fwd_lag_s | (new) | 300 | section 5 |
| carryover_fraction | (new) | 0.0 (OFF) | section 10 |

RANGE_TUNED is now `{t_surface: 35.0, min_channels: 3,
channel_min_pct: 0.99, t_critical: 25.0}`, RANGE_GRID_HASH
`f658b30308430c9f8461cd2b6595379a42971ae11f32a78e7eb60a37bc0171ad`
(v4 was `{30.0, 3, 0.95, 25.0}`, `b5ff8ba9...ddff0`).

Fixed-point iteration (a tuning-order correction found by measurement).
The first tuning pass ran the gate grid with near-miss window 3 and
froze `{35.0, 3, 0.99, 15.0}` (hash d12bb9b9...). Re-running the gate
grid with the frozen near-miss window 5 returned `{35.0, 3, 0.99, 25.0}`
(t_critical 15 -> 25) and a different hash, because the gate grid is
sensitive to the near-miss window. The freeze was therefore redone to a
fixed point: gate `{35.0, 3, 0.99, 25.0}` (hash f658b303...),
near-miss 5 (hash 962cdc63...), adjacency 0 (hash 671bca12...), and a
final re-run of all three reproduces the frozen values and hashes.
run.py replays all four tunings (gate, near-miss, adjacency, gap sweep)
and asserts the frozen values still win and the hashes match; all
replay assertions pass in both full runs.

Freeze completeness correction (found by measurement). The first freeze
updated RANGE_TUNED but not the module constants T_SURFACE,
CHANNEL_MIN_PCT, T_CRITICAL, which is what Config defaults read, so
the scored world would have kept running the old gate (30.0/0.95/25.0)
while RANGE_TUNED said 35.0/0.99/25.0. The constants are now set to the
same values as RANGE_TUNED (T_SURFACE 35.0, CHANNEL_MIN_PCT 0.99,
T_CRITICAL 25.0, MIN_CHANNELS 3), following the v4 pattern where the
two agreed. The fixed-point check above was run after this correction.

Consequence of the stricter gate, measured: the range tuner maximizes
precision subject to entity recall >= 0.85 on the range world, and the
0.99 channel floor buys precision (scored precision 0.361 in v4 ->
0.601 in v5) at the cost of whole attack families on the scored world:
spray 0/6, persist 0/4, privesc 0/4, lsass 0/5 (findings at pct
0.95-0.99 still score risk points but no longer count as channels, so
those days never reach 3 channels). Entity recall is 0.818 on the
scored world (0.855 on the range world, just above the 0.85 floor).
This is the pre-registered tuning rule working as written, not a bug,
but the trade is stated here because it dominates the v5 recall
picture. Excluding the 93 cov_* entities, recall is 0.625 entity /
0.354 day: the coverage detectors carry a large share of v5 recall.

## 2. Coverage depth, ranks 1-12 (the cap: 45.2 -> 60.2 claimed)

Implemented the coverage spec (`hidden_files/day3-work/coverage-spec.md`,
ranks 1-12) in full. Every ATT&CK ID was script-verified against the
v19.2 bundle before claiming it; the draft's counts were corrected per
the spec (C1-C8). Claimed: Stealth 39/118, Persistence 53/91,
Privilege Escalation 53/83; claimed sum 160/475, code-math 60.2,
global claimed 111/475, global-math 55.0. Live agents stay 13/15
(Reconnaissance 0/34 and Resource Development 0/41 stay gaps: they
need external telemetry no detector in this bank can read, and no
coverage is faked for them).

Measured coverage (Claude's rule: a sub counts only if its injected
variant is recalled at least once): **96/97**. The one unmeasured sub
is T1078.002, which is measured from spray days surfacing rather than
from a sub finding, and spray recall is 0/6 at the frozen gate (see
section 1), so no spray day surfaces. The other 96 subs all fired on
their variant days, including the 6 WEAK P2 name-match subs (reported
separately) and the 3 PARTIAL token subs (one footprint, three subs).
T1053.005/T1547.001 (PrivEsc) have no PrivEsc-specific variant day;
their measured status rests on the Persistence-side detector firing,
stated as a limitation in RESULTS.md.

Deviations from the coverage spec, all documented and measured:

- Maps live in `umbra_val/coverage_maps.py`, not `detectors.py`, because
  `generate.py` needs the reverse maps for variant injection and cannot
  import `detectors.py` (detectors imports generate for DayRecord and
  CATEGORIES: circular). Both modules import the same frozen maps, so
  generator and detector can never disagree.
- Variant selection uses a NEW stream rng7 (salt 0xAEED7), not rng5.
  Both specs claimed rng5, but rng5 is already consumed by the gap
  implementation (quiet/lag selection plus fixed 3 draws per record in
  `_v5_extend`); sharing it would shift every per-record rng5 draw and
  change the already-measured quiet-variant flood values and
  archive-noise days.
- Canary re-pass: after the record loop, if any cov victim is a
  fully-quarantined entity (all 30 train days quarantined, so no fitted
  baseline and no rarity counts: a variant day there is unmeasurable by
  construction), generation re-runs once with those entities excluded.
  The set is a train-window property computed before any scoring, not
  scored-world tuning. Root cause found by measurement: T1546.015's
  first victim u134 had all 30 train days quarantined by the MK + Sen
  canary, so `rarity()` on empty counts returned -0.0 and
  rare_persist_artifact never fired. Fully-quarantined entities in this
  world: u075, u134, u144, u158, u175.
- T1027.011 (fileless): the spec says file_mods unchanged, but the
  detector requires file_mods z <= 0.0, which is then a coin flip; the
  first re-selected victim failed on that leg, so a fileless variant day
  writes no files (file_mods = 0). Measured, not assumed.
- T1036.005/T1036.006/T1027.010 variant days also fire T1036.011 (their
  frozen cmdline shapes inherently mismatch argv[0]); the per-sub table
  counts firings on each sub's own variant days only, so cross-fires
  credit nothing extra.
- S3 masquerade uses a cmdline-shape first-seen gate (cmdline != the
  benign shape `"{process} --user {user_id}"`) for T1036.005/T1036.011,
  whose process values are known binaries; E4 z-leg uses 1.645
  (standard-normal 95th pct); T1548.005 is PrivEsc-only and E4-gated and
  emits nothing with the gate closed. All three are interpretations of
  the spec's wording, recorded here because the spec left them implicit.

World: 251 known-bad days / 165 entities (v4: 137/51), from the 93 cov
variant days plus 21 quiet-variant days. v4-vs-v5 world diff: exactly
114 days differ on v4 fields (18 quiet + 3 lag + 93 cov), 0 non-variant
diffs, all 137 v4 known-bad days identical on v4 fields.

## 3. Bromiley gap formula v5.1 (logging_channel.py, generate.py)

Heartbeat independence: VERIFIED in generate.py (gap spec section 1).
`heartbeat_missed` is assigned only as a literal in three scenario
branches of `_v3_extend`, never derived from any log-pipeline field,
and depends only on its own draw `r_restart`, distinct from the volume
and seq draws. Documented assumption: the heartbeat must be transported
independently of the EventLog/WEF/collector path in a real deployment;
if it shares that path, silent_suppression can never fire and must be
disabled via `GAP_SILENT_SUPPRESSION_ENABLED`.

Components (all frozen for the sweep): silent_suppression +50 (vol 0
AND heartbeat alive AND no tamper, expected >= 100),
flood_rollover +40 (vol >= 3x expected AND seq jump over the swept
threshold), log_full +30 (1104/1105), repeat_clear +20, partial_drop
+25 (0 < vol < 0.2x expected). tamper_event widened to
1102/104/1100/7036/6006-without-6005 (new booleans tamper_1102/104/
1100/7036/6006_no_6005 plus clear_tombstone_written). The old
`log_clears > 0` forces `tamper_event = True` coupling bug is fixed:
tamper is set only when the tombstone was written. Rollover explanation
narrowed (jump in range AND volume in [0.5x, 2x] expected AND no
tamper). Explanation precedence is a deterministic if/elif chain
(fleet_outage, recon unexplained, service_stopped, log_full,
maintenance, agent_restart, rollover, collection_failure, unexplained).
Fleet-suppression tamper carve-out: suppress only when NO host that day
has a tamper event. New gap-exception leg 5 (silent_suppression,
flood_rollover, log_full with zero volume, service-stop tamper_silence,
gated on explanation in unexplained/service_stopped/log_full).
evtx_tamper Tier 1 is NOT implemented (needs a new data source);
surgical single-record deletion is unmeasurable by the event-stream
channel and is listed as such in Coverage (RESULTS.md).

Generator variants (new `_v5_extend`, rng5): mimikatz-drop, phant0m,
resize-flood, service-stop, eventlogedit (hidden `evtx_tampered` flag,
gap 0 by design), log-full; 3 victims each, days 32-58, never day 44;
benign 1105 archive noise (0.2%/record, scores 30, never surfaces).

Formula change table (measured GapModel scores on the generated world):

| Variant | Score | Explanation | Notes |
|---|---|---|---|
| mimikatz-drop | 90 | unexplained | silent_suppression 50 + zero_volume 40 |
| phant0m | 90 | unexplained | same shape, log_clears 0 |
| resize-flood | 90 | unexplained | flood 40 + seq 50 |
| service-stop | 100 | service_stopped | tamper_silence 60 + zero_volume 40 |
| log-full | 100 | log_full | silent_suppression 50 + zero_volume 40 + log_full 30, capped 100 |
| eventlogedit | 0 | (none) | invisible by design; miss rate measured from the hidden flag |
| stealth_lag (frozen 300s) | 70 | recon | n_pre 0 at frozen lag |
| stealth_renum | 70 (one day 100) | recon | one day also silent_suppression (weekend low volume) |
| stealth / chain2 | 100 | unexplained | unchanged v4 shapes |
| admin clears | 0 (20 if repeated) | maintenance | repeat_clear only |
| outage day 44 | 70 but suppressed | fleet_outage | 0 exception cases on day 44 |

Spec corrections found by measurement:

- log-full scores **100, not 70** as the gap spec's worked example
  claimed: silent_suppression also fires on a vol-0/heartbeat-alive/
  no-tamper day (40 + 30 + 50, capped 100). The spec's example omitted
  that component.
- log-full needed the `+6 discovery` quiet residue (same pattern as
  renum): a bare-70 gap converts to only 28 risk points, below the 30
  surface bar, so without residue the variant could not test the
  exception path. The pure no-residue shape is still measured in the
  gap-only sweep (section 6).
- phant0m with the silent-suppression flag off scores 40 (only
  zero_volume): the flag-off control works.

Gap ON vs OFF per quiet variant (scored world, full runs): stealth
3/3 vs 2/3, chain2 2/2 vs 2/2, stealth_renum 3/3 vs 1/3, stealth_lag
3/3 vs 0/3, mimikatz-drop 3/3 vs 0/3, phant0m 3/3 vs 0/3, resize-flood
3/3 vs 0/3, service-stop 3/3 vs 0/3, log-full 3/3 vs 0/3, eventlogedit
0/3 vs 0/3. The exception recovers 21 quiet-variant days; eventlogedit
is the known blind spot (0 by construction).

## 4. Forwarding lag (Claude ask 6)

Per-host forwarding lag is deterministic and seeded: new stream rng6
(salt 0x9EED6), one draw per entity for `fwd_lag_jitter` (0.5-1.5x),
effective lag `lag_host_s = round(cfg.fwd_lag_s * jitter)` stored on
every DayRecord as `fwd_lag_s`. The lag-delete attacker (`stealth_lag`,
3 victims via rng5) deletes n_total interior records at end of day;
`n_pre = floor(n_total * lag_s / 86400)` are invisible to
reconciliation, `n_visible = n_total - n_pre` are written to
`recon_missing_interior`, hidden ground truth in
`recon_deleted_pre_forward`.

Frozen value: `FWD_LAG_S = 300` (5 minutes). Rationale, stated plainly:
a realistic forwarding latency that is effectively lag-0 at day
granularity (n_pre = 0 for every n_total up to 200 at 300 s), so the
frozen value is a realistic default, not a measured optimum.

Lag sweep (range world, L in 0, 300, 3600, 21600, 43200, 64800, 86400;
full table in RESULTS.md and in
`hidden_files/day3-work/gap-sweep-range-dec8e264....json`): blindness is
per victim, n_visible < 5. Blind lags: u055 at 64800 s, u116 and u163
at 86400 s. No victim goes blind at or below 3600 s, so the frozen
value stays 300 per the pre-registered rule. The closed-form check
(blindness at L > 86400 * (1 - 5/n_total)) holds only after dividing by
the victim's jitter: u055's jitter 1.409 pulls its blind lag from
~83683 s to 64800 s. At day granularity, reconciliation goes blind only
at lags of most of a day; sub-hour lags are invisible except through
the fraction formula.

Bug found by the sweep (fixed, not silent): at sweep lags above ~57600 s
the jittered effective lag can exceed 86400 s, so the raw n_pre exceeded
n_total and n_visible went negative (u055: -9 at 64800 s). An attacker
cannot delete more records than were written. Fix in
`generate.py` (`_v4_extend` stealth_lag branch): `n_pre = min(n_total,
(n_total * fwd_lag_s) // 86400)`. The clip never binds at the frozen
300 s (n_pre is 0 there), so the frozen world is unchanged; it only
corrects the high-lag sweep rows (n_visible now 0 instead of negative;
blind classification and gap scores unchanged, since both fail the
>= 5 recon threshold).

## 5. Gap-score sweep (research section 6, gap spec section 4)

Grid: 5 bars (50/60/70/80/85) x 3 seq thresholds (3/5/10) = 15 configs
plus the control (70, 4), run as a gap-only scoring pass on the range
world (one generation + one GapModel fit, reused for all configs via a
shallow copy with the swept config; verified against a freshly fitted
model on the control config). Top 2 confirmed with full runs on both
worlds. Sweep output:
`hidden_files/day3-work/gap-sweep-range-dec8e264c9fc03c46e301b5e636cdd7a4ec4b4a75d8e724dde2532cdd57486b8.json`
(includes the gate/near-miss/adjacency tuning rows, the lag sweep, and
the final-gate confirmations).

Pre-registered decision rule: lowest bar with gap precision >= 0.80,
zero benign-class FP gap days, max stealth recall, tie-break higher
bar; guardrails cases/day <= 25 and precision_day >= 0.30.

Outcome: **no bar satisfies the rule, so the bar stays 70 and the seq
threshold stays 4, and component weights change instead (next sweep).**
Gap precision peaks at 0.788 (bar 50/60/70, seq 5/10) and never reaches
0.80 at any bar; stealth recall is 0.897 at bar 50, 0.862 at 60/70,
0.69 at 80/85; gap AUROC is 0.547 at every config (the gap score only
separates the stealth subset, so AUROC is near chance over all
known-bad days); FP benign-class gap days are 0 at every config except
1 rollover FP at (50, 3); outage FPs are 0 everywhere (suppression
holds). The binding constraint is 7 benign idle days scoring 90
(silent_suppression 50 + zero_volume 40): benign entity-days with zero
log volume and an alive heartbeat, indistinguishable by shape from
mimikatz-drop/phant0m. Raising the bar cannot help (they score 90,
above every bar); only a component-weight change (or a new signal,
e.g. the attack days' discovery residue / log_clears, which the benign
idle days lack) can separate them. That is the Day 4 sweep item.

Fleet-suppression secondary axis (0.4/0.5/0.6 on the top 2 configs):
no day has a fleet fraction in [0.4, 0.6), so the fraction changes
nothing (26 bad / 7-8 benign gap days at every fraction). Fraction
stays 0.5 for lack of evidence to change it.

Top-2 confirmations at the final gate (bar 50 seq 3, bar 50 seq 5):
range 268 cases, precision 0.59, recall entity 0.855, gap precision
0.765/0.788, 0 exception cases on the outage day; scored 244/243
cases, precision 0.598/0.601, recall entity 0.824/0.818, gap precision
0.667/0.788, 0 on the outage day. Guardrails hold at both. Scored gap
precision at bar 50 (0.667/0.788) is below the 0.80 rule, confirming
the decision on the scored world too.

## 6. Kill-chain adjacency ledger (Claude ask 2)

Implemented per the gate spec section 1 (`risk.py`:
`find_adjacency_partner`, `ADJACENCY_CHANNEL = "adjacency"`,
EntityCase fields `adjacency`, `adjacency_link`, `adjacency_pair`;
`build_cases` gains `ledger_out` with one row per near-miss-predicate
day: user, day, risk, REAL channels only, families, findings, gap
score, reason code or null, promoted, promotion_reason; `tune_range.py`:
`tune_adjacency`, grid [0, 1, 2, 3]; `validate.py`: score_all returns
`near_miss_ledger`; `backtest` gains adjacency_cases,
adjacency_cases_bad, adjacency_precision; `run.py`: ON vs OFF
comparison).

Rule: a Credential Access finding (pct >= 0.95, corroborating channel)
followed within N days by a Lateral Movement or Privilege Escalation
finding on the same entity completes the later day's channel set
(2 real + adjacency = 3). Backward only, nearest partner, Lateral
Movement preferred for the recorded pair. Never waives the risk bar or
the 2-family rule, never fires on 1-channel or gap-only days, never
promotes verified-benign days (triage routing runs first), never
enters the union computation (the in-loop ledger stores real channels
only).

Tuned result: **frozen OFF (window 0)**. Every grid row is feasible and
recall_day is identical (0.629) at windows 0-3, so the parsimony
tie-break picks the smallest window; windows 1-3 surface 7-8 extra days,
ALL benign (0 known-bad), and drop precision 0.587 to 0.575. The
ledger recovers no known-bad days on the range world: the near-miss
window 5 already completes those chains via the union, and the marginal
known-bad days do not carry the cred-then-lat/priv sequence the ledger
needs. The mechanism is implemented, unit-tested (synthetic
find_adjacency_partner and build_cases tests), and replay-checked, but
it ships OFF. Scored-world ON vs OFF comparison (window 0 vs the frozen
0: identical, 243 cases, 0 adjacency cases, recall 0.818, precision
0.601 both sides) confirms the frozen value has no effect on the scored
world either. If the near-miss window ever changes, adjacency must be
re-tuned.

Ledger-row interpretation, stated: a row is appended for every
near-miss-predicate day before routing, so a triage-routed day that
also meets the predicate still gets a row (promoted False, reason
None). In the normal run an attack day cannot be triage-eligible (no
verified reason), so this cannot make a real lost day look
ledger-captured; the cover world is the only place the two overlap, and
gate check 1 never runs on the cover world.

## 7. Retrain gate v4 (11 checks) and warm-start challenger

`retrain_gate_v4` in validate.py; `retrain_gate_v3` kept unchanged for
continuity, run.py calls both and only v4 is the ship gate. Checks: 1
sliced (non-ramp + ramp-first lost == 0, ramp-tail lost <= 2, every
ramp-tail lost day ledger-captured), 1b entity level (threshold 0), 2a
absolute floor from the champion rounded down to a 5pp grid, 2b
non-inferiority margin 0.05, 2c one-sided exact McNemar (math.comb,
fail iff p < 0.05), 3-8 copied unchanged from v3. The old 0.90 recall
is a diagnostic under "diagnostics", never counted. Per-lost-day
adjacency eligibility is reported in check 1 detail (all False in v5:
no lost day had a qualifying leg-1 partner within the frozen window,
which is 0).

Measured on v5: **9/11, ship FAIL** (required: the new gate must not
pass retroactively). Check 1 FAILS (non-ramp 1: u123:55 collect;
ramp-first 1: u144:48; ramp-tail 8: u144:49,52,53,54,55,56,58,59, only
u144:56 ledger-captured). Check 1b FAILS (3 entities: u018, u075,
u123). 2a PASSES (challenger 0.78 vs floor 0.75 from champion 0.788),
2b PASSES (0.78 >= 0.738), 2c PASSES (a=96, b=10, c=7, d=91, n=204,
p=0.3145). Checks 3-8 all PASS. Diagnostic 0.90: would_pass False
(challenger 0.78, champion 0.788). Gate v3 on the same runs: 6/8 FAIL
(check 1 lost 10, check 2 recall 0.78 < 0.90). Retrain diff: lost
known-bad 10 (without quarantine 14).

Gate controls (spec 2.7), all run and recorded in tests:

- v4 world re-run: ship False, check 1 FAIL, 2a/2b PASS. As required.
- Positive control, same run as both: checks 1/1b/2a/2b/2c PASS (lost
  0, p=1.0), but checks 5 and 6 FAIL structurally (leaked 180, ramp
  leak 50). **Spec error found by measurement:** the spec's positive
  control expects ship True, but the same-run construction cannot
  satisfy checks 5/6, because the retrain quarantine overlaps the
  champion's trained keys in days 10-29 (contamination around champion
  cases). Any challenger identical to the champion fails quarantine
  coverage by construction. The control proves the recall/discordance
  logic is passable; it cannot prove the full gate is passable.
- Positive control, challenger with the champion's exact training
  window: 9/11, check 1 FAILS on 3 ramp-tail lost days (u166:56,57,58
  slowramp; 2 of 3 ledger-captured) and 1b FAILS on 1 entity. Even the
  mildest possible retrain fails check 1 on this world. No construction
  tried ships True; the gate's pass-ability is proven only by negative
  control (b) below.
- Negative controls (a)-(d), as test-only champion case-set filters:
  (a) keep 1 non-ramp lost day: check 1 FAILS leg (a); (b) keep exactly
  2 ledger-captured ramp-tail days (synthetic ledger rows injected
  where the real ledger has none): check 1 PASSES, proving the slice
  rule is reachable; ship stays False because 1b still fails on u018
  and u075, entities lost via BENIGN champion days (u018 day 46, u075
  days 40/42/43) the challenger never surfaces, which no known-bad-day
  filter can fix; (c) keep 3 captured ramp-tail days: check 1 FAILS
  leg (b); (d) keep 1 ramp-tail day with its ledger row removed: check
  1 FAILS leg (c). The spec's "(b) proves ship True" expectation is
  corrected here: (b) proves check 1 is reachable, not that the gate
  ships, because 1b is a separate entity-level problem.

Warm-start challenger (spec section 3): implemented in
`Baselines.fit` (`warm_start` flag; widened prior-copy branch;
second pass for entities absent from per_entity; `warm_started` list;
fail-closed assertion that no copied baseline was trained on a
known-bad day for that user). Measured OFF vs ON: lost known-bad 10
-> 4 (recovered 9 u144 ramp-tail days, newly lost 3 u166 slowramp
days), lost entities 3 -> 3 (same set), challenger recall 0.78 -> 0.78,
challenger precision 0.632 -> 0.617, checks 5-8 pass both sides,
deterministic ON True. **Ship decision per section 3.5: YES.** All six
criteria hold: (i) 9 recovered >= 5, (ii) lost_entities ON is a subset
of OFF (equal sets), (iii) recall does not drop, (iv) precision 0.617
>= 0.30 and >= champion - 0.05, (v) checks 5-8 pass, (vi)
deterministic. Stated plainly: shipping warm-start does NOT change the
ship verdict (check 1 still fails: non-ramp 1 + ramp-tail 3 on the ON
gate), and it trades 9 recovered u144 days for 3 newly lost u166 days
(day-level churn inside an entity that stays recalled). The warm-start
set is broad (88 entities: any quarantined entity-day or prior drift);
narrowing it to fully-quarantined entities only (5 in this world) is
the Day 4 refinement. Day 4 action recorded: flip the retrain path
default to warm_start=True (the flag exists; the default is still
False in this run so the reported ship gate stays the OFF gate).

## 8. Auto-clear redesign (benign fast-path triage queue)

Implemented per gate spec section 4: `risk.py` partition (triage
first, then adjacency, then union, then shadow, exact, no overlap);
`triage.py`: `residual_risk_at` (case-day findings only, decay relative
to the re-evaluation day), `reevaluate_triage_queue` (entry-residual
gate, re-anchor with lifetime cap entry day + 4, timeout escalates
never clears, pending past the window, deterministic QA sampling every
10th cleared entry from index 9); `decide_verdict` and
`autoclear_checks` gain `at_day` (default preserves the analyst path
exactly); `scorecard.py`: `score_auto_clear_evidence` + the
"Auto-clear evidence" category (binary 0/100); `run.py` passes triage
stats into the scorecard, records `fast_path_paused`, and implements
the kill switch as a `TRIAGE_FAST_PATH_PAUSED` flag file (written when
QA agreement < 0.90; a human removes it; never silently re-enabled).

Measured outcome: **the triage queue is empty (0 entries), so the
5-part test fails parts 1, 2, 4, 5 and the evidence is NOT PROVEN.**
The queue is empty for three measured reasons, not one:

- Most genuine scheduled_job days score BELOW the 30 bar (risk 10-26):
  the entry criterion is score >= t_surface (30.0), but a benign backup
  burst (vol_egress + peer_egress + peer_archive, all explained)
  scores 10-26 on this world. The spec's expectation (about 70
  scheduled_job days, most entering) assumed the risk would clear 30;
  it does not. 84 scheduled_job days in the test window: 26 surfaced as
  analyst cases, 4 shadow, 54 dropped below the bar.
- The scheduled_job days that DO clear the bar carry multi_entity_day
  (MULTI family) in the 2-day window, which blocks entry by design
  (criterion 4: a reason explains no RULE/MULTI/SEQ/TREND finding).
  22 days in the window pass channels + risk + reason and are blocked
  only by the window-family rule.
- 26 scheduled_job days surface via detector channels (3-7 channels,
  not the gap exception) and become analyst cases instead; they never
  reach the triage branch.

Routing exclusions (final gate, all not-surfaced candidate days):
channels_not_2 2616, no_verified_reason 159, risk_below_bar 111,
rule_multi_seq_trend 22. Per-check natural failures: none (no entries
to fail on). QA: 0 sampled, agreement None.

5-part test: (1) FAIL, 0 entries; (2) FAIL, no denominator (clear rate
None); (3) PASS, benign cover extended to the fast path: 0 covered
known-bad days entered the queue and cleared, 0 covered known-bad days
triaged benign_explained in either queue; covered ramp/slowramp routing:
surfaced 16, shadow 39, triage 0, dropped 26 (most covered ramp days
are excluded at routing by the no-RULE/MULTI/SEQ/TREND rule, since ramp
days carry TREND findings); (4) FAIL in the run report (no_input: the
report path needs a real entry to copy, and the queue is empty), but
all six checks ARE proven in the test suite
(`test_autoclear_synthetic_checks_all_proven`, 6/6 with constructed
entries: privileged copy, unexplained finding, no-reason unit call,
split probes, open-cases/intel/injection, ungraduated pack, 11-entry
daily cap); (5) FAIL, 0 sampled. The fast path is unexercised, the
guard fires, and the evidence scores 0. That is the fail-closed
consequence the spec designed for; a vacuous pass would be a lie.

Gap verdict guard (found by the v5 cover run, fixed, not silent). Two
bugs in one: (a) `autoclear_checks` crashed with IndexError on a
gap-only case (mimikatz-drop/phant0m: silence is the only signal, no
detector finding in the window), because it read
`(case.findings or case.window)[0]` unconditionally. Fixed with a
`_first_detector_id` helper (sentinel pack "gap_only"). (b) The deeper
hole: a forged reason on a silent attack day would auto-clear, because
the verdict never sees the gap (residual 0, reason verified).
Before the guard, the cover run closed 5 quiet-variant days benign (2
auto-cleared). Fix in `decide_verdict`: a case whose gap is at or above
the bar can be benign_explained on the reason only when the channel
itself attributes the gap to a genuinely benign cause (maintenance,
agent_restart, rollover, collection_failure, fleet_outage). All other
explanations block the benign close, including service_stopped and
log_full: they describe WHAT happened, not WHY (the attacker stops the
service / fills the disk just as an admin might). After the guard the
cover run passes (0 benign_explained, 0 auto-cleared, 0 triage
entered/cleared). Note the guard's first version allow-listed
service_stopped and log_full; the cover probe showed that was wrong
(the 5 remaining benign closes were exactly those two explanations),
and the allowlist was narrowed. The fleet_outage addition is the
opposite direction: the collector outage is a channel-attributed benign
cause, same class as collection_failure.

Also fixed while building the synthetic checks (spec corrections found
by measurement): the spec's low_stakes (b) example (vol_failed_logons
at pct 0.99) yields only 8.0 risk points at weight 1.0, below the 10
bar, so the construction uses pct 1.0 (exactly 10.0 points); and the
spec's pack_graduated construction (a defaultdict(lambda: False)) does
not work with `.get(det_id, True)`, which never calls the factory, so
the construction sets the first detector id to False explicitly.

## 9. Decayed risk carryover (hook only, OFF in v5)

Implemented ONLY as the hook point per spec 5.2: per-entity carry state
in `build_cases` (most recent near-miss day, undecayed entity_risk
score, never compounded), `carryover_points` / `carryover_from` on
every EntityCase, fraction read from config (`CARRYOVER_FRACTION =
0.0`). The term is always 0.0 in v5, so behaviour is identical to v4;
backtest reports carryover_cases 0, carryover_precision None. Tuning
the fraction (candidate grid [0.0, 0.25, 0.5]) is a future run, with
adjacency frozen, never conflated.

## 10. Lag-tolerant recall (diagnostic only, not shipped)

`backtest` gains recall_day_lag1, recall_day_lag2, and
never_surfaced_within_lag2. Measured on the scored world: recall_day
0.582, lag1 0.606, lag2 0.618. 81 known-bad days never surface within
lag 2, including the full u075 (15 days), u166 (11), u171 (15), and
u175 (12) ramp episodes and the u100 impact episode (8 days). The
go/no-go for future promotion (lag 2 leaves <= 2 never-surfaced days
AND median lag stays 0) is NOT met, so lag-tolerant recall stays a
diagnostic and never replaces check 1 or recall_day. Median detection
lag is 0 days.

## 11. Determinism and tests

All new components are pure functions of (frozen baseline, day record,
fleet state). No new randomness except via seeded streams with fixed
draw counts per record (rng5 gap variants, rng6 lag jitter, rng7 cov
variants); v1-v4 record values verified untouched (0 non-variant diffs
in the v4-vs-v5 world diff). Full run (with range re-tune) executed
twice: both results hashes identical excluding wall clock,
`4c4e9c66a52a0d707f6f06e67cde92c3149b9770f0f4bbacc43508c6b61008c6`
(run 1 wall 4.06 s, run 2 wall 4.26 s; score 6.944 vs 7.287 s/10k
records; wall time is machine-dependent, reported, never tuned).
Determinism suite: all checks pass (byte-identical rerun, frozen
baseline replay, seed-pinned retrain, LLM-output replay,
cross-process hashseed, range-tuning replay incl. adjacency and gap).
Stability check identical. Warm-start ON determinism re-run identical.

Tests: **84 passed, 0 failed** (`pytest tests/ -q`, 224 s). New file
`tests/test_gate_v4_autoclear.py` (34 tests): McNemar thresholds
(hard-coded p-values verified against math.comb), slice-rule units,
adjacency partner + build_cases units, triage routing units,
entry-residual gate, gap verdict guard (unexplained / service_stopped
/ log_full / recon block, maintenance allows), no-input guard,
synthetic six checks, and the six gate controls (same-run, same-window,
a-d). Existing tests updated to the measured v5 state (never deleted):
coverage gate 96/97 with T1078.002 unmeasured (spray 0/6 at the frozen
gate), shadow triage test rewritten to the unexercised path, gap
components test admin filter excludes all known-bad days.

## 12. Bugs found (no silent fixes)

1. Generator `n_pre` goes negative at high lag (effective lag > 86400 s
   via jitter): fixed by clipping n_pre to n_total (section 4).
2. `autoclear_checks` IndexError on gap-only cases: fixed with the
   "gap_only" sentinel pack (section 8).
3. Gap verdict guard allowlist too broad (service_stopped/log_full):
   narrowed after the cover probe showed 5 benign closes (section 8).
4. Positive control "same run as both" cannot pass checks 5/6
   (structural quarantine overlap): spec error, documented, control
   asserts the measured outcome (section 7).
5. Same-window positive control reaches 9/11, not 10/11 (3 slowramp
   days lost): spec expectation corrected (section 7).
6. Control (b) "proves ship True" is wrong: ship stays False because
   1b fails on benign-day entity losses (section 7).
7. log-full scores 100, not 70 (spec worked example omitted
   silent_suppression); log-full needed the +6 discovery residue
   (section 3).
8. Spec's low_stakes (b) example (pct 0.99) yields 8.0 points, below
   the bar: construction uses pct 1.0 (section 8).
9. Spec's pack_graduated construction (defaultdict(lambda: False))
   does not work with `.get(det_id, True)`: construction sets the key
   explicitly (section 8).
10. `RECON_INTERIOR_MIN` import: lives in config.py, not generate.py;
    the lag sweep imported it from the wrong module (fixed).
11. `tune_adjacency` section was lost from tune_range.py in an edit
    (the gap-sweep edit replaced the block); re-inserted and verified
    present before the tuning run.
12. Config freeze incomplete (RANGE_TUNED updated but not the module
    constants Config defaults read) and the gate best unstable across
    the near-miss change (t_critical 15 -> 25): fixed to a fixed point
    with both updated (section 1).

## 13. Known gaps and open items

- Reconnaissance (0/34) and Resource Development (0/41): no agents,
  external telemetry only. The 9 cross-platform subs and T1484.001 are
  not registered. Ranks 13-20 need new generator fields.
- eventlogedit (surgical single-record deletion) is unmeasurable by the
  event-stream channel (gap 0 by design); evtx_tamper Tier 1 needs a
  new .evtx-scan data source.
- T1078.002 unmeasured (spray 0/6 at the frozen gate); T1053.005 /
  T1547.001 PrivEsc registrations have no dedicated variant day.
- Gap precision ceiling 0.788: 7 benign idle days score 90, same shape
  as the quiet variants. Next sweep varies component weights (and/or a
  new signal from the attack days' discovery residue / log_clears).
- Adjacency ships OFF (window 0): recovers no known-bad days on the
  range world. Re-tune if the near-miss window changes.
- Warm-start ships per 3.5; Day 4 action: flip the retrain path default
  to warm_start=True. Narrow the warm-start set to fully-quarantined
  entities only (5 in this world) and re-measure the u166 trade.
- Triage fast path unexercised: the queue is empty (genuine scheduled
  jobs score below the 30 bar; above-bar ones carry MULTI). The entry
  bar, the MULTI blocker, or the scheduled_job risk shape needs a
  redesign before the fast path can be proven; lowering the residual
  bar is NOT the fix (the spec forbids it).
- Carryover fraction tuning (0.25/0.5) and lag-tolerant recall promotion
  are future runs, measured separately, never conflated with adjacency.
- The range world shares the generator family with the test world
  (weaker evidence, stated limitation). A truly independent range world
  is still open. SOAR has no live engine (Temporal skeleton only).
  Efficiency is wall-time-dependent (report, do not tune).
- The v5 overall is 0.0 because Auto-clear evidence is NOT PROVEN.
  Detection, precision, false-benign, budget, determinism, adversarial
  are all 100 except detection recall 81.8 and efficiency 72.0 (wall
  time) and coverage 60.2.

## 14. Files changed (validation-v5 only)

- umbra_val/config.py: adjacency/carryover/triage-fast-path fields;
  frozen gate {35,3,0.99,25}, near-miss 5, adjacency 0, gap bar 70 /
  seq 4 (unchanged), lag 300; module constants set to the tuned values.
- umbra_val/coverage_maps.py: NEW. Frozen LOLBIN/PERSIST/API/ELEV
  maps and S2/S3 constants shared by detectors and generator.
- umbra_val/detectors.py: Finding.sub_technique; 7 new detector ids;
  map expansion; E1/E4 gates; token SEQ; masquerade; fileless.
- umbra_val/generate.py: V5/V6/V7 stream salts; quiet variants
  (_v5_extend), lag branch (_v4_extend), cov variants (93 days);
  canary re-pass; n_pre clip fix.
- umbra_val/logging_channel.py: v5.1 components (silent_suppression,
  flood_rollover, log_full, repeat_clear, partial_drop); widened
  tamper_event; rollover explanation; fleet tamper carve-out.
- umbra_val/risk.py: adjacency ledger + partner helper; triage
  partition; ledger_out/triage_out; carryover hook; EntityCase fields.
- umbra_val/triage.py: residual_risk_at; reevaluate_triage_queue;
  at_day params; gap verdict guard; _first_detector_id.
- umbra_val/features.py: Baselines.fit warm_start; warm_started list;
  fail-closed assertion.
- umbra_val/validate.py: score_all wiring (ledger, triage queue,
  re-evaluation, QA); backtest adjacency/triage/lag/carryover fields;
  retrain_gate_v4 (11 checks); triage_queue_report;
  autoclear_synthetic_checks; benign_cover extended to the fast path;
  _retrain_runs warm_start.
- umbra_val/tune_range.py: tune_adjacency; tune_gap (gap-only pass);
  lag_sweep; AUROC helper; benign-class classifier.
- umbra_val/scorecard.py: score_auto_clear_evidence + "Auto-clear
  evidence" category (required param).
- umbra_val/run.py: range replay for adjacency + gap sweep; adjacency
  ON/OFF comparison; shared retrain runs; gate v4 + warm-start
  comparison; triage evidence into the scorecard; kill-switch flag;
  ui_export fields; console lines.
- umbra_val/ui/template.html: adjacency chips + provenance; triage
  queue stats; gate v4 (11 checks); run stats (adjacency, triage,
  gate v4, auto-clear evidence).
- tests/test_gate_v4_autoclear.py: NEW (34 tests).
- tests/test_validation.py: coverage gate 96/97; shadow triage test
  rewritten to the unexercised path; gap components admin filter.
- DAY3-CHANGES.md (this file), RESULTS.md, README.md (updated).
- Day 3 working files (not in the tree): hidden_files/day3-work/
  gap-sweep-range-dec8e264....json (tuning + sweep + lag + confirmations),
  results-run1.json, results-run2.json, ui_data-run1.json,
  probe_lag_fleet.py, confirm_final_gate.py, fixed_point_check.py,
  probe_cover.py, smoke_v5.py, probe_v5.py, probe3_v5.py,
  tune_driver.py (moved out of the tree root; its output is the sweep
  JSON above).

Code PDF: hidden_files/day3-email/umbra-day3-code.pdf (30 files, see
RESULTS.md for the file list and the round-trip verification).
DAY2-CHANGES.md is NOT in the code PDF: it contains 23 em dashes from
Day 2, predating the no-em-dash rule; it is preserved in the tree, just
not in the Day 3 code PDF. No other file in the tree contains an em
dash (checked by grep before finishing).
