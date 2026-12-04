"""Umbra validation prototype v3 - frozen config.

Everything that affects a score lives here, versioned. A re-run with the
same config + same seed must reproduce byte-identical scores (see
validate.stability_check). Changing any value below is a new config version.
"""

from __future__ import annotations

from dataclasses import dataclass, field

CONFIG_VERSION = "validation-v13.0.0"
BASELINE_VERSION = "baseline-v3-train-days-0-29"
SEED = 20261130

N_ENTITIES = 200
N_DAYS = 60
TRAIN_DAYS = 30  # days 0..29 fit baselines + reference scores
TEST_DAYS = 30  # days 30..59 are the scored backtest window
N_TEAMS = 8

# --- entity risk (proposal §Anomaly scoring) -------------------------------
HALF_LIFE_H = 24.0
PACK_CAP = 40.0
MIN_PCT = 0.95  # detector percentile floor to count at all
MULTI_TACTIC_BONUS = 1.5
MULTI_TACTIC_MIN = 3  # distinct tactics in window for the bonus
# v2: T_SURFACE, T_CRITICAL, MIN_CHANNELS and CHANNEL_MIN_PCT are the
# FROZEN output of tune_range.tune() on the independent red-team range
# world (RANGE_SEED), grid hash RANGE_GRID_HASH. Never tuned on the
# scored world. run.py re-runs the search and asserts these still win.
T_SURFACE = 35.0  # v1: 25.0 default (in-world tuner fell back to it); v5 range-tuned from 30.0
T_CRITICAL = 25.0  # lower threshold for privileged / critical entities (v1: 15.0)
# v2: corroboration counts independent EVIDENCE CHANNELS (data sources),
# not family labels. v1 counted VOL + PEER on the same failed_logons
# count as "2 independent families" - they read the same number, so
# their errors are correlated by construction. MULTI (Isolation Forest
# over every feature) is never one of the corroborating channels.
# v3: re-tuned on the v3 range world (new generator: gap channel,
# disagreement detector, slow-ramp attacks) - min_channels 3 now wins
# (range precision 0.383 vs 0.330 at 2; range recall_entity 0.875 vs
# 0.958 - the recall cost is real and is reported, not hidden).
MIN_CHANNELS = 3
CHANNEL_MIN_PCT = 0.99  # a finding counts toward corroboration at >= this pct; v5 range-tuned from 0.95
DAILY_CASE_BUDGET = 25  # cases/day the (synthetic) team can absorb

# --- detector calibration --------------------------------------------------
MIN_BASELINE_POINTS = 4  # min history points per hour-of-week bucket
MAD_FLOOR = 1.0
RARITY_ALPHA = 1.0
IFOREST_SEED = 1337
IFOREST_TREES = 200
REF_HOLDOUT_DAYS = 10  # v2: split calibration (see DetectorBank.fit)
SEQ_BURST_WIDTH = 8  # v2: transitions per window for seq_burst

# --- v2: long-vs-short (trend) + retrain drift quarantine ------------------
TREND_SHORT_DAYS = 7  # trailing-sum width kept for team trend stats
TREND_SPAN_DAYS = 28  # TREND detectors: Mann-Kendall over trailing 28 days' weekdays
DRIFT_Z = 3.0  # retrain quarantine: Mann-Kendall z over the train window weekdays
TREND_FEATURES = ("failed_logons", "egress_mb")

# --- triage / auto-clear (proposal §Triage) --------------------------------
# v2: auto-clear uses its OWN risk bar on RESIDUAL risk (risk left after
# removing the findings a code-verified benign reason explains). v1 used
# the surface threshold for both gates, so no surfaced case could ever
# pass low_stakes (structurally unreachable, Muse Day 1 finding).
T_AUTOCLEAR_RESIDUAL = 10.0
AUTOCLEAR_DAILY_CAP_PER_PACK = 10
QA_SAMPLE_RATE = 0.10
PROBE_N = 5

# --- scorecard (Moses's 0-100 scale; overall = weakest category) ----------
# LLM-call budget: labels are amortised, verdict is 1 call, +5 probes only
# on high-stakes verdicts. Cap is calls per triaged case.
LLM_CALLS_PER_CASE_CAP = 7.0
SCORE_TIME_PER_10K_EVENTS_TARGET_S = 5.0
# v2: precision is scored. 100 at >= 30% of surfaced case-days being
# attacks (about 1 in 3), linear below. The target is a stated design
# choice, version-pinned here, not a measured industry figure.
PRECISION_TARGET = 0.30

# --- v3: LOGGING (telemetry-gap) channel (research §A.6) ------------------
# Gap score is code, deterministic, per (host, channel, day) - the note's
# 5-minute-bucket formula adapted to the synthetic world's entity-day
# granularity (stated adaptation: zero_streak is "volume == 0 for the
# whole day" instead of ">=3 empty 5-min buckets"; tamper+silence is
# same-day instead of same-hour). Components: zero volume on an active
# channel +40; unexplained seq jump (>= 5) +50; auditd lost>0 +30;
# heartbeat missed +30; tamper event + (volume drop or heartbeat miss)
# +60; cap 100. Fleet-wide gaps (>= 50% of entities the same day) are
# a pipeline incident, not host cases: gap forced to 0.
GAP_SURFACE_BAR = 70.0
GAP_POINTS_PER_SCORE = 0.4  # gap points added to entity risk, cap 40
GAP_POINTS_CAP = 40.0
GAP_SEQ_ROLLOVER_MAX = 4  # seq jumps <= this with no tamper = rollover
GAP_FLEET_SUPPRESS_FRACTION = 0.5
GAP_EXCEPTION_ENABLED = True  # flag: the narrow corroboration exception
# v5: the three swept gap values are Config fields now (gap_surface_bar,
# gap_seq_rollover_max, gap_fleet_suppress_fraction) so the sweep can vary
# them per config. The module constants above stay as the defaults.
# FWD_LAG_S: frozen per-host forwarding lag in seconds (v5, Claude ask 6).
# 300 s is a realistic WEF/syslog latency and is effectively lag-0 at day
# granularity: floor(n * 300 / 86400) == 0 for n <= 200, so the frozen lag
# changes no measured value relative to lag 0. It is a realistic default,
# not a measured optimum. Sweep values in FWD_LAG_SWEEP.
FWD_LAG_S = 300
FWD_LAG_SWEEP = (0, 300, 3600, 21600, 43200, 64800, 86400)

# Day 3 coverage frozen constants (ranks 1-12, coverage spec section 5.1).
# Tuned on the range world in the Day 3 run; the scored-world ablation is
# reported, never used to choose a value. All are frozen in config.
LOLBIN_GATE_OFF_HOURS = 5
LOLBIN_GATE_PS = 10
TOKEN_UAC_Z = 2.0
COMPILE_PS_MIN = 10
ELEV_PROMPT_MIN_UAC = 3
SYSCHECK_PROC_Z_MAX = 1.0
FILELESS_EXEC_Z = 2.0
FILELESS_PS_Z = 2.0
FILELESS_FILEMODS_Z_MAX = 0.0

# E1/E4 coverage gates (Day 3): True means the Privilege Escalation second
# finding fires when its gate holds. The Day 3 run measures gate-off
# recall with a dedicated extra score_all; the gates are never disabled
# for the headline numbers.
COVERAGE_E1_GATE_ENABLED = True
COVERAGE_E4_GATE_ENABLED = True
# v5: silent_suppression assumes the agent heartbeat is transported
# independently of the Windows EventLog pipeline. If the heartbeat shares
# the EventLog / WEF / collector path, set this False: the component can
# never fire then, and the gap is a known blind spot, not a zero.
GAP_SILENT_SUPPRESSION_ENABLED = True
# Privileged-action techniques whose firing satisfies the gap exception
# alongside a >= 70 gap (research §A.6b).
GAP_PRIV_ACTION_TECHNIQUES = ("T1003", "T1078", "T1548", "T1134")

# --- v4 (Claude Day 2 reply): cross-source reconciliation --------------
# Off-host forwarding (seconds of lag) keeps a copy of every record the
# host wrote. A record ID present in the forwarded copy but absent from
# the host's own log, from the INTERIOR of the ID range (not the oldest
# end, which is what rotation / overwrite-as-needed removes), means a
# record was unreferenced after it was written: DanderSpritz-style
# eventlogedit, which defeats sequence-gap detection by renumbering.
# >= RECON_INTERIOR_MIN missing interior records scores +GAP_RECON_POINTS
# (alone reaches the 70 bar). Small counts (< 5) are vendor dedupe noise.
RECON_INTERIOR_MIN = 5
GAP_RECON_POINTS = 70
# --- v4: near-miss ledger (marginal-day recall) -------------------------
# An entity-day that clears the risk bar with >= 2 families but one
# channel short of min_channels is a NEAR MISS. It surfaces only if the
# same entity had another near miss or a surfaced case in the previous
# NEAR_MISS_WINDOW days AND the channels of the two days together reach
# min_channels (corroboration across time, never fewer channels). 0 = off.
# Frozen output of tune_range.tune_near_miss() on the range world.
# v5 re-freeze (2026-12-01): window 5 (v4 was 3). Hash 962cdc63... is
# the fixed-point hash at gate {35.0, 3, 0.99, 25.0}; the first v5 hash
# 59a32a1e... was computed at gate t_critical 15 before the fixed point.
# (v4 hash was de0491ad...70d9.) The longer window absorbs marginal
# days the adjacency ledger would otherwise have to complete.
# v8 re-freeze, P3 merged tree (anchor ON + P3): window 5 still
# wins (precision 0.597, recall_entity 0.867, recall_day 0.685,
# cases/day 9.6, 49 near-miss cases). Old hash (v5) was
# 962cdc63bdb0eec3bbe5ec83efd3a3d4e48be6d6217948e9ae1c4ecf3a02932e;
# anchor-OFF P3 hash dd87a7e69f47f716ce99bbd37258e9a3fc5c345a5805dbd0368
# a9116640fe182 is a reference point only. Rows in
# tune_merged_nm_adj.json.
NEAR_MISS_WINDOW = 5
# v10 re-freeze (Claude, Day 4 3 PM continuation): rule_lsass_tool and
# rule_impair_defense change the range world's cases, so the grid rows
# move; window 5 STILL wins (precision 0.596, recall_entity 0.867,
# recall_day 0.693, cases/day 9.73, 49 near-miss cases). v9 hash was
# 3c7b3ab12927cae0bb834536e90199be63ce739c44fdc728ae71e9ef0556c8d5.
# v14 re-pin (PREREG-v14-ADDENDUM-2 P-REFREEZE-2, sha256 98ceb4f3...): the v13
# multiday layer moves this grid's measured outputs; the frozen value still
# wins on 5 independent runs (Windows / Python 3.12 and Linux / Python 3.13).
# v13 pin was 2b04babb26e7fe771ce8e80f0bb468182aca7907797ff3bd7676ead677f692f9.
NEAR_MISS_GRID_HASH = "0893dffd16253075e25540d64a02e63ba656fb05a55b797047b8b67618c02445"

# --- v5: kill-chain adjacency ledger (Claude ask 2) ----------------------
# A Credential Access finding followed within ADJACENCY_WINDOW days by a
# Lateral Movement or Privilege Escalation finding on the same entity
# counts as one extra channel ("adjacency") on the later day. 0 = OFF
# until tuned. Tuning order is fixed: gate grid first, near-miss window
# second, adjacency window third. If the near-miss window ever changes,
# adjacency must be re-tuned (adjacency is evaluated before the union in
# build_cases and the two interact). Frozen output of
# tune_range.tune_adjacency() on the range world.
# v5 (2026-12-01): window 0 = OFF. Every grid row is feasible and
# recall_day is identical (0.629) at windows 0-3, so the parsimony
# tie-break picks the smallest window; windows 1-3 surface 7-8 extra
# days, ALL benign (0 known-bad), and drop precision 0.587 to 0.575.
# The ledger is implemented and replay-checked, but it recovers no
# known-bad days on the range world (the near-miss window 5 already
# completes those chains), so it ships OFF. Hash 671bca12... is the
# fixed-point hash at gate {35.0, 3, 0.99, 25.0} (first v5 hash
# 64394e05... was at t_critical 15). If the near-miss window ever
# changes, adjacency must be re-tuned.
# v8 re-freeze, P3 merged tree (anchor ON + P3): window 0 = OFF
# still wins (precision 0.597, recall_entity 0.867, recall_day
# 0.685, cases/day 9.6, 0 adjacency cases). Old hash (v5) was
# 671bca1222e9a5f5a648c031b8a6e96cfb7d5c7e8bbb2bd1d23748addd4531f4;
# anchor-OFF P3 hash 41fea46a8542685d746efe4672a24d60b46edc5fb4ce584e
# 01fd1242e3df4f06 is a reference point only. Rows in
# tune_merged_nm_adj.json.
ADJACENCY_WINDOW = 0
# v10 re-freeze: window 0 still wins (precision 0.596, recall_entity
# 0.867, recall_day 0.693, cases/day 9.73). v9 hash was
# 46b87a9ff3bee801a95c56ff0810205d93b5cb6b39daae71304d65ffe64b6d9a.
# v14 re-pin (PREREG-v14-ADDENDUM-2 P-REFREEZE-2, sha256 98ceb4f3...): the v13
# multiday layer moves this grid's measured outputs; the frozen value still
# wins on 5 independent runs (Windows / Python 3.12 and Linux / Python 3.13).
# v13 pin was 2962b475bb6349c2fe534d557094b06b3d7573fb3439b8dcf7b42259e33907a0.
ADJACENCY_GRID_HASH = "9f1e92ce9ae0755c6ea3cc9d272b1b88f2d51cdadfd9947de937ed812c5aa56e"

# --- v5: decayed risk carryover (measured, OFF in v5) --------------------
# A near-miss day contributes CARRYOVER_FRACTION of its undecayed risk to
# the next day's score. Frozen 0.0 = OFF in v5; the carryover hook point
# exists in risk.build_cases but the term is always 0.0. Candidate grid
# for a future tuning run is [0.0, 0.25, 0.5], tuned separately after
# adjacency is frozen, never conflated with it.
CARRYOVER_FRACTION = 0.0

# --- v5: triage fast path kill switch ------------------------------------
# If QA agreement on auto-clears falls below 0.90, results.json records
# fast_path_paused True and the fast path must start DISABLED on the next
# run until a human reviews it. Default True; the cap is never silently
# re-enabled.
TRIAGE_FAST_PATH_ENABLED = True

# --- v6 (Claude Day 3 reply): auto-clear ships OFF (fail-closed) ----------
# Measured on the v5 scored world: 243 surfaced cases, 15 carry a
# code-verified benign reason, and 7 of those 15 are known-bad (0.467).
# A verified reason barely moves the odds among surfaced cases (base rate
# 146/243 = 0.601), so closing on it is unsafe, and the cost of keeping
# every case with a human is 8 cases over 30 days (3.3% of the queue).
# OFF means: no case is ever closed without a human, in any queue, and the
# triage fast path is not routed to. Re-enable rule (pre-registered): the
# known-bad share among surfaced cases with a verified reason must be
# <= AUTO_CLEAR_REENABLE_MAX_BAD_SHARE on BOTH the scored and the range
# world, with >= AUTO_CLEAR_MIN_REASONED cases, AND Muse's 5-part
# auto-clear test must pass. Until then the "Auto-clear safety" category
# scores the system as shipped (OFF) and enforces the zero-closure
# invariant; it never scores a vacuous pass (it needs >= the minimum
# reasoned cases to justify the OFF decision with a measurement).
AUTO_CLEAR_ENABLED = False
AUTO_CLEAR_REENABLE_MAX_BAD_SHARE = 0.05
AUTO_CLEAR_MIN_REASONED = 10

# v6: retrain challenger warm-start scope. "broad" = Muse v5 (any
# quarantined entity-day or sticky drift); "narrow" = only entities with
# NO un-quarantined train record left (fully quarantined). The shipped
# retrain path uses WARM_START_SCOPE (decided from the measured
# comparison in run.py, see CLAUDE-DAY3-CHANGES.md).
WARM_START_SCOPE = "broad"
# Measured v6 (scored world, days 40-59): OFF lost 10, broad lost 4
# (recovers 9 u144 days, newly loses u166:56-58), narrow lost 13 (recovers
# NOTHING and still loses u166:56-58; gate v4 8/11, McNemar fails). u144
# is not fully quarantined in the challenger window, so the narrow set
# never contains it: the recovery needs the broad copy. Broad ships.

# --- v3: retrain gate v2 (research §B.6, 8 checks) ------------------------
RETRAIN_PSI_MAX = 0.2
RETRAIN_SCORE_Q_TOL = 0.15  # challenger p50/p95/p99 within +/-15%
RETRAIN_RECALL_MIN = 0.90
RETRAIN_PRECISION_MIN = 0.30
RETRAIN_PRECISION_DROP_MAX = 0.05  # vs champion
RETRAIN_CASES_DAY_TOL = 0.20  # +/-20% of champion cases/day
QUARANTINE_CONTAMINATION_DAYS = 7  # +/- days around confirmed-bad
RAMP_DISAGREEMENT_MIN = 2.0  # long_z - short_z sustained >= 3 days
RAMP_SUSTAIN_DAYS = 3

# --- v3: ATT&CK v19.2 coverage (measured from the STIX bundle) ------------
# Denominator is the 475 LIVE sub-techniques (v19.2, revoked + deprecated
# filtered). v2 used 103 - an undefined scoped count that inflated the
# sub-technique half ~4.6x. Per-tactic denominators from
# attack-stix-v19/v19.2-counts-per-tactic.csv (bundle sha256 f7eaf37f...).
COVERAGE_SUB_TOTAL = 475
PER_TACTIC_SUBS = {
    "Reconnaissance": 34, "Resource Development": 41, "Initial Access": 11,
    "Execution": 44, "Persistence": 91, "Privilege Escalation": 83,
    "Stealth": 118, "Impair Defenses": 38, "Credential Access": 50,
    "Discovery": 15, "Collection": 24, "Lateral Movement": 14,
    "Command and Control": 27, "Exfiltration": 10, "Impact": 18,
}

# --- v11 P-C3: endpoint pairs that fail the C3 claim rule ------------------
# Full re-measure of all 218 v10 pairs (Day 4 PM, hidden_files/
# day4-pm-work/scratch-c3/C3_RESULTS.json): a pair is claimed only if, on
# the variant day, the surfaced case lists the sub's own detector among its
# reasons. These 17 pairs fail: 8 bundle-only surfaced, 5 detector fired
# but the case never surfaced (risk above the bar but only 2 channels vs
# min 3), 4 no detector emits the sub. Frozen here so scorecard.coverage_
# pairs reads the C3 count (155 -> 138 endpoint pairs). Pinned by
# tests/test_v11_c3.py against C3_RESULTS.json. R7 did not ship, so the
# re-measure ran on the v10 surfacing rule.
C3_NOT_CLAIMED_PAIRS = frozenset({
    ("Collection", "T1560.001"),
    ("Command and Control", "T1071.001"),
    ("Credential Access", "T1078.002"),
    ("Discovery", "T1087.002"),
    ("Execution", "T1059.001"),
    ("Exfiltration", "T1048.003"),
    ("Impair Defenses", "T1685.005"),
    ("Initial Access", "T1110.003"),
    ("Lateral Movement", "T1021.001"),
    ("Persistence", "T1078.004"),
    ("Persistence", "T1556.006"),
    ("Privilege Escalation", "T1053.005"),
    ("Privilege Escalation", "T1078.004"),
    ("Privilege Escalation", "T1484.002"),
    ("Privilege Escalation", "T1547.001"),
    ("Stealth", "T1078.002"),
    ("Stealth", "T1078.004"),
})

# --- v8 P1: RULE-anchored 2-channel rule (prereg-v8.md P1) ----------------
# A non-privileged entity may also surface with exactly 2 channels when
# risk >= the bar, >= 2 families, and a RULE-family finding at pct 1.0 on
# a non-sequence channel is in the window. Corroboration stays at 2
# independent channels and 2 families, the hard-rule minimum. Default
# True: SHIPPED Day 4 (WS-P1) per the pre-registered criteria, measured
# on the range world with the rule ON vs OFF: recall_entity 0.855 ->
# 0.867, precision_day 0.590 -> 0.593, cases/day 8.93 -> 9.00,
# false-benign 0, privesc 2/4 -> 4/4, lsass 1/5 unchanged (the twin
# test disqualifies rule_lsass_access; see risk.py). The anchor is
# expressed through the signal-bus concept
# (comms-spec.md 2.7): a RULE-family CORROBORATE at pct 1.0 is the anchor
# signal. The bus itself is owned by a parallel workstream; this rule does
# not import it, it only names the signal the bus will carry.
RULE_ANCHOR_ENABLED = True
# B6 ancestry check (day4-research.md 5, B6): the anchor fires only when
# the anchor finding and the finding on the second channel have disjoint
# root-evidence ancestry. Ships True with the anchor. False exists only so
# the Day 4 measurement can report the recall gain with and without the
# check; it is never a shipped setting.
RULE_ANCHOR_ANCESTRY_CHECK = True

# --- v11 P-R7 / v13 P-R7B: perimeter RULE anchor positive restriction -----
# A perimeter RULE anchor may fire only on campaign-bound channels: the
# observed artifact is specific to a single campaign (a domain,
# certificate, mail or proxy visit tied to campaign infrastructure).
# Initial allowlist: mail, proxy, CT. P_WAF_VULN and P_TOR are excluded:
# WAF probes are internet-wide baseline radiation; Tor exit nodes are
# shared infrastructure. The positive form is chosen over the exclusion
# form so the default is "may not anchor unless proven campaign-bound".
# Default OFF until the pre-registered range-world ship criteria pass
# (prereg-v11.md P-R7, range seed 20261132; prereg-v13.md P-R7B).
# SHIPPED Day 5 AM (2026-12-03, P-R7B): range re-measurement reproduced
# the Day 4 PM numbers exactly and the amended criterion passed
# (scanner_FP ON 14 <= OFF 14 on 20261132); holdouts 20261201-03 all
# passed their floors (recall 0.826/0.844/0.835, precision
# 0.813/0.869/0.777, scanner FP ON equal to OFF on each). The amendment
# is disclosed as post-hoc in RESULTS-R7B.md: the original criterion
# (scanner FP at most 13) referenced the wrong seed's baseline.
# Per-instance upgrade (a WAF probe returning 200 with content on a path
# existing only in this campaign's kit, or a Tor exit IP observed
# exclusively in this campaign's traffic) is NOT implemented: the
# generator carries no response-code, path or exit-IP fields, and no new
# generator field is invented for it.
PERIMETER_RULE_ANCHOR_POSITIVE = True
PERIMETER_ANCHOR_CHANNELS = ("mail", "proxy", "ct")

# --- v2: red-team range (independent synthetic world for tuning) ----------
# Thresholds are tuned on a SEPARATE seeded world with its own attacks
# (seed RANGE_SEED), then frozen here. The scored world (SEED) is never
# used for tuning, so the test window stays out-of-sample.
RANGE_SEED = 20261131
# Frozen output of tune_range.tune() (rerun + asserted equal by run.py).
# v5 re-freeze (2026-12-01), fixed point after the near-miss window moved
# to 5: the gate best at near-miss 5 is {35.0, 3, 0.99, 25.0} (at
# near-miss 3 it was {35.0, 3, 0.99, 15.0}, hash d12bb9b9...). The module
# constants T_SURFACE / CHANNEL_MIN_PCT / T_CRITICAL above are set to the
# same values: Config defaults read them, so the scored world runs the
# frozen gate. v4 was {30.0, 3, 0.95, 25.0}, hash b5ff8ba9...ddff0.
RANGE_TUNED = {"t_surface": 35.0, "min_channels": 3,
               "channel_min_pct": 0.99, "t_critical": 25.0}
# v6 re-pin (Claude Day 3 reply): the v6 changes (per-host fleet
# suppression carve-out, scheduled-job destination binding, auto-clear
# OFF) move exactly ONE of the 32 grid rows on the range world, a
# non-frozen row: {0.95, 3, 25.0, 15.0} precision 0.348 -> 0.347, cases/day
# 22.33 -> 22.37 (one case in 30 days). The frozen values still win
# (re-run best == RANGE_TUNED). v5 hash was
# f658b30308430c9f8461cd2b6595379a42971ae11f32a78e7eb60a37bc0171ad.
# v8 re-freeze (Day 4, WS-P1, prereg P1): the full 48-row gate grid was
# re-run with RULE_ANCHOR_ENABLED=True. The frozen gate still wins:
# best feasible row is {35.0, 3, 0.99, 25.0} (precision 0.593,
# recall_entity 0.867, recall_day 0.637, cases/day 9.00), identical to
# RANGE_TUNED, so the freeze does not move. The two higher-precision rows
# (t_surface 45.0, precision 0.614 / 0.599) are infeasible (recall 0.830 /
# 0.836 < 0.85 floor). Old hash (v6/v7) was
# 5a248abbcdfd1e931937ea17773372da5d427a820cfa237d357fa23c6c6aa532; the new
# hash below is the grid with the anchor ON. Because the gate did not
# move, the near-miss window (5) and adjacency window (0) fixed points
# tuned at this gate are unaffected.
# v8 re-freeze, P3 merged tree (Day 4 coordinator, anchor ON + P3):
# the full 48-row gate grid was re-run with the canary quarantine
# honoured on the main path and RULE_ANCHOR_ENABLED=True. The frozen
# gate still wins: best feasible row is {35.0, 3, 0.99, 25.0}
# (precision 0.597, recall_entity 0.867, recall_day 0.685,
# cases/day 9.6), identical to RANGE_TUNED, so the freeze does not
# move. Old hash (P1 anchor-ON, pre-P3) was
# 61e2daf0a09f80ffc500edfcaf52c2fcd8bc491cb92a55127a21929accd88031;
# the anchor-OFF P3 hash from the P34 scratch run was
# b567518ff793158693feb11adbf97a0ce12861aa0ae416f2b6a1269172d5715e
# (reference only, not shipped). Grid rows saved in
# tune_merged_p3.json. The two higher-precision rows at t_surface
# 45.0 are infeasible (recall 0.830 / 0.836 < 0.85 floor).
# v10 re-freeze: the new RULE detectors move the grid rows; the best
# feasible row is still {35.0, 3, 0.99, 25.0} (precision 0.596,
# recall_entity 0.867, recall_day 0.693, cases/day 9.73, 46 feasible
# rows), so RANGE_TUNED does not move. v9 hash was
# bd3c493ece3fb9c43a701d453f13390ae697edcc4821f46301f6d6921f0e1a7c.
# v14 re-pin (PREREG-v14-ADDENDUM-2 P-REFREEZE-2, sha256 98ceb4f3...): the v13
# multiday layer moves this grid's measured outputs; the frozen value still
# wins on 5 independent runs (Windows / Python 3.12 and Linux / Python 3.13).
# v13 pin was b76b463e43e2f2ea9c7c86cfdd1ba3c31645a7ab6287d87557d5d9933917f27e.
RANGE_GRID_HASH = "b5a79bb5c838845b17c72968fec6302903f5a7114535bd0975b058dfb90a3015"   # REAL-2-REFREEZE (Dec 4 2026): main grid content moved with the REAL-2 detector fixes; every frozen tuning value still wins

# --- v8: signal bus (Day 4, comms-spec.md) ---------------------------------
# Frozen per-kind TTLs (days). CORROBORATE 2 matches the 2-day risk window:
# a signal published on day D is non-expired on D and D+1, expired from
# D+2, which is exactly the window entity_risk reads. GATE_DECISION and
# RETRACT are permanent (None). The flood limit and the fusion threshold
# are the two analyst-controlled knobs; both are frozen here, never tuned
# on the scored world.
BUS_TTL_DAYS = {"CORROBORATE": 2, "WATCH": 5, "ESCALATE": 2,
                "RESPONSE_REQUEST": 2, "GATE_DECISION": None,
                "RETRACT": None}
BUS_FLOOD_LIMIT = 5  # max CORROBORATE signals per agent per entity per day
BUS_FUSION_THRESHOLD = 0.5  # B8 meta-alert similarity knob (single knob)

# --- ATT&CK v19 (15 tactics). v2 prototype has live detectors for 13; the
# other 2 (Reconnaissance, Resource Development) are registered as gaps so
# the coverage score is honest. Sub-technique placements added in v2 are
# marked VERIFY: checked against my knowledge of ATT&CK through v18, NOT
# yet against v19 STIX (the Stealth / Impair Defenses split may move
# T1070 - it is placed under Stealth here pending that check).
# v3 remap (verified from the v19.2 STIX bundle, see attack_ids.py):
#   T1070.001 (revoked) -> T1685.005 Clear Windows Event Logs, owned by the
#   Defense Impairment agent (TA0112), not Stealth. T1562 + all T1562.*
#   revoked (T1562 -> T1685, T1562.001 -> T1685, T1562.013 -> T1686.002).
#   T1070 itself stays live under Stealth with subs .003-.010; log clears
#   are T1685.*, so the Stealth agent has NO live detector in v3 and is a
#   registered gap again (12/15 live). T1562.001 was claimed in v2 with no
#   backing detector - that overclaim is removed, not carried forward.
#   Official STIX tactic name for TA0112 is "Defense Impairment"; Moses's
#   locked direction calls it "Impair Defenses" - the Moses name is kept
#   in this table, the STIX name is pinned in code comments.
TACTICS = [
    # (tactic, TA id, techniques with live detectors, sub-techniques covered)
    ("Reconnaissance", "TA0043", [], []),
    ("Resource Development", "TA0042", [], []),
    ("Initial Access", "TA0001", ["T1110"], ["T1110.003"]),
    ("Execution", "TA0002", ["T1059"], ["T1059.001"]),
    ("Persistence", "TA0003", ["T1053", "T1547", "T1543", "T1037", "T1546", "T1098", "T1556", "T1137", "T1176", "T1078"],
     ["T1053.005", "T1547.001",
      "T1053.002", "T1053.003", "T1053.006", "T1053.007",
      "T1547.002", "T1547.003", "T1547.004", "T1547.005", "T1547.006", "T1547.007", "T1547.008", "T1547.009", "T1547.010", "T1547.012", "T1547.013", "T1547.014", "T1547.015",
      "T1543.001", "T1543.002", "T1543.003", "T1543.004", "T1543.005",
      "T1037.001", "T1037.005",
      "T1546.001", "T1546.002", "T1546.003", "T1546.007", "T1546.008", "T1546.009", "T1546.010", "T1546.011", "T1546.012", "T1546.013", "T1546.015", "T1546.016",
      "T1098.001", "T1098.002", "T1098.003", "T1098.005", "T1098.006",
      "T1556.006", "T1556.007", "T1556.009",
      "T1137.001", "T1137.003", "T1137.005", "T1137.006",
      "T1176.001", "T1176.002",
      "T1078.004"]),
    ("Privilege Escalation", "TA0004", ["T1548", "T1037", "T1053", "T1543", "T1547", "T1546", "T1098", "T1078", "T1134", "T1484"],
     ["T1548.002",
      "T1037.001", "T1037.005",
      "T1053.002", "T1053.003", "T1053.005", "T1053.006", "T1053.007",
      "T1543.001", "T1543.002", "T1543.003", "T1543.004", "T1543.005",
      "T1547.001", "T1547.002", "T1547.003", "T1547.004", "T1547.005", "T1547.006", "T1547.007", "T1547.008", "T1547.009", "T1547.010", "T1547.012", "T1547.013", "T1547.014", "T1547.015",
      "T1546.001", "T1546.002", "T1546.003", "T1546.007", "T1546.008", "T1546.009", "T1546.010", "T1546.011", "T1546.012", "T1546.013", "T1546.015", "T1546.016",
      "T1098.001", "T1098.002", "T1098.003", "T1098.005", "T1098.006",
      "T1078.004",
      "T1548.001", "T1548.003", "T1548.004", "T1548.005",
      "T1134.001", "T1134.002", "T1134.003",
      "T1484.002"]),
    # v4: live again via T1070 (parent) - rule_log_unreferenced, cross-
    # source reconciliation of record IDs. No sub-technique is claimed:
    # selective record unreferencing has no T1070 sub-technique in v19.2.
    # Day 3 coverage (ranks 1-12, coverage spec): Stealth 39 subs.
    ("Stealth", "TA0005", ["T1218", "T1216", "T1127", "T1036", "T1134", "T1027", "T1070", "T1497", "T1574", "T1078"],
     ["T1218.001", "T1218.002", "T1218.003", "T1218.004", "T1218.005", "T1218.007", "T1218.008", "T1218.009", "T1218.010", "T1218.011", "T1218.012", "T1218.013", "T1218.014", "T1218.015",
      "T1216.001", "T1216.002",
      "T1127.001", "T1127.002", "T1127.003",
      "T1036.002", "T1036.003", "T1036.004", "T1036.005", "T1036.006", "T1036.007", "T1036.008", "T1036.011",
      "T1134.001", "T1134.002", "T1134.003",
      "T1027.004", "T1027.010", "T1027.011",
      "T1497.001",
      "T1574.007", "T1574.008", "T1574.009",
      "T1078.002", "T1078.004"]),
    ("Impair Defenses", "TA0112", ["T1685"], ["T1685.005"]),
    ("Credential Access", "TA0006", ["T1003", "T1078"], ["T1003.001", "T1078.002"]),
    ("Discovery", "TA0007", ["T1087", "T1018"], ["T1087.002", "T1018"]),
    ("Lateral Movement", "TA0008", ["T1021"], ["T1021.001"]),
    ("Collection", "TA0009", ["T1560", "T1005"], ["T1560.001", "T1005"]),
    ("Command and Control", "TA0011", ["T1071"], ["T1071.001"]),
    ("Exfiltration", "TA0010", ["T1048", "T1041", "T1030"], ["T1048.003", "T1041", "T1030"]),
    ("Impact", "TA0040", ["T1486"], ["T1486"]),
]

# Profile stubs: techniques registered for an agent with NO live detector
# yet. Stubs never count toward coverage (a stub is a plan, not a detector).
STUBS = {"Stealth": ["T1070.010"]}  # Relocate Malware (new in v19)

# Sub-techniques that exist under the techniques v1 claims (ATT&CK v19,
# counted from the technique pages; used only for the honest coverage math).
# Live sub-technique counts per technique, v19.2 STIX (revoked filtered).
# Kept for reference only; the scorecard denominator is COVERAGE_SUB_TOTAL
# (475). v2 had T1070: 10 (counted revoked .001/.002) and T1562: 13 (revoked).
SUBTECHNIQUE_TOTALS = {
    "T1110": 4, "T1059": 13, "T1685": 6, "T1003": 8, "T1078": 4,
    "T1087": 2, "T1018": 1, "T1021": 8, "T1071": 5, "T1048": 3,
    "T1041": 1, "T1486": 1,
    "T1053": 5, "T1547": 14, "T1548": 6, "T1070": 8, "T1560": 3, "T1005": 1, "T1030": 1,
    # Day 3 additions (coverage spec section 5.6, verified vs v19.2 bundle).
    "T1218": 14, "T1216": 2, "T1127": 3, "T1543": 5, "T1037": 5,
    "T1546": 18, "T1098": 7, "T1556": 9, "T1036": 12, "T1134": 5,
    "T1027": 18, "T1137": 6, "T1176": 2, "T1497": 3, "T1574": 12,
    "T1484": 2,
}


@dataclass(frozen=True)
class Config:
    version: str = CONFIG_VERSION
    baseline_version: str = BASELINE_VERSION
    seed: int = SEED
    n_entities: int = N_ENTITIES
    n_days: int = N_DAYS
    train_days: int = TRAIN_DAYS
    half_life_h: float = HALF_LIFE_H
    pack_cap: float = PACK_CAP
    min_pct: float = MIN_PCT
    multi_tactic_bonus: float = MULTI_TACTIC_BONUS
    multi_tactic_min: int = MULTI_TACTIC_MIN
    t_surface: float = T_SURFACE
    t_critical: float = T_CRITICAL
    daily_case_budget: int = DAILY_CASE_BUDGET
    iforest_seed: int = IFOREST_SEED
    iforest_trees: int = IFOREST_TREES
    autoclear_daily_cap_per_pack: int = AUTOCLEAR_DAILY_CAP_PER_PACK
    probe_n: int = PROBE_N
    llm_calls_per_case_cap: float = LLM_CALLS_PER_CASE_CAP
    # v2
    train_start: int = 0
    min_channels: int = MIN_CHANNELS
    channel_min_pct: float = CHANNEL_MIN_PCT
    t_autoclear_residual: float = T_AUTOCLEAR_RESIDUAL
    drift_z: float = DRIFT_Z
    precision_target: float = PRECISION_TARGET
    range_seed: int = RANGE_SEED
    gap_exception: bool = GAP_EXCEPTION_ENABLED
    near_miss_window: int = NEAR_MISS_WINDOW
    # v5: gap values promoted to Config fields so the sweep can vary them.
    gap_surface_bar: float = GAP_SURFACE_BAR
    gap_seq_rollover_max: int = GAP_SEQ_ROLLOVER_MAX
    gap_fleet_suppress_fraction: float = GAP_FLEET_SUPPRESS_FRACTION
    fwd_lag_s: int = FWD_LAG_S
    gap_silent_suppression_enabled: bool = GAP_SILENT_SUPPRESSION_ENABLED
    coverage_e1_gate_enabled: bool = COVERAGE_E1_GATE_ENABLED
    coverage_e4_gate_enabled: bool = COVERAGE_E4_GATE_ENABLED
    # v5: kill-chain adjacency (0 = OFF until tuned on the range world),
    # decayed risk carryover (0.0 = OFF in v5), triage fast path switch.
    adjacency_window: int = ADJACENCY_WINDOW
    carryover_fraction: float = CARRYOVER_FRACTION
    triage_fast_path_enabled: bool = TRIAGE_FAST_PATH_ENABLED
    # v6
    auto_clear_enabled: bool = AUTO_CLEAR_ENABLED
    warm_start_scope: str = WARM_START_SCOPE
    # v10 PREREG R5: ramp-suspect closure (default set by the measured
    # ship decision, see CLAUDE-DAY4-CONT-CHANGES.md).
    # v10 R5 decision (PREREG-v10.md, criteria written before the gate
    # run). Measured label-blind, closure OFF -> ON: broad 8/11 lost 13
    # -> 9/11 lost 6 (2c McNemar 0.0009 FAIL -> 0.0625 PASS); off 9/11
    # lost 9 -> 9/11 lost 2; leaked 0 and quarantine coverage PASS in
    # all four. Every ship criterion met, so the default is ON.
    ramp_closure: bool = True
    ramp_closure_share: float = 0.5
    # v10 R9 (PREREG-v10.md, registered Dec 2 evening): the seq channel
    # counts toward corroboration only when its burst window holds a
    # category whose own channel is not already in the set. Default OFF
    # until the pre-registered range criteria pass.
    seq_category_ancestry: bool = False
    # v8 P1: RULE-anchored 2-channel rule (default OFF until the
    # pre-registered range-world ship criteria pass) and its B6 ancestry
    # check (default ON with the anchor).
    rule_anchor_enabled: bool = RULE_ANCHOR_ENABLED
    rule_anchor_ancestry_check: bool = RULE_ANCHOR_ANCESTRY_CHECK
    # REAL-LANL-2 (PREREG-REAL-LANL-2): a pivot finding (a source host that
    # newly served many accounts the same day, corroborated ACROSS accounts
    # by construction) anchors the 2-channel rule like a RULE at pct 1.0,
    # at the ordinary channel bar. Same rule otherwise: risk >= bar, 2
    # families, exactly 2 channels, ancestry-disjoint second channel.
    pivot_anchor_enabled: bool = True
    # REAL-LANL-2: cases carrying pivot evidence are not cut by the
    # per-entity daily case budget (one campaign; alert layer caps humans)
    pivot_budget_exempt: bool = True
    # v8: signal bus knobs (frozen; the flood limit and fusion threshold
    # are analyst-controlled, never tuned on the scored world).
    bus_flood_limit: int = BUS_FLOOD_LIMIT
    bus_fusion_threshold: float = BUS_FUSION_THRESHOLD
    # P-MULTIDAY (Day 5 AM, prereg-v13; OFF by default, the layer ships
    # only if the range-world criteria pass). Windows frozen; multipliers
    # tuned on the range world only (grid exfil {5, 10, 20}, scan
    # {2, 3, 5}, clone {3, 5, 10}); floors fixed. Bars are RAW-VOLUME
    # bars against frozen per-key train-window baselines, never z-scores
    # (the Day 4 PM CUSUM failure rules z-scores out on measured
    # grounds: benign z right-skewed, drift +0.10/day).
    multiday_enabled: bool = True
    multiday_exfil_window: int = 5
    multiday_scan_window: int = 7
    multiday_clone_window: int = 5
    multiday_exfil_min_active: int = 3
    multiday_scan_min_active: int = 4
    multiday_clone_min_active: int = 3
    multiday_exfil_mult: float = 20.0
    multiday_scan_mult: float = 5.0
    multiday_clone_mult: float = 10.0
    multiday_exfil_floor_mb: float = 200.0
    multiday_scan_floor_ports: float = 50.0
    multiday_clone_floor_ops: float = 25.0
    multiday_max_fleet_srcs: int = 2

    def live_tactics(self) -> list[str]:
        return [t for t, _, techs, _ in TACTICS if techs]


DEFAULT = Config()
