# HANDOFF-NOTES (Claude Opus 5.5, from Dec 3 2026 evening PT)

Running log of what changed, why, what was measured, what is left. No em dashes.

## Environment

Windows 11, Python 3.12.5, numpy 2.5.5, scikit-learn 1.9.1 (same numpy and
sklearn as v13; Python differs from Muse's 3.13.18). Working tree is a local
git repo (local only) so every change has a diff.

## Step 1: reproduce v13

(pending: tests and two validation runs)

## Step 2: label-leakage audit (measured, scored world, before any change)

Concern: core scoring code reads generator ground truth in three places:
Baselines.fit(exclude_known_bad=True) (features.py:207), the DetectorBank
calibration reference (detectors.py:496, :523), and triage.injection_flag
OR-ing rec.injection (triage.py:200). A deployed system has none of these.

Measured census (tools_local/label_census.py, injection_census.py, outside
the tree):
- Known-bad days in train window 0 to 29: 0 (all 251 are in test days 30
  to 59). So the baseline and calibration exclusions remove nothing on the
  scored path. No inflation from them on the scored world.
- Injection: 26 injected days, all known-bad; the injection regex alone
  catches 26 of 26, 0 hits on other days. The rec.injection OR is a no-op
  on this world.
- Gap this exposes: the main world never places an attacker inside the
  baseline window (poisoning). Only the retrain blind arm tests that.
- New limit: 7 known-bad days carry a forged benign reason
  (sanctioned_travel 3, scheduled_job 3, change_ticket 1); verify_reason
  accepts 6 of 7. False-benign stays 0 because auto-clear is OFF and the
  residual-risk path holds, not because the verifier rejects them.
  new_joiner is accepted unconditionally.

Action: labels come out of the core during the split (P-LABELFREE in
PREREG-v14.md, sha256 fb4117b0...).

## Step 1: reproduce v13 (measured on this machine)

- 128/128 files match MANIFEST.sha256 byte for byte.
- Tests: 305 passed (257.6 s).
- Validation runs 1 and 2 on the unchanged v13 tree: identical results
  hash 937d19e74a167c2549acffab34e10070245ba6eaa2ff0e8f330524654996d165.
  Every scorecard number equals Muse's v13 except Efficiency (100.0 here
  vs 57.0; wall clock only, excluded from the hash). Rerun grid hash
  acce7c94... equals Muse's. Overall 0.0 (Determinism, stale grid pin),
  as Muse reported.
- FINDING: the results hash is NOT Muse's af49f4cc.... Same tree, same
  numpy 2.5.5 and scikit-learn 1.9.1; this machine is Windows 11 with
  Python 3.12.5, Muse's is Linux with Python 3.13. Determinism holds on
  one machine (runs 1 and 2 identical); byte identity does not hold
  across platforms. Every human-readable number matches, so the
  difference is in full-precision values or ordering somewhere in the
  hashed output. Being isolated (Linux 3.13 container run, see below).
  This matters for the replay contract: an auditor replaying on other
  hardware must get the same bytes, or the contract must say which
  outputs are canonicalized (rounded) before hashing.

## Step 4 (in progress): core / harness split (branch `split`, worktree ../dev)

Done so far (Stage A, behaviour-preserving by construction):
- New package code/umbra_core (the product). Moved with git mv: config,
  records (new), attack_ids(+json), coverage_maps, lsass_tool, features,
  detectors, multiday, catseq, logging_channel, quarantine, risk, triage,
  soar, signals, source_map, ocsf, infer, agnostic, stream, perimeter,
  exec_cred, impair, cov1517, pipeline (new), samples/.
- Mixed modules split: exec_cred, impair, cov1517 (content in core, world
  builders/twin tests/measure in harness), perimeter (detectors, scoring,
  span cases, explain in core; world generator, backtest, tuning in
  harness), signals (bus in core; comms-spec measurements and
  retract_audit in harness).
- DayRecord moved to umbra_core/records.py WITHOUT the six ground-truth
  fields (known_bad, attack_type, injection, evtx_tampered,
  recon_deleted_pre_forward, fwd_lag_s); the harness subclass
  umbra_val.generate.DayRecord adds them. Same for PRec (perimeter) and
  EntityCase (risk).
- Core label reads replaced by an explicit input, confirmed_bad: the
  (entity, day) keys an analyst confirmed malicious (Baselines.fit,
  DetectorBank.fit and its calibration reference, GapModel.fit,
  build_quarantine, required_quarantine_set, pipeline.score_all).
  triage.injection_flag no longer ORs the injection label.
- Harness wrappers keep the old names and supply the label-derived set
  (umbra_val/labels.py), so every pre-v14 caller keeps oracle behaviour.
- signals.build_bus takes degraded_days (collector health) instead of
  importing the synthetic COLLECTOR_OUTAGE_DAY; harness wrapper passes it.
- score_all moved to umbra_core/pipeline.py; umbra_val.validate.score_all
  is a wrapper that passes labels and labels the returned cases.
- umbra_val/__init__.py aliases the pure core modules under their old
  names (umbra_val.config IS umbra_core.config), so tests and tools are
  unchanged.
- FIX (found by the boundary test): perimeter.py imported
  umbra_val.config inside try/except and silently fell back to
  PERIMETER_RULE_ANCHOR_POSITIVE = False on ImportError, while the
  config value is True. A config value must never fall back silently;
  now a direct import that fails loudly.
- New tests/test_core_boundary.py (4 tests): AST check that core imports
  no harness module; importing every core module in a fresh process
  loads no umbra_val module; AST check that core reads no label field;
  core record types carry no label field.
- Disclosure: PREREG-v14 listed P-LABELFREE before P-SPLIT. They run in
  the other order (split first, with oracle behaviour preserved, so its
  hash criterion is exact; then the label-free main path). Criteria
  unchanged.

## FINDING (Dec 3): no core path from OCSF events to the endpoint engine

There are three detection engines: endpoint (DayRecord per user-day,
detectors.py + pipeline.score_all; most detectors and the scored recall),
perimeter (PRec per net/dom/acct/host-day, perimeter.py), and agnostic
(raw OCSF events with declared field needs, agnostic.py). The agnostic
and perimeter engines can be fed from parsed events (agnostic directly,
perimeter via ocsf.web_to_perimeter / auth_to_perimeter). The endpoint
engine cannot: ocsf.aggregate yields per (user, ISO date) COUNTS only,
and nothing in the code builds a full DayRecord (integer day index,
enrichment, first-seen flags, notable process / cmdline / destination /
api, category sequence, LOGGING-channel receipt fields). The only raw
path, tools/diag/raw_e2e.py, overwrites 14 count fields on generator
records and keeps the rest from the generator. The v13 AGNOSTIC failure
(5666 disagreements) is this gap.

Plan: Stage D of the split adds umbra_core/assemble.py (OCSF events +
entity context + registries -> DayRecords, first-seen state carried
deterministically day by day), validated by field-by-field parity and
backtest parity against the generator through an extended raw renderer.
Pre-registered before measuring (PREREG-v14 addendum).

## Step 1 addendum: the hash mismatch is NOT a platform difference

The unchanged v13 tree in a Linux / Python 3.13.18 container (numpy 2.5.5,
scikit-learn 1.9.1, python:3.13-slim) gives results hash 937d19e7..., the
same as Windows / Python 3.12.5. So the code is byte-identical across
these platforms, and the shipped tree does not reproduce Muse's reported
af49f4cc.... Something in Muse's run differed from the shipped files: an
unshipped file (run.py reads umbra_val/realdata/OpenSSH_2k.log by default
when present), an environment variable (UMBRA_REAL_OPENSSH), or a final
edit not in the package. ACTION for Moses / Muse: send Muse's v13
results.json; diffing it against runs/v13_run1_results.json settles it.

## Step 3: re-freeze (P-REFREEZE failed, P-REFREEZE-2 passed)

- P-REFREEZE (RANGE_GRID_HASH only): criterion 1 passed (acce7c94... on
  four runs including Linux); criterion 2 FAILED: Determinism stayed 0.0.
  range_tuning_replay also requires the near-miss and adjacency grid hashes,
  and both were already stale on v13 (the v13 report named only the range
  pin). Reverted per the falsifier.
- P-REFREEZE-2 (PREREG-v14-ADDENDUM-2, sha256 98ceb4f3..., written after
  the failure and says so): all three pins re-pinned (range acce7c94...,
  near-miss 0893dffd..., adjacency 9f1e92ce...), old values in the
  comments, no tuned value changed. Two full runs: identical results hash
  200bf41bd425b432e114d02c463f2933d93963b315c40d2de8673f926dc37c7a,
  Determinism / replay 100 (all 11 checks), every other category identical
  to v13 (Efficiency is wall clock: 100.0 / 99.5). OVERALL 67.2 (weakest:
  Coverage 67.2). Test suite 309 passed (the hash-pin test in tests/test_ws_p34.py updated to the new pins, as v10 did; disclosed).

## Stage C: pluggable LLM provider (measured)

triage_case(llm=...) and pipeline / api pass-through. Code builds the
bundle (size capped, attacker-controllable strings wrapped as untrusted,
code verdict omitted), validates the answer's enums, and maps any provider
exception or schema violation to an "error" outcome that the existing
conformance check escalates. Default llm=None is the deterministic stand-in:
api output hash d1b7d56a... before and after. Measured on the scored world
with hostile providers (always "benign_explained", garbage enums, raising
exceptions, abstaining): 0 verdict downgrades, risk unchanged on all 288
cases, all escalated to a human. RecordReplayLLM: 466 recorded calls replay
byte-identical with 0 misses; a replay miss fails closed (refused).

## Stage D: OCSF events -> endpoint engine (assemble.py)

- New umbra_core/assemble.py: the only path from the declared input (OCSF
  events) to the endpoint engine. Rules in its docstring (Monday epoch,
  history-rarest notable values with intel priority, history-based
  first-seen flags, registry lookups, catseq sequences, source-health feed).
- New DayRecord field cmdline_seen_before (None on generator records, so
  synthetic outputs are unchanged). Fixes a latent real-data bug:
  _cmdline_first_seen treated any command line not shaped
  "{process} --user {user}" as first-seen, i.e. every real command line.
- api.DEFAULT_BASE_DATE is now 2026-11-02 (a Monday); the old epoch
  2026-11-01 is a Sunday, so calendar weekdays disagreed with the core's
  day % 7 < 5 weekday rule.
- P-ASSEMBLE trial 1 FAILED (field parity 5496 disagreements in 12 of 36
  fields; recall_entity 0.855 -> 0.770; order independence passed).
  Diagnostic ablation: the whole recall loss was the LOGGING channel (no
  source-health evidence on assembled records). The notable-value picks
  and event-derived category sequences cost precision, not recall.
- P-ASSEMBLE-2 (PREREG-v14-ADDENDUM-3, sha256 560999a0..., written after
  the ablation and says so): explicit source-health input. PASSED:
  recall_entity 0.879 (generator records 0.855), precision_day 0.480
  (generator 0.538), recall_day 0.629, false-benign 0, 10.97 cases/day,
  order independent 3/3, logging-field parity 0. Records:
  tools/assemble_parity_trial{1,2}.json, tools/diag/assemble_ablation_1.json.
- Remaining field disagreements are design facts, not bugs, and go in
  INTEGRATION.md measured limits: (a) the generator draws one random
  dest_host / process / api / egress value per day, events carry many, so
  the "notable" pick is a rule, not a recovery; (b) change_tickets are
  keyed (host, day), so one ticket covers every user on that host that day
  (real ticket systems name the implementer: key it (entity, host, day));
  (c) the generator's archive_process flag and archive_events count are
  set by different rules.
- api.detect_events: assemble -> endpoint engine, plus the agnostic engine
  on the same events (only the detectors the events support), merged into
  one RunOutputV1. Agnostic findings carry pct 1.0 (frozen threshold
  crossed) and the detector score in raw.

## Stage C/D playbooks (P-PLAYBOOK, measured on the scored world)

288 cases: P0 on all 288, P1 on 19, P2 on 24, P3 on 8. 0 Tier 2 actions.
Tier 1: 70 out-of-band approval gated, 24 standing pre-approval (P2
isolate_workstation). DISCLOSURE: the P-PLAYBOOK invariant "0 Tier 1
actions without an approval gate" was written without noticing that P2's
isolate_workstation is a documented standing pre-approval in soar.py
(ransomware speed). It is represented truthfully (approval_basis
"standing_pre_approval", listed in response.STANDING_PRE_APPROVALS) and
the invariant is reported as holding except that one documented step.
FOR MOSES: auto-isolation of workstations on a mass-encryption signal is a
policy decision; confirm it or remove it from STANDING_PRE_APPROVALS.
P3 matches the detector rule_log_clear (technique read from the registry),
because technique alone (T1685) would also match rule_impair_defense.

## P-LABELFREE stage B (PREREG-v14.md): FALSIFIER FIRED, label-free ships

Harness default switched to label-free (umbra_val/labels.ORACLE_BY_DEFAULT
= False); oracle labels passed explicitly only to validate._retrain_runs
(the gate's oracle row) and the generator's own canary re-pass. Before
(tree 9296f8c) results hash 6318bacc..., after (5f12e4b) 1cfa84c2...:
the hash MOVED, so the falsifier fired. Localised (tools/labelfree/
section_diff.txt): every scored number, the holdouts, every depth world
and the whole scorecard are IDENTICAL (overall 71.5 both). Only
label-dependent sections moved:
- replay (retrain on days 10-39, which contain attack days 30-39):
  cases under the new baseline 196 -> 166, cases lost by the version
  change 43 -> 60, gained 24 -> 11. With oracle labels the attacks were
  silently excluded from the new baseline; label-free, as in production,
  the baseline absorbs unconfirmed attacks and loses detections. This is
  the poisoning risk the quarantine and the label-blind retrain gate
  exist for, and why retrain promotion needs a recorded human approval.
- retrain gates, check 5 "required" quarantine set 741 -> 683 (without
  labels it can only hold analyst-known days); verdicts unchanged.
Per the prereg the label-free version ships; these are the honest numbers.

## P-WATCHLIST (PREREG-v14-ADDENDUM-7, sha256 165a2a4e...): criteria 1-3 PASS

RunOutputV1.watchlist (schema 1.1.0) exports the near-miss shadow queue.
Scored world through the API: cases identical (canonical sha 76a3b52b...
before and after, schema string normalised, disclosed); watchlist 178
entity-days, 5.93/day, 60 known-bad, precision 0.337 (above the 0.30
target), 60 of the 96 attack days that never became a case; 0 overlap
with cases, 0 actions, 0 invalid. Why those days do not surface
(tools/diag/surfacing_diag.py): the gate needs >= 3 INDEPENDENT channels
at pct >= 0.99, and "multi" (Isolation Forest) never counts; e.g. a spray
day at risk 317 is one signal (failed logons) seen by VOL, PEER, MULTI
and SEQ, so 2 effective channels. Held back by design; now visible as a
lower-priority queue instead of being dropped.

## Credential Access depth: NOT ATTEMPTED (safety stop)

The drafting subagent for Credential Access content was stopped by a
safety classifier while writing the table; nothing was written. Not
retried in another form (same precedent as v13 COV18). Credential Access
stays 8/50 pairs. Its ID research is kept: 42 in-scope subs after
T1003.001-.008 (T1557.x, T1110.x, T1555.x, T1606.x, T1056.x, T1556.x,
T1558.x, T1552.x).
