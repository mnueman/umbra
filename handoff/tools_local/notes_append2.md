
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
  Coverage 67.2). Test suite: see below.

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
