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
