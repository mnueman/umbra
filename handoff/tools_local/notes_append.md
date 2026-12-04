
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
