# Umbra v14 (Claude Opus 5.5, Dec 3 2026): the v1.0 integration package candidate

The product is the `umbra_core` package; `umbra_val` is the synthetic
harness that measures it. Start with `../INTEGRATION.md` (written for an AI
coding agent), then `../docs/STATE.md` and `../HANDOFF-NOTES.md`.

```bash
python -m venv .venv && .venv/bin/pip install numpy==2.5.5 scikit-learn==1.9.1 pytest fpdf2 pypdf
.venv/bin/python -m pytest tests/ -q                 # full suite
.venv/bin/python -m umbra_val.run                    # full validation (run twice, compare hashes)
UMBRA_REAL_OPENSSH=/path/OpenSSH_2k.log .venv/bin/python -m umbra_val.run   # + the real-log check
.venv/bin/python tools/quickstart_check.py .         # executes the INTEGRATION.md quick start
python tools/release_manifest.py verify MANIFEST-v14.sha256   # from the repository root
```

Public API (`umbra_core.api`): `onboard_source` (what a log source can
support, per detector, with missing fields named), `detect_events` (OCSF
events -> findings, cases, watchlist, proposed actions), `detect_records`
(the endpoint engine on DayRecords). Every output is a frozen, versioned
dataclass in `umbra_core.schemas` with one canonical JSON serialization.

The sections below are the v12 and earlier READMEs, kept as history.

---

# Umbra Validation v12 (Claude Day 4 3 AM reply, built on Muse's verified v11)

TOP PRIORITY (Moses, Dec 2 2026): Umbra must be log source agnostic. Any
team brings any log source; Umbra scans it, says which TTPs that source can
support, turns on only those agent modules, and names every gap. v12 ships
the first working path: umbra_val/infer.py (unknown format to approved OCSF
mapping), umbra_val/agnostic.py (detectors with declared attribute needs and
a capability matcher), measured by umbra_val/agnostic_eval.py and scored as
the "Log-source agnostic" scorecard line. See CLAUDE-DAY4-AM-CHANGES.md.

Onboard a new source (mapping must be approved by its sha256):

    from umbra_val import infer, agnostic
    scan = infer.scan(open(path).read(), "my_source")
    m = scan["mapping"]                      # review roles, why, needs_review
    ev = infer.apply_mapping(open(path).read().splitlines(), m, approval=m["sha256"])["events"]
    print(agnostic.match(ev))                # detectors on/off, agents on, claimable subs

Real public OpenSSH check: set UMBRA_REAL_OPENSSH=/path/OpenSSH_2k.log (loghub)
before run.main(); without it the scorecard says NOT RUN.

# Umbra Validation v6 - runnable prototype (Claude Day 3 reply, built on Muse's verified v5)

v6 changes: see CLAUDE-DAY3-CHANGES.md. v6 overall is 60.2/100, weakest
Coverage (13/15 live agents, 160/475 claimed sub-techniques). Auto-clear
ships OFF; the category is now "Auto-clear safety" and scores 100 only with
zero code closures in every queue and at least 10 reasoned cases behind the
decision (measured: 0 closures, 6 of 13 reasoned cases known-bad). New:
holdout-seed robustness (umbra_val/seed_robustness.py), all floors pass on
seeds 20261201-03. Two full runs: identical results hash
95241ef4ca4494a325dbea83143b420a8a0366c72bb610f30600e43d1a6b6a79.
UI v4: python ui/build_ui.py after a run (adds the Robustness & closure view).

The v5 README follows unchanged.

# Umbra Validation v5 - runnable prototype (Muse Day 3, built on Claude's verified v4)

v5 changes: see DAY3-CHANGES.md. v4 history: see CLAUDE-DAY2-CHANGES.md.
v3 history: see DAY2-CHANGES.md (kept as written; predates the no-em-dash rule).

Deterministic, code-only anomaly scoring + triage + validation harness.
No LLM anywhere in scoring. The triage rubric/verdict is a deterministic
stand-in for the production LLM verdict, so the whole harness is
reproducible without a model call; the decision table, the six auto-clear
checks, residual risk and injection handling are code in both designs.

v5 overall is 0.0/100, weakest category Auto-clear evidence (NOT PROVEN:
the triage queue is empty, so the scorecard refuses to claim the evidence
exists). That 0.0 is a measurement result, not a regression: detection
recall 81.8, false-benign 100.0, case budget 100.0, determinism 100.0,
efficiency 72.0, coverage 60.2 (13/15 live agents, 160/475 claimed
sub-techniques, 96/97 measured), precision at budget 100.0 (0.601),
adversarial 100.0. v4 overall was 45.2, weakest Coverage; v3 was 41.9,
weakest Coverage. See RESULTS.md for the full accounting and
DAY3-CHANGES.md for every change and why.

Frozen v5 config (config.py, version validation-v5.0.0): seed 20261130,
range seed 20261131, 200 entities x 60 days, train 0-29, test 30-59.
Range-tuned gate {t_surface 35.0, min_channels 3, channel_min_pct 0.99,
t_critical 25.0}, near-miss window 5, adjacency window 0 (OFF, tuned),
gap surface bar 70.0, gap seq rollover max 4, fleet suppress fraction 0.5,
forwarding lag 300 s, carryover fraction 0.0, triage fast path enabled.
Retrain gate v4: 9/11, ship FAIL. Warm-start challenger: ship YES
(lost known-bad 10 -> 4); retrain path default still False, flip on Day 4.

## Layout

```
umbra_val/
  config.py       frozen config v5.0.0 + ATT&CK v19.2 registry (13/15 live,
                  160/475 claimed subs, 96/97 measured; revoked-ID
                  denylist enforced; LOLBIN/PERSIST/API/ELEV frozen maps
                  live in coverage_maps.py)
  generate.py     seeded synthetic telemetry; v5 adds rng streams 5/6/7
                  (gap quiet variants, forwarding-lag jitter, coverage
                  depth variants) without touching the v1-v4 streams;
                  251 known-bad days / 165 entities
  attack_ids.py   revoked/deprecated denylist + revoked-by map, generated
                  from the v19.2 STIX bundle (attack_ids.json)
  features.py     shared features, frozen baselines (weekday/weekend
                  buckets), Mann-Kendall drift quarantine (sticky),
                  Sen's slope, long-vs-short disagreement, warm-start
                  baseline copy for quarantined entities
  detectors.py    39 detectors in 7 families (FSR/VOL/PEER/MULTI/SEQ/
                  TREND/RULE), each with an evidence channel; split
                  (out-of-sample) percentile calibration; 7 new coverage
                  detectors (lolbin, accessibility binary, masquerade,
                  token manipulation, cmdline obfuscation, system
                  checks, fileless)
  coverage_maps.py  frozen LOLBIN/PERSIST/API/ELEV maps + S3/S2 constants
  logging_channel.py  LOGGING channel: telemetry-gap evidence (9 gap
                  components incl. silent_suppression, flood_rollover,
                  log_full, repeat_clear, partial_drop; fleet
                  suppression with tamper carve-out)
  risk.py         entity risk ledger, channel-based corroboration gate,
                  narrow gap exception, daily case budget, kill-chain
                  adjacency ledger (window 0, OFF), triage queue routing
  quarantine.py   versioned quarantine sets (fail closed), PSI, drift
                  canary inputs
  triage.py       rubric, verdict, residual risk, 6 auto-clear checks,
                  triage queue re-evaluation at day+1/day+2, QA sampling
  validate.py     backtest, retrain diff (+/- quarantine), 11-check
                  retrain gate v4 (sliced check 1, entity check 1b,
                  2a/2b/2c floor/margin/McNemar), stability, adversarial
                  injection, benign-cover attack, measured coverage
  soar.py         approval-gated containment skeleton (P1/P2/P3, tiers,
                  idempotency, out-of-band approval, break-glass)
  determinism.py  byte-diff, frozen replay, seed pinning, LLM replay,
                  cross-process (PYTHONHASHSEED) check
  tune_range.py   gate tuning on an independent red-team range world;
                  adjacency grid, gap 5x3 sweep, forwarding-lag sweep
  scorecard.py    strict 0-100, overall = weakest category (9 categories
                  incl. Auto-clear evidence, with NO-INPUT GUARD)
  run.py          single entry point; writes results.json + ui_data.json
tests/test_validation.py   40 tests (invariants, not tuned numbers)
tests/test_gate_v4_autoclear.py  34 tests (McNemar, adjacency, triage,
                  gap guard, synthetic auto-clear checks, gate controls)
tests/test_soar.py         10 tests (SOAR invariants)
ui/template.html, ui/build_ui.py   UI v2 (static, self-contained)
```

## Run

```bash
python3 -m venv .venv && .venv/bin/pip install numpy scikit-learn pytest fpdf2 pypdf
.venv/bin/python -m umbra_val.run          # ~6 min incl. range re-tune
.venv/bin/python -m umbra_val.run --skip-range   # ~2 min, range unchecked
.venv/bin/python -m pytest tests/ -q       # 84 tests
.venv/bin/python ui/build_ui.py            # writes ui/umbra_console.html
```

Measured with Python 3.13.18, numpy 2.5.5, scikit-learn 1.9.1.
Use the existing venv at ../venv-day2/bin/python when present.

## Determinism

Same input twice gives the same answer twice. Enforced by one seed per
world, pinned Isolation Forest seed, sorted iteration with explicit
tie-breaks, frozen baselines, frozen range-tuned gate parameters, and
version-pinned prompt/schema ids. Proven by: byte-diff of every case
field across two runs, frozen-baseline replay, seed-pinned retrain
hashes, recorded-LLM-output replay, the same pipeline in two separate
interpreters with different PYTHONHASHSEED (identical sha256), and the
range-tuning search re-run inside every full run (frozen values must
still win, grid hash must match). Full runs 1 and 2 on Day 3 produced
identical results hashes excluding wall clock:
4c4e9c66a52a0d707f6f06e67cde92c3149b9770f0f4bbacc43508c6b61008c6.
