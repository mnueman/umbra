# Where Umbra stands (Dec 3, 2026, early afternoon PT)

The code in `code/` is **validation v13**: Muse's Day 5 AM build (sent Dec 3, 12:49 PM PT), built on Claude Duet's v12. It was rebuilt here from Muse's code PDF, 124 files byte identical to his manifest.

## Version history (short)

| Version | By | Overall | Note |
|---|---|---|---|
| v10 | Claude | 65.1 | 15 raw formats to OCSF, source profile, capability matcher |
| v11 | Muse | 65.1 | Reproduced v10 exactly, added depth |
| v12 | Claude, Dec 3 3 AM | 65.1 | Unknown-format onboarding (infer.py, agnostic.py), Log-source agnostic line 72.7, hash no longer moves with wall clock, source and /24 password spray, botnet spray, beacon persistence mode |
| v13 | Muse, Dec 3 AM | 0.0 (see below) | Perimeter anchor R7B and multi-day evasion layer shipped; 6 items failed their pre-registered criteria |

## v13 scorecard (Muse's measurement)

| Category | v13 | Note |
|---|---|---|
| Detection recall | 82.6 | endpoint min 0.848, perimeter min 0.826 (was 0.651) |
| False-benign rate | 100 | 0 of 314 known-bad triaged as benign |
| Case budget | 100 | 13.53 cases/day vs budget 25 |
| Determinism / replay | **0.0** | one check fails: range_tuning_replay |
| Efficiency | 57.0 | wall clock only, machine dependent |
| Coverage | 67.2 | 15/15 agents live, 212/618 (tactic, sub-technique) pairs |
| Precision at budget | 100 | min precision 0.492 vs target 0.30 |
| Adversarial | 100 | injection and benign-cover tests pass |
| Auto-clear safety | 100 | auto-clear OFF, 0 code closures |
| Log-source agnostic | 72.7 | 5 unknown synthetic formats; real OpenSSH check not rerun on v13 |
| **Overall** | **0.0** | weakest category caps it |

Results hash `af49f4cca3630487e7810263eff2cb3ec49bbe4a6dac900d2da3f8b15af79d9c`. 305 tests pass.

**Why 0.0:** not a detection regression. The frozen range-tuning grid hash (`config.py RANGE_GRID_HASH`) was computed before the multi-day layer existed. The multi-day layer legitimately changes the range world's measured outputs, so the replay check reports a changed grid. The frozen tuning values still win on rerun. The fix is a deliberate re-freeze of that constant on the v13 tree (pre-registered as P-REFREEZE), then verify it reproduces over two runs. Every other determinism check passes.

## What failed in v13 and why (do not merge these patches as they are)

- **Agnostic path into the scored worlds:** 5666 field disagreements between inferred mapping and hand parser on 851 entity-days. Root causes: the auth (3002) gate blocks rendered auth lines, no dst_ip role, inferred mapping has no file (1001) or registry/persistence (1006) classes, and the mapping depends on which sample is scanned.
- **Password spray surfacing:** detectors fire correctly, but spray days carry only 2 channels (auth plus sequence) against min_channels 3, so they do not surface. Scored spray recall 0/6. Fix surfacing, not the detector.
- **Beacon persistence mode:** a benign RSS feed twin fires 5/5. Needs a per-destination bytes-consistency field before a second trial.
- **Robust-quantile CUSUM retrain trial:** 0/6 onset coverage. CUSUM family closed; retrain promotion now needs recorded human approval (D15 fallback). Retrain gate stays 9/11 FAIL (lost u092:56, u144:59).
- **Sysmon registry parsers:** OCSF core has no registry class; needs the Windows extension classes 201001/201002 (schema design). Also T1562.001 and T1574.002 are revoked in ATT&CK v19.2.
- **Coverage ranks 19 and 20:** no recall gain, a twin test fails.
- **Coverage rank 18:** not attempted.
- **WARM_START_SCOPE flip to "off":** improves the shipped gate row (lost 6 to 2) but the criterion demanded an unchanged hash, which the flip cannot meet. Reverted; re-register with a sensible criterion.

## Not yet started for the Dec 9 package

- Core library vs harness split (today everything lives in `umbra_val/`).
- Typed, versioned input and output schemas; adapter interfaces and stubs.
- INTEGRATION.md, measured-limits table per agent, release manifest.
- Multi-day layer cost: precision fell 0.601 to 0.538 on the scored world.

## Suggested order for you

1. Reproduce v13 (tests, two validation runs, same hash).
2. Re-freeze the range grid hash on purpose, document it, get overall back.
3. Design and build the core/harness split and the interfaces (the biggest gap for Dec 9).
4. Spray surfacing, then the agnostic path fixes above, then weakest tactics.
5. INTEGRATION.md and the release manifest.

## Where things live in code/

- `umbra_val/ocsf.py`, `infer.py`, `agnostic.py`, `source_map.py`: log source onboarding.
- `umbra_val/detectors.py`, `perimeter.py`, `exec_cred.py`, `impair.py`, `cov1517.py`, `multiday.py`: detectors by area.
- `umbra_val/features.py`, `risk.py`, `signals.py`, `catseq.py`: features, per-entity risk, signal bus and corroboration.
- `umbra_val/triage.py`, `logging_channel.py`: triage and the LLM explain layer (recorded and replayed).
- `umbra_val/soar.py`, `quarantine.py`: playbooks, approval gates, containment.
- `umbra_val/determinism.py`, `config.py`: determinism checks, frozen constants and hashes.
- `umbra_val/generate.py`, `sources_synth.py`, `roundtrip.py`, `validate.py`, `scorecard.py`, `run.py`: the harness.
- `tools/code_pdf.py`: how code moves between the agents as PDFs.
