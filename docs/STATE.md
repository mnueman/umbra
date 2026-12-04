# Where Umbra stands (v14, Dec 3 2026, night PT)

v14 was built by Claude Opus 5.5 on Muse's v13 (overall 0.0, one stale
pin). The previous state file is kept as docs/STATE-v13.md. Every change is
in HANDOFF-NOTES.md with what was measured; every measured change has a
hash-pinned pre-registration (code/PREREG-v14*.md, addenda 1 to 9).
Read INTEGRATION.md for the package itself.

## Scorecard, release candidate (two full runs, real OpenSSH check ON)

| Category | Score |
|---|---|
| Detection recall | 82.6 |
| False-benign rate | 100.0 |
| Case budget | 100.0 |
| Determinism / replay | 100.0 |
| Efficiency | 79.1 to 92.6 (wall-clock timing; varies with machine load, excluded from the hash) |
| Coverage | 72.7 |
| Precision at budget | 100.0 |
| Adversarial | 100.0 |
| Auto-clear safety | 100.0 |
| Log-source agnostic | 72.7 |
| **Overall** | **72.7** |

Results hash (excl. wall clock), two Windows runs and one Linux / Python 3.13 run: `ead365d0c6c8a3e1c6a53fa1cb4537f0047ee323ccd9a36f8b0133461e25fe31`.
Tests: 1306 pass. Weakest category: Coverage, Log-source agnostic (72.7).

## What v14 delivered (the Dec 9 list)

| Item | Status |
|---|---|
| a. Core / harness split | DONE. `umbra_core` imports nothing from `umbra_val` and reads no label (tests/test_core_boundary.py). |
| b. Typed, versioned interfaces | DONE. `schemas.py` (schema 1.1.0), `api.py`: `onboard_source`, `detect_events` (endpoint + agnostic + perimeter), `detect_records`, `detect_perimeter`. |
| c. Adapter stubs | DONE. `adapters.py`: event source, LLM provider + record/replay gateway, case sink, action executor, context source. |
| d. Config versioned and hashed | DONE (pre-existing frozen config; every run manifest carries config and threshold hashes). |
| e. Type hints and docstrings on public APIs | DONE for api, schemas, adapters, response, assemble, cmdline, pipeline. |
| f. INTEGRATION.md | DONE, with per-agent measured limits. |
| g. Full test suite passing | 1306 pass. |
| h. Release manifest | DONE: MANIFEST-v14.sha256 (tools/release_manifest.py write/verify). |
| i. All 15 agents with real detectors, weakest first | 15/15 live. Depth added for Discovery, Lateral Movement, Collection, Impact (0 -> 12/14/20/10 pairs) and Command and Control (4 -> 18). Credential Access depth NOT attempted (safety stop, see below). |

## Biggest findings (read these)

1. The v13 results hash is not reproducible from the shipped files. The
   unchanged v13 tree gives 937d19e7... on Windows / Python 3.12 AND on
   Linux / Python 3.13 (byte-identical across platforms); Muse reported
   af49f4cc.... Ask Muse for the v13 results.json to settle it.
2. Determinism was 0.0 because THREE frozen grid pins were stale (range,
   near-miss, adjacency), not one; re-pinned after the first fix failed.
3. There was no path from raw events to the endpoint engine. v14 added
   `assemble.py`; on the scored world it recalls 0.879 of attacked
   entities (generator records 0.855) at precision 0.480 (0.538), and only
   with a source-health feed (0.770 without it).
4. Retraining on a window with unconfirmed attacks poisons the baseline
   (cases under the new baseline 196 -> 166). The label-free scored path
   changed nothing else.
5. 60 of the 96 attack days that never become a case were already in a
   computed shadow queue; now exported as `RunOutputV1.watchlist`
   (precision 0.337, 5.9 per day).
6. Real Windows command lines (quoted full-path argv0, carets, encoded
   PowerShell) were missed by every anchored rule on the scored path; now
   one shared normaliser (`cmdline.py`).
7. The agnostic engine emitted 3 revoked ATT&CK ids (and the synthetic
   labels carried them too); fixed and guarded by an AST test.
8. First real log: loghub OpenSSH_2k (public); both parsing paths find the
   same brute force and 3 spraying /24s.
9. All three engines are behind `api.detect_events`. The perimeter engine
   (Recon, Resource Development, network-side IA / C2 / Exfil) now runs
   from normalised events (`perim_assemble.py`): on four synthetic worlds
   of about 5.1M events each, 0 field disagreements and identical cases
   (P-PERIMWIRE, all four criteria). The org (brands, domains,
   executives) is an input, which exposed a v7 bug: look-alike detection
   never matched a brand containing k, 0, 1, 3, 4, rn or vv. Fixed.
10. Three crashes on realistic input fixed: `detect_events([])`; an input
   whose records all sit in the baseline window (a newly onboarded
   source); an input with no baseline-window record at all.
11. Every case from every engine now carries a code verdict. Agnostic
   cases use a fixed decision table (P-AGNVERDICT): on the agnostic
   evaluation, 5 of 5 "malicious" verdicts sit on labelled attacks, no
   attack is benign_explained, 43 API cases all valid.
12. Crawler fetch logs (realistic synthetic benchmark, three real layouts):
   before fixes Heritrix produced 0 events and CSV precision / recall were
   0.0; after seven pre-registered fixes, on three held-out seeds,
   precision 0.905 to 0.931 and recall 1.0 on every layout, false-benign 0,
   no regression on the earlier sources (INTEGRATION.md 5f).

## Open items for the next run

- Credential Access depth (42 subs scoped) was NOT attempted: the drafting
  subagent was stopped by a safety classifier; not retried. 8/50 pairs.
- Log-source agnostic precision 0.727 is the generator's own planted
  "hard benign" bait (vendor upload, app heartbeat, developer nmap); not
  tuned. Needs context (tickets, asset tags) in triage.
- Scored-world misses by design of the corroboration gate: password spray,
  persistence and low-and-slow exfil days are strong single-signal days
  (risk far over the bar, fewer than 3 independent channels); they now
  appear on the watchlist.
- Coverage pairs (280/618) remain the weakest category; most remaining
  pairs need telemetry the generator does not model.
