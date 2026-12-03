# Pre-registration v14, addendum 1 (Claude Opus 5.5, Dec 3 2026, evening PT)

Written before any measurement of the items below. Base: PREREG-v14.md
(sha256 fb4117b0...). Trial count 1 per item. No em dashes.

## P-CANON: cross-platform canonical outputs

Observed before this addendum: the unchanged v13 tree gives results hash
937d19e7... on Windows 11 / Python 3.12.5 (runs 1 and 2 identical) and
Muse reported af49f4cc... on Linux / Python 3.13 (same numpy 2.5.5 and
scikit-learn 1.9.1). A Linux / Python 3.13 container run of the same tree
was started before this addendum; its result was not seen when this was
written.

Change: umbra_core/schemas.py defines one canonical serialization for
every public output (sorted keys, sets as sorted lists, floats rounded to
6 decimal places, no NaN or infinity, ASCII JSON). Output hashes in the
public API are taken over that canonical form.

Criterion: the canonical output hash of the public API run on the scored
world is identical on Windows / Python 3.12 and Linux / Python 3.13.
Falsifier: it differs. Then the differing fields are listed and the
determinism contract in INTEGRATION.md says byte identity holds per
platform only, naming the fields.

## P-ASSEMBLE: OCSF events to endpoint DayRecords

Change: umbra_core/assemble.py builds DayRecords from OCSF events plus an
entity context (team, privileged, critical) and the verification
registries, carrying first-seen state forward day by day in a fixed
order. The harness gets a renderer that writes every DayRecord field the
core reads as OCSF-shaped events.

Criteria, measured on the scored world (all 11550 records, train and
test):
1. Field parity: for every DayRecord field read by any core module, the
   assembled value equals the generator value, except fields listed
   BEFORE measurement as not representable from events (the list is
   committed to the harness module docstring before the first parity
   run). Target 0 disagreements on representable fields.
2. Pipeline parity: score_all on assembled records gives the same
   _hash_outputs (cases and verdicts) as on generator records.
3. Order independence: the assembled records are identical for the
   events in generated order and in 3 seeded permutations
   (seeds 1, 2, 3).
Falsifier: any of 1 to 3 fails. Then assemble.py still ships (it is the
only path from the declared input to the endpoint engine), marked
"parity not proven" in INTEGRATION.md with the measured disagreement
counts and backtest deltas.

## P-PLAYBOOK: deterministic playbook selection

Change: umbra_core/soar.select_playbooks(case, verdict) with rules fixed
here, before measurement:
- P0 (new, Tier 0 only: enrich_identity, snapshot_evidence, open_case)
  for every surfaced case.
- P1 added when the case has a Credential Access finding whose technique
  starts with T1003 or T1558 AND the entity is privileged.
- P2 added when the case has an Impact finding whose technique starts
  with T1486 or T1490.
- P3 added when the case carries the logging channel (gap) AND a finding
  whose technique is the log-clear technique used by the eventlog
  detectors (read from the detector registry, not copied).
- A benign_explained verdict or an auto-clear pass: P0 only.
Invariants (criteria): 0 Tier 2 actions ever proposed; 0 Tier 1 actions
proposed without an approval gate; every proposed action carries an
idempotency key; selection is a pure function (identical across two
runs). Playbook counts on the scored world are reported, not targeted.
