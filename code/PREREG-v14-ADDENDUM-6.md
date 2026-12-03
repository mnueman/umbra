# Pre-registration v14, addendum 6 (Claude Opus 5.5, Dec 3 2026, night PT)

No em dashes. Written AFTER the P-ATTACKIDS measurement, and says so.

## P-ATTACKIDS outcome (ADDENDUM-5, sha256 b14e7d5c...)

The 4 dead literals in umbra_core/agnostic.py were replaced by their
v19.2 successors (T1562.004 -> T1686 x2, T1562.008 -> T1685.002,
T1562.001 -> T1685); the new AST guard passes. FALSIFIER FIRED: on the
agnostic eval, recall moved on 2 of 5 sources (github recall_case 0.9 ->
0.6, recall_detector 1.0 -> 0.7; netdev recall_case 1.0 -> 0.75,
recall_detector 1.0 -> 0.75). crawler, fortigate, vpcflow identical;
precision identical on all 5. Diagnosis: the detectors still fire on
every planted attack (netdev's false-positive case now reads
DEVICE_CMD_RULE T1686 where it read T1562.004); the 6 GROUND-TRUTH label
rows in umbra_val/sources_synth.py carry the same dead ids (T1562.004 x3,
T1562.008 x2, T1562.001 x1), so the eval's label match fails. The same
bug, a second copy, in the harness.

## P-ATTACKIDS-2

Change: the 6 label rows in sources_synth.py get the same successor map
(attack_ids.REVOKED_BY). tests/test_v14_attack_ids_live.py also scans
umbra_val (labels must use live ids too). Nothing else changes.

Criteria: every per-source field of the agnostic eval other than claim
labels (claimable_subs, claimable_techniques_no_sub, agents_on, the
instance sub labels and the fp-case reason labels) is identical to the
pre-change snapshot (runs/agn_before.json, eval hash 56a62b51...): in
particular recall_case, recall_detector, precision_case, cases and
tp_cases on all 5 sources. Both AST guards pass. Full test suite passes.
Falsifier: any of those numbers differs.
