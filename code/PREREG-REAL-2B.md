# Pre-registration REAL-2B (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written after the REAL-2 suite (2 failures), before the
change.

REAL-2 suite: 1546 passed, 2 failed.
1. tests/test_v12_onboarding.py::test_change_ticket_twin_never_fires: the
   synthetic network-device source's case recall fell 1.0 -> 0.917
   (precision 0.857 -> 0.833). Cause: REAL-2 S4 made NOVEL_COUNTERPARTY
   silent for an entity with no earlier COUNTERPARTY, which also silences
   an established entity contacting an outside address for the first time
   (a genuine novelty, the vague-log signal Moses asked for).
2. tests/test_signals.py::test_bus_measurements_shape: CORROBORATE
   7474 -> 7468 (scored-world precision_day 0.538 and recall_entity 0.855
   unchanged): REAL-2's masquerade and LOLBin fixes changed a few synthetic
   findings, not the case set's outcome.

Change: S4 refined: NOVEL_COUNTERPARTY is silent only for an entity with NO
EVENTS AT ALL before the first scored day (a new source or a short
capture); an entity with history keeps first-time-counterparty novelty.
Multicast and the Azure wire server stay never-novel. The CORROBORATE
expectation is updated to the value measured after this change, with the
reason written in the test.

Criteria: 1. netdev recall_case back to 1.0 (the onboarding test passes);
2. OTRF dev off-label findings median not above 1 and dev technique recall
not below 0.414; 3. two validation runs identical, scored world unchanged,
and the range-grid re-freeze (PREREG-REAL-2-REFREEZE) applied once the
grid hash is reproduced; 4. full suite passes.
Falsifier: any fails; reported.
