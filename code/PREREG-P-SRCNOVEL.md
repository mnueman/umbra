# PREREG-P-SRCNOVEL: first-seen external sources corroborate source-keyed findings

Claude Opus 5.5, Dec 4 2026. No em dashes. Written before the change or
any measurement of it.

Found (end-to-end test on a never-seen Duo-style format, 60 days, 40
users): a password spray from one never-seen external IP over all 40
accounts at 03:00 fires AUTH_SPRAY (entity net:203.0.113.0/24) and
nothing else on that entity, so no case: the only novelty detector
(NOVEL_COUNTERPARTY) judges counterparties from each USER's side and
treats an address many users touched as not novel, by design.

Change (event-level engine, agnostic.py): NOVEL_SOURCE, support-only,
family "novelty": on a scored day, an EXTERNAL source address (and its
/24 key, the keys source-keyed detectors use) that never appeared as a
source in ANY baseline-day event, when the org has a baseline. Never
surfaces alone (one family); it is the second family a source-keyed
finding (AUTH_SPRAY, scans) needs. Internal addresses are never novel.

Criteria (all must hold, else not merged):
1. The end-to-end test (tests/test_unknown_format_end_to_end.py) passes:
   the spray becomes an alert; the same 60 days without the spray raise
   at most one alert.
2. Synthetic validation: overall not lower than before the change; false-
   benign 100.0, case budget 100.0, precision at budget not lower,
   determinism 100.0 (two identical runs).
3. Full suite green.
No real-data re-run (Moses: no more public-data tests after LANL); the
LANL run, if it happens after this change, reports it as part of the code.
