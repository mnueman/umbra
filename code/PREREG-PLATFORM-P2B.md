# Pre-registration, Umbra Platform P2b (Claude Opus 5.5, Dec 4 2026)

No em dashes. Written after P2's test-seed result was read (criterion 4
failed: latency creep became a case on 2 of 6 instances, through restart
noise) and before any change below exists.

## Change (reliability pack v0.1.2, one rule)

The restart baseline compares a day with this service's earlier days of
the same KIND, where kind = (deploy day or not, day of week). It needs at
least 3 such earlier days; with fewer, restarts_excess is 0: no history is
unknown, not anomalous (the tool's own OFF_HOURS rule). Weekly batch
restarts then compare with earlier Sundays, and a service's first deploys
are not judged against an empty baseline.

Developed on the dev seed 20261220 only. Judged ONCE on FRESH test seeds
20261224, 20261225, 20261226 (P2's test seeds have been read and are no
longer held out).

## Criteria

Identical to PREREG-PLATFORM-P2 criteria 1 to 5, on the fresh seeds. Also
reported: the old test seeds re-run (no longer evidence, shown for
continuity).

Falsifier: any criterion fails; reported with numbers either way.
