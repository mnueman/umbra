# Pre-registration v14, addendum 19 (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written AFTER the ADDENDUM-18 measurement, BEFORE the code.

## ADDENDUM-18 result (alerting-1.2.0): FAIL

tools/alert_economy_v120_result.json. Perimeter, reliability and
reliability held-out pass all five criteria. Endpoint: strict retention
0.993, 7.17 alert events per day (max 10, cap held), but criterion 3 FAILS:
the feedback simulation suppressed 3 attack cases (6 benign dispositions;
a later attack case on the same entity whose techniques were a subset of a
benign incident's). Crawler 0.826 and held-out 0.819 strict retention.

## Harness deviation found (fixed, stated plainly)

ADDENDUM-16 defines an episode as entity + attack over CONTIGUOUS days.
The crawler evaluator used one episode per label row, and the benchmark
labels one row per (worker, variant, day), so a repeat of the same attack
on the same worker the next day counted as a separate episode and, when
deduplicated into the incident a human was already told about, as missed.
Fix: crawler episode = (run, worker, variant, maximal run of consecutive
labelled days), as pre-registered. Applied to every crawler run.

## alerting-1.3.0: suppression only for what the analyst saw

A benign disposition suppresses a later case only when ALL hold: same
entity; techniques a subset of the dispositioned incident's; DETECTORS a
subset of the detectors of the dispositioned incident's cases; risk not
above the dispositioned incident's max risk; verdict severity not above
it. Anything new or stronger reaches a human. Everything else unchanged.

## Verdict seeds (never read before)

crawler 20261217, 20261218, 20261219; reliability 20261239, 20261240,
20261241. Earlier seeds re-run and reported. Endpoint and perimeter are
single fixed worlds (reported, must pass).

## Criteria: ADDENDUM-16's 1 to 5 on every world and the combined pool.
Falsifier: any criterion fails on any world.
