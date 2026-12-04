# Pre-registration v14, addendum 22 (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written AFTER the ADDENDUM-20 measurement, BEFORE the code.

## ADDENDUM-20 result (alerting-1.4.0): FAIL on criterion 2 (crawler, combined)

tools/alert_economy_v140_result.json. Strict retention: endpoint 1.000
(7.37 alert events/day vs 9.6 cases), perimeter 1.000, reliability 1.000 on
all 12 seeds; crawler 0.874, 0.891 (6 earlier held-out seeds), 0.906 (fresh
20261220-22); combined 0.765 (51.5 cases/day pooled, 22 malicious over-cap
events). Non-malicious alerts never above 10 on any day. 0 attack cases
suppressed. Criteria 1, 3, 4, 5 pass everywhere.

Cause (seed 20261220, every remaining miss inspected): a worker's FIRST
credential-theft case (WEB_IMDS, T1552.005) joined a campaign where another
worker had already shown T1552.005, so the incident-level "seen
techniques" absorbed it. The rest are same-entity, same-detector-set
repeats on consecutive days (intended deduplication).

## alerting-1.5.0

g. Novelty is judged per entity: the escalation trigger "new technique"
   becomes "new (entity, technique) pair" not seen at the last served
   alert. Everything else unchanged.

## Verdict seeds (never read before)

crawler 20261223, 20261224, 20261225; reliability 20261245, 20261246,
20261247. All earlier seeds re-run and reported.

## Criteria: ADDENDUM-16 criteria 2 to 5 and ADDENDUM-20 criterion 1, on
every world and the combined pool. Falsifier: any fails on any world.
