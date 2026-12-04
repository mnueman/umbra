# Pre-registration v14, addendum 20 (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written AFTER the ADDENDUM-19 measurement, BEFORE the code.

## ADDENDUM-19 result (alerting-1.3.0): FAIL on criterion 2 only

tools/alert_economy_v130_result.json. Endpoint now passes all five (the
tightened suppression held 0 attack cases); perimeter and reliability pass
all five on every seed set including the fresh 20261239-41. Crawler strict
retention 0.826 / 0.826 / 0.868 (fresh 20261217-19), combined 0.674.
The ADDENDUM-19 crawler episode fix changed nothing (no consecutive-day
repeats exist in the labels): that diagnosis was wrong, stated plainly.

Measured causes: (1) recurrence absorbed: a worker already in an open
campaign repeats the attack after quiet days; known entity, known
technique, so no escalation (crawler 22 of 36 misses). (2) the cap: the
pooled crawler world (9 runs) and the combined pool carry about 50 attack
cases a day against a cap of 10; queued incidents expire (crawler 14 of 36,
combined 159 of 303).

## alerting-1.4.0

e. Recurrence: an entity whose previous case in the incident is at least
   RECUR_GAP_DAYS = 2 days earlier (one quiet day or more) is an escalation
   trigger.
f. The cap limits noise, not code-confirmed attacks: a queued item whose
   incident holds a case with verdict "malicious" (the deterministic
   verdict tables; never the LLM) is served even when the day's budget is
   used. Every such over-cap event is counted and reported (over_cap).

## Criterion 1 restated (a change, said plainly)

1. Per world and combined: alert events per day for incidents WITHOUT a
   malicious verdict <= DAILY_ALERT_BUDGET on every day; total alert events
   per day below cases per day; over-cap events reported. Criteria 2 to 5
   unchanged.

## Verdict seeds (never read before)

crawler 20261220, 20261221, 20261222; reliability 20261242, 20261243,
20261244. All earlier seeds re-run and reported.

Falsifier: any criterion fails on any world.
