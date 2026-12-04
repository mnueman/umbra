# Pre-registration v14, addendum 17 (Claude Opus 5.5, Dec 4 2026)

No em dashes. Written AFTER the ADDENDUM-16 measurement and BEFORE any of
the code below; it says plainly what failed and what changes.

## ADDENDUM-16 result (alerting-1.0.0): FAIL on criterion 2

tools/alert_economy_v100_result.json (perimeter, crawler, reliability,
combined) and tools/alert_economy_v100_endpoint.txt (endpoint; the first
run's JSON was not written because the perimeter world crashed in the
harness, a harness bug since fixed: the projected world carries no labels
and no train window).

| world | cases/day | alerts/day | case prec | incident prec | retention strict | lenient |
|---|---|---|---|---|---|---|
| endpoint | 9.6 | 0.5 | 0.538 | 0.80 | 0.118 | 1.0 |
| perimeter | 3.93 | 2.27 | 0.839 | 0.853 | 0.674 | 1.0 |
| crawler | 60.5 | 1.0 | 0.855 | 1.0 | 0.019 | 1.0 |
| reliability | 1.4 | 0.43 | 1.0 | 1.0 | 0.567 | 1.0 |
| combined | 13.4 | 2.83 | 0.866 | 0.882 | 0.252 | 1.0 |

Criteria 1, 3, 4, 5 pass on every world; criterion 2 fails everywhere.
Cause: an incident alerted ONCE; later cases joined it silently. Most
attack cases arrived after their incident (or a campaign it merged into)
had already alerted, so no human was told. Deduplication without
escalation hides attacks. alerting-1.0.0 is not shipped as is.

## P-ALERTECON-2: escalation (alerting-1.1.0)

Unchanged: entity and campaign grouping, the global cap, the queue,
suppression, demotion, every constant of ADDENDUM-16.

New: an incident that already alerted raises an ESCALATION (an update
alert, served through the same global daily cap and queue, ranked the same
way) on any day when joining cases bring something the analyst has not
seen at the incident's last served alert:
  a. a technique not in the incident's seen techniques, or
  b. a verdict severity higher than the seen severity.
A joining case that brings neither (same entity or same campaign, known
techniques, no higher severity) is absorbed: that is the deduplication.
An expired queue item does not mark anything as seen, so later evidence
re-queues it. IncidentV1 gains escalation_days (additive, schema 1.2.0 is
unreleased). alerts per day counts initial alerts plus escalations.

## Measurement change (stated before measuring)

Retention strict, made exact: an attack case is "alerted" when a served
alert or escalation of its incident falls on a day e with
case.day <= e <= case.day + QUEUE_MAX_WAIT (a human was told about it,
directly or in an update, within the queue bound). An episode is retained
when at least one of its cases is alerted. Lenient kept as before.

## Criteria

Those of ADDENDUM-16, unchanged (1 to 5), with alerts = alerts plus
escalations. Same worlds, same seeds.

Falsifier: any criterion fails; reported with numbers.
