# Pre-registration v14, addendum 16 (Claude Opus 5.5, Dec 4 2026)

No em dashes. Written before any of the code below exists. Moses (Dec 4):
"make sure for all these no matter what the module (security, sre, etc)
that we ABSOLUTELY remove FALSE POSITIVE!!! And we implement some sort of
deduplication. These agents will run through billions of logs. It cant
produce hundreds of alerts a day. Nobody is there to triage them."

Honest framing (stated before measuring): no detector can promise zero
false positives on data it has not seen. What is built and measured here
is the layer that decides what reaches a human: deduplication into
incidents, one global daily cap, and suppression learned from analyst
dispositions, with the hard constraint that none of it may hide an attack.

## Baseline (already measured, v14.2/14.3 runs)

endpoint scored world 288 cases / 30 days = 9.6 per day at precision_day
0.538 (about 4.4 false-positive cases per day); perimeter 3.9 cases per
day; the agnostic engine has NO daily budget (crawler benchmark: 28 cases
in 4 days from 24 workers; linear in fleet size); reliability pack 8/day
budget. Budgets are per engine, so the total is not capped.

## P-ALERTECON: the alert economy (umbra_core/alerting.py)

1. Incidents. Every case from every engine (and every platform pack) is
   grouped into an IncidentV1 (schema 1.2.0, additive: RunOutputV1 gains
   `incidents`):
   a. same entity: cases on the same normalised entity (kind + id, the
      "host:" prefix and case ignored) whose days are within WINDOW_DAYS = 7
      of the previous case form one incident, across engines and days;
   b. campaign: incidents on >= CAMPAIGN_MIN_ENTITIES = 3 different
      entities that share at least one ATT&CK technique (or failure mode)
      and start within 1 day of each other merge into one campaign
      incident listing every entity.
2. One global daily cap: at most DAILY_ALERT_BUDGET = 10 incidents become
   alerts per day across all engines and packs, ranked by verdict severity
   (malicious > suspicious > needs_human), then max risk; an unserved
   incident waits up to 2 days, then expires (counted, never silently).
   Incidents whose every case is benign_explained by a verified registry
   are status "explained" and do not use the budget.
3. Suppression from analyst dispositions (input, never learned silently):
   a disposition "benign" on an incident suppresses later cases on the same
   entity whose technique set is a SUBSET of the dispositioned incident's,
   for SUPPRESS_DAYS = 30. A case with any new technique is never
   suppressed. Suppressed cases stay in the output with status.
4. Detector demotion from dispositions: a detector with >= 20 dispositioned
   cases and precision < 0.10 is demoted; a case that would fail its 2-family
   corroboration without the demoted detectors' findings is status
   "demoted" (on the watchlist, not an alert).
5. The agnostic engine gains a daily case budget (25, the endpoint value,
   no new tuning) so no engine is uncapped.

## Measurement (tools/alert_economy_eval.py), worlds: endpoint scored world,
perimeter scored world, crawler benchmark test seeds, reliability world
(seeds 20261233-35)

Per world and combined: alerts per day before (cases) and after (alerted
incidents); attack retention = labelled attack episodes (entity + attack,
contiguous days) with >= 1 alerted incident after, over those with >= 1
case before; incident precision.

Feedback simulation (harness plays the analyst with the labels): incidents
alerted on scored days 30-44 are dispositioned by ground truth; the
resulting suppressions and demotions apply to days 45-59.

## Criteria

1. Combined alerts per day after <= DAILY_ALERT_BUDGET (by construction)
   AND per world alerts per day reduced vs cases per day.
2. Attack retention >= 0.95 on every world (deduplication and the cap may
   drop at most 5% of attack episodes; every dropped one is listed).
3. ZERO attack cases suppressed or demoted by the feedback simulation
   (false-benign through feedback = 0, the hard constraint).
4. Incident precision >= case precision on every world.
5. Determinism: identical incidents on two runs; the scored detection
   results (cases, findings) and the validation results hash unchanged
   except the additive incidents field.

Falsifier: any of 1 to 5 fails; reported with numbers. Criterion 3
failing means the feedback rule is reverted.
