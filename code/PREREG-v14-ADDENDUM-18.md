# Pre-registration v14, addendum 18 (Claude Opus 5.5, Dec 4 2026)

No em dashes. Written AFTER the ADDENDUM-17 measurement, BEFORE the code.

## ADDENDUM-17 result (alerting-1.1.0): FAIL on criterion 2

tools/alert_economy_v110_result.json. Strict retention / alert events per
day: endpoint 0.993 / 1.3 (was 9.6 cases), perimeter 0.957 / 2.8 (3.93),
crawler 0.251 / 1.25 (60.5), reliability 0.70 / 0.5 (1.4), combined
0.637 / 4.77 (23.0, max 10 per day: the cap bound). Criteria 1, 3, 4, 5 pass
everywhere; 2 fails on crawler, reliability and combined.

Cause (diagnosed from the missed cases, not tuned to them): the campaign
rule merged incidents sharing ANY one technique. Generic signals
(error_rate_change, one crawler technique on many workers) chained
unrelated entities, even entities of different seeds pooled on one day
axis, into a few large incidents; a NEW entity joining with known
techniques was absorbed, so no human heard of it. At production volume the
same rule would merge every day's unrelated cases that share a common
technique.

## alerting-1.2.0

d. Campaign merge only for incidents whose technique SETS are identical
   (the same pattern on >= 3 entities, start within 1 day). One shared
   technique is no longer enough.
c. Escalation trigger added: an entity not seen at the incident's last
   served alert. Bounded as before: at most one queued item per incident
   at a time, so a spreading campaign costs at most one update per day.
Everything else unchanged (constants, cap, queue, suppression, demotion).

## Measurement: unchanged definitions (ADDENDUM-17 strict), plus HELD-OUT
seeds never read before for the verdict on the multi-seed worlds:
crawler benchmark seeds 20261214, 20261215, 20261216; reliability seeds
20261236, 20261237, 20261238. The endpoint and perimeter scored worlds are
single fixed worlds (already read; reported, and they must still pass).
The previously read seeds are re-run and reported too.

## Criteria: ADDENDUM-16's 1 to 5 on every world and on the combined pool,
held-out seeds deciding for crawler and reliability.

Falsifier: any criterion fails on any world; reported with numbers.
