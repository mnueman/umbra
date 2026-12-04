# Pre-registration v14, addendum 24 (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written before any of the numbers below were computed.

## P-SUSTAIN: sustained single-signal entities reach the alert economy

Problem (measured earlier): password spray, persistence and low-and-slow
exfil are strong single-signal days; they fail the 2-family / 3-channel
gate and sit on the watchlist (5.9 per day, precision 0.337). On the
endpoint scored world 29 of 165 attack episodes have no case at all.

Hypothesis: a single signal that PERSISTS is far likelier to be an attack
than a one-off. Rule (constants fixed here): a watchlist entry is promoted
to a case (surfaced_via "sustained_single_signal", verdict needs_human,
no proposed actions beyond P0) when the same entity has another watchlist
entry within SUSTAIN_WINDOW = 3 days before it. Promoted cases enter the
alert economy (umbra_core.alerting) like every other case: same
deduplication, same hard cap of 10 per day (Moses's decision).

Measurement (tools/sustain_eval.py): the endpoint scored world (the
DEFAULT seed) and the three validation holdout worlds (seeds 20261201,
20261202, 20261203), alerting-1.5.0.

Criteria (all, on every world):
1. Recovered: at least 25% of the attack episodes that had NO case get an
   alert event (strict, ADDENDUM-17 definition) through a promoted case.
2. Promoted-case precision >= the world's existing case precision.
3. Non-malicious alert events per day never above 10; strict retention
   of the episodes that already had cases does not fall.
4. Determinism: identical output on two runs.
Falsifier: any fails on any world; then nothing is promoted (the watchlist
stays as it is) and the result is recorded.
