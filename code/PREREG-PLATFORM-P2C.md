# Pre-registration, Umbra Platform P2c (Claude Opus 5.5, Dec 4 2026)

No em dashes. Written before the change below exists. Context: P2b passed
on fresh seeds 20261224-26, but the already-read seeds 20261221-23 still
showed residual restart noise (a batch-restart day or a deploy on a thin
baseline adding a LIFE family: precision 0.875 on 20261222, one latency
creep turned into a case on 20261223).

## Change (reliability pack v0.1.3 + world)

1. Input: an optional row field `crash_restarts`: restarts whose
   termination reason is a failure (non-zero exit, OOM kill), as
   orchestrators report it (Kubernetes lastState.terminated.reason /
   exitCode). Planned restarts (rollouts, scheduled jobs) are not crashes.
2. R_RESTARTS reads crash_restarts when the row carries it (raw = the
   count, novelty on, no deploy / weekday baseline needed); rows without it
   keep the v0.1.2 rule exactly.
3. World: every row carries crash_restarts = the crash-loop and OOM
   restarts only (deploy and batch restarts are planned). Nothing else in
   the world changes, and the change cannot move any other feature.

Developed on dev seed 20261220. Judged ONCE on fresh seeds 20261227,
20261228, 20261229. Also reported (continuity, not evidence): seeds
20261221-26, with crash_restarts, and with the field removed (v0.1.2 path).

## Criteria

PREREG-PLATFORM-P2 criteria 1 to 5 on the fresh seeds, plus:
6. The no-field path (rows without crash_restarts) gives results identical
   to v0.1.2 on seeds 20261224-26 (backward compatibility).

Falsifier: any criterion fails; reported with numbers either way.
