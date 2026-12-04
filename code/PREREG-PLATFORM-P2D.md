# Pre-registration, Umbra Platform P2d (Claude Opus 5.5, Dec 4 2026)

No em dashes. Written after P2c's fresh-seed result was read (criterion 4
failed on 20261228: R_MEM_LEAK fired on stacked post-deploy cache warm-ups)
and before the change below exists.

## Change (reliability pack v0.1.4, one rule)

A day does not count as memory growth for the leak detector when the
service deployed on that day or within the WARMUP_DAYS = 2 days before it
(memory rising while caches warm after a rollout is expected). The
consecutive-growth counter does not reset on such a day either; it simply
does not advance. Nothing else changes.

Developed on dev seed 20261220. Judged ONCE on fresh seeds 20261230,
20261231, 20261232. Continuity (not evidence): seeds 20261221-29.

## Criteria

PREREG-PLATFORM-P2 criteria 1 to 5 on the fresh seeds, plus P2C criterion
6 (the no-crash-field path still runs; reported, not compared, since the
leak rule changes it too).

Falsifier: any criterion fails; reported with numbers either way.
