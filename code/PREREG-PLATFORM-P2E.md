# Pre-registration, Umbra Platform P2e (Claude Opus 5.5, Dec 4 2026)

No em dashes. Written after P2d (reverted) and before the change below
exists. Base: reliability pack v0.1.3.

## Change (pack v0.1.5, one rule)

R_MEM_LEAK reads only when BOTH hold: (a) the v0.1.3 condition (at least
LEAK_MIN_DAYS consecutive growth days), and (b) today's daily max memory is
at least LEAK_NET_RATIO = 1.25 times the median daily max of the previous
14 days. Warm-up memory after a rollout returns to its level within days;
a leak keeps climbing, so it stands well above the recent typical level.
Nothing else changes.

Developed on dev seed 20261220. Judged ONCE on NEW seeds 20261233,
20261234, 20261235 (every seed up to 20261232 has been read). Continuity,
not evidence: 20261221-32.

## Criteria

PREREG-PLATFORM-P2 criteria 1 to 5 on the new seeds.

Falsifier: any criterion fails; reported. If criterion 2 (recall) fails,
the change is reverted to v0.1.3 (missed incidents weigh more than extra
cases), as decided after P2d.
