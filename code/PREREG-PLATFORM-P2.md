# Pre-registration, Umbra Platform P2: reliability pack MVP (Claude Opus 5.5, Dec 4 2026)

No em dashes. Written before the generator, the pack or any measurement
exists. Scope: the DAILY path of docs/PLATFORM-ARCHITECTURE.md section 5
(near-miss and slow-incident detection on per-service daily rollups). The
minute-level paging path is P3.

## Honest framing (stated before measuring)

The world and the detectors are both written by the same author, so a
good number here is weak evidence; it shows the pack and the core work end
to end and catches regressions. The guards: this file first; dev seed
20261220 for development, test seeds 20261221-23 measured once; benign
twins that look like incidents; numbers reported whatever they are. The
real evaluation is a replay of the user's own postmortems (out of scope
here; INTEGRATION material says how).

## Input (per service per day, what a metric store already rolls up)

requests, errors (SLI good / total), p99_ms, mem_max_mb, mem_limit_mb,
restarts, oom_kills, disk_free_gb, disk_size_gb, cert_days_left, deploys
(0/1), plus the service's SLO target. 40 services, 60 days (0-29 baseline,
30-59 scored), weekly seasonality (weekend traffic lower).

## Benign twins (must not become cases)

- planned load peak: traffic x3 for a day, errors and p99 rise in
  proportion but stay inside the SLO;
- routine deploys (about 15% of service-days) with no regression;
- cache warm-up: memory rises for 2 days after a deploy, then flat;
- log rotation: free disk falls during the week, reclaimed on Sunday;
- certificate renewals (days-left reset before 10);
- weekly batch restarts on 5 services.

## Incidents (labelled; 2 instances per type per seed, scored days)

| Type | Shape | Expected families |
|---|---|---|
| memory leak | daily max memory rises 6+ days, OOM kill at the end | SAT + LIFE |
| slow SLO burn | error ratio 3-6x the budget rate for 3 days | BURN + ERR |
| deploy regression | deploy, then errors x5 and p99 x1.6 vs unchanged peers | CHG + ERR + LAT |
| disk fill | free disk falls steadily to under 5% within 7 days | CAP (forecast) + SAT |
| crash loop | restarts 40+ a day for 2 days with errors up | LIFE + ERR |
| certificate expiry | days left falls through 7 with no renewal | CAP (rule) alone |
| latency creep (hard) | p99 +4% a day for 12 days, nothing else | LAT alone |

Certificate expiry and latency creep are single-family by construction:
under the corroboration rule they must NOT become cases; they must land on
the watchlist (a near-miss queue the core gains in P2: risk over the bar,
too few independent families or channels). That is the design, and it is
measured, not hidden.

## Core change in P2 (must keep P0 parity)

The core's build_cases also returns a watchlist (candidates that clear the
risk bar but fail the family or channel requirement), as a separate output.
The security perimeter pack's cases must stay identical (P0 parity re-run
on the five perimeter worlds).

## Criteria (test seeds)

1. P0 parity still holds (cases unchanged on all five perimeter worlds).
2. Every corroborated incident type (leak, slow burn, deploy regression,
   disk fill, crash loop) surfaces as a case on the incident's days in at
   least 5 of its 6 test instances; overall corroborated recall >= 0.80.
3. Precision (cases on labelled incident service-days / all cases) >= 0.70
   on each test seed; no benign twin type accounts for more than 2 cases
   per seed.
4. Certificate expiry and latency creep: 0 cases (single family), and at
   least 4 of 6 instances each on the watchlist.
5. Determinism: two runs give identical cases and watchlist.

Falsifier: any of 1 to 5 fails. Reported with numbers; detector changes
after this file are developed on the dev seed only.
