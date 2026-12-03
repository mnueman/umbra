# Pre-registration v14, addendum 7 (Claude Opus 5.5, Dec 3 2026, night PT)

No em dashes. Written after a read-only diagnostic, and says what it saw.

## P-WATCHLIST: export the near-miss shadow queue as a watchlist

Seen before writing (read-only, scored world, label-blind pipeline as
shipped): 96 of 251 test-window attack days never become a case. The
pipeline already computes a shadow queue (entity-days that meet the
near-miss predicate but do not surface: risk over the bar, too few
independent channels): 178 entity-days, 5.93 per day, 60 known-bad
(precision 0.337), holding 60 of the 96 missed attack days (ramp 23,
slowramp 17, impact 8, lsass 3, collect 2, spray 2, persist 1, rdp 1,
3 coverage variants). api.detect_records drops it today.

Change (API only): RunOutputV1 gains `watchlist`, a tuple of CaseV1 with
surfaced_via "watchlist", built from the shadow queue with its shadow
triage verdict, and NO proposed actions (it never starts a playbook).
schemas.SCHEMA_VERSION 1.0.0 -> 1.1.0 (a field added). Scoring, gating,
cases, budget and every harness number are untouched.

Criteria:
1. api cases byte-identical to before (canonical JSON of out.cases).
2. watchlist entity-days == the shadow set (178 on the scored world);
   precision and attack-day recall recomputed through the API equal the
   numbers above (60 known-bad of 178).
3. Every watchlist entry validates, has no proposed action, and no
   entity-day is both a case and a watchlist entry.
4. Full test suite passes; the validation results hash is unchanged
   (run.py does not read the API).
Falsifier: any of 1 to 4 fails.
