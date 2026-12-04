# Pre-registration v14, addendum 11 (Claude Opus 5.5, Dec 3 2026, late night PT)

No em dashes. Written BEFORE the first P-PERIMWIRE parity run (no
renderer existed when it was written). Clarifies addendum 10; changes no
criterion.

## Result of P-ORGPROFILE (addendum 10)

Full validation on this branch with UMBRA_REAL_OPENSSH set: overall 72.7,
results hash 65916fb8272ae3781fd919c333838885f5f0ca6b7da37c67836ea71a79351713,
identical to the v14 release. PASS.

## Changes to umbra_core/perim_assemble.py before measurement (disclosed)

1. Streaming: the assembly body moved into PerimeterAssembler (add_day per
   day in increasing order, then world()). assemble_perimeter groups the
   events by day and feeds the class. Reason: the scored world renders to
   several million events (one per distinct DNS name, as real resolver
   logs are), more than this machine's free memory holds at once (15.8 GB
   total, 4.8 GB free when measured). The parity harness therefore renders
   and feeds one day at a time; criterion 3 (order independence) runs on
   the pre-declared fallback, days 25 to 34, as whole-input permutations,
   and additionally every day of the full world is fed in a seeded
   within-day permutation (seed 1).
2. DANGLING_CLASS events may carry domain_age_days (every event that names
   a domain may carry the enrichment; without this a dangling-only record
   could not carry its age).

## Clarification of criterion 1 (attribute comparison scope)

s.issuer is read by the engine in exactly two places, both gated on
ct_certs > 0 (P_CT_ISSUER's raw, and _context's org_issuers). The
generator also writes issuer onto some records with no CT entry (for
example its org-owned-domain lag and phishing-simulation actors stamp
issuer on every day of the actor). Those values are unreadable by the
engine. Criterion 1 compares s.issuer on records with ct_certs > 0, and
REPORTS the count of issuer differences on records without a CT entry
separately. Every other attribute is compared on every record, as
written in addendum 10.
