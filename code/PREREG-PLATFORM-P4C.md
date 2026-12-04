# Pre-registration PLATFORM-P4C (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written before the change below is measured.

P4B criterion 3 failed on one case: an insider incident's evidence (day
43) resurfaced as a new case on day 46 on one weak new signal. The network
pack (P6) introduced GateSpec.fresh_evidence (a later candidate on an
entity needs min_families from findings newer than its previous candidate)
and passed all criteria with it.

Change: the code pack sets fresh_evidence=True (pack version code-0.3.0).
Nothing else changes.

Fresh seeds 20261331, 20261332, 20261333 with zig_authors=5. Criteria:
1. recall >= 0.90; 2. precision >= 0.80 and 0 benign look-alike cases;
3. zig (no profile) recall >= 0.80; 4. on the earlier P4 test seeds
20261311-13 the recall does not fall (reported, as a regression check).
Falsifier: any fails.
