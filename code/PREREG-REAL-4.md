# Pre-registration REAL-4 (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written after the REAL-3 verdict (0 events parsed from
Splunk attack_data), before the change.

Change: umbra_core.ocsf strips the Windows event XML namespace whether the
attribute is single- or double-quoted (xmlns='...' or xmlns="..."; XML
treats them as equivalent). Nothing else.

Re-judging on Splunk attack_data, stated plainly: the REAL-3 run on it
revealed only that nothing parsed (0 events, 0 findings); no detection
result was seen, so the set still works as a held-out judge for detection.

Criteria (once, code = real3 + this change):
1. parse: events produced for at least 90% of the 118 local datasets;
2. Splunk technique recall >= 0.30 (the REAL-3 bar, unchanged);
3. off-label findings per dataset (median) <= 1;
4. OTRF test recall not below 0.326; synthetic validation not worse; full
   suite passes (run before merging into platform).
Falsifier: any fails; reported with numbers.
