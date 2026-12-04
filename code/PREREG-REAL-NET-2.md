# Pre-registration REAL-NET-2 (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written after the REAL-NET-1 baseline (0 events: slash-dated
timestamps refused), before the change.

Change: umbra_core.infer recognises timestamps written with slashes,
YYYY/MM/DD HH:MM:SS[.fraction] (Argus, NetFlow and many firewall exports),
as the iso_ts value type, and parses them in _ts. Nothing else changes.

Criteria:
1. On the 5 CTU-13 scenarios the proposed mapping has no needs_review on
   the time column and events are produced (onboarding works unattended).
2. Synthetic validation results hash unchanged (no synthetic source uses
   slash dates) and the full suite passes.
3. Then the REAL-NET-1 measures are reported (host-level detection of the
   infected hosts, false positives on known normal hosts, detectors that
   fire) as the anomaly baseline on vague flows; no criteria on them here.
Falsifier: 1 or 2 fails.
