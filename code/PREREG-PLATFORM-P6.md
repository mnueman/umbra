# Pre-registration PLATFORM-P6 (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written before the pack or its benchmark exist.

## P-NET: the network (NetOps) pack, log-source agnostic

Design: docs/PLATFORM-ARCHITECTURE.md 6.3. Security-side network
detection (scans, beacons, exfiltration) stays in the security engines;
this pack watches the network's own health.

Entities: links/interfaces ("link:<device>/<ifname>"), devices
("device:<name>") and sites ("site:<name>"), one record per entity per day.
Inputs, any container (umbra_core.infer sniffing, as the SRE intake):
telemetry rows (utilisation, errors, discards, conntrack usage, latency
probes), device syslog (interface up/down, BGP adjacency changes, config
change events, in Cisco/Juniper/Arista style text), DNS resolver logs
(rcode counts). Absent measurements stay absent (no detector on them).

Detectors and families: ERR (interface error/discard ratio, novelty),
SAT (link utilisation p95, conntrack usage fraction), FLAP (interface
up/down transitions, novelty), ROUTE (BGP/OSPF adjacency drops), DNS
(SERVFAIL ratio, novelty), LAT (inter-site latency, novelty), CHG (device
config change). Gate: 2 or more families. Then the shared alert layer.

Benchmark (platform_bench/net_world.py): 60 days (train 0-29), 6 sites,
24 devices, about 120 links; diurnal and weekly traffic. Incidents
(labelled): failing optic (errors rising + flaps), BGP instability
(adjacency drops + latency), DNS outage (SERVFAIL + latency), link
congestion (utilisation + discards), conntrack exhaustion (usage + drops
+ errors), bad config push (config change + errors + flaps). Benign
twins (unlabelled): weekly backup saturating a link at night, planned
maintenance (config change + one flap), a single flap, ordinary config
changes, DNS NXDOMAIN noise. Rendered as raw logs in 3 layouts (json
telemetry + json events, csv + syslog, kv + syslog) for criterion 4.
Dev seeds 20261401-03; TEST seeds 20261411-13 (judge once).

Criteria on the TEST seeds:
1. incident recall (a case on an incident entity, or its device/site,
   within its days + 1) >= 0.90;
2. case precision >= 0.80 and 0 cases from benign twins;
3. alert events within the global cap; determinism over two runs;
4. log-source agnostic: on every layout, the intake's rows reproduce the
   world rows the pack reads and the cases are identical to the
   direct-rows run.
Falsifier: any fails; reported with numbers.
