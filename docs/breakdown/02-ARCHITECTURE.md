# 02. Architecture: from a raw log line to an alert

No em dashes. Module names are paths under `code/`.

## 1. The pipeline in seven stages

```
RAW LOGS (any source, any format)
  |
  [1] INTAKE / NORMALISATION      umbra_core/ocsf.py, infer.py, sanitize.py
  |     known formats parsed; unknown formats profiled and mapped (human
  |     approves the mapping's hash); malformed input repaired or dropped
  |     and COUNTED, never crashes
  v
  normalised events (OCSF classes: who, from where, to where, what, when, result)
  |
  [2] ASSEMBLY                    umbra_core/assemble.py, perim_assemble.py
  |     events -> one record per entity per day, with first-seen history
  |     and fleet history; streaming (one day at a time, bounded memory)
  v
  [3] DETECTION ENGINES           detectors.py + pipeline.py (endpoint, 68 detectors)
  |                               agnostic.py (event-level, 27 detectors)
  |                               perimeter.py (edge actors, 39 detectors)
  |                               umbra_platform/packs/* (SRE, code, network)
  v
  findings (detector id, family, channel, technique, percentile, evidence)
  |
  [4] SCORING + CORROBORATION     risk.py, signals.py
  |     decayed risk per entity; gate: risk >= bar AND >= 2 families AND
  |     >= 3 independent channels (or a narrow anchor); daily case budget;
  |     near misses go to a watchlist, never silently away
  v
  cases
  |
  [5] VERDICT, EXPLAIN, RESPONSE  triage.py, llm_review.py, response.py, soar.py
  |     code verdict per case; LLM review (optional) can only escalate;
  |     proposed playbook actions behind a human approval gate
  v
  [6] ALERT ECONOMY               alerting.py (one layer for ALL groups)
  |     cases -> incidents; dedup by entity and 7-day window; campaigns;
  |     escalate only on new evidence; ONE cap of 10 alerts/day; digest
  v
  [7] OUTPUTS                     schemas.py (RunOutputV1, schema 1.2.0)
        findings, cases, watchlist, incidents, manifest (every version,
        threshold and input / output hash) via library API, CLI, MCP server
```

## 2. Stage by stage

### [1] Intake and normalisation

- `ocsf.py`: parsers for known formats. Today: Linux auth logs (sshd, sudo,
  PAM), auditd (raw and interpreted formats, EXECVE, PROCTITLE, SYSCALL,
  USER_LOGIN, SERVICE_STOP, PATH), Kubernetes audit, AWS CloudTrail,
  Alibaba Cloud ActionTrail, GCP audit, Okta, Zeek conn and DNS, web / proxy
  access logs (common log format), CEF, LEEF, Cisco IOS syslog, ECS JSON,
  Windows event XML / JSON (kept for completeness; Moses does not use it).
  Each parser emits events in one small vocabulary: class_uid (1007
  process, 3002 authentication, 1001 file, 4001 network, 4002 HTTP, 4003
  DNS, 6003 API activity, 1006 scheduled job, 1008 log clear, ...) plus
  user, host, src_host / src_ip, dst_ip, process, cmd_line, api_operation,
  status, day, epoch and so on.
- `infer.py`: the unknown-format path. It sniffs the container (JSON lines,
  CSV / TSV, key=value, W3C, syslog-like free text), types every field
  (IP, timestamp, user, domain\user, URL, host, path, numeric, enum),
  proposes a mapping from fields to roles (time, user, src_ip, dst_ip,
  operation, result, ...) with a reason for each, and hashes the mapping.
  `apply_mapping` turns raw lines into events ONLY when given that hash as
  approval: an edited or unreviewed mapping is refused. See 03-LOG-SOURCES.
- `sanitize.py`: the front door for events from any integration. A valid
  event passes unchanged; an event with no class or no valid day is
  dropped; numbers that are not numbers (NaN, infinity, text, > 1e15) are
  removed; text is truncated; every repair or drop is counted in the run
  manifest notes. One bad event cannot crash a run over billions.

### [2] Assembly (`assemble.py`)

The endpoint engine reads one `DayRecord` per entity per day (records.py
lists every field). The assembler builds them from events:

- entity = the event's user; else "host:<host>"; else its source IP.
- counts (logons, failed logons, process executions, egress bytes, ...),
  notable values (the rarest process, destination host, API, egress
  destination of the day by the entity's own history), first-seen flags.
- auth-graph features: distinct destination hosts, new destination hosts,
  new source hosts and new auth types against the entity's own history.
- fleet-graph features (added Dec 4, P-PIVOT / P-FLEETGRAPH): for each day,
  using the fleet's state at the START of the day:
  - `pivot_src_new_accounts` / `pivot_src_accounts`: among the source hosts
    the account used for the first time today, the one that also served the
    most accounts it never served before (scored new^2 / total);
  - `fleet_new_edges`: (source, destination) pairs no account ever used;
  - `fleet_rare_dests`: destinations new to the account that at most 2
    other accounts ever used.
- `distinct_processes`: how many different programs ran that day (used to
  correct the rarity of the rarest one; see 04-DETECTION).
- every command line of the day is kept as a "view" (up to 2,000), so
  rules see every command, not just one per day (a real-data fix).

`EndpointAssembler` does this one day at a time: only first-seen history
is kept between days, never events. It produces records identical to the
batch path (tested), which is what makes 98 million events possible on one
machine.

Rule-view events (class 99, raw audit records for the Sigma auditd rules)
are dropped here: they exist only for the rule engine.

### [3] Detection engines (detail in 04-DETECTION.md)

Three security engines look at the same data differently:

- **Endpoint engine** (`detectors.py`, `pipeline.py`): per-entity-day
  records; 68 detectors in 8 families (FSR first-seen / rare, VOL volume,
  PEER peer group, MULTI multivariate outlier, SEQ sequence, TREND slow
  ramps, RULE known-bad content, GRAPH fleet graph); 28 evidence channels.
  Needs history (a training window).
- **Event-level engine** (`agnostic.py`): 27 detectors that read events
  directly and need no per-entity history: beacons, scans, sprays, brute
  force, exfiltration, cloud sensitive operations, Linux command rules,
  security-service stops, sensitive paths, Sigma rules, novelty of sources.
- **Perimeter engine** (`perimeter.py`): 39 detectors over edge actors
  (networks, domains, senders, external accounts).

The platform packs (`umbra_platform/packs/`) run the same core for other
groups: reliability / SRE (10 detectors: SLO burn, errors, latency, leaks,
OOM, crash loops, disk, certificates, deploy regressions), code review
(secrets, config weakening, supply chain, obfuscation, Trojan Source,
dangerous calls; 15 language profiles as data files; SARIF from any
scanner), network operations (errors, saturation, flaps, routing, DNS,
latency, changes).

### [4] Scoring and corroboration (detail in 05-NOISE-AND-ALERTS.md)

Every finding has a percentile against a frozen reference. `risk.py` sums
weighted, decayed points per entity over a 2-day window (half-life 24 h,
per-detector cap 40, x1.5 bonus at 3 or more tactics), and surfaces a case
only when risk >= 35 (25 for privileged or critical entities) AND >= 2
families AND >= 3 independent channels, or a narrow anchor applies. At most
25 cases per day per engine; near misses go to a watchlist.

### [5] Verdict, explanation, response

`triage.py` gives each case a code verdict (malicious, suspicious,
needs_human, benign_explained via verified registries such as change
tickets and approved tools). `llm_review.py` optionally asks an LLM for a
verdict and an explanation; code keeps its verdict and any disagreement can
only escalate. `response.py` and `soar.py` propose playbook actions; every
consequential action needs a human approval.

### [6] Alert economy (`alerting.py`, alerting-1.5.0)

Cases from every engine and pack become incidents: deduplicated per entity
in a 7-day window, grouped into campaigns when an identical pattern hits 3
or more entities, escalated only on new evidence (new technique, higher
severity, new entity, recurrence after a quiet day), and served under ONE
global cap of 10 alerts per day. Overflow waits up to 2 days, then expires
(counted) into the daily digest. Code-confirmed malicious incidents may
exceed the cap (counted). Analyst dispositions suppress only what the
analyst actually saw, for 30 days.

### [7] Outputs (`schemas.py`)

`RunOutputV1`: findings, cases, watchlist, incidents and a manifest (core
version, schema, config hash, thresholds hashes, baseline version, prompt
versions, input hash, output hash, engines run, notes). Canonical JSON:
two runs on the same input write the same bytes. Front doors: Python API
(`umbra_core.api`, `umbra_platform.api`), CLI (`python -m umbra_platform`),
MCP server (6 read-only tools, no approve tool), Sigma export (98 rules) to
pre-filter in a SIEM.

## 3. Adapters (the edges that the integrating team replaces)

`adapters.py` defines stubs only, nothing vendor-specific: event store,
context source (team, privileged, critical per entity), LLM provider (with
record / replay for determinism), case sink, action executors. Log
transport, storage and service plumbing are deliberately out of scope:
they are environment-specific and Moses's system already has them.

## 4. Why this shape (the short version; 06-DECISIONS.md has the long one)

- One deterministic engine running detector packs, not one LLM agent per
  ATT&CK tactic and not an LLM orchestrator: tactics are not data-shaped
  (one logon can be initial access, lateral movement or persistence),
  per-tactic silos hide cross-tactic chains, and LLM routing breaks replay.
  Tactics remain as tags and as the 15 "agents" (views over the detectors).
- Three engines because one view misses things: per-entity history catches
  quiet abuse of valid accounts; event-level detectors catch loud patterns
  on day one with no history; the perimeter engine sees actors that are not
  internal entities.
- One alert layer for all groups because one person reads all of it.
