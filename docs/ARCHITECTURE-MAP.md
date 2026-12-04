# Umbra architecture map (as built, Dec 4 2026)

No em dashes. One codebase (branch `platform`); "the tool" = this tree
with only the security pack (`code/tools/build_profile.py tool`).

## 1. End to end

```
 RAW LOGS (any source, any format)
   Windows JSON / XML, Sysmon, Linux auth, auditd, CloudTrail, Okta, k8s audit,
   Zeek, CEF / LEEF, NetFlow / Argus CSV, web / proxy / crawler logs,
   app metrics, k8s events, device syslog, DNS, git commits / PRs, SARIF
        |
        v
 [1] INTAKE / NORMALISATION  (log-source agnostic)
   umbra_core/ocsf.py ........ known formats -> OCSF events (process, auth, file,
                               network, DNS, HTTP, API, persistence, log clear)
   umbra_core/infer.py ....... UNKNOWN formats: sniff container, type every field,
                               propose a field -> role mapping + sha256; applied only
                               with that hash as approval (never guesses silently)
   packs/reliability/intake .. same discipline, SRE vocabulary (metrics + events)
   packs/network/intake ...... same, network vocabulary (telemetry + device syslog)
   packs/code/scanner + sarif  code changes in any language + any scanner's SARIF
        |
        v
 [2] ASSEMBLY (events -> per entity per day records)
   umbra_core/assemble.py .... DayRecords per user / host per day, first-seen history
                               EndpointAssembler: streaming, one day at a time
                               (bounded memory for billions of events)
   umbra_core/perim_assemble . perimeter actors (networks, domains, senders, accounts)
   packs/*/pack.assemble ..... service-days, device-days, author-days
        |
        v
 [3] DETECTION ENGINES / PACKS (each looks at the data a different way)
   SECURITY pack
     endpoint  (umbra_core/detectors.py, pipeline.py): ~60 detectors; per-entity
               baselines (rarity, volume, trend, peer), sequences, isolation
               forest, RULE content on every command of the day (cmd_views):
               exec_cred.py, impair.py, depth4.py (6 tactics), coverage_maps.py
     perimeter (umbra_core/perimeter.py): 39 detectors, edge actors
     event-level (umbra_core/agnostic.py, historically "agnostic"): detectors
               that need no per-entity history (beacons, scans, IMDS, sprays,
               novelty vs the org baseline)
   RELIABILITY pack (SRE): 10 detectors (SLO burn, errors, latency, leaks, OOM,
               crash loops, disk, certs, deploy regressions)
   CODE pack: secrets, config weakening, supply chain, obfuscation, Trojan
               Source, dangerous calls (15 language profiles as data files),
               SARIF, author behaviour
   NETWORK pack (NetOps): errors, saturation, flaps, routing, DNS, latency, changes
        |
        v
 [4] SCORING + CORROBORATION (code decides, deterministically)
   percentile vs frozen training window -> weighted risk with decay
   gate: >= 2 independent FAMILIES and enough CHANNELS (anchors for rules
   that are actionable alone: committed secret, supply chain, Trojan Source)
   daily budget per engine, watchlist for near misses
   umbra_core/risk.py, triage.py, signals.py (signal bus) / platform core/engine.py
        |
        v
 [5] VERDICT + EXPLAIN + RESPONSE
   code verdict per case (malicious / suspicious / needs_human / benign_explained
   via registries: change tickets, approved tools, maintenance)
   LLM (adapter, optional): explains and labels only; never scores or acts
   umbra_core/response.py, soar.py: proposed playbook actions, human approval gate
        |
        v
 [6] ALERT ECONOMY (one layer for ALL groups)  umbra_core/alerting.py
   cases -> INCIDENTS: dedup by entity + 7-day window, campaigns (identical
   pattern on >= 3 entities), escalation only on new evidence, ONE global hard
   cap of 10 alerts/day (code-confirmed malicious may exceed, counted),
   overflow in a daily digest, analyst feedback suppresses only what was seen
        |
        v
 [7] OUTPUTS (typed, versioned schemas: umbra_core/schemas.py, schema 1.2.0)
   RunOutputV1 = findings, cases, watchlist, incidents, manifest (every version,
   threshold and input hash: replayable)
   front doors: library API (umbra_core/api.py, umbra_platform/api.py),
   CLI (python -m umbra_platform), MCP server (umbra_platform/mcp_server.py,
   6 tools, read-only, no approve tool), Sigma export for SIEM pre-filtering
```

## 2. Cross-cutting guarantees

| Guarantee | Where |
|---|---|
| Determinism (same input, same bytes out) | frozen baselines, pinned seeds, sorted iteration, content-hash ids, manifest hashes, range-grid hash pinned and re-frozen only by pre-registration |
| Code scores, LLM explains | adapters.LLMProvider used only in explain / label paths |
| Absent data stays absent | packs skip detectors whose inputs a source does not carry |
| Context feeds | registries: change tickets, approved tools, intel, maintenance; context source (team, privileged, critical) |
| Analyst in the loop | dispositions -> suppressions / detector demotion (alerting) |

## 3. Repository map

```
code/umbra_core/       the product (imports nothing from the harness, reads no label)
code/umbra_platform/   platform core (spec, engine) + packs + API + CLI + MCP
code/umbra_val/        harness: synthetic worlds, validation, scorecard (tool)
code/platform_bench/   harness: SRE, code, network worlds and measurements
code/tools/            measurement, export (Sigma), build profiles, real-data fetch/eval
code/tests/            ~1,550 tests
code/PREREG-*.md       hash-pinned pre-registrations (every measured change)
code/realdata/*.json   real-dataset manifests (URLs, sha256); data itself never in git
docs/                  design: PLATFORM-ARCHITECTURE, VAGUE-LOG-ANOMALY, this map
INTEGRATION.md         for the integrating AI agent
HANDOFF-NOTES.md       every change, why, measured result (failures kept)
RESUME-HERE.md         where work stands
```

## 4. How the groups share one platform

```
               +------------------ umbra_platform.api.run(packs=[...]) ------------------+
               |                                                                          |
  security ----+--> tool engines (endpoint, event-level) + perimeter on platform core --+ |
  reliability -+--> platform core (spec + engine)  <-- packs/reliability               --+-+--> ONE alert layer --> API / CLI / MCP
  code --------+--> platform core                  <-- packs/code                      --+ |
  network -----+--> platform core                  <-- packs/network                   --+ |
               +--------------------------------------------------------------------------+
  A new group = a new pack (data + detectors + gate); intake, scoring, alerting, outputs reused.
```

## 5. Measured state, honestly (details in HANDOFF-NOTES.md)

| Area | Synthetic | Real public data |
|---|---|---|
| Security, loud attacks (rules) | scorecard 72.7 | OTRF test technique recall 0.326 (from 0.174), off-label 1/recording; Splunk 0.124 |
| Security, quiet attacks (anomaly) | strong on synthetic | CTU-13 flows: 0/15 bots (no history in hours-long captures); LANL pending |
| SRE, code, network packs | pass their pre-registered tests | not yet benchmarked on real data |
| Noise control (alert layer) | 7.4 alerts/day endpoint, retention 1.0 | n/a |

## 6. Work in progress (branches)

`authgraph` (paused): per-account auth-graph novelty + capability-aware gate,
for LANL. `realnet`: P-FLOW peer experiment (not merged). Others merged.
