# Umbra as a platform: architecture proposal (v0.1)

Status: proposal for discussion (Claude Opus 5.5, Dec 4 2026). Nothing here
is built yet except where it says "exists today". Measured numbers are
cited; everything else is design.

## 1. Tool vs platform

Today Umbra is a tool: logs go in, fifteen security agents run, cases come
out. A platform is something other teams build on. The proposal: keep the
part that is hard and valuable (deterministic, measured, corroborated
anomaly detection with approval-gated response) as a domain-neutral CORE,
and make every use case a PACK that plugs into it. Security is pack 1 (all
of today's agents). Reliability (SRE), network and configuration packs
follow. Teams reach the platform through a library, a command line, or an
MCP server their own agent and their own LLM can call.

Out of scope on purpose, because it is environment specific and will be
replaced anyway: how logs travel, where they are stored, service-to-service
communication, how the LLM is served. The platform defines the contracts at
those edges (adapters) and nothing behind them.

## 2. What every pack inherits (the platform guarantees)

These are today's hard rules, promoted from "how Umbra works" to "what the
platform guarantees to any pack":

1. Determinism: same input, same config, same recording, same output bytes
   (canonical serialization, content-hash ids, run manifests with input and
   output hashes, record and replay of every LLM call).
2. Code scores, the LLM explains: no model sets a score, threshold,
   suppression or verdict, and nothing acts without a policy check and,
   for anything consequential, a human approval.
3. Corroboration: a case needs two or more INDEPENDENT detector families
   (and, per pack, enough independent channels); a single signal goes to a
   lower-priority watchlist, never silently away.
4. A fixed daily case budget per queue: the platform protects human
   attention the way an SLO protects users.
5. Measured before trusted: every pack ships a benchmark (dev seed, held
   out test seeds, labelled instances, benign twins, evasive or hard
   variants), and every behaviour change is pre-registered before it is
   measured.

## 3. Layers

```
 L3 interfaces    Python library | CLI (umbra run --pack ...) | MCP server (stdio, HTTP) | batch job
 L2 packs         security (exists) | reliability | network | config        <- teams add more
 L1 core          windows + records | calibration + baselines | detector runtime | risk + gate +
                  budget | verdict tables | playbooks + approvals | onboarding | determinism + LLM seam
 L0 contracts     Event, Record, Finding, Case, Verdict, ProposedAction, RunManifest (versioned)
 L4 governance    benchmark harness, pre-registration, scorecard, release manifest (spans all layers)
 edges (adapters) event source, metric source, context source, LLM provider, case sink, executors
```

What exists today maps cleanly onto this. Domain-neutral machinery that
already exists, under security names: per-entity baselines and calibrated
percentiles (features, detectors), risk decay, corroboration gate and
budget queue (risk, perimeter), the verdict and rubric framework (triage),
retrain quarantine, the signal bus, unknown-source onboarding (infer), typed
schemas, adapters, the playbook and approval engine (soar, response), and
the telemetry-gap channel (useful to SRE as well). Security-only content:
ATT&CK depth content and rules, command-line normalisation, category
sequences, ATT&CK id tables, and the three security detector tables.

One structural finding decides the core's shape: the perimeter engine
(wired into the API in v14.1) is already almost a generic pack engine.
Its records carry a free-form feature dictionary per (entity, window), and
its detectors are a table of (id, family, channel, raw function, label
function, weight, novelty) over that dictionary. The endpoint engine
instead uses a fixed, security-shaped record. The platform core
generalises the perimeter pattern.

## 4. The pack contract

A pack is data plus small functions; the core runs it.

```python
@dataclass(frozen=True)
class PackSpec:
    id: str                         # "security", "reliability", ...
    version: str                    # semver; hashed into every run manifest
    entity_kinds: tuple[str, ...]   # "user", "host" / "service", "slo", "dependency" / ...
    taxonomy: Taxonomy              # label space: ATT&CK for security; a failure-mode
                                    # taxonomy for reliability (saturation, latency, ...)
    grains: tuple[str, ...]         # time windows it scores on: "1d", "1h", "5m", "1m"
    needs: SourceNeeds              # event classes / attributes / metric names per detector
    assemble: Callable              # events or metric points -> Record(entity, kind, window, f, s)
    detectors: tuple[DetectorSpec, ...]
    gate: GateSpec                  # min families, min channels, span, surface bar, budget
    verdict: Callable               # code decision table: case + registries -> Verdict
    playbooks: tuple[PlaybookSpec, ...]
    benchmark: BenchmarkSpec        # generator(seed) -> (inputs, labels); metrics; dev/test seeds

@dataclass(frozen=True)
class DetectorSpec:
    id: str
    family: str                     # independence unit for corroboration
    channel: str                    # telemetry channel (two detectors on one log are one channel)
    raw: Callable                   # (record, context) -> float >= 0, pure code
    label: Callable                 # (record, context) -> taxonomy label
    kinds: tuple[str, ...]
    weight: float = 1.0
    novelty: bool = False           # subtract the entity's own baseline before calibrating
```

The core does, for every pack: build records per grain; fit baselines on
the training window only; calibrate every detector's raw score to a
percentile against its own out-of-sample reference; aggregate per-entity
decayed risk; apply the gate; queue cases inside the budget; attach the
code verdict and the proposed playbook actions; hash everything into the
manifest. A pack never touches these steps, so a pack cannot weaken them.

Cross-pack correlation goes through the existing signal bus: a pack can
publish an entity-scoped signal (a crash loop, a config drift) that another
pack may count as CONTEXT or as one independent family, never twice (the
bus already prevents double counting).

## 5. The one real gap: time series

Every engine today thinks in entity-days from discrete events. Security
tolerates that; reliability does not. The research (section 6) shows about
a third of the SRE anomaly catalogue needs minute-level series (fast burn
rate, retry storms, thundering herds, cascading-failure precursors,
connection-pool exhaustion, noisy neighbours), a third works on daily
aggregates (slow budget burn, memory leaks, disk-fill forecasts, crash
loops, certificate expiry, capacity headroom, cost), and the rest work on
daily rollups of minute-level features (daily max burn rate, daily p99,
flap counts) as after-the-fact near-miss detection.

So the core gains a TIME-SERIES ENGINE beside the record engine:
- Input: metric points (entity, metric, timestamp, value) through a
  MetricSource adapter; SLO definitions (good / total event counts).
- Grains 1m / 5m / 1h / 1d with deterministic rollups (sum, max, p99 of
  pre-aggregated histograms; never re-sampled from wall clock).
- Deterministic detectors: multiwindow multi-burn-rate (the Google SRE
  Workbook pairs: 14.4 over 1h and 5m, 6 over 6h and 30m, 1 over 3d and
  6h), seasonal robust baselines (median and MAD per hour-of-week, the same
  statistic the endpoint engine uses), change points (CUSUM), linear
  forecast to a limit (the predict_linear pattern for disk and capacity),
  and difference-in-differences against unchanged peers for deploy
  attribution (the code-only analogue of a simultaneous canary baseline).
- Two paths: a fast path that pages (minute grain, burn-rate and
  saturation rules, still corroborated across two windows or two families)
  and a daily path that finds near-misses (the existing calibrated-
  percentile machinery on daily rollups). The daily path is the natural
  first build; the fast path comes second.

## 6. Packs

### 6.1 Security (exists today)

Fifteen ATT&CK tactic agents over three engines (endpoint, perimeter,
agnostic), 115 detectors, all behind one API, every case carrying a code
verdict. Measured on synthetic worlds plus one public real log; see
INTEGRATION.md section 8. In the platform it becomes the reference pack:
the refactor is accepted only if its results hash stays byte-identical.

### 6.2 Reliability (SRE)

Entities: service, endpoint, host, pod, dependency edge, SLO. Families
(the independence units): BURN (SLO burn), LAT (latency / RED duration),
ERR (error rate), SAT (USE saturation), LIFE (restarts, OOM, crash loops,
flapping), CHG (deploy and config change events), CAP (forecasts).

Catalogue, first version (sources in the research appendix; D = daily
aggregates suffice, M = minute series needed, P = daily rollup of a
minute-level feature):

| Anomaly | Family | Grain | Standard detection |
|---|---|---|---|
| Fast SLO burn | BURN | M | multiwindow burn rate (14.4 at 1h / 5m; 6 at 6h / 30m) |
| Slow SLO burn | BURN | D | burn rate 1 over 3d with a 6h short window, ticket not page |
| Latency creep / tail drift | LAT | P | seasonal baseline on p99; distribution, not mean |
| Error-rate change | ERR | P | ratio vs baseline; alert high in the stack |
| Saturation trend (CPU, threads, FDs) | SAT | P | USE: utilisation plus queue length |
| Capacity headroom shrinking | CAP | D | trend to limit; autoscaler at max replicas |
| Memory leak | SAT | D | monotonic growth of daily max (RESIN pattern) |
| OOM kills | LIFE | D | count > 0 |
| Disk-fill forecast | CAP | D | linear forecast reaches zero within the horizon |
| Queue / consumer-lag growth | SAT | P | trend on depth and lag |
| Retry storm | ERR | M | retry rate; amplification across layers |
| Thundering herd | SAT | M | synchronized spikes at schedule boundaries |
| Cascading-failure precursors | SAT + LIFE | M | several degraded-mode signals together |
| GC pause / death spiral | SAT | P | GC time fraction |
| Dependency latency / timeouts | LAT | P | percentile baseline per downstream |
| Connection-pool exhaustion | SAT | M | wait count and active / max |
| Crash loops | LIFE | D | restart count, CrashLoopBackOff |
| Flapping health checks | LIFE | P | percent state change with hysteresis |
| Certificate expiry | CAP | D | not-after minus now under 7 days |
| Clock skew | LIFE | P | offset over 50 ms and drifting |
| Noisy neighbour | SAT | M | per-task CPI outliers |
| Deploy-correlated regression | CHG + any | P | change event plus diff-in-diff vs unchanged peers |
| Cost anomaly | CAP | D | seasonal baseline on daily cost |

Corroboration pairs that map onto the two-family rule: saturation plus
latency; retries plus dependency latency; a deploy event plus an error or
latency change. The burn-rate rule is itself a corroboration (two windows
must agree).

Verdicts and playbooks: page vs ticket from the burn-rate severity
(2% / 5% / 10% of the error budget) and the corroborating families;
proposed actions are diagnostic (snapshot dashboards, open the incident,
link the change, propose a rollback), and any remediation (rollback,
scale, restart) is a Tier 1 action behind a human approval, exactly as
security containment is today.

Benchmark: public labelled data first (NAB, MIT licence; the AIOps 2018 KPI
data, MIT; the Server Machine Dataset, MIT repository; LogHub's labelled
sets, research use), with the published critique in mind (many classic
anomaly benchmarks are trivial or mislabelled), so the headline evaluation
is a synthetic incident world built like today's worlds (planted incidents,
benign twins: deploys that did not regress, planned load peaks) and, at
work, a replay of your own postmortems. Metrics: the Workbook's precision,
recall, detection time and reset time, plus cases per day against the
budget.

### 6.3 Network

Already partly built in the agnostic engine (scan fan-out, horizontal
sweep, beacon, flow exfiltration, deny fan-out, network-device command
rules). The network pack adds reliability-of-network detectors (interface
error ratio, conntrack saturation, link saturation, BGP or routing flaps,
DNS failure rate, inter-site latency) and uses the onboarding matcher that
already exists (VPC Flow, FortiGate, router syslog are measured formats).

### 6.4 Configuration and repository

Configuration anomalies are peer-group rarity problems, which the core
already does well (rarity against the entity's peers, first-seen values):
a key or value no peer service has; replicas whose configs diverge; drift
between infrastructure-as-code and the running state; risky values
(permissive network rules, TLS verification off, debug flags, wildcard
IAM); secrets committed to a repo; changes outside a change window or
without a change record (the change-ticket registry exists today).
Inputs: config snapshots and diffs, repo events, change records.

## 6b. The code and config review pack (P4), as decided Dec 4 2026

Moses: the code-review group must be programming-language agnostic; add
languages as we go, set per repository in configuration; reuse mature
open-source scanners as signal sources.

Inputs (all optional except the change list; each turns detectors on):
1. Change list (required): commits or pull requests with author, time,
   files touched, lines added/removed, binary flags, rename/delete flags
   (from `git log --numstat` or any VCS / code-host API; a generic JSON
   shape, so any VCS works).
2. Diff text (optional): added lines per file, for the built-in scanner.
3. Scanner findings (optional): SARIF 2.1.0 (OASIS standard) from ANY
   scanner (semgrep, gitleaks, checkov, trivy, CodeQL, bandit, gosec,
   eslint...). SARIF is language and vendor neutral, so one adapter
   covers every scanner that emits it; gitleaks/trufflehog JSON adapters
   as fallbacks.

Language agnostic by construction:
- Agnostic core (always on, any language): secrets in public token
  formats, config weakening on flattened key/value pairs (YAML, JSON,
  TOML, INI, .env, HCL, XML, k8s), supply-chain files (manifests,
  lockfiles, CI pipelines, install hooks), obfuscation (entropy, long
  base64/hex, Trojan Source bidi characters, homoglyphs), and behaviour
  baselines (per author and per repository: unusual paths, hours, mass
  deletion, binaries, history rewrites, CODEOWNERS / protection edits,
  tests deleted with logic changes).
- Language profiles (data files, set in config per repository):
  `languages: [python, go, typescript]`. A profile = file extensions,
  shebangs, comment and string syntax, dangerous-call token lists
  (dynamic exec, process spawn, unsafe deserialise, network egress), and
  which scanner rule packs apply. Adding a language = adding one profile
  file, no code. Unknown languages still get the full agnostic core.
  Profiles are hashed into the run manifest (determinism).
- Draft content: platform_bench/p4/code_catalogue.py (68 signals, 15
  language lexicons, 92 benign twins, checker 0 failures), from public
  sources (gitleaks, trufflehog, GitHub secret scanning, CWE, Kubernetes
  Pod Security Standards, Checkov, OWASP, Trojan Source).

Scoring is the platform's: families (SECRET, CONFIG_WEAKEN,
SUPPLY_CHAIN, OBFUSCATION, DANGEROUS_CALL, SCANNER, BEHAVIOUR), channels
(content, scanner, behaviour), corroboration of 2 or more families before
a case (a single high-confidence secret is a rule anchor), entity =
change (commit or PR) rolled up to author and repository, then the shared
alert layer (dedup, escalation, one global cap). Benchmark: a synthetic
repository-history generator with planted risky changes and benign twins
across many languages, plus public labelled data where it exists
(pre-registered before measuring).

## 7. Interfaces

Library: today's `umbra_core.api` grows `run(packs=[...], inputs=...)`.

Command line:
```
umbra onboard sample.log --source web-east          # what this source can support, per pack
umbra run --pack security,network --events s3://...  --since 30d --out cases.jsonl
umbra run --pack reliability --metrics prom://... --slo slos.yaml
umbra bench --pack reliability --seeds test         # the pack's own benchmark
umbra replay run-manifest.json                      # byte-for-byte reproduction
```

MCP server (current spec 2026-07-28; official Python SDK v2, stdio and
Streamable HTTP):
- Read tools (readOnlyHint): list_packs, onboard_source, get_findings,
  get_case, search_cases, explain_case, get_manifest, run_detection (a
  long run returns a handle; the Tasks extension where the host supports
  it).
- Propose tools: propose_action creates a PENDING proposal and returns its
  id. There is no approve tool and no tool that sets a score, threshold or
  suppression: approval is out of band, by a separately authenticated human,
  inside the platform (the spec treats tool annotations as untrusted hints,
  so the gate must live server side).
- Resources: case by URI, detector catalogue per pack, schemas, benchmark
  results. Prompts: vetted triage workflows a user picks.
- Every tool declares an output schema mirroring the versioned schemas;
  attacker-controlled strings (hostnames, user agents, log lines) only
  appear inside typed data fields, never as instructions; tool definitions
  are hash-pinned and published; breaking changes ship as a new tool name.
- Remote access: OAuth 2.1 resource server with audience-bound tokens and
  per-scope tool visibility (the spec lets tools/list vary by the
  authorisation presented); per-tenant rate limits and audit logs.

Bring your own LLM: already designed in. The LLM sits behind the
LLMProvider adapter and only answers the bounded triage or explanation
question, wrapped in record and replay; pointing it at your internal LLM
server is one adapter. Over MCP the direction reverses: the team's agent
and LLM call the platform; the platform's own explanations are optional.

## 8. Two versions: the tool and the platform

Decided (Moses, Dec 4 2026): two deliverables, kept deliberately separate.

- Umbra Tool is today's self-contained package (v14.x): logs in, the
  fifteen security agents run, cases out. It ships on its own and keeps
  its shape.
- Umbra Platform is a separate deliverable (v0.x) built from the tool's
  core: core plus packs, the command line and the MCP server. Its security
  pack is ported from the tool, not rewritten.

The link between them is a test, not shared code: on the tool's synthetic
worlds the platform's security pack must reproduce the tool's validation
hash byte for byte, so both give identical answers on the same input and a
fix in one is checked against the other before release. Open: whether the
platform lives in its own repository or a sibling folder, and who keeps
the two in step.

## 9. What stays with your environment (for the work agent)

Ingestion and transport; storage; the identity provider for MCP OAuth; the
LLM server endpoint; the case system and the action executors; the entity
inventory (CMDB / service catalogue, teams, criticality); SLO definitions;
the deploy and change event source; the Tor list, domain-age and content
verdict enrichments the perimeter engine reads. Each is an adapter with a
stub today.

## 10. Phased plan (each phase gated by a pre-registration and a benchmark)

| Phase | Scope | Acceptance |
|---|---|---|
| P0 (DONE Dec 4) | Start the platform from a copy of the tool; carve the core / pack boundary; security becomes pack 1 | the platform's security pack reproduces the tool's validation hash byte for byte; full suite green |
| P1 (DONE Dec 4) | CLI and MCP server over the existing API | contract tests per tool; schema validation; no approve tool exists; determinism through the server |
| P2 (MVP DONE Dec 4; see PLATFORM-NOTES.md) | Time-series engine (daily path) + reliability pack MVP: slow burn, leak, disk forecast, crash loops, cert expiry, deploy-correlated delta | synthetic incident world + NAB / AIOps KPI / SMD numbers reported per detector |
| P3 | Minute-level fast path: burn rate, saturation, retries | detection and reset time measured; page volume against a budget |
| P4 | Network and config packs | each with its own benchmark and twins |

## 11. Decisions for you and your manager

1. Settled: two versions (tool and platform). Open: own repository or a
   sibling folder, and who keeps the two in step.
2. Which SRE use cases matter first (the daily path is cheaper and safer
   to start with; the fast path needs real-time metric access).
3. Whether the MCP server is local only (stdio) for the first teams or a
   shared HTTP service (needs your OAuth provider).
4. Who approves actions per pack (security on-call vs SRE on-call), and
   whether reliability remediations ever get a standing pre-approval (the
   ransomware isolation precedent).
5. The case budget per pack and whether packs share one queue.

## Appendix: research sources

Reliability: Google SRE book (monitoring distributed systems; addressing
cascading failures), Google SRE Workbook (alerting on SLOs; canarying
releases), Brendan Gregg's USE method, Tom Wilkie's RED method, Prometheus
alerting practices, awesome-prometheus-alerts (CC BY 4.0), RESIN (OSDI
2022), Gandalf (NSDI 2020), FUNNEL (IEEE TSC 2018), SCWarn (ESEC/FSE 2021),
CPI2 (EuroSys 2013), Kayenta and the Netflix ACA judge, Wu and Keogh's
critique of anomaly benchmarks (TKDE 2021), NAB, AIOps KPI, SMD, LogHub.
MCP: the specification revision 2026-07-28 (tools, transports,
authorization, security best practices), the official Python SDK v2,
OWASP LLM01 and LLM06 (2025), and the OWASP AI agent and MCP security
cheat sheets.
