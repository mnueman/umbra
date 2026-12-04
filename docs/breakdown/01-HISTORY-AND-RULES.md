# 01. History, people and the rules that shaped everything

No em dashes.

## 1. How it started

On Nov 30 2026 Moses asked an AI agent ("Muse") to research "how to build
the best anomaly and triage agent for cyber security", with these
requirements in his words:

- "multiple agents all pinpointed for their task"; "anomaly agents mapped
  to mitre. Where it does deep anomaly analysis on EACH TTP and we know
  there are multiple ways to exploit a ttp."
- "It should be able to take in any log source."
- "SOAR like tool", "one per category".
- "some sort of validation process and scoring mechanism. You can create
  statistical models if necessary."
- "Find the best approach and catch attackers through noise and at scale."
- "needs to be as deterministic as humanly possible. Even if it's wrong if
  I give it the same answer twice or the same info twice... it should give
  back the same answer."
- "Dont ever ask me any questions here or wait on my answers. Make the
  decision you see best."

The original design (docs/ARCHITECTURE-PROPOSAL.md, written as a proposal
named "Umbra" with two agents, Umbra Anomaly and Umbra Triage) set the five
ideas that never changed:

1. Statistics score, the LLM explains.
2. Aggregate before you alert (risk-based alerting per entity).
3. Triage is a bounded program, not an open loop.
4. Determinism means reproducible decisions.
5. Telemetry is hostile (attackers write log fields and shape baselines).

## 2. Who built it

Three AI agents worked on it in turns for Moses, each reading the others'
notes:

- "Muse" and "Claude Duet" built versions 1 to 13: the engine, the
  fifteen per-tactic agents, the synthetic worlds, the scorecard, the
  triage layer, the signal bus, the SOAR layer, depth content per tactic.
- Claude Opus 5.5 (the author of this breakdown) took over at v13 on
  Dec 3 2026 and built v14 (core / harness split, typed schemas, adapters,
  the integration package), v14.1 to v14.3, v15 work (alert economy,
  efficiency, credential-access depth), the one-codebase platform, the
  real-data benchmarks, and v1.0, then the Dec 4 work on Moses's own source
  types (LANL fleet graph, Kubernetes, Alibaba ActionTrail, Linux auditd).

Each change, why it was made and what was measured is in HANDOFF-NOTES.md.

## 3. The hard rules (from Moses; none was traded away)

| Rule | What it forced in the design |
|---|---|
| Determinism above all | frozen versioned baselines, pinned seeds, canonical ordering, content-hash ids, manifests, record / replay of every LLM call; a test that runs the whole pipeline in 3 processes with different hash seeds plus a Linux container and compares bytes |
| Code scores; the LLM only explains, labels, triages | the LLM never sets a score, threshold or suppression, never closes a case, never acts; a model answer can only escalate a case |
| Measure everything | a strict 0 to 100 scorecard where the weakest category caps the overall; real public benchmarks after the synthetic ones |
| Catch attackers through noise | known-bad rules + anomaly + per-entity risk aggregation + corroboration from 2 or more independent families before anything surfaces |
| Pre-register before measuring | hash-pinned PREREG files; no criterion or constant changed after seeing a result without saying so |
| Report only numbers you measured | failures recorded with numbers; nothing invented for sources with no data |
| Public and synthetic data only | no employer data, no real logs of his; datasets kept out of git |
| No em dashes | in every file written |
| Top priority (Dec 2): log-source agnostic | OCSF normalisation, unknown-format inference with human approval by hash, per-detector field requirements, capability matcher |
| (Dec 4) "ABSOLUTELY remove FALSE POSITIVE", "billions of logs", "cant produce hundreds of alerts a day" | the alert economy: incidents, dedup, escalation only on new evidence, one hard cap of 10 per day, digest |
| (Dec 4) "anomaly in vague logs" ("You're not going to see Mimikatz getting downloaded") | anomaly against the entity's own history first; docs/VAGUE-LOG-ANOMALY.md |
| (Dec 4) "WE WILL NEVER PROCESS WINEVENTLOGS" | Windows-event work parked on a local branch, never shipped; Windows benchmarks dropped as targets |
| (Dec 4) his sources: identity / SSO, Linux / SSH / auditd, cloud audit (incl. Alibaba Cloud management and data events), network flow / firewall / DNS, Kubernetes | the benchmarks and parsers of the last day of work |
| Repo is public; never push test logs with malicious content | real datasets and lab logs stay outside git; only manifests (URLs, hashes) and tools |

## 4. Version timeline (short; details in HANDOFF-NOTES.md and RESUME-HERE.md)

| Version / step | What it added |
|---|---|
| v1 to v13 (Nov 30 to Dec 3) | engine, 15 tactic agents, detector families, risk ledger, corroboration gate, triage with auto-clear guardrails, signal bus, quarantine for retraining, SOAR playbooks with approval gates, depth content per tactic, synthetic worlds and scorecard |
| v14 (Dec 3) | product / harness split (`umbra_core` imports nothing from the harness and reads no label), typed versioned schemas, adapters (event store, LLM, case sink, executors), `api.onboard_source` and `api.detect_events`, the OCSF to endpoint assembler, INTEGRATION.md, release manifest with SHA-256 per file |
| v14.1 to v14.3 | perimeter engine behind the front door, a code verdict on every event-level case, crawler fetch-log benchmark, entity-kind fix |
| v15 work | alert economy (alerting 1.0 to 1.5, every version measured, failures kept), CPU-time efficiency, credential-access depth (8 to 38 of 50 technique pairs), streaming assembler for billions of events |
| platform | one codebase; SRE, code review and network packs on one core; one alert layer for all groups; library, CLI, MCP server |
| real data | OTRF and Splunk Windows recordings, CTU-13 flows, open-source code history, unknown formats, LANL authentication |
| v1.0 (Dec 4 morning) | 10-step release gate passed, release zips with verified manifests, LLM review for every engine, hardened front doors |
| Dec 4 after v1.0 | fleet graph and pivot detection (LANL 2% to 42%), cloud audit (Alibaba ActionTrail, CloudTrail fixes), Kubernetes lab benchmarks, Linux auditd parsing and rules, this breakdown |

## 5. A note on honesty, because it shaped the work

Moses asked, more than once, for Umbra to be "the best tool on the market,
hands down". The answer in every document is the same: that is a claim
about a comparison that was never run. The work instead pushed every number
that can be measured, recorded every failure (some of them prominent: the
OTRF and Splunk bars missed, the Linux test bar missed, CTU-13 at 0 of 15),
and named the test that would settle it (side by side with his current
tools, on his logs). Claiming more than the evidence shows would make the
numbers in these documents worthless.
