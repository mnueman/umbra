# Umbra: full breakdown (start here)

No em dashes anywhere in this folder (a standing project rule).

## Umbra is a test system

Read this sentence before anything else: **Umbra is a test system, not a
product that runs in production.**

The owner (Moses) cannot point an experimental agent at his employer's
production systems. So the detection agents, their reasoning, their
scoring and all the machinery around them were built and tested here, on
public research data and synthetic data, inside a stand-in system named
Umbra. His words (Dec 3 2026): "Umbra is just a test dummy that I'm using to
pull and extract the code that I need into my actual functional system...
we're building the reasoning and the modeling here... I'm then going to take
that code and give it to my AI agent to integrate into our new system."

What that means in practice:

| Part | What it is | Goes to production? |
|---|---|---|
| `code/umbra_core/` | the security detection library: parsers, detectors, scoring, corroboration, triage, alert layer, LLM review, response proposals | YES, this is the code being extracted |
| `code/umbra_platform/` | the same core generalised to other groups (SRE, code review, network) plus CLI and MCP server | YES (the platform build) |
| `code/umbra_val/`, `code/platform_bench/` | the test harness: synthetic worlds with planted attacks, the scorecard | NO, test equipment |
| `code/tools/` | benchmark runners for real public data, release and export tools | NO, test equipment |
| `code/labs/k8s/` | a Kubernetes lab that generates real API-server audit logs | NO, test equipment |
| `code/tests/` | about 1,800 automated tests | travels with the code |
| `code/PREREG-*.md` | pre-registrations: the test plan written before each measurement | the evidence trail |
| real datasets (LANL, Splunk, CTU-13, k8s lab logs) | measurement data | NEVER in git (manifests with hashes only) |

Nothing from any employer is in this project. Moses's real logs never came
into it. Every number in these documents was measured on public or
synthetic data, and the final judgement has to happen on his machine.

## How to read this folder

The files go from "what" to "why" to "how do we know":

| File | Contents |
|---|---|
| `00-START-HERE.md` | this page: what Umbra is, the map, the one-page summary |
| `01-HISTORY-AND-RULES.md` | how the project started, who built it, the owner's hard rules, the version timeline |
| `02-ARCHITECTURE.md` | every layer from raw log to alert, module by module |
| `03-LOG-SOURCES.md` | log-source agnosticism in detail: normalisation, unknown formats, capability matching, and each source type Moses runs (identity, Linux, cloud incl. Alibaba, network, Kubernetes) |
| `04-DETECTION.md` | how detection works: detector families, baselines, calibration, fleet graph novelty, rules, sequences, the engines |
| `05-NOISE-AND-ALERTS.md` | why most anomalies never reach a human: risk, corroboration, anchors, budgets, triage, the alert economy, the LLM's narrow role, response proposals |
| `06-DECISIONS.md` | the decision log: every major choice, the alternatives, and the reason |
| `07-TESTING-METHOD.md` | how anything is believed: pre-registration, dev / test splits, the synthetic harness and scorecard, determinism checks, the automated test suite |
| `08-RESULTS.md` | every measurement, passes and failures, with numbers |
| `09-LIMITS-AND-NEXT.md` | what is not known, what cannot be claimed, what the integrating team must supply, what to do next |

Other documents in the repository that these files build on (they stay the
detailed sources): `INTEGRATION.md` (for the AI agent that integrates the
code), `HANDOFF-NOTES.md` (the full change log, about 1,200 lines, failures
kept), `docs/ARCHITECTURE-PROPOSAL.md` (the original design),
`docs/ARCHITECTURE-MAP.md`, `docs/PLATFORM-ARCHITECTURE.md`,
`docs/VAGUE-LOG-ANOMALY.md`, `docs/RUN-ON-YOUR-LOGS.md`, `docs/VERDICT.md`,
`docs/STATE.md`, `docs/THIRD-PARTY.md`.

## The whole thing on one page

1. **Goal.** Catch attackers inside the noise of very large, vague log
   streams (valid accounts, legitimate tools, no malware), on any log
   source, deterministically, without flooding the few people who read
   alerts.

2. **Approach.** Anomaly first: compare every entity (account, host,
   service, identity) with its own history, with the whole fleet's history,
   and with the shape of the activity graph. Known-bad rules alongside.
   Code computes every score; an LLM may only explain and escalate.

3. **Noise control is the core of the design.** One unusual thing is
   almost always benign. A case needs several independent kinds of evidence
   (independent data channels and detector families) and enough decayed
   risk. Cases are deduplicated into incidents, escalated only on new
   evidence, and capped at 10 alerts a day across every group, with the
   rest in a daily digest.

4. **Any log source.** Every log is normalised into one small vocabulary
   (OCSF classes: who, from where, to where, what, when, result). Unknown
   formats are profiled and a field mapping is proposed; a human approves it
   by its hash. Each detector declares the fields it needs, and only
   detectors a source can feed are switched on; the rest are listed with
   the missing field named.

5. **Determinism.** Same input, same bytes out, across processes and
   operating systems: frozen baselines, pinned seeds, sorted iteration,
   content-hash identifiers, run manifests with every version and hash, and
   record / replay for LLM calls.

6. **Honest measurement.** Every change that moves a number is pre-registered
   (criteria written and hash-pinned before measuring); dev data informs a
   change, held-out test data judges it once; failures are recorded, not
   rerun until they pass.

7. **Where it stands (Dec 4 2026).**
   - Authentication / identity (LANL 2015, 98M real events): 42% of the
     held-out red-team accounts reach a human, under 1 false case a day on
     those users (was 2% that morning).
   - Kubernetes audit (real kube-apiserver lab): stolen CI identity alerted
     on every attack day, 4 of 5 attack steps found, 0 false alerts.
   - Linux auditd (public attack recordings): every real recording now
     parses (most produced nothing before); technique recall 0.65 on dev
     and 0.27 on test, which FAILED the pre-registered 0.40 bar.
   - Cloud audit (CloudTrail, Alibaba ActionTrail): parsers and detectors
     built and tested on synthetic logs only; no public labelled data
     exists.
   - Network flows: no fair public benchmark with history; untested in the
     way that matters.
   - Synthetic harness overall 72.7 / 100 (the weakest category caps it).
   - About 1,800 automated tests, all passing.

8. **What cannot be claimed.** That Umbra is the best detection tool on the
   market. That claim needs a head-to-head comparison on the same data, and
   the decisive test is Moses's own environment with weeks of history per
   entity. See `09-LIMITS-AND-NEXT.md`.
