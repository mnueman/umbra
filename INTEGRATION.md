# Umbra v1.0 integration guide (for an AI coding agent)

Read this whole file before changing anything. No em dashes are used in
this project (a house rule); keep it that way in anything you add.

## 0. What you are integrating, in one paragraph

`umbra_core` is a deterministic security detection and response library.
It takes normalised OCSF events (plus a little context you supply: who is
privileged, which assets are critical, change tickets, approved tools,
threat-intel destinations, source health), turns them into per-entity
per-day evidence, runs 113 detectors (56 endpoint in 7 families, 39
perimeter, 18 agnostic) across 15 ATT&CK tactic "agents" in three engines, aggregates per-entity risk, surfaces a
case only when independent evidence corroborates (and exports the
under-corroborated near misses as a separate, lower-priority watchlist),
triages each case with
code (an LLM may be consulted through a bounded, replayable seam and can
never lower a verdict or move a score), and proposes response actions
from approval-gated playbooks. It executes nothing by itself. `umbra_val`
is the synthetic test harness that measured everything in this document;
you do not deploy it, but you should keep running it in CI.

## 1. Quick start

```python
from umbra_core import api, infer
from umbra_core.adapters import (StaticContextSource, EntityContext,
                                 RecordReplayLLM, InMemoryCaseSink)

# 1. Onboard a source: what can it support?
m = api.onboard_source(open("sample.log").read(), "fw-east")
print(m.agents_on, m.claimable[:10])
for d in m.detectors:
    if not d.runnable:
        print(d.engine, d.detector_id, "missing:", d.missing)

# Unknown format: scan, have a human approve the mapping's sha256.
scan = infer.scan(open("weird.log").read(), "weird-app")
mapping = scan["mapping"]            # review roles / needs_review
m2 = api.onboard_source(open("weird.log").read(), "weird-app",
                        mapping=mapping, approval=mapping["sha256"])

# 2. Detect: OCSF events (baseline days + scored days) -> cases.
out = api.detect_events(
    events,                          # list of normalised OCSF event dicts
    base_date="2026-11-02",          # day index 0; MUST be a Monday
    registries={"change_tickets": {(host, day_index), ...},
                "approved_tools": {"psexec.exe", ...},
                "intel_dests": {"198.51.100.7", ...}},
    context=StaticContextSource({"alice": EntityContext(team=3, privileged=True)}),
    health={("alice", 41): {"vol_log_events": 0, "heartbeat_missed": True}},
    confirmed_bad=frozenset({("mallory", 12)}),   # analyst-confirmed days
    llm=None)                        # or RecordReplayLLM(your_provider)

sink = InMemoryCaseSink()            # replace with your case system
for case in out.cases:
    sink.emit(case)                  # validates every case first
```

`out` is a `RunOutputV1` (schema 1.1.0): `findings`, `cases` (each with
its `verdict` and `proposed_actions`), `watchlist` (near misses: risk over
the bar, too few independent channels; no actions, never a playbook) and
a `manifest` that pins every version and hash.

## 2. Package layout

```
code/
  umbra_core/        THE PRODUCT. Imports nothing from umbra_val (tested).
                     Reads no ground-truth label (tested).
  umbra_val/         Harness: synthetic worlds, measurement, scorecard.
  tests/             1211 tests; run them all before and after any change.
  tools/             Measurement and diagnostic scripts (not product code).
  PREREG-*.md        Hash-pinned pre-registrations of every measured change.
```

### 2.1 Module map (umbra_core)

| Module | Role |
|---|---|
| `api.py` | Public entry points: `onboard_source`, `detect_events`, `detect_records`, converters to schemas. Start here. |
| `schemas.py` | Versioned public types (`FindingV1`, `CaseV1`, `VerdictV1`, `ProposedActionV1`, `SourceManifestV1`, `RunManifestV1`, `RunOutputV1`) and the one canonical JSON serialization. |
| `adapters.py` | Protocols for everything outside the core (event source, LLM provider, case sink, action executor, context source) with deterministic stubs, and `RecordReplayLLM`. |
| `ocsf.py` | 15 built-in raw-log parsers to normalised OCSF events, source profiling, capability per source, the raw rule pass, receipt (log sequence) metrics. |
| `infer.py` | Unknown formats: sniff container, infer fields, PROPOSE a mapping; `apply_mapping` only with the mapping's sha256 as approval. |
| `agnostic.py` | Agnostic engine: detectors over raw OCSF events with declared class/attribute needs and a capability matcher. |
| `assemble.py` | OCSF events to endpoint `DayRecord`s (counts, notable values, history-based first-seen, registry lookups, category sequences, source-health feed). |
| `records.py` | `DayRecord`: the endpoint engine's per (entity, day) record. No label fields. |
| `features.py` | Frozen per-entity baselines (seasonal median/MAD, rarity counts, Markov transitions, trends), drift canary. |
| `detectors.py` | Endpoint detector bank (families FSR, VOL, PEER, MULTI, SEQ, TREND, RULE), out-of-sample percentile calibration, pinned-seed Isolation Forest. |
| `exec_cred.py`, `impair.py`, `cov1517.py`, `depth4.py`, `lsass_tool.py`, `coverage_maps.py` | Frozen detection content: per sub-technique command-line / value patterns with benign twins (`depth4.py`: Discovery, Lateral Movement, Collection, Impact, Command and Control; 68 subs, 171 variants, 151 twins, every non-claimed sub listed in `SKIPPED` with the reason). |
| `multiday.py` | Multi-day cumulative windows (slow exfil, slow scan, slow clone). |
| `cmdline.py` | One definition of the command line a rule sees: raw, normalised (bare argv0, cmd.exe carets removed) and decoded PowerShell -EncodedCommand views. Every command-line rule matches the union. |
| `logging_channel.py` | LOGGING channel: telemetry-gap evidence (volume drop, sequence gaps, tamper events, heartbeat). |
| `risk.py` | Per-entity decayed risk, corroboration gate (min channels), RULE anchor, gap exception, near-miss ledger, daily case budget. `EntityCase`. |
| `triage.py` | Rubric, code verdict (decision table), LLM seam and conformance check, residual risk, auto-clear checks (auto-clear ships OFF). |
| `pipeline.py` | `score_all`: the end-to-end endpoint pipeline. |
| `perimeter.py` | Perimeter engine: Reconnaissance / Resource Development / network-side detectors over per (key, day) `PRec`s, span cases. |
| `signals.py` | Inter-agent signal bus and ledger (corroboration provenance, double-count protection). |
| `quarantine.py` | Retrain quarantine sets and gate statistics. |
| `soar.py` | Playbook state machine: tiers, rollbacks, out-of-band approval, idempotency, break-glass. |
| `response.py` | Deterministic playbook selection and `ProposedActionV1` generation. |
| `source_map.py`, `catseq.py`, `stream.py`, `attack_ids.py`, `config.py` | Capability map, category sequences, streaming ingest, ATT&CK v19.2 revoked-ID denylist, frozen configuration. |

## 3. Architecture and data flow

```
raw logs ──ocsf.normalise / infer.apply_mapping──> OCSF events (dicts)
                                                       │
          api.onboard_source ◄── sample ───────────────┤  SourceManifestV1:
                                                       │  detectors on/off + missing fields
     ┌─────────────────────────────────────────────────┼──────────────────────────┐
     │ ENDPOINT ENGINE                                  │ AGNOSTIC ENGINE          │
     │ assemble.assemble(events, base_date,             │ agnostic.match(events)   │
     │   context, registries, claims, health)           │ agnostic.run(...)        │
     │   -> DayRecord per (entity, day)                 │ agnostic.cases(...)      │
     │ pipeline.score_all:                              │                          │
     │   features.Baselines.fit (train window)          │ PERIMETER ENGINE         │
     │   detectors.DetectorBank.fit/score_day           │ (PRec via ocsf.web_to_   │
     │   multiday windows                               │  perimeter /             │
     │   logging_channel.GapModel                       │  auth_to_perimeter)      │
     │   risk.build_cases  (corroboration, budget)      │                          │
     │   triage.triage_case (code verdict; LLM seam)    │                          │
     └──────────────────────┬──────────────────────────┴──────────────────────────┘
                            ▼
        api converters -> FindingV1 / CaseV1 (+ VerdictV1, ProposedActionV1)
                            ▼
        response.select_playbooks -> propose_actions (nothing executes)
                            ▼
        your CaseSink / approval channel / ActionExecutor (soar gates)
```

api.detect_events runs the ENDPOINT and AGNOSTIC engines. The PERIMETER
engine is reachable through umbra_core.perimeter with a world you build
(section 5e); it is not behind detect_events yet.

Key properties of the flow:

* Scores, gates, verdicts and proposed actions are code. The LLM is
  consulted only inside `triage_case`, on a bundle code built.
* A case surfaces only when corroborated: risk over the bar AND at least
  `min_channels` (frozen 3) independent evidence channels, or a qualifying
  RULE anchor, or the narrow telemetry-gap exception. Single anomalies do
  not page anyone.
* Every day has a fixed case budget (frozen 25); cases rank by risk.

## 4. Interfaces

### 4.1 Input: normalised OCSF events

A list of dicts in the `ocsf._ev` shape. Required keys: `class_uid` (int,
OCSF class), `source_format` (str), `line` (int, position in its source),
`user` (str, "" when unattributed), `day` (ISO date, UTC). Optional
attributes by class (the parsers set them; your own normaliser may too):

| class_uid | Meaning | Attributes the detectors read |
|---|---|---|
| 3002 | Authentication | `status` (success/failure), `logon_type`, `host`, `hour`, `src_ip`, `auth_via` |
| 1007 | Process activity | `activity` (launch/open/script), `process`, `cmd_line`, `target_process`, `granted_access`, `elevated`, `elev_process`, `proc_guid`, `src_guid` |
| 1001 | File activity | `activity` (read/update/create), `file_name`, `archive` |
| 1006 | Scheduled job / persistence | `job_name`, `persist_kind` |
| 1008 | Event log activity | `activity` ("clear") |
| 4001 | Network activity | `src_ip`, `dst_ip`, `dst_port`, `bytes_out`, `action`, `direction` |
| 4002 | HTTP activity | `http_method`, `url_path`, `status_code`, `direction`, `user_agent`, `bytes_out` |
| 4003 | DNS activity | `query`, `qtype`, `rcode` |
| 6003 | API activity | `api_operation`, `status`, `src_ip` |
| 5019 | Device config state change | parsed (Cisco IOS) but no detector consumes it yet; network-device COMMANDS are read by the agnostic engine's DEVICE_CMD_RULE from mapped events |

Entity key rule (everywhere): `user`, else `"host:" + host`, else `src_ip`,
else `"?"`.

### 4.2 Context inputs (things the core cannot see in events)

| Input | Type | Used for |
|---|---|---|
| `context` | `adapters.ContextSource` | team (peer group), privileged identity, critical asset |
| `registries` | `{"change_tickets": {(host, day)}, "approved_tools": {...}, "intel_dests": {...}}` | triage reason verification, intel RULE |
| `claims` | `{(entity, day): reason}` | the benign reason a change system CLAIMS (verified by code, never trusted) |
| `health` | `{(entity, day): {field: value}}` (`assemble.HEALTH_FIELDS`) | LOGGING channel: collector / agent / forwarder monitoring |
| `confirmed_bad` | `frozenset[(entity, day)]` | analyst-confirmed malicious days; never train a baseline |
| `base_date` | ISO date, a Monday | day index 0 |

The source-health feed matters: measured on the synthetic scored world,
the event path without it recalled 0.770 of attacked entities, with it
0.879 (generator records: 0.855). The LOGGING channel (telemetry gaps,
tamper events, missed heartbeats) is the third corroborating channel on
many attack days; without the feed those days stay below the gate.

### 4.3 Outputs

All in `schemas.py`, all frozen dataclasses, all serialized by
`schemas.canonical_json` (sorted keys, floats rounded to 6 places, sets
as sorted lists, NaN/inf refused). Ids are content hashes
(`schemas.content_id`), so the same finding or case always has the same
id.

* `FindingV1`: one detector firing on one entity-day (engine, detector,
  family, channel, agent = tactic, technique, sub-technique, calibrated
  pct, raw, weight, evidence ids).
* `CaseV1`: one surfaced entity-day (risk, families, agents, channels,
  techniques, finding ids, `surfaced_via`, verdict, proposed actions).
  The same type carries `RunOutputV1.watchlist` entries (surfaced_via
  "watchlist", ids prefixed `w_`, no proposed actions).
* `VerdictV1`: code verdict + rubric + the LLM completion record.
* `ProposedActionV1`: tier, reversibility, rollback, `requires_approval`,
  `approval_basis`, `blocked`, idempotency key. Nothing has executed.
* `SourceManifestV1`: onboarding answer per source.
* `RunManifestV1`: core/schema/config versions, config and threshold
  hashes, prompt versions, input and output sha256.

Use `schemas.validate_case(case)` (or `InMemoryCaseSink`) before anything
leaves your process.

### 4.4 Adapters (`adapters.py`)

Implement these Protocols; the stubs show the contract.

| Protocol | Stub | Contract |
|---|---|---|
| `EventSource.read(source_id, start, end)` | `InMemoryEventSource` | stable order for the same arguments |
| `LLMProvider.complete(LLMRequest) -> LLMResponse` | `AbstainingLLM` | pinned model snapshot, temperature 0, strict structured output; answers are advisory |
| `RecordReplayLLM(provider, mode)` | (wrapper) | wrap your provider in production; store `dump()` next to each run; replay mode never calls a model and fails closed on a miss |
| `CaseSink.emit(CaseV1)` | `InMemoryCaseSink` | receives only validated cases |
| `ActionExecutor.execute(ProposedActionV1)` | `DryRunExecutor` | idempotent on `idempotency_key`; tier 2 never reaches it |
| `ContextSource.context(entity)` | `StaticContextSource` | team, privileged, critical |

## 5. Determinism contract

What is guaranteed, and how it is checked:

1. Same inputs (events or records, context, registries, health,
   confirmed_bad, Config, LLM recording) give the same `RunOutputV1`
   bytes under `schemas.canonical_json`. Tested by running twice and by
   shuffling event order (`tests/test_v14_assemble.py`).
2. Platform independence: measured on this release: the full validation (real-log check on) produced the identical results hash 65916fb8272ae3781fd919c333838885f5f0ca6b7da37c67836ea71a79351713 on Windows 11 / Python 3.12.5 (two runs) and on Linux / Python 3.13.18 in a python:3.13-slim container, with numpy 2.5.5 and scikit-learn 1.9.1 on both. Other numpy / scikit-learn versions are untested.
3. Frozen, versioned, hashed configuration: `config.py` constants, the
   range-tuned gate (`RANGE_TUNED`) and its grid hashes, the agnostic
   threshold table hash. Every run manifest carries `config_sha256` and
   `thresholds_sha256`.
4. Pinned seeds for anything randomised (Isolation Forest).
5. LLM calls: `RecordReplayLLM` caches by sha256 of (task, prompt
   version, schema version, canonical bundle). Replay reproduces bytes.
6. The validation harness checks all of this on every run (Determinism
   category, 12 checks: byte-identical rerun, cross-process with
   different PYTHONHASHSEED, frozen baseline replay, LLM output replay,
   seed-pinned retrain, range tuning replay, and identical reruns of the
   perimeter, depth, impair, cov and depth4 worlds). One failure scores
   the category 0 and caps the overall score at 0.

Not guaranteed: byte identity across different numpy / scikit-learn
versions (untested); wall-clock fields (excluded from hashes).

## 5b. What the core may know: labels, analyst dispositions, retraining

* The core never reads a ground-truth label. `tests/test_core_boundary.py`
  fails on any attribute access, keyword or getattr of a label field in
  `umbra_core`, and on any import of the harness.
* What a deployment does know is analyst dispositions. Pass them as
  `confirmed_bad` (a frozenset of (entity, day)): those days never train
  a baseline, a calibration reference or the gap model, and they seed the
  retrain quarantine.
* Retraining is the dangerous operation. Measured on the synthetic world
  with the scored path label-free (as in production): retraining the
  baseline on a window that contains attack days nobody confirmed cut the
  cases under the new baseline from 196 to 166 and raised the cases lost
  by the version change from 43 to 60. The baseline absorbs the attacker.
  So: never promote a retrained baseline without the retrain gate
  (`validate.retrain_gate_v4`, label-blind arm) passing AND a recorded
  human approval (the gate currently FAILS 9/11 on the synthetic world,
  so promotion is human-gated by design).

## 5c. The command line a rule sees

Real Windows process telemetry (Security 4688, Sysmon 1) writes argv0 as a
quoted full path ('"C:\Windows\System32\net.exe" user /domain'), attackers
use cmd.exe caret escapes ("net us^er") and PowerShell -EncodedCommand.
Every command-line rule therefore matches the union over three views
(`umbra_core/cmdline.py`): raw, normalised (bare argv0, carets removed) and
decoded. The raw view is always present, so normalisation can only add a
match. Your normaliser does not need to do any of this; give the core the
command line as collected.

## 5d. Real data: what has actually been run

One real, public log has been through the code: loghub OpenSSH_2k.log
(LogPAI loghub research dataset; 1999 lines; sha256
1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f;
https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log,
not redistributed here). The inferred-mapping path (format never seen,
roles inferred, mapping approved by hash) and the hand-written parser give
the same 6 findings: brute force against root and password spraying from
103.99.0.0/24, 183.62.140.0/24 and 187.141.143.0/24. To reproduce, set
UMBRA_REAL_OPENSSH to the file and run the validation; the
Log-source agnostic category reports "real OpenSSH inferred path agrees".
Everything else in section 8 is synthetic.

## 5e. The perimeter engine: an integration task, not yet behind the front door

`api.detect_events` runs the endpoint and agnostic engines. It does NOT run
the perimeter engine (`umbra_core/perimeter.py`), which is the only engine
for the Reconnaissance and Resource Development agents and adds network-side
detectors for Initial Access, Command and Control and Exfiltration. Its
measured numbers (section 8) come from the synthetic perimeter world. To
run it on your data you must build its input, which is a world dict:

| Key | Content | You provide it from |
|---|---|---|
| `records` | `PRec(key, kind, day, f=features, s=strings)` per (actor, day); kind is one of net (a /24), dom (a domain), snd (a sender), acct (an account), host | the feed adapters below |
| `inventory` | your organisation's own domains (lookalike and impersonation checks compare against them) | DNS / brand inventory |
| `secondaries` | sanctioned secondary domains | DNS / brand inventory |
| `phish_sim` | phishing-simulation campaigns (so a sanctioned simulation is never a case) | security awareness tooling |
| `tickets` | change tickets per network range and time window (triage explanation) | change management |

The engine uses a fixed 60-day window (`perimeter.N_DAYS`, train days
0 to 29 = `perimeter.TRAIN_DAYS`); the integer day index is relative to
your epoch, as everywhere else.

The 39 detectors by the feed they read (`ocsf.PERIM_NEEDS`), and whether
an event adapter exists:

| Feed | Detectors | Adapter from OCSF events |
|---|---|---|
| Inbound HTTP (WAF, class 4002 inbound) | 4: P_WAF_VULN, P_WAF_404, P_WAF_FP, P_HOSTHDR_NEW | YES: `ocsf.web_to_perimeter` (per /24, day) |
| Authentication by source | spray-by-source view | YES: `ocsf.auth_to_perimeter` |
| Network flows (class 4001) | 6: P_NET_SWEEP, P_TTL, P_NET_FIRSTSEEN, P_BEACON, P_TOR, P_EGRESS_NEW | no (features: per-/24 and per-host flow counts, first-seen, periodicity) |
| DNS (class 4003) | 5: P_AXFR, P_DNS_NX, P_PTR, P_DNS_TUNNEL, P_DGA | no |
| Certificate transparency feed | 4: P_CT_LOOK, P_CT_NRD, P_CT_ISSUER, P_DANGLING | no (external feed) |
| Email gateway | 11: P_SMTP_HARVEST, P_SMTP_DHA, P_SMTP_VRFY, P_MAIL_LOOK, P_MAIL_NRD, P_MAIL_INTENT, P_IMPERSONATE, P_SND_NEW_ACCT, P_VENDOR_INFRA, P_VENDOR_LANG, P_ACCT_MAILLINK | no |
| Outbound HTTP (proxy, class 4002 outbound) | 9: P_PX_DANGLING_SERVED, P_PX_NRD, P_PX_LOOK, P_PX_PAYLOAD, P_ACCT_NEW, P_TLS_SELF, P_WEBSVC_NEWACCT, P_EXFIL_VOL, P_EXFIL_NEWDEST | no |

Each detector's exact feature names are in its `raw` function in
`perimeter._det_table()`; the synthetic generator (`umbra_val/perimeter.py`,
`_background` and `_attack`) shows a complete, consistent world. Then:
`findings = perimeter.score_findings(world)`,
`cases = perimeter.build_cases(world, findings)` (frozen gate
`perimeter.PERIM_GATE`), and `perimeter.explain(case, world, rec)` for the
code-only explanation. Convert to `CaseV1` with `engine="perimeter"` and
`surfaced_via="perimeter_span"`; the schema already has both values.
Measure it (pre-register, run on a held-out period, compare with the
synthetic numbers in section 8) before relying on it.

## 6. Configuration

`umbra_core/config.py` holds every threshold as a frozen, commented
constant with its history; `Config` is a frozen dataclass of the run
parameters. Rules:

* Never edit a frozen constant to fit a result. Change it with a
  pre-registration (criteria written and hashed before measuring), a
  re-measurement on the range world, and a re-pin of any grid hash, with
  the old value kept in the comment (see `RANGE_GRID_HASH` for the
  pattern).
* `tests/test_ws_p34.py` pins the grid hashes so an edit without a
  re-run fails loudly.

## 7. How to extend

### 7.1 Add a log source

1. If it is one of the 15 built-in formats (`ocsf.SAMPLES`), nothing to
   do. Otherwise write a parser that emits `_ev` dicts (section 4.1), or
   use `infer.scan` + human approval of the mapping sha256.
2. `api.onboard_source(sample, id)` and read `detectors` / `missing`:
   that is the honest list of what the source supports.
3. Add a sample file under `umbra_core/samples/` and a test that pins its
   manifest invariants (see `tests/test_v14_onboard_api.py`).

### 7.2 Add a detector

1. Endpoint: add `id: (family, tactic, technique, weight)` to
   `detectors.DETECTORS`, its channel to `CHANNEL`, its root evidence
   fields to `DETECTOR_ROOT_EVIDENCE` (the corroboration ancestry check
   reads these; two detectors on the same evidence never corroborate), and
   either a raw-score function or a `RULES` predicate. Add a verdict row
   to `risk.RULE_ANCHOR_TWIN_VERDICTS` if it is a RULE (False unless a
   pre-registered twin test qualifies it as an anchor).
2. Agnostic: decorate a function with `@agnostic.detector(name, needs,
   sub, tactic, component, family)`; `needs` declares the OCSF classes and
   attributes it reads, which is what makes capability matching exact.
3. Pre-register, then measure on a seeded world with planted benign
   twins; claim nothing that was not measured.

### 7.3 Add a variant to existing content

Add `(variant_id, cmdline, regex, tag)` to the sub's list in the content
module (for example `depth4.DISCOVERY_VARIANTS`) and at least one twin.
The module's import-time check refuses a variant that does not match its
own pattern, a twin that matches anything, or a revoked ATT&CK id.

### 7.4 Add an agent (tactic)

The 15 agents are the ATT&CK tactics in `config.TACTICS`; an agent is the
set of detectors whose tactic it is, across the three engines. Adding a
tactic means adding it to `config.TACTICS` and `PER_TACTIC_SUBS` and
giving it at least one detector. The coverage scorecard and onboarding
pick it up automatically.

### 7.5 Add a playbook

Add it to `soar.PLAYBOOKS` (steps reference `soar.ACTION_TABLE`; a tier 1
action must have a rollback; tier 2 actions live only in
`HUMAN_ONLY_ACTIONS` and can never be automated), then add a selection
rule to `response.select_playbooks` and a test. Pre-register the rule.

## 8. Measured limits (synthetic data; read before trusting any number)

Everything below was measured on SYNTHETIC worlds generated by
`umbra_val`. No real log has been scored by this code. Treat every
number as "the system does what it was designed to do on data shaped like
the generator's", not as production performance.

Claimed (tactic, sub-technique) pairs: 280/618. Results hash of the run these numbers come from: `65916fb8272ae3781fd919c333838885f5f0ca6b7da37c67836ea71a79351713`.

Columns: detectors registered per engine (endpoint / perimeter / agnostic; which of them can RUN depends on the source, see api.onboard_source); claimed pairs over the ATT&CK total; scored-world behavioural attack days surfaced as a case the same day (endpoint world); perimeter campaigns recalled; precision_day range of the tactic's endpoint detectors that fired on the scored world.

| Agent (tactic) | Detectors E/P/A | Pairs | Scored attack days | Perimeter | Detector precision |
|---|---|---|---|---|---|
| Reconnaissance | 0/15/1 | 11/34 | - | 28/33 | - |
| Resource Development | 0/20/0 | 14/41 | - | 39/46 | - |
| Initial Access | 3/0/0 | 3/11 | - | 8/9 | min 0.34, median 0.46 (n=3) |
| Execution | 4/0/0 | 12/44 | 3/3 | - | min 0.49, median 0.69 (n=3) |
| Persistence | 6/0/0 | 56/91 | 0/4 | - | min 0.86, median 0.94 (n=3) |
| Privilege Escalation | 5/0/0 | 51/83 | 4/4 | - | min 0.93, median 0.95 (n=3) |
| Stealth | 7/0/0 | 38/118 | 9/9 | - | min 0.50, median 1.00 (n=7) |
| Impair Defenses | 2/0/0 | 12/38 | 12/15 | - | min 1.00, median 1.00 (n=1) |
| Credential Access | 7/0/4 | 8/50 | 5/14 | - | min 0.45, median 0.86 (n=6) |
| Discovery | 5/0/2 | 12/15 | 2/2 | - | min 0.00, median 0.93 (n=4) |
| Lateral Movement | 4/0/0 | 12/14 | 2/5 | - | min 0.46, median 0.56 (n=3) |
| Collection | 4/0/1 | 20/24 | 1/4 | - | min 0.00, median 0.44 (n=3) |
| Command and Control | 2/4/2 | 18/27 | - | 9/12 | min 1.00, median 1.00 (n=1) |
| Exfiltration | 5/0/2 | 3/10 | 23/85 | 6/9 | min 0.00, median 0.50 (n=5) |
| Impact | 2/0/1 | 10/18 | 4/13 | - | min 0.69, median 0.69 (n=1) |

Depth worlds (planted attack variants, fired / surfaced; "no-bundle" = without the synthetic corroborating activity, i.e. how often the rule alone opens a case):

* **Execution**: exec_cred: 25/25 fired, 25/25 surfaced
* **Persistence**: cov: 11/11 fired, 11/11 surfaced
* **Privilege Escalation**: cov: 5/5 fired, 5/5 surfaced
* **Impair Defenses**: impair: 39/39 fired, 38/39 surfaced
* **Credential Access**: exec_cred: 15/15 fired, 15/15 surfaced
* **Discovery**: depth4: 33/33 fired, 33/33 surfaced; depth4 no-bundle: 33/33 fired, 5/33 surfaced
* **Lateral Movement**: depth4: 32/32 fired, 31/32 surfaced; depth4 no-bundle: 32/32 fired, 5/32 surfaced
* **Collection**: depth4: 46/46 fired, 46/46 surfaced; depth4 no-bundle: 46/46 fired, 5/46 surfaced
* **Command and Control**: depth4: 32/32 fired, 32/32 surfaced; depth4 no-bundle: 32/32 fired, 5/32 surfaced
* **Impact**: depth4: 28/28 fired, 28/28 surfaced; depth4 no-bundle: 28/28 fired, 4/28 surfaced

Per-agent limits:

* **Reconnaissance**: Perimeter engine only (scans, harvesting, lookalike domains, CT logs). Needs mail-gateway, proxy or CT-feed telemetry.
* **Resource Development**: Perimeter engine only (newly registered and lookalike domains, certificates). No endpoint visibility by design.
* **Initial Access**: Few endpoint detectors (failed-logon volume, peer and trend). Password spraying is a strong single signal that the corroboration gate holds back: it lands on the watchlist, not the case queue.
* **Execution**: Command-line RULEs for the T1059 family; strong on the planted variants. Interpreter use is common admin activity: the RULEs corroborate, they never open a case alone.
* **Persistence**: Many claimed pairs (value maps, cov rules), but the scored world's behavioural persistence attack surfaced 0/4 same-day (1 within 2 days): rare-artifact evidence plus peer evidence is often below 3 independent channels. Check the watchlist.
* **Privilege Escalation**: Strong on the scored world (4/4) and value maps (UAC binaries, elevation processes).
* **Stealth**: Telemetry-gap and log-tamper detection is strong (stealth variants 9/9). Surgical single-record event-log deletion (eventlogedit) is invisible by design (0/3): nothing remains in the event stream.
* **Impair Defenses**: Command-line RULEs for disabling logging, auditing and security tools. ATT&CK v19 numbering (T1685, T1686); the agnostic engine's cloud API rules map there too.
* **Credential Access**: Only the OS credential-dumping family (T1003, 8 pairs). The remaining 42 sub-techniques were not built (the drafting step was stopped by a safety classifier). lsass access is caught by the dump-tool pattern; procdump of lsass looks like the documented admin twin and is not anchored.
* **Discovery**: Command-line enumeration forms (net user /domain, AdFind, cloud CLI list calls). Admins enumerate too: the twins are the single-object lookups, but expect admin enumeration on real data. Renamed tools (AdFind as ad.exe) evade.
* **Lateral Movement**: Tool and LOLBin forms (PsExec with credentials, WinRM, DCOM, pass-the-hash and pass-the-ticket tool syntax). Reverse-connect VNC and token-passing automation are known false-positive sources.
* **Collection**: Password-protected archives, mailbox export and forwarding rules, SMB relay and ARP or DHCP poisoning tools, database dumps to temp paths. Users legitimately password-protect archives.
* **Command and Control**: Tunnels and proxies (port proxy, ssh -R, chisel), encrypted shells, remote-access tools. ngrok and cloudflared are uncovered (their technique has no sub-techniques); developers' port proxies and admin AnyDesk deployments will fire.
* **Exfiltration**: Daily volume spikes are caught (4/4); low-and-slow ramps mostly are not (ramp 13/36, slowramp 6/45 same-day). The multi-day windows and the watchlist recover part of it.
* **Impact**: Disk wipes, lifecycle-rule deletion, defacement, floods, miners. Mass encryption is volume-based (vol_file_mods, T1486 technique level); the impact ramp surfaced 4/13 same-day.

## 9. Running the tests and the validation

```
cd code
python -m venv .venv && .venv/bin/pip install numpy==2.5.5 scikit-learn==1.9.1 pytest
.venv/bin/python -m pytest tests/ -q          # 1211 tests, ~6 min
.venv/bin/python -m umbra_val.run             # full validation, ~12 to 20 min
```

Run validation twice; the `results hash (excl. wall clock)` must match.
The expected hash for this release is `65916fb8272ae3781fd919c333838885f5f0ca6b7da37c67836ea71a79351713`.

## 10. Decisions left to the owner

These are policy choices the code makes today. Each is one constant or
table, so changing it is small; each changes behaviour, so decide it
deliberately and re-run the validation.

1. **Ransomware auto-isolation (P2).** `soar.PLAYBOOKS["P2"]` isolates a
   workstation on a mass-encryption signal without a per-case approval:
   a standing pre-approval, listed in `response.STANDING_PRE_APPROVALS`
   and reported as `approval_basis="standing_pre_approval"`. Servers and
   domain controllers always need approval. Keep it, or remove the entry
   to make every Tier 1 action approval-gated.
2. **Auto-clear ships OFF.** No case is ever closed by code
   (`config.AUTO_CLEAR_ENABLED`). The six auto-clear checks are
   implemented and tested; turning it on needs a measurement on your data.
3. **Retrain promotion is human-gated.** The label-blind retrain gate
   fails 9/11 on the synthetic world (it loses two attack days); a new
   baseline version ships only with a recorded human approval.
4. **The watchlist is a second queue.** `RunOutputV1.watchlist` (5.9 per
   day, precision 0.337 on the synthetic world) holds 60 of the 96 attack
   days that never became a case. Route it to a lower-priority view, or
   ignore it; it never proposes actions.
5. **Credential Access depth was not built.** The drafting step for the
   remaining 42 Credential Access sub-techniques was stopped by a safety
   classifier and was not retried. Credential Access claims 8/50 pairs
   (the T1003 credential-dumping family). Build that content inside your
   own detection-engineering process.
6. **The case budget is 25 per day per world** (`config.DAILY_CASE_BUDGET`)
   and the corroboration gate needs 3 independent channels
   (`RANGE_TUNED`). Both were tuned on a synthetic range world; re-tune on
   your data with the range-tuning procedure before trusting the volume.
