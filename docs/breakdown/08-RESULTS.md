# 08. Results: every measurement, passes and failures

No em dashes. Numbers as measured; sources in HANDOFF-NOTES.md and the
PREREG files. "PASS" / "FAIL" refer to criteria written before measuring.

## 1. Moses's source types (the numbers that matter most)

### 1.1 Identity / authentication: LANL 2015

98 million real enterprise authentication events, 2,098 users (98 red-team
users plus 2,000 sampled), 63 days, one process on one machine.

| | REAL-LANL-1 (before) | REAL-LANL-2 dev users | REAL-LANL-2 TEST users | criterion |
|---|---|---|---|---|
| red-team users shown to a human (alert) | 1 / 55 (test) | 17 / 43 (0.395) | 23 / 55 (0.418) | >= 0.25 PASS |
| red-team users with a case | 1 / 43 dev, 1 / 55 test | 16 / 43 (0.372) | 22 / 55 (0.400) | >= 0.20 PASS |
| red-team user-days with a case | not computed | 26 / 81 (0.321) | 34 / 95 (0.358) | reported |
| false case-days on non-red users | 0.67 dev, 0.80 test / day | 1.47 / day | 0.87 / day | <= 2.0 PASS |
| alerts per day, whole selection | about 0.4 | 1.87 | | <= 4.0 PASS |
| synthetic results hash | | unchanged | | identical PASS |

What did it: fleet-graph novelty and the pivot detector (04-DETECTION
3.1), two narrow gate changes and two statistical fixes (05, 06 D11-D12).
Limit: one campaign spans dev and test users.

Process events (proc.txt.gz, 7.27M starts) added to auth: no gain after the
multiplicity correction (17 / 43 dev at 2.90 false case-days per day vs
1.47 auth-only). Test users not spent on it. Negative result.

### 1.2 Kubernetes audit: lab with a real kube-apiserver

| | REAL-K8S-1 | REAL-K8S-2 (fresh logs, judge for the fixes) |
|---|---|---|
| audit events / identities / unparsed | 11,327 / 22 / 0 | 10,457 / 25 / 0 |
| attacker alerted on every attack day | yes (K1 PASS) | yes (K1 PASS) |
| techniques found per attack day | 2 of 5 (bar 2: PASS) | 4 of 5 (bar 4: PASS) |
| false alerts on other identities | 0 (K3 PASS) | 0 (K3 PASS) |
| missed | T1611 (invisible at Metadata), T1609 (rule bug), T1528 (no rule) | T1611 only (as predicted) |

### 1.3 Linux auditd: Splunk attack_data (60 recordings)

| | before Dec 4 | dev (23) after | TEST (37) | criterion |
|---|---|---|---|---|
| recordings that produce events | 6 / 23 | 23 / 23 | 37 / 37 | L1 all: PASS |
| technique recall | 0.0 | 0.652 | 0.270 | L2 >= 0.40: FAIL |
| technique in a case | 0.0 | 0.261 | 0.081 | reported |
| off-label findings, median | | 0 | 0 | L3 <= 1: PASS |
| synthetic categories identical, suite | | | | L4 PASS (1,803 tests) |

The test half was dominated by techniques the rules do not cover (discovery
commands by design; at jobs, base64 decoding, hidden files, split, password
stores, doas); 3 misses are a label difference (service stops detected as
T1685, labelled T1489).

### 1.4 Cloud audit: AWS CloudTrail and Alibaba Cloud ActionTrail

No real benchmark exists. Synthetic end to end (tests/test_actiontrail_end_to_end.py):
40 RAM users, 60 days of console sign-ins, API calls and OSS data events.
Attack day: a console sign-in spray from one new address across 40 users,
one compromised user creating an AccessKey, attaching a policy, reading
3,000 OSS objects and stopping the trail. Result: 4 alerts; the compromised
user "malicious" with T1098.001, T1098.003, T1530, T1685.002; the spray
source alerted (T1110.003); 60 quiet days: 0 cases. Synthetic scorecard:
every category identical.

### 1.5 Network flows

| Benchmark | Result |
|---|---|
| CTU-13 botnet flows, 5 scenarios (hours long, no history) | 0 of 15 infected hosts. Peer anomaly ranks louder benign hosts (P2P clients, scanners) first; the lab bots rank 4 to 30 of about 100 on every feature |
| LANL flows | not usable: days 0 to 36 only, volume drops about 7x after day 14, red team active from day 1 (no clean baseline) |

## 2. Unknown formats and onboarding

| Check | Result |
|---|---|
| 16 never-seen security formats (PREREG-UNKNOWN-FORMATS-1) | dev 5/8 -> 8/8; judge once 6/8; total 14/16 vs bar 13: PASS. Post-judge (not a fresh measure): 16/16 mapped, 15/16 produce events (DHCP has no user) |
| SRE intake, 4 formats | 3 bugs found (5xx counter lost, nanoseconds read as milliseconds, slash dates refused), fixed: 4/4 |
| Network intake, 4 formats | 4/4 after fixes |
| Unknown format end to end (Duo-style spray) | no case before P-SRCNOVEL; alert after; 60 quiet days <= 1 alert |
| ActionTrail | not recognised before Dec 4; known format now |
| Hostile input | 139 fuzz cases + CLI garbage files: 0 crashes |
| Speed | scan + apply about 60,000 lines / s |

## 3. Synthetic harness (security scorecard)

| Category | Score |
|---|---|
| Detection recall | 82.6 |
| False-benign rate | 100.0 (0 of 314 known-bad cases cleared) |
| Case budget | 100.0 (13.53 cases / day vs 25) |
| Determinism / replay | 100.0 |
| Efficiency | about 72 to 84 (CPU time; varies with load) |
| Coverage | 75.2 (all 15 tactics live; 312 of 618 tactic / sub-technique pairs) |
| Precision at budget | 100.0 (0.49 to 0.54 vs target 0.30) |
| Adversarial | 100.0 |
| Auto-clear safety | 100.0 (OFF, fail-closed) |
| Log-source agnostic | 72.7 (weakest; caps the overall) |
| Overall | 72.7 |

The synthetic scorecard overstates real detection; it is a regression and
behaviour harness, not a claim about real recall.

## 4. Other real data (historical or other groups)

| Benchmark | Result |
|---|---|
| OTRF Windows recordings (test) | technique recall 0.174 -> 0.326 (bar 0.35: FAIL); off-label 5 -> 1 per recording. Windows no longer a target |
| Splunk Windows attack_data (120) | nothing parsed until an XML fix; then 0.124 (bar 0.30: FAIL). Windows no longer a target |
| Code review on real open-source history (ruff, pydantic, fastapi, then httpx as judge) | 0.03 to 0.53 alerts per day (bar 1.0: PASS); benign classes found and fixed; the judge's one case was a major-release rewrite (an honest false alarm) |
| Alert economy (synthetic, 5 versions) | retention 1.000 on endpoint, perimeter, reliability (15 seeds) at 7.37 alert events / day vs 9.6 cases; FAIL on pooled crawler / combined stress (about 50 attack cases a day vs a cap of 10) |
| Credential Access depth | 8 -> 38 of 50 technique pairs, 0 benign fires |
| Throughput | about 17,500 raw lines per CPU second end to end (security); 98M LANL events in about 20 minutes to assemble, about 20 seconds to score cached records |

## 5. Automated tests and determinism

- Full suite: 1,803 passed, 0 failed (the MCP test is skipped in the build
  venv without the mcp package).
- Determinism: identical bytes across processes and a Linux container (v1.0
  gate); identical synthetic results hash across the Dec 4 detection
  changes.
