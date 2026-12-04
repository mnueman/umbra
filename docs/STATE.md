# Where Umbra stands (v1.0 candidate, Dec 4 2026)

No em dashes. The previous state file is docs/STATE-v14.md. Every change is
in HANDOFF-NOTES.md (failures kept); every measured change has a hash-pinned
pre-registration (code/PREREG-*.md). Architecture: docs/ARCHITECTURE-MAP.md.
Integration guide: INTEGRATION.md.

## What it is now

One codebase (branch `platform`). "The tool" = the security group alone
(`python code/tools/build_profile.py tool`); "the platform" = all groups
(security, reliability / SRE, code review, network) on one core with one
alert layer, a library API, a CLI and an MCP server.

## Synthetic scorecard (security, merged code, run 1 of 2)

| Category | Score |
|---|---|
| Detection recall | 82.6 |
| False-benign rate | 100.0 |
| Case budget | 100.0 |
| Determinism / replay | 100.0 |
| Efficiency | 76.7 (CPU time; varies with machine load) |
| Coverage | 75.2 (312 of 618 ATT&CK pairs) |
| Precision at budget | 100.0 |
| Adversarial | 100.0 |
| Auto-clear safety | 100.0 |
| Log-source agnostic | 72.7 |
| **Overall** | **72.7** |

v1.0 final code: two validations, identical results hash e4317a02a43e7b85c3b38b17c0ccc533450f83013bc252af9c08da4bb0c704f0, overall 72.7, real OpenSSH check included; full suite 1,770 passed, 0 failed.

## Real public data (the honest part)

| Benchmark | What it tests | Result |
|---|---|---|
| OTRF Security-Datasets, 109 Windows attack recordings (dev/test split) | loud attacks, rule content | test technique recall 0.174 -> 0.326 (bar 0.35, missed); off-label findings per recording 5 -> 1 |
| Splunk attack_data, 120 datasets (never seen before) | loud attacks, new format | nothing parsed until a one-character XML fix; then recall 0.124 (bar 0.30, missed); misses dominated by quiet lateral movement |
| CTU-13 botnet flows, 5 scenarios | quiet attacks in vague network logs, no history | 0 of 15 infected hosts; peer anomaly finds louder benign hosts |
| LANL 2015 enterprise authentication + red team (98M events, 2,098 users, endpoint engine only) | quiet attacks with history | user recall 0.023 dev / 0.018 test (1 of 43, 1 of 55); 0.67 to 0.80 false cases per day; about 0.4 alerts per day; evidence enriched 2x to 8x on red-team users but rarely corroborated |
| LANL 2015, REAL-LANL-2 (P-PIVOT + P-FLEETGRAPH, prereg frozen first) | quiet attacks with history | TEST users: 23 / 55 alerted (0.418), 22 / 55 with a case (0.400); 0.87 false case-days per day; 1.87 alerts per day (2,098 users); dev 17 / 43 alerted; synthetic hash unchanged |
| 3 open-source repositories, 60 days each | code review false-alert load | 0.07 to 0.53 alerts per day (bar 1.0, met); every case a benign class (lockfile refreshes, governance files, test fixtures) |
| SRE, network | | no fitting public labelled dataset (stated, not invented) |

Main lesson, matching Moses's point: quiet attacks in vague logs are only
visible against each entity's own history; the synthetic scorecard
overstated real detection, and real data found crashes, parsing gaps and a
structural "one command per day" flaw that were all fixed.

## Unknown logs (synthetic, formats never seen by the code)

| Check | Result |
|---|---|
| Security onboarding, 16 formats (PREREG-UNKNOWN-FORMATS-1) | dev 5/8 -> 8/8; judge (once) 6/8; total 14/16, bar 13 PASS. After the judge (labelled, not a fresh measure): 16/16 mapped right |
| Same 16, events end to end (found after the judge) | 4 formats produced 0 events from a right mapping; fixed: 15/16 yield an event per line, DHCP context only |
| SRE intake, 4 formats (CloudWatch, Datadog, logfmt, slash dates) | 3 bugs found (5xx lost, ns read as ms, slash dates refused); fixed, 4/4 |
| Network intake, 4 formats (Juniper, MikroTik syslog, counter CSV, probe JSON) | syslog already worked; exports fixed, 4/4 |
| Unknown format -> alert (Duo-style JSON, 60 days, injected spray) | no case before P-SRCNOVEL; alert after; quiet 60 days <= 1 alert |
| Hostile input (139 fuzz cases + CLI on garbage files) | 0 crashes after fixes (CLI crashed on non-UTF-8 before) |
| Scan + apply speed | about 60,000 lines/s, linear to 100,000 lines |

## The LLM

Every engine's cases (security, SRE, code, network) can pass one review
layer (umbra_core/llm_review.py) when an LLM is supplied: the model gives a
triage verdict and an explanation; code keeps the verdict; a missing,
refused, out-of-schema or lower answer escalates to a human; the model never
lowers a verdict, changes risk or acts. Before v1.0 only endpoint cases
reached the LLM. Ready adapter: integrations/claude_llm.py (claude-opus-5-5),
tested with fake clients only; no model was called in this project.

## Built since v14 (all measured, see HANDOFF-NOTES.md)

alert layer for all groups (dedup, escalation, hard cap 10/day, digest,
feedback); Credential Access depth (8 -> 38 of 50); CPU-time efficiency;
one codebase; SRE, code and network groups log-source agnostic; code review
in any language with language profiles as data files; streaming assembler
(one day at a time, identical to batch); Sigma export (98 rules);
throughput measured; real-data fixes (every command reaches the rules,
masquerade / LOLBin / novelty fixes, new parsers for service installs,
PowerShell 4103/800, WMI consumers, Splunk XML, Argus flows).

## Open (for the integrating team)

1. LANL result (pending) and the auth-graph features built for it (branch
   `authgraph`, merged after the LANL run).
2. Code review real-history false classes: lockfile refreshes and bot
   authors as context; obfuscation skips test fixtures; governance edits
   only with another action signal.
3. Single-signal quiet attacks (password spray, slow exfiltration) stay on
   the watchlist by design (2-family rule).
4. Your environment supplies what public data cannot: history (a training
   window), context (change tickets, asset roles, approved tools), and the
   final test on your real logs.
