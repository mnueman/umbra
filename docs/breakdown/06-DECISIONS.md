# 06. Decisions and the reasoning behind them

No em dashes. Each entry: the decision, the alternatives considered, and
why. Where a decision was later revised, the revision and its evidence are
given.

## D1. One deterministic engine with detector packs, not one LLM agent per ATT&CK tactic

- Alternatives: one LLM agent per tactic (Moses's first picture: "one per
  category"); an LLM orchestrator routing to sub-agents.
- Why: tactics are not data-shaped (one logon can be initial access,
  lateral movement, persistence or privilege escalation); per-tactic agents
  read the same events and disagree, which forces a dedupe layer anyway;
  the strongest signal crosses tactics (discovery, then credential access,
  then lateral movement on one entity), which silos hide; LLM routing makes
  the set of detectors that ran nondeterministic and breaks replay; cost at
  log volume.
- How Moses's "one agent per category" survives: the 15 tactic "agents"
  are views over the detectors (each detector is tagged with its tactic and
  technique); coverage is reported per tactic; tactic expertise lives in
  triage rubrics.

## D2. Code scores, the LLM only explains and escalates

- Alternatives: LLM classifies raw events; LLM sets or adjusts risk; LLM
  closes cases it judges benign.
- Why: log fields are attacker-written, so an LLM reading them can be
  steered (prompt injection); at billions of events a model in the hot path
  is too slow and too costly; scores must replay exactly. The LLM's job is
  narrow on purpose: an explanation (display only) and a verdict that can
  only RAISE priority. A hijacked model can at worst waste minutes.
- Consequence accepted: no "AI magic" in detection quality; every gain had
  to come from data, statistics and rules that can be inspected.

## D3. Determinism as a contract, not a goal

- Why: Moses, Nov 30: same input, same answer, "even if it's wrong". A
  security decision that cannot be replayed cannot be audited or debugged.
- How: frozen baselines, pinned seeds, sorted iteration everywhere,
  content-hash ids, canonical JSON, manifests with every version and hash,
  record / replay of LLM calls, a range-grid hash that only a pre-registered
  re-freeze may change. Tested by byte comparison across 3 processes with
  different hash seeds plus a Linux container.
- Cost accepted: no online learning; baselines move only by a gated
  retrain (a release), never silently.

## D4. Corroboration by independent CHANNELS, minimum 3

- Alternatives: 2 families (v1); 2 channels; a pure risk threshold.
- Why channels: v1 counted vol_failed_logons and peer_failed_logons (the
  same raw count) as two independent families; errors on one data source
  are correlated by construction.
- Why 3: re-tuned on the v3 range world (gaps, disagreement, slow ramps):
  precision 0.383 at 3 vs 0.330 at 2, recall 0.875 vs 0.958. Precision won
  because the alert budget is the binding constraint; the recall cost was
  reported. Narrow anchors (RULE, pivot, gap exception) restore 2 channels
  only where the anchor itself is strong evidence.

## D5. Percentiles against a frozen, out-of-sample reference

- Why: makes every detector comparable ("0.99" means the same everywhere)
  and stops in-sample optimism (measured: in-sample calibration let real
  scores exceed the 95th percentile far more than 5% of the time).
  "Strictly below" stops sparse counts from firing on their own zero.

## D6. A hard daily cap for humans (10 alerts per day, all groups)

- Alternatives: per-engine budgets only; no cap and better precision.
- Why: Moses: "Nobody is there to triage them." Precision alone never gets
  billions of events down to a readable number; a cap with deduplication,
  campaigns and escalation-on-new-evidence does, and the digest keeps the
  rest visible. Measured across five alerting versions (1.0 to 1.5) with
  strict retention; every failure kept.
- Open: when real attack volume exceeds the cap, what gives (decision left
  to Moses).

## D7. Auto-clear designed but OFF

- Why: measured on the synthetic worlds, 6 of 13 reasoned surfaced cases
  were known-bad (0.46 vs a 0.05 maximum). A wrong close hides an
  intrusion; the system fails closed.

## D8. Log-source agnostic through normalisation + human-approved mappings + capability matching

- Alternatives: a hand-written parser per vendor only; an LLM that maps
  any format and is trusted.
- Why: Moses's top priority; teams will bring formats nobody planned for.
  A wrong mapping corrupts every detector silently, so mappings are
  proposed with reasons and applied only with a human's approval of their
  hash; detectors declare their needs so the system can say exactly what
  it cannot see.

## D9. Pre-register every measured change; judge once on held-out data

- Why: with many small tuning decisions it is easy to fit the benchmark and
  fool yourself. Writing the criteria and freezing them (hash-pinned) before
  looking at the judge data makes a pass mean something and makes a failure
  visible. Failures stay in the record (OTRF, Splunk, CTU-13, alerting 1.0,
  P-SUSTAIN, REAL-LINUX-1 L2). Where a criterion was badly chosen it is said
  so (P-D6PERF criterion 3), not quietly redefined.

## D10. Real public data after synthetic, because synthetic overstated

- Why: the synthetic scorecard said 72.7 with detection recall 0.826; the
  first real benchmarks said 0.17 to 0.33 on loud attacks and 0 of 15 on
  CTU-13. Real data found what synthetic never could: parsers that produced
  nothing on real formats, one-command-per-day records, crashes on real
  values, a Kubernetes exec bug on modern API servers.

## D11. LANL: add the FLEET as a reference and the pivot as evidence (Dec 4)

- Evidence: REAL-LANL-1 caught 1 of 43 / 1 of 55 red-team accounts with the
  evidence visible (2x to 8x enrichment) but rarely corroborated. Dev
  analysis showed one attacker machine authenticating as many accounts,
  each touched once or twice.
- Alternatives: lower min_channels globally (tested on dev: no gain at
  min_channels 2 with more noise); lower t_surface (no gain).
- Why the chosen path: the problem was missing evidence types, not the
  gate. Fleet novelty and the pivot detector are generic (they need only
  user, source host, destination host) and live in the streaming assembler,
  so they scale.
- The two gate changes were narrow and evidence-led: the pivot anchor (a
  pivot is corroborated across accounts by construction) and the budget
  exemption for pivot cases (the campaign day filled all 25 slots and the
  per-entity ranking cut 5 victims).
- Stated limit: dev and test users share one red-team campaign.

## D12. Empty is not rare; own-history novelty needs a history; Sidak for the rarest of k

- Each found by error analysis on real dev data (LANL), each generic, each
  leaves every record built by the old paths unchanged (verified by an
  identical synthetic results hash).

## D13. Never Windows event logs (Moses, Dec 4)

- The Windows Sigma work (1,031 rules, 100% conformance on SigmaHQ's own
  regression events) was parked on a local branch and not shipped, because
  it serves a log source Moses will never process. OTRF and Splunk Windows
  scores stopped being targets. The generic Sigma evaluator was kept and
  pointed at Linux rules.

## D14. Kubernetes: build a lab rather than skip the source

- Why: no public labelled Kubernetes audit dataset exists; Moses runs
  Kubernetes. A real kube-apiserver in a container writes real audit
  lines; benign routines plus a scripted attack with recorded times give
  ground truth.
- Honesty rules applied: no rule was added for the planted attacks before
  the first measurement (K8S-1); the fixes it revealed (websocket exec as
  GET, token minting) were judged on FRESH logs with a new seed and new
  attack days (K8S-2). Time compression and lab scale stated.

## D15. Alibaba ActionTrail and cloud audit: build the parser and detectors, say plainly there is no real benchmark

- Why: ActionTrail was not recognised at all; Moses needs it. No public
  labelled cloud-audit dataset with benign background exists (checked:
  invictus-ir aws_dataset is one hour with no background; flaws.cloud is
  unlabelled). So the claim is limited to "parses the documented format and
  catches a planted attack without false alerts on 60 quiet days", and the
  data-event structure assumption is written down.

## D16. Linux: fix parsing first, then rules from ATT&CK, then judge once

- Evidence: 17 of 23 real auditd recordings produced zero events.
- Rules were written from ATT&CK Linux techniques; "first use per identity"
  keeps routine admin work quiet; discovery commands deliberately excluded
  (they would flood a real fleet).
- Result accepted as a failure (0.27 vs a 0.40 bar), not tuned on test.

## D17. Processes on LANL: stop when the evidence says stop

- Adding 7.27M process events raised dev recall only through a biased
  rarity score; corrected, the gain vanished. The test users were not spent
  on it. A negative result is information.

## D18. Data never enters git; the repository is public

- Real datasets and lab logs are attack recordings; Moses asked that they
  never be pushed. Only manifests (URLs, SHA-256) and the tools that read
  them are committed.

## D19. Scope boundaries chosen on purpose

- Out of scope: log transport, storage, service plumbing, the UI (Moses has
  one), model serving. Adapters define the edges; the integrating team owns
  what is behind them.
