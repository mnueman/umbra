# Umbra Platform: running notes (branch "platform", worktree ~/umbra/platform)

Two versions (Moses, Dec 4 2026): Umbra Tool (v14.x, ~/umbra/dev2 stageC,
released as Downloads/umbra-tool-v14.2.zip) and Umbra Platform (this branch,
started from the tool at 8273623). Design: docs/PLATFORM-ARCHITECTURE.md.
Platform venv: code/.venv (Python 3.12, numpy 2.5.5, scikit-learn 1.9.1,
mcp 2.3.0); the tool's venv is untouched.

## Done (Dec 4 2026)

- P0 (PREREG-PLATFORM-P0): umbra_platform/core (spec.py pack contract,
  engine.py generic scoring / span-gated corroboration / risk / gate /
  budget queue) runs the security perimeter pack with findings, cases and
  verdicts identical to the tool on 5 worlds (tools/platform_p0_parity.py,
  result code/tools/platform_p0_parity_result.json). Tool code untouched.
- P1 (start): umbra_platform/api.py (list_packs, run: output byte-identical
  to the tool's detect_events), CLI (python -m umbra_platform packs | run),
  MCP server (umbra_platform/mcp_server.py: 6 tools, no approve tool,
  structured output, pending-only proposals, bounded inputs, rate limit),
  end-to-end tests over the SDK's in-memory client.
- Bug found by the MCP test and fixed in BOTH versions: endpoint findings /
  cases always said entity kind "user" (tool commit 780183a; platform
  9672cc7). Tool v14.3 validation was started for it (logs:
  ~/umbra/runs/v143_run1.log, v143_run2.log, v143_tests.log, and
  ~/umbra/linux_v143/code/linux_final.log); expected hash unchanged
  (ead365d0...). Check them, then re-package the tool as v14.3.
- Core watchlist (P2 criterion 1): build_cases_and_watchlist; P0 parity
  re-run after it: all pass.

## In progress: P2 reliability pack (PREREG-PLATFORM-P2, sha256 9dedaf3c...)

Pack: umbra_platform/packs/reliability/pack.py (assembler from daily
rollups + 10 detectors, 7 families). World + measurement:
code/platform_bench/. ONLY the dev seed (20261220) has been run (test seeds
20261221-23 are untouched):
  69 cases, precision 0.406, corroborated recall 1.0 (10/10), watchlist 12;
  false positives: routine_deploy 35, cache_warmup 6, none 5;
  cert_expiry 2/2 became CASES (should be watchlist only), latency_creep 1/2.
Diagnosis to do next (dev seed only): routine deploys restart pods (LIFE via
R_RESTARTS) and the deploy-day latency / error wobble (LAT / ERR) make two
families; cert expiry gets a second family from somewhere (check which
detector co-fires). Fix on the dev seed, then run the test seeds ONCE.

## Next phases

P2 finish (above) -> P3 minute-level fast path -> P4 network and config packs.

## P2 result (Dec 4 2026, pack v0.1.1, test seeds 20261221-23 run ONCE)

Dev-seed fixes first (v0.1.0 -> v0.1.1, dev precision 0.406 -> 1.0): a
deploy-aware restart baseline (rollouts restart pods by design), a deploy
regression effect size (error-ratio change >= 1.0 beyond unchanged
peers, the canary-judge idea), and 3-sigma novelty for continuous
metrics (2 sigma fired on noise).

| Criterion | Result | |
|---|---|---|
| 1 P0 parity | holds (core unchanged since the watchlist re-check) | PASS |
| 2 corroborated recall | 6/6 per type, 1.0 on all seeds | PASS |
| 3 precision >= 0.70 | 0.941, 0.933, 1.0; at most 1 FP per twin type | PASS |
| 4 single-family types | cert expiry 0 cases, 6/6 watchlist; latency creep 2/6 became CASES (6/6 also on the watchlist) | FAIL |
| 5 determinism | identical | PASS |

Criterion 4 failed. Cause (diagnosed, not tuned): residual restart noise
(a weekly batch-restart Sunday; a deploy on a service with few earlier
deploy days) fired R_RESTARTS (LIFE) inside the creep's 7-day window, so
LAT + LIFE made two families. Next (new pre-registration, dev seed only):
a day-of-week restart baseline or counting only crash restarts
(non-zero exit), then a fresh set of test seeds.
Record: code/platform_bench/reliability_test_result.json.

## P2b result (pack v0.1.2, PREREG-PLATFORM-P2B)

One rule changed (dev seed only): the restart baseline compares the same
kind of day (deploy or not, day of week) and needs >= 3 such earlier days.

Fresh test seeds 20261224-26 (the evidence): ALL five criteria pass on
every seed: 14 cases each, precision 1.0, corroborated recall 1.0, 0 cases
on certificate expiry or latency creep, 6/6 of each on the watchlist,
deterministic.

Old seeds 20261221-23 (already read; continuity, not evidence): precision
1.0 / 0.875 / 0.944; seed 20261222 has 2 batch-restart false positives and
seed 20261223 still turns 1 of its 2 latency creeps into a case. So over the
6 seeds v0.1.2 has seen, residual restart noise remains a real (rare)
weakness; the clean fresh-seed pass is partly the luck of 3 seeds. Next
candidate (new pre-registration): only crash restarts (non-zero exit)
count, or a per-service restart rate instead of a median.

## P1 complete: the reliability pack behind the front door (Dec 4 2026)

- api.list_packs() lists security and reliability (10 detectors).
- api.run(packs, events, base_date, ..., metrics_rows=...): "reliability"
  alone runs only the SRE pack (events may be empty); "security" alone is
  the unchanged code path (still byte-identical to the tool); both = one run
  (security first, then reliability, engines_run (..., "reliability")).
- Conversion to the tool's schemas: engine "reliability" (schema enum
  extended additively), entity kind "service", agent "Reliability",
  technique = failure mode, verdict "suspicious" with reason_code = page or
  ticket, auto-clear disabled, playbook P0; watchlist entries "w_" ids,
  surfaced_via "watchlist", no actions. Thresholds hash
  api.reliability_thresholds_sha256() in the manifest.
- CLI: python -m umbra_platform run --pack reliability --metrics M.jsonl --base-date D
- MCP: run_detection(packs, events, base_date, metrics_rows=None).
- Checks: 324 tests pass (platform + hygiene); P0 parity all_pass; the
  reliability measurement on the fresh seeds is byte-identical to the P2b
  record (the conversion layer changes no detection).

Next: (1) the residual restart-noise weakness (new prereg: crash restarts
only), (2) P3 minute-level fast path, (3) port the endpoint and agnostic
engines onto the core with tool parity, (4) P4 network and config packs.

## P2c result (pack v0.1.3, PREREG-PLATFORM-P2C, sha256 076db58f...)

crash_restarts field (failure restarts only; planned restarts are not
evidence). Fresh seeds 20261227-29: precision 1.0 / 1.0 / 1.0, recall 1.0,
no false positives, all certificate expiries and latency creeps on the
watchlist, deterministic, criterion 6 passes (no-field path identical to
v0.1.2). Criterion 4 FAILS on 20261228: one latency creep became a case.
Cause (diagnosed, not tuned): restart noise is gone; the second family was
R_MEM_LEAK on stacked cache warm-ups (back-to-back deploys: +8% then +4%
memory after each give 4+ consecutive growth days). The same cause explains
the last false positive on old seed 20261222 (svc-30 day 41). Next: P2d,
growth inside a post-deploy warm-up window does not count toward a leak.

## P2d result and decision (PREREG-PLATFORM-P2D, sha256 f13e52a6...)

v0.1.4 (post-deploy warm-up days do not advance the leak counter), fresh
seeds 20261230-32: precision 1.0 on every seed, 0 false positives, 0
single-family cases (criterion 4 passes), deterministic, P0 parity holds;
BUT memory-leak recall 4/6 (1/2, 1/2, 2/2): criterion 2 FAILS. Continuity
seeds show the same trade (leak 0/2 on 20261227). Cause: a real leak on a
service that also deploys during the leak loses its growth days.

DECISION (made after seeing the result, stated plainly): reverted to v0.1.3
(git revert of 6cfebd7). Reason: this project weights missed incidents
(false negatives) above extra cases; v0.1.3's only P2c failure was one
latency creep surfacing as a CASE (extra analyst work, nothing missed),
while v0.1.4 silently misses real leaks. Current reliability pack = v0.1.3.
Known open weakness: stacked post-deploy cache warm-ups can add a SAT
family to a single-family signal (1 case on fresh seed 20261228).
Next idea (new prereg, fresh seeds): judge a leak by net growth ABOVE the
post-warm-up plateau (memory keeps rising after the warm-up bump settles),
or require the leak signal to persist past the warm-up window, instead of
discarding warm-up days.

## P2e result (pack v0.1.5, PREREG-PLATFORM-P2E, sha256 558d2f2f...): PASS

One rule on top of v0.1.3: the leak detector also needs today's daily max
memory >= 1.25 x the median of the previous 14 days (a leak keeps climbing;
post-deploy warm-ups come back down). New seeds 20261233-35: ALL criteria
pass (14 cases each, precision 1.0, recall 1.0 with both leaks caught,
0 false positives, certificate expiry and latency creep 0 cases and 6/6
on the watchlist, deterministic, P0 parity holds). Continuity seeds
20261221-32 are ALSO all clean (precision 1.0, recall 1.0, 0 single cases):
the restart-noise and warm-up-stacking weaknesses are gone on all 15 seeds.
CURRENT RELIABILITY PACK = v0.1.5. Seeds read so far: 20261220-35; use
20261236+ for any future judgement.
Caveat (unchanged): world and detectors share an author; the real test is
a replay of real postmortems (never in this public repo).

## P5 / P-RELAGN: the SRE pack is log-source agnostic (PREREG-PLATFORM-P5)

New: umbra_platform/packs/reliability/intake.py (scan -> mapping with
sha256, apply only with that hash; any container infer sniffs plus a small
delimited-file fallback; SRE vocabulary from OpenTelemetry, Kubernetes
events, Prometheus, nginx/ECS), pack 0.2.0 (absent measurements stay
absent). Bench: platform_bench/reliability_render.py renders the world as
raw logs in 4 layouts (json, csv, kv with Prometheus byte units,
syslog_kv), metrics + orchestrator events. Result:
platform_bench/relagn_result.json.

1. Parity: PASS. 6 seeds (3 read, 3 fresh 20261248-50) x 4 layouts: every
   field the pack reads reproduced, cases and watchlist identical.
2. No hand mapping: PASS (all 8 source kinds map automatically).
3. Missing fields: FAIL AS WRITTEN. The safety part holds everywhere: in 24
   traffic-only runs, R_CERT, R_DISK_*, R_MEM_LEAK, R_OOM, R_RESTARTS never
   fired. But on fresh seed 20261250 the traffic-only run raised svc-07 on
   days 34 and 37 while the full run raised it on days 33 and 36: the same
   labelled slow_burn incident (days 33-36), surfaced on different days
   because without deploy events corroboration lands differently. Not
   false alarms, but the criterion required the same day; recorded, not
   redefined.
4. 0.2.0 == 0.1.5 on full rows: PASS (6 seeds, byte-identical).
5. Determinism: PASS; tests/test_platform_relagn.py (4 tests).
Found and fixed on the way (before measuring): without certificate or disk
data, R_CERT and R_DISK_FORECAST read 0 and would have fired on every
service; infer's sniffer misses a 3-column CSV (intake fallback added;
infer itself unchanged so the security hash is untouched).

## P4 / P-CODE: the code and config review pack (PREREG-PLATFORM-P4)

Built: umbra_platform/packs/code (content = the public-source catalogue,
15 language profiles as data files, language-agnostic scanner, SARIF 2.1.0
adapter for any scanner, author-day records with behaviour baselines),
benchmark platform_bench/code_world.py. Dev seeds 20261301-03 informed
these changes (all recorded in commit 0ec0d41, frozen before test): egress
and supply judged vs the author's own baseline; behaviour split into
context (where/when) and action (what); touching a CI file is location,
not supply evidence; pin_removed only in manifests/container files; shared
folders never a new area; SECRET and SUPPLY_CHAIN anchor families waive
the family rule and carry anchor weight (engine GateSpec options, default
off); generator realism fixes. Dev: recall 1.0, precision 0.966.

TEST seeds 20261311-13 (platform_bench/code_test_result.json):
1. recall 0.981 (53/54; Trojan Source 8/9): PASS
2. precision 1.0, 0 cases from about 1,400 planted benign look-alikes: PASS
3. profile-less language (zig): FAIL, NOT MEASURABLE: the generator
   planted 0 zig incidents in the test seeds (author-language assignment
   rarely gives zig). Not re-run on these seeds; a separate pre-registered
   check (PREREG-PLATFORM-P4B) on fresh seeds.
4. profile is data only: PASS (unit test adds a zig profile file, zig
   process-spawn detection appears with no code change)
5. cap and determinism: PASS (max 3 alert events/day)
6. SARIF corroborates: PASS

P4B (PREREG-PLATFORM-P4B, fresh seeds 20261321-23, zig_authors=5;
platform_bench/code_p4b_result.json):
1. profile-less language (zig) recall 0.812 (13/16): PASS. secret leak,
   backdoor, supply chain, insider all caught with NO zig profile; Trojan
   Source missed every time, exactly as predicted before running (no
   profile = obfuscation evidence only, one family).
2. recall 0.95 / 0.905 / 0.947, precision 0.95 / 1.0 / 1.0: PASS.
3. 0 benign look-alike cases: FAIL. One case (dev05, day 46) whose
   evidence is the labelled insider activity of day 43 (force push, mass
   deletion, odd hour, new area; still inside the 7-day risk window) plus
   one routine network call on day 46: a resurfacing of a real incident 3
   days later on weak new evidence, counted because a minified-vendor twin
   fell on that day. The shared alert layer would fold it into the same
   incident; the pack-level resurface rule is the place to fix it (open).

## P6 / P-NET: the network (NetOps) health pack (PREREG-PLATFORM-P6)

packs/network: device-day records (errors, discards, utilisation,
conntrack, flaps, routing adjacency drops, DNS SERVFAIL ratio, latency,
unplanned config changes), change-calendar context, log-source agnostic
intake (telemetry in any container, Cisco / Juniper / Arista style syslog
events, scientific-notation numbers). Dev-seed changes (frozen f30992c):
flapping needs >= 2 transitions; engine GateSpec.fresh_evidence (default
off: stale evidence in the risk window cannot resurface a case alone).
TEST seeds 20261411-13 (platform_bench/net_test_result.json): recall 1.0
(36/36), precision 1.0, 0 cases from 375 benign look-alikes, cap and
determinism, intake parity exact on 3 layouts x 3 seeds: ALL PASS.
Caveat, said plainly: a perfect score on a synthetic world I designed
mostly shows the benchmark is easy; network health still needs a public
real-data benchmark (to do).

P4C (PREREG-PLATFORM-P4C, code pack 0.3.0 = fresh_evidence; fresh seeds
20261331-33, zig_authors=5; platform_bench/code_p4c_result.json):
0 benign look-alike cases (the P4B resurfacing case is gone); precision
1.0 / 0.952 / 1.0; zig recall 0.80 (Trojan Source in zig missed, as
predicted); no regression on the P4 test seeds (1.0 / 0.944 / 1.0).
Recall 0.952 / 0.952 / 0.857: pooled 0.921 passes (P4 was judged pooled),
per seed one is below 0.90; both reported. Every miss is Trojan Source:
zig (no profile) and java / rust where the generator's follow-up call
(system(cmd)) is not idiomatic for those languages, leaving only the
bidi-character evidence. Next (to pre-register): bidi control characters
in source are almost never legitimate (GitHub warns on them), so that
signal should anchor alone like a committed secret.

P4D (PREREG-PLATFORM-P4D, code pack 0.4.0: Trojan Source anchors alone;
fresh seeds 20261341-43, zig_authors=5; platform_bench/code_p4d_result.json):
ALL PASS. Recall 1.0 / 1.0 / 1.0 (Trojan Source 12/12 incl. zig),
precision 1.0, 0 benign look-alike cases; no regression on 20261311-13 and
20261331-33 (all recall 1.0 now; precision 1.0 except one seed 0.955, up
from 0.952). Same caveat as the network pack: a synthetic world I wrote;
the code group still needs a public real-data benchmark.
