# RESUME HERE: complete state of the Umbra work (written Dec 4 2026 by Claude Opus 5.5)

Read this whole file before touching anything. It is the hand-off from a
long Claude Code session on Moses's Windows machine to a new session on a
different machine (a Mac). Nothing important lives only in that old
session: everything is either in this repository or listed below as "not
in git" with instructions to recreate it.

**Also read `handoff/`** (see its README): `handoff/SESSION-HISTORY.md` is
the entire working session as text (all 29 of Moses's messages verbatim,
every reply, one line per tool call); `handoff/research/` holds the 11
subagent research reports verbatim (SRE catalogue, MCP design, feature
inventories, variant tables); `handoff/tools_local/` the 84 helper scripts
that were outside git; `handoff/runs/` is NOT in git (Moses, Dec 4: never push test/run logs); the logs stay on the original machine.

**THE REPOSITORY IS PUBLIC** (https://github.com/mnueman/umbra, made public
at Moses's request on Dec 4 2026). Never commit anything private, any
employer data, credentials, or real logs.

No em dashes are used anywhere in this project (a hard style rule). Keep it
that way in everything you write.

---------------------------------------------------------------------------

## V1.0 FINAL STRETCH (Dec 4 2026, ~04:20 ET): read this first

- Work branch: `final` (= platform + authgraph + runguide + v1.0 work). It
  becomes `platform` (fast-forward) when the gate passes.
- Moses asked for a hard stop gate: Claude may not end its turn until 10
  checks pass (Stop hook in the user's Claude Code settings, scripts in
  ~/umbra/gate/, NOT in git). The checks: committed + pushed; full suite
  green; validation twice with one hash (real OpenSSH check included);
  fuzz incl. CLI on garbage files; determinism across processes AND a Linux
  container; LANL run recorded; platform == final tree; release built and
  manifests verified; repo hygiene; docs/VERDICT.md (measured, with limits).
- Built in this stretch (all in HANDOFF-NOTES.md): bulletproofing for
  unknown and hostile logs (front-door sanitizers, CLI never tracebacks),
  one LLM review layer for EVERY engine (can only escalate) + optional
  Claude adapter, unknown-format onboarding (16 security formats, SRE and
  network vendor exports), P-SRCNOVEL (first-seen external source as the
  second evidence family), REAL-CODE-2, LANL tool + amendment.

## LATEST (Dec 4 2026 UTC, late session): read this before section 0

**END GAME (Moses, Dec 4, ~3 AM ET): "lets do the tests on real public data but
after these thats it on the tests. I can test on the real logs when i move the
code over to that machine."** Remaining, in order:
1. LANL (files downloading into ~/Downloads: auth.txt.gz, redteam.txt.gz):
   merge branch `authgraph` (PREREG-P-AUTHGRAPH, built BEFORE LANL was
   opened), validate (hash must equal the merged run), then
   `python code/tools/real_lanl.py <dir with the two files> <out.json>` once
   (PREREG-REAL-LANL-1; users split dev/test by sha256 first hex 0-7/8-f).
2. Record results (numbers only) in HANDOFF-NOTES.md and docs/STATE.md.
3. Release: `python code/tools/package_release.py ~/Downloads v1.0` from a
   clean tree (tool + platform zips, manifests verified, code PDFs).
No further test rounds after that. docs/STATE.md has the full honest state.

**PRIORITY NOW (Moses, Dec 4): anomaly detection in VAGUE logs.** "Your
not going to see Mimikatz ... our form of detection is via anomaly ...
very vague network logs where we see irregular patterns." Real benchmarks:
- OTRF (loud attacks, rule content): REAL-2 test recall 0.174 -> 0.326
  (bar 0.35, FAIL narrowly), off-label 5 -> 1. A range-grid re-freeze is
  pre-registered (PREREG-REAL-2-REFREEZE): only the pinned grid hash moved.
- CTU-13 (vague flows, branch `realnet`): onboarding now loads Argus
  flows (slash dates, bytes vocabulary); peer anomaly (P-FLOW, dev only,
  not merged) finds extreme background hosts, not the moderately unusual
  lab bots (0/5 infected on dev). Short captures have no history.
- NEXT: LANL (58 days enterprise logons + labelled red team: per-entity
  history, Umbra's strength). NEEDS MOSES TO REGISTER at
  https://csr.lanl.gov/data/cyber1/ and put auth.txt.gz + redteam.txt.gz in
  ~/umbra/realdata/lanl/ (never in git). CSE-CIC-IDS2018 processed flows
  drop IPs on 9 of 10 days (unusable per host).
- Parked: branch `real3` (service installs, PowerShell 4103/800, WMI
  consumers; unmeasured).

**NEWEST (Dec 4, early morning ET), branch `platform` is THE codebase:**
- ONE codebase verified: platform tree reproduces the tool's security hash
  62333b3f (overall 72.7), suite 1521 green. `code/tools/build_profile.py
  tool|platform` builds either deliverable from the same tree.
- SRE pack is log-source agnostic (PREREG-PLATFORM-P5): raw logs in any
  container -> rollups (packs/reliability/intake.py); parity exact on 6
  seeds x 4 formats; through api/CLI/MCP. Pack 0.2.0: absent data stays
  absent (cert/disk detectors would have fired on every service).
- Code/config review pack (PREREG-PLATFORM-P4, P4B): language-agnostic
  core + 15 language profiles as data files + SARIF adapter + behaviour
  baselines; TEST seeds recall 0.981, precision 1.0, 0 cases from ~1,400
  benign look-alikes; unknown language (zig) recall 0.81; through
  api/CLI/MCP. Open: resurfacing on weak evidence (P4B criterion 3).
- REAL data is now the main benchmark (PREREG-REAL-1): OTRF
  Security-Datasets, 109 Windows recordings (manifest committed, data
  NOT in git). Baseline technique recall 0.155 dev / 0.174 test: the
  synthetic scorecard overstated real detection. First real recording
  crashed detect_events (fixed). A dev-only diagnosis of every miss was
  running (tools_local/real1_dev_diagnosis.*, outside git); fixes are
  pre-registered and judged once on test.
- NEVER push test/run logs or real-attack-derived files (Moses); enforced
  by code/tests/test_repo_hygiene_no_logs.py. History left as is (Moses).


Sections 0 to 11 describe the state at the first hand-off. Since then
(newest first; every item is pushed to GitHub):

1. **Alert economy (branch `alert-economy`, from `tool-v15`)**. Moses: "we
   ABSOLUTELY remove FALSE POSITIVE ... implement some sort of
   deduplication ... It cant produce hundreds of alerts a day. Nobody is
   there to triage them." Built `code/umbra_core/alerting.py`: every case
   from every engine/pack becomes an IncidentV1 (schema 1.2.0,
   `RunOutputV1.incidents`): same-entity grouping (7-day window),
   campaigns (identical technique pattern on >= 3 entities), ONE global
   daily cap of 10 with a 2-day queue, escalations (re-alert only on new
   technique / new entity / higher severity / return after a quiet day),
   suppression from analyst benign dispositions (only what the analyst
   saw: same entity, techniques, detectors, no higher risk/severity),
   detector demotion. Agnostic engine got a daily budget of 25.
   Measured with `code/tools/alert_economy_eval.py` (endpoint, perimeter,
   crawler, reliability worlds, held-out seeds, combined pool). Ledger:
   PREREG-v14-ADDENDUM-16 (v1.0.0 FAIL: dedup without escalation hid
   attacks, strict retention 0.118), 17 (v1.1.0 FAIL: campaign over-merge),
   18 (v1.2.0 FAIL: feedback suppressed 3 attack cases), 19 (v1.3.0 FAIL
   only on crawler/combined retention), 20 (v1.4.0: recurrence escalation,
   code-verdict malicious served over the cap and counted; criterion 1
   restated, said plainly). Result files `code/tools/alert_economy_v1x0_result.json`.
   Status of v1.4.0: see the newest commit on `alert-economy`.
2. **P-DEPTH6 Credential Access depth (branch `tool-v15`)**, PREREG-v14-
   ADDENDUM-21: 30 subs, 78 variants, 44 twins, rule_credaccess_cmd;
   T1557/T1056 credited from Collection (no double counting). Content
   contract tests pass (483). Validation runs + suite: see newest commit.
3. **P-EFFCPU (branch `tool-v15`)**, ADDENDUM-15: Efficiency scored from CPU
   time; ALL PASS (hash ead365d0 unchanged idle and loaded, Efficiency
   94.6 vs 90.0, 1316 tests green under load). `code/tools/effcpu_result.json`.

**STRATEGY DECISION (Moses, Dec 4 2026, supersedes "two versions" below):**
adopt all three: (1) ONE codebase: merge the tool into the platform; "the
tool" = the platform shipped with only the security pack; (2) public real
labelled datasets (OTRF Security-Datasets, Splunk attack_data, LANL auth,
Loghub) become the MAIN benchmark, synthetic worlds secondary; (3) the
code-review group uses open-source scanners (gitleaks, semgrep, checkov) as
signal sources plus per-repo language profiles set in config (a language is
added as a data file). Also decided: the alert cap is HARD (10/day for
anything without a code "malicious" verdict, overflow in a daily digest);
every group must be log-source agnostic.
New order: finish the SRE intake (PREREG-PLATFORM-P5, in progress) ->
merge tool into platform -> real public datasets as the main benchmark ->
code-review group -> network group -> streaming state, throughput budget,
Sigma export.

(Older list) Still to do on the security side, in order: finish alert economy, then
merge `alert-economy` into `tool-v15`; coverage (weakest scorecard
category); agnostic precision; single-signal attacks; port endpoint and
agnostic engines onto the platform core; release tool v15; sync into
`platform`; then platform P3 (minute fast path), P4 (network, config packs).

## 0. Thirty-second summary

- There are TWO deliverables (Moses decided this on Dec 4 2026):
  1. **Umbra Tool**: a self-contained security anomaly-detection package
     (15 MITRE ATT&CK tactic agents, three engines, triage, response
     playbooks with human approval). Latest RELEASED: v14.2 (branch
     `stageC`). Candidate v14.3 (branch `crawlbench`) adds one bug fix and
     still needs its release validation runs (section 6.6).
  2. **Umbra Platform**: a separate deliverable (branch `platform`) that
     turns the tool into a platform: a domain-neutral core plus "packs"
     (security, reliability/SRE, later network and config), a library API,
     a CLI and an MCP server so other teams' agents (with their own LLM)
     can call it. Phases P0 and P1 are done, P2 (reliability pack) is
     measured, and the reliability pack is half-way through being exposed
     through the platform's front door (section 8.6: EXACTLY where I left off).
- The code is the product; "Umbra" itself is a test environment. Moses
  will hand the code to his work AI agent to integrate into his company's
  real stack. Bulletproof means: the agents, the detection logic, the
  architecture and the testing/measurement code. NOT log transport,
  storage, or how services talk to each other (environment specific).
- Data rule: public research data and synthetic data only. Nothing from
  any employer. Moses's real logs NEVER come into this repository.

---------------------------------------------------------------------------

## 1. Who, what, and the rules that never bend

### 1.1 The person
Moses (Staff Security Engineer). Comfortable in a terminal. He wants
maximum effort, maximum parallelism ("never sit on your hands, there is
stuff you can do in parallel"), extreme detail, no corner cutting, and
honest reporting. He prefers design documents as MARKDOWN FILES IN THE REPO
(not Claude Docs pages). He uses Claude Opus for building and plans to use
a second model ("Fable") for checks at the end.

### 1.2 History of the codebase
Two other Claude agents ("Claude Duet" and "Muse") co-built Umbra from
Nov 30 2026 to v13. The v13 hand-off zip was `umbra-handoff-v13.zip`. This
session (Claude Opus 5.5) took v13 to v14, v14.1, v14.2, the v14.3
candidate, and started the Platform. Read `CLAUDE.md` (root) and
`docs/MOSES-REQUIREMENTS.md` for the original brief.

### 1.3 Hard rules (from CLAUDE.md; do not trade away)
- **Determinism above all.** Same input twice gives the same output bytes.
  Every validation run prints a "results hash (excl. wall clock)"; two runs
  must match, and a release is validated twice on Windows plus once on
  Linux.
- **Code scores; the LLM only explains, labels, triages.** No model ever
  sets a score, threshold, suppression or verdict, or executes an action.
- **Measure everything; report only measured numbers; say what you could
  not run.**
- **Corroboration**: a case needs 2+ independent detector families (and
  enough independent channels per engine). Single signals go to a
  watchlist.
- **Pre-register before measuring.** Every measured change has a
  `PREREG-*.md` file committed (and its sha256 recorded) BEFORE the first
  measurement. Never change a criterion after seeing a result without
  saying so plainly. When a criterion fails, report it as failed.
  Development happens on a DEV seed; judgement on held-out TEST seeds,
  measured once. If test seeds have been read, use FRESH seeds next time.
- **Data**: public research + synthetic only.
- **Style**: no em dashes. UI is out of scope.
- Keep `HANDOFF-NOTES.md` (tool) and `PLATFORM-NOTES.md` (platform)
  updated; add tests with every change; keep `code/tools/code_pdf.py`
  working (agents exchange code as PDFs built with it).

---------------------------------------------------------------------------

## 2. Repository map

### 2.1 Branches (all pushed to GitHub)

| Branch | Head (at push) | What it is | Use it for |
|---|---|---|---|
| `master` | 50eb081 | v13 exactly as received from Muse | history only |
| `split` | 4ed4331 | early v14 work (core/harness split) | history only |
| `watchlist` | 8cfe778 | v14 side branch (watchlist export) | history only |
| `perimwire` | 911ba61 | v14.1 work (perimeter wiring, agnostic verdicts) | history only |
| `stageC` | 75aab69 + this file | **Umbra Tool v14.2, RELEASED** (the release line) | the shipped tool |
| `crawlbench` | 780183a + this file | **Umbra Tool v14.3 candidate**: v14.2 + crawler benchmark docs + entity-kind fix | finish the v14.3 release here |
| `platform` | 196d37d + this file | **Umbra Platform** (started from the tool at 8273623) | all platform work |

Ancestry: master -> split -> ... -> stageC (v14, v14.1, v14.2) ->
crawlbench (v14.2 docs + v14.3 fix). `platform` branched from crawlbench
at 8273623 and later cherry-picked the entity-kind fix (as 9672cc7).

### 2.2 Layout inside a branch
```
CLAUDE.md                 the original brief + how to work (read first)
INTEGRATION.md            the tool's integration guide for an AI coding agent (long, authoritative)
HANDOFF-NOTES.md          the tool's complete change log (every change, why, measured, failed)
PLATFORM-NOTES.md         (platform branch) the platform's running log
RESUME-HERE.md            this file
MANIFEST-v14.sha256       release manifest (sha256 of every file); verify with code/tools/release_manifest.py
docs/STATE.md             current tool state + scorecard; docs/STATE-v13.md the old one
docs/PLATFORM-ARCHITECTURE.md   the tool-to-platform design (two versions, packs, MCP, SRE catalogue)
docs/MOSES-REQUIREMENTS.md      Moses's own words
code/umbra_core/          THE PRODUCT (tool): imports nothing from the harness, reads no label
code/umbra_val/           the tool's harness: synthetic worlds, scorecard, validation run
code/umbra_platform/      (platform branch) the platform: core/, packs/, api.py, __main__.py (CLI), mcp_server.py
code/platform_bench/      (platform branch) platform harness: reliability world + measurement
code/tests/               the test suites
code/tools/               measurement tools, release tools, recorded result JSONs
code/PREREG-*.md          pre-registrations (hash-pinned)
```

### 2.3 NOT in git (recreate on the new machine)
- **Virtual environments** (`code/.venv`). Recreate (section 3).
- **The real public log** `OpenSSH_2k.log` from loghub (Zhu et al.,
  https://github.com/logpai/loghub, file `OpenSSH/OpenSSH_2k.log`). It is
  NOT redistributed in this repo on purpose. Its sha256 must be
  `1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f`.
  Point the env var `UMBRA_REAL_OPENSSH` at it for validation runs.
- **Run logs** (`~/umbra/runs/` on the Windows machine): validation logs and
  result JSONs. The important result JSONs ARE committed under
  `code/tools/` and `code/platform_bench/`; everything else is reproducible.
- **Release artifacts** (on the Windows machine's Downloads): 
  `umbra-tool-v14.2.zip` (sha256 starts b9d985b63ca33e6c22a2) and
  `umbra-tool-v14.2-code.pdf` (2cf8edb43cb8046e6d2a); also the older
  `umbra-handoff-v14.zip`, `umbra-v14-code.pdf`, and the original
  `umbra-handoff-v13.zip`. They are rebuilt from git by
  `code/tools/package_release.sh` (paths in it are Windows-specific; adapt).
- **Helper scripts** in `~/umbra/tools_local/` (one-off doc patchers). Not
  needed: their effects are committed.
- **Claude's memory files** on the Windows machine. This file supersedes them.
- A Claude Docs copy of the platform design exists
  (https://claude.ai/artifact/WFcLxstEvzrRfYgVbKkBe6). Moses said NOT to use
  Claude Docs; it is kept but NOT updated. The markdown file
  `docs/PLATFORM-ARCHITECTURE.md` is the source of truth.

---------------------------------------------------------------------------

## 3. Setting up on the Mac (do this first)

```bash
git clone <the GitHub URL> umbra && cd umbra
git fetch --all
# Tool work:      git checkout crawlbench      (v14.3 candidate)  or  stageC (v14.2 released)
# Platform work:  git checkout platform

# Python 3.12 (the Windows runs used 3.12.5; Linux check used 3.13.18)
brew install python@3.12            # or pyenv install 3.12.5
cd code
python3.12 -m venv .venv
.venv/bin/pip install numpy==2.5.5 scikit-learn==1.9.1 pytest fpdf2 pypdf reportlab
# Platform branch also needs the MCP SDK (v2.3.0 was used):
.venv/bin/pip install "mcp[cli]==2.3.0"

# The real log (public; not in the repo):
mkdir -p ~/umbra-realdata && curl -L -o ~/umbra-realdata/OpenSSH_2k.log \
  https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log
shasum -a 256 ~/umbra-realdata/OpenSSH_2k.log     # must be 1e4912727fa8...264f
export UMBRA_REAL_OPENSSH=~/umbra-realdata/OpenSSH_2k.log
```

**Verify you reproduce the release BEFORE changing anything**
```bash
cd ..   # repo root
code/.venv/bin/python code/tools/release_manifest.py verify MANIFEST-v14.sha256   # on stageC: all files OK
cd code
.venv/bin/python -m pytest tests/ -q -p no:cacheprovider       # stageC v14.2: 1306 passed (~8 min)
.venv/bin/python -m umbra_val.run                                 # ~35-40 min; prints the results hash
```
Expected results hash for v14.2 and (predicted) v14.3:
`ead365d0c6c8a3e1c6a53fa1cb4537f0047ee323ccd9a36f8b0133461e25fe31`, overall 72.7.

**APPLE SILICON WARNING (unverified ground).** The hash has been proven
identical on Windows 11 / Python 3.12.5 and Linux / Python 3.13.18 (x86_64),
both with numpy 2.5.5 and scikit-learn 1.9.1. It has NEVER been run on macOS
or on ARM. numpy / scikit-learn on arm64 can differ in the last float bits
(different BLAS). If the Mac's hash differs, that is a real determinism
finding: do not "fix" it by changing pins blindly. First, diff the two
results.json files to find which section moves (the isolation forest in
umbra_core/detectors.py and any float sums are the usual suspects), record
it in HANDOFF-NOTES.md, and use the Linux container (below) as the
reference platform meanwhile.

Linux reference check (Docker Desktop or colima on the Mac):
```bash
docker run --rm -v "$PWD:/work" -v ~/umbra-realdata:/realdata:ro \
  -e UMBRA_REAL_OPENSSH=/realdata/OpenSSH_2k.log -w /work python:3.13-slim \
  sh -c "pip install -q numpy==2.5.5 scikit-learn==1.9.1 pytest; python -m umbra_val.run > /work/linux_final.log 2>&1; grep -E 'overall|results hash' /work/linux_final.log"
```
(run from `code/`; on Apple Silicon add `--platform linux/amd64` to compare
with the x86_64 reference exactly).

---------------------------------------------------------------------------

## 4. What Umbra (the tool) is, technically

- 15 agents = ATT&CK v19.2 tactics (Defense Evasion split into Stealth
  TA0005 and Impair Defenses TA0112).
- Three engines, all behind `umbra_core.api.detect_events` since v14.1:
  1. **endpoint**: per (entity, day) `DayRecord`s built from OCSF events by
     `umbra_core/assemble.py`; `pipeline.score_all` (baselines, detector
     families FSR/VOL/PEER/MULTI/SEQ/TREND/RULE, isolation forest, risk,
     corroboration gate, daily budget 25, triage).
  2. **perimeter**: per (actor, day) `PRec` records (actors net:/dom:/snd:/
     acct:/host:) built from perimeter events by `umbra_core/perim_assemble.py`;
     39 detectors in `umbra_core/perimeter.py`; span-gated corroboration;
     budget 8/day. Needs `PerimeterInputs` (OrgProfile brands/domains/execs,
     ServiceCatalog, inventory, phishing-sim registry, AXFR secondaries,
     test tickets).
  3. **agnostic**: frozen detectors over raw OCSF events from ANY source,
     with an unknown-format onboarding path (`umbra_core/infer.py`: scan,
     propose mapping, human approves its sha256, apply).
- 115 detectors (56 endpoint, 39 perimeter, 20 agnostic).
- Every case of every engine carries a code verdict; auto-clear is OFF
  everywhere; response playbooks propose actions; tier 1 actions need
  human approval (except the documented ransomware standing pre-approval).
- Typed versioned outputs: `umbra_core/schemas.py` (schema 1.1.0):
  FindingV1, CaseV1, VerdictV1, ProposedActionV1, RunManifestV1,
  RunOutputV1 (with watchlist), SourceManifestV1.
- Public API: `onboard_source`, `detect_events` (endpoint + agnostic +
  perimeter), `detect_records`, `detect_perimeter`, converters.

---------------------------------------------------------------------------

## 5. Measured state of the tool (all synthetic except one public real log)

Scorecard (v14.2 release runs; identical v14.1 except where noted):
Detection recall 82.6, False-benign 100, Case budget 100, Determinism 100,
Efficiency 79-93 (wall-clock; excluded from the hash), Coverage 72.7
(280/618 tactic-sub-technique pairs), Precision 100, Adversarial 100,
Auto-clear safety 100, Log-source agnostic 72.7. Overall 72.7 (weakest:
Coverage and Log-source agnostic).

Scored backtest (endpoint world): 288 cases, precision_day 0.538,
recall_entity 0.855, false-benign 0. Watchlist: 5.9/day, precision 0.337,
holds 60 of the 96 attack days that never became a case.

Results hashes by version:
| Version | Hash (excl. wall clock) | Validated on |
|---|---|---|
| v13 as received | 937d19e7... (Muse reported af49f4cc...: never reproduced; ask Muse for results.json) | Win + Linux |
| v14 | 65916fb8272ae3781fd919c333838885f5f0ca6b7da37c67836ea71a79351713 | 2 Win + Linux |
| v14.1 | 65916fb8... (unchanged, as predicted) | 2 Win + Linux |
| v14.2 | ead365d0c6c8a3e1c6a53fa1cb4537f0047ee323ccd9a36f8b0133461e25fe31 | 2 Win + Linux |
| v14.3 candidate | NOT YET VALIDATED (expected ead365d0..., see 6.6) | - |

Test counts: v13 305; v14 1211; v14.1 1277; v14.2 1306.

---------------------------------------------------------------------------

## 6. What this session did to the tool (chronological, with evidence)

Full detail of every step is in `HANDOFF-NOTES.md`. Summary:

### 6.1 v14 (the Dec 9 deliverables a to i)
Core/harness split (umbra_core imports nothing from umbra_val, reads no
label; tested); typed versioned schemas; adapter stubs; versioned hashed
config; type hints and docstrings (tested); INTEGRATION.md with measured
limits per agent; release manifest; depth content for Discovery, Lateral
Movement, Collection, Impact, C2 (68 claimed sub-technique pairs); the
events-to-endpoint assembler; label-free scored path; watchlist export;
shared command-line views; dead ATT&CK ids fixed; first real log (loghub
OpenSSH: both parsing paths find the same brute force and 3 spraying /24s).
Credential Access depth was NOT built (a drafting subagent was stopped by
a safety classifier; deliberately not retried; Moses should build it in
his own detection-engineering process).

### 6.2 v14.1: perimeter engine behind detect_events (PREREG addenda 10, 11)
- OrgProfile made the org an input (was hard-coded fictional "umbracorp").
  P-ORGPROFILE: validation hash unchanged. PASS.
- P-PERIMWIRE: `perim_assemble.py` builds the perimeter input from events;
  a harness renderer turns synthetic worlds into ~5.1M events per world.
  Trial 1 aborted (renderer limit); trial 2: 0 field disagreements on 4
  worlds, identical findings/cases/verdicts, order independent, API
  118/118 cases, same hash for two event orders. PASS.
- Bugs found and fixed: brand_similarity never matched brands containing
  k/0/1/3/4/rn/vv (since v7); detect_events([]) crashed; onboarding could
  never enable mail/CT detectors.
- P-AGNVERDICT (addendum 12): every agnostic case gets a code verdict;
  5/5 "malicious" verdicts on real attacks; two more crash fixes (empty
  scored batch; no baseline records).

### 6.3 v14.2: crawler fetch logs (addenda 13, 14) (Moses: "very important")
Realistic synthetic crawler benchmark (`umbra_val/crawl_bench.py`): three
real layouts (Heritrix crawl.log, JSON lines, CSV), 24 workers, 20000
sites, ~250k fetches per seed; dev seed 20261210, test seeds 20261211-13.
Trial 1 (frozen code): Heritrix 0 events (read as syslog), CSV precision
0.0 recall 0.0 (remote_ip taken as source), JSON precision 0.29. Seven
fixes (infer column re-read + worker entity; fetcher/spider lexicon;
remote_ip = destination in a client fetch log; WEB_BEACON needs repeated
resources; new WEB_INTERNAL_FANOUT; new WEB_CLUSTER_API; canonical numeric
IP hosts for WEB_IMDS). Judged once on test seeds: Heritrix precision
0.905, JSON/CSV 0.93, recall 1.0 every layout, false-benign 0, earlier
sources unchanged. Records: `code/tools/crawl_bench_trial1_result.json`,
`code/tools/crawl_bench_result.json`. INTEGRATION.md section 5f.

### 6.4 v14.2 release
Hash ead365d0... on 2 Windows + Linux; 1306 tests; manifest 242 files;
PDF round trip 229/229 byte-identical. Zip + PDF in Downloads (2.3).

### 6.5 Fix found by the platform: entity kind (v14.3 candidate)
Endpoint findings/cases/watchlist always said entity kind "user" (hosts
and IPs included). Fixed in `umbra_core/api.py::detect_records`
(commit 780183a on crawlbench; cherry-picked to platform as 9672cc7);
regression test in `code/tests/test_v14_perimwire.py`. Expected not to
change the validation hash (output labels only).

### 6.6 v14.3 release: NOT FINISHED (do this on resume, tool side)
The validation runs for v14.3 were started twice on the Windows machine
and did not complete before the session moved. To finish:
1. `git checkout crawlbench`
2. Full suite: `cd code && .venv/bin/python -m pytest tests/ -q -p no:cacheprovider`
   DONE on Windows (Dec 4 2026): 1307 passed, 0 failed (= 1306 + the new
   entity-kind test), as predicted. Re-run on the Mac anyway as part of
   reproducing the environment.
3. Validation twice (+ Linux container); expect hash ead365d0...
   DONE on Dec 4: Windows run 1, Windows run 2 and the Linux / Python 3.13
   container all = ead365d0... (identical to v14.2, as predicted). v14.3 is
   validated; only steps 4 to 7 (docs, manifest, package) remain.
   FINDING (open, scorecard design inherited from v13): Windows run 2 scored
   overall 36.6 instead of 72.7 because it ran while the machine was busy
   (tests + Linux container + extraction in parallel): Efficiency is
   wall-clock based (13.674 s per 10k records vs target 5.0 s) and the
   weakest category caps the overall. The hash is unaffected (it excludes
   wall clock), but the headline number depends on machine load. Fix
   options (pre-register whichever is chosen): measure CPU time instead of
   wall time; or keep Efficiency out of the overall cap and report it
   separately; or score Efficiency only on a pinned, idle reference run.
   Until then, run validations on an idle machine when the overall number
   matters, and judge determinism by the hash.
4. Update docs/STATE.md (test count), INTEGRATION.md (test count lines 72
   and ~596), HANDOFF-NOTES.md (a "v14.3 release" section like the v14.2 one).
5. From the repo root: `python code/tools/release_manifest.py write MANIFEST-v14.sha256`,
   then `verify`, commit. (The writer refuses if a working file's line
   endings differ from the commit: on a Mac this is not an issue.)
6. Package: `git archive --format=zip --prefix=umbra-handoff/ -o umbra-tool-v14.3.zip HEAD`,
   verify the manifest inside a fresh unzip, build the code PDF with
   `code/tools/code_pdf.py write` and round-trip it with `rebuild`
   (see `code/tools/package_release.sh` for the exact sequence).
7. Fast-forward `stageC` to `crawlbench` when released.

---------------------------------------------------------------------------

## 7. Pre-registration ledger (sha256 prefix, what, result)

| File | sha256 (16) | Topic | Result |
|---|---|---|---|
| PREREG-v14.md | fb4117b075c6c0e5 | v14 base | see HANDOFF-NOTES |
| ADDENDUM-1 | 08c77932483c01f8 | P-ASSEMBLE etc | trial 1 failed (recall 0.770), trial 2 passed with health feed |
| ADDENDUM-2 | 98ceb4f305b97a11 | refreeze | P-REFREEZE failed; P-REFREEZE-2 re-pinned 3 pins |
| ADDENDUM-3 | 560999a0f0409751 | P-ASSEMBLE-2 | passed (recall 0.879, precision 0.480) |
| ADDENDUM-4 | 9230c69d3f45c192 | P-DEPTH4 | depth content, passed |
| ADDENDUM-5 | b14e7d5c21b2be2b | P-ATTACKIDS | trial 1 failed, fixed in 6 |
| ADDENDUM-6 | a2479ca5ab10f900 | attack ids | passed |
| ADDENDUM-7 | 165a2a4e4b5e57c8 | P-LABELFREE | falsifier fired (replay poisoning finding) |
| ADDENDUM-8 | 1dd216a8fb225fda | watchlist etc | see notes |
| ADDENDUM-9 | f66d5c4b5df4ea8a | P-CMDNORM | criterion 2 failed narrowly; shipped per clause |
| ADDENDUM-10 | a6e9b60ca3f8101b | P-ORGPROFILE + P-PERIMWIRE | both passed (trial 2) |
| ADDENDUM-11 | 089e525fb63f8841 | streaming assembler, clarifications | (pre-measurement) |
| ADDENDUM-12 | 465d489449ce059a | P-AGNVERDICT | passed |
| ADDENDUM-13 | f9ef3ff5b6fb4685 | P-CRAWLBENCH | trial 1 recorded (bad), criteria held |
| ADDENDUM-14 | 72feb1e19bb82a77 | P-CRAWLFIX | all 5 criteria passed |
| PREREG-PLATFORM-P0 | f618a368222d2f51 | core reproduces perimeter engine | passed (5 worlds) |
| PREREG-PLATFORM-P2 | 9dedaf3c82dcc9b3 | reliability pack MVP | criterion 4 FAILED (creep case 2/6) |
| PREREG-PLATFORM-P2B | c35112455dbf1a86 | restart baseline rule | passed on fresh seeds; old seeds show residual noise |

---------------------------------------------------------------------------

## 8. The Platform (branch `platform`)

Design: `docs/PLATFORM-ARCHITECTURE.md` (READ IT). Running log:
`PLATFORM-NOTES.md`. Key decision: two versions (tool and platform); the
platform's security pack must reproduce the tool's results byte for byte.

### 8.1 Layout
```
code/umbra_platform/__init__.py        __version__ = "0.1.0"
code/umbra_platform/core/spec.py       Record, Finding, DetectorSpec, GateSpec, ScoringSpec, PackSpec
code/umbra_platform/core/engine.py     score(), span_channels(), risk(), build_cases_and_watchlist(), run()
code/umbra_platform/packs/security/perimeter.py   the tool's perimeter engine as a PackSpec (ported, not rewritten)
code/umbra_platform/packs/reliability/pack.py     reliability pack v0.1.2 (assemble + 10 detectors)
code/umbra_platform/api.py             list_packs(), run() (security today; reliability = IN PROGRESS)
code/umbra_platform/__main__.py        CLI: python -m umbra_platform packs | run ...
code/umbra_platform/mcp_server.py      MCP server (6 tools), run: python -m umbra_platform.mcp_server [--http PORT]
code/platform_bench/reliability_world.py   synthetic reliability world (harness)
code/platform_bench/measure_reliability.py measurement: python -m platform_bench.measure_reliability <out.json> [seeds]
code/tools/platform_p0_parity.py       P0 parity measurement
code/tests/test_platform_p0.py, test_platform_api.py, test_platform_mcp.py
code/umbra_core/, code/umbra_val/      a COPY of the tool (umbra_core.schemas got one additive change, 8.6)
```
The platform has its own venv (`code/.venv`) with mcp 2.3.0; the tool's
venv must not get mcp (keeps the tool's validated environment pure).

### 8.2 P0 (done): the generic core reproduces the tool
`engine.run(security_perimeter.pack(), world)` gives findings, cases and
verdicts identical to `umbra_core.perimeter` on 5 worlds (seeds 20261130,
20261201-03, range 20261131). Tool code untouched. Record:
`code/tools/platform_p0_parity_result.json`. Re-checked after the core
gained the watchlist: still identical.

### 8.3 P1 (done for security): front door
- `umbra_platform.api.run(["security"], events, base_date, ..., perimeter=, perimeter_events=)`
  returns `RunOutputV1` byte-identical (canonical JSON) to
  `umbra_core.api.detect_events` for the same input (tested).
- CLI: `python -m umbra_platform packs` and
  `python -m umbra_platform run --pack security --events E.jsonl --base-date 2026-11-02 [--registries R.json] [--out O.json]`.
- MCP server (`mcp_server.py`, SDK `mcp` 2.3.0, spec revision 2026-07-28):
  tools list_packs, onboard_source, run_detection, get_case, get_manifest,
  propose_action. NO approve tool and no score/threshold tool (approval is
  out of band by an authenticated human; annotations are only hints).
  Structured output (return type `dict[str, Any]`; plain `dict` gives NO
  structured content), runs addressed by handle run_id (output hash
  prefix), proposals pending-only and idempotent, bounded inputs, rate
  limit. Tested end to end through the SDK's in-memory `Client(server)`.

### 8.4 P2 (measured): reliability pack MVP (daily path)
- Input rows per service per day: requests, errors, p99_ms, mem_max_mb,
  mem_limit_mb, restarts, oom_kills, disk_free_gb, disk_size_gb,
  cert_days_left, deploys, slo.
- 10 detectors, 7 families (BURN, ERR, LAT, SAT, LIFE, CAP, CHG); 5
  channels (slo, metrics, orchestrator, deploy, certs); gate: risk >= 20,
  >= 2 families, >= 1 channel; single-family evidence goes to the watchlist.
- World: 40 services x 60 days; twins (planned peak, routine deploys,
  cache warm-up, log rotation, cert renewals, batch restarts); incidents
  (memory leak, slow burn, deploy regression, disk fill, crash loop,
  cert expiry, latency creep), 2 each per seed.
- v0.1.0 dev seed: precision 0.406 (routine deploys). v0.1.1 fixes (dev
  only): deploy-aware restart baseline, deploy-regression effect size
  >= 1.0, 3-sigma novelty. Test seeds 20261221-23: criteria 1,2,3,5 pass
  (recall 1.0; precision 0.941/0.933/1.0); criterion 4 FAILED (latency
  creep became a case on 2/6 through restart noise).
- P2b (v0.1.2, one rule: restart baseline by deploy-status AND weekday,
  needs >= 3 earlier days, else no judgment): FRESH seeds 20261224-26:
  ALL criteria pass (14 cases each, precision 1.0, recall 1.0, singles
  0 cases and 6/6 watchlisted). Old seeds (continuity only) still show
  residual restart noise (precision 0.875 on 20261222; one creep case on
  20261223). Honest reading: a real but rare weakness remains.
  Records: `code/platform_bench/reliability_*result*.json`, dev runs too.
- Candidate next fix (needs a NEW pre-registration + fresh seeds): count
  only crash restarts (non-zero exit), or use a per-service restart rate.

- LATER ON DEC 4 (after this section was first written; full detail in
  PLATFORM-NOTES.md):
  - P2c (prereg sha256 076db58f...): optional `crash_restarts` input field
    (failure restarts only) -> pack v0.1.3. Fresh seeds 20261227-29:
    precision 1.0, recall 1.0, no FPs, criterion 6 passes; criterion 4
    FAILED once (a latency creep became a case on 20261228 via stacked
    post-deploy cache warm-ups firing R_MEM_LEAK).
  - P2d (prereg sha256 f13e52a6...): warm-up days do not count toward a
    leak -> v0.1.4. Fresh seeds 20261230-32: precision 1.0, 0 single
    cases, BUT memory-leak recall 4/6 -> criterion 2 FAILED.
  - DECISION: reverted to v0.1.3 (missed incidents weigh more than an
    extra case). CURRENT RELIABILITY PACK = v0.1.3. Open weakness and the
    next idea (judge net growth above the post-warm-up plateau) are in
    PLATFORM-NOTES.md.
  - P2e (prereg sha256 558d2f2f...): leak must also stand >= 1.25x the
    14-day median -> v0.1.5. New seeds 20261233-35: ALL criteria PASS;
    continuity seeds 20261221-32 all clean too. CURRENT RELIABILITY PACK =
    v0.1.5. Seeds 20261220-35 have been read: use 20261236+ next time.

### 8.5 Engine detail you must know before changing the core
- `score()`: per detector raw on records of its kinds; optional novelty
  (subtract entity's train mean + novelty_sd * sd when >= baseline_min_days);
  optional fleet damping; percentile vs the detector's own train-window
  values INCLUDING ZEROS; findings at pct >= min_pct; pack post_score hook
  for cross-record rules (perimeter sequence rules live in the pack).
- `build_cases_and_watchlist()`: risk = sum over detectors (capped per
  detector at pack_cap) of weight*10*(pct-min_pct)/(1-min_pct)*decay over
  the trailing window; families; span-gated channels (lead days per
  channel); rule anchor; resurface suppression; budget queue with max wait;
  near misses (risk over the bar, too few families/channels) to watchlist.
- P0 parity (`tools/platform_p0_parity.py`) must pass after ANY core change.

### 8.6 DONE since this file was first written (Dec 4 2026, later the same day)
The six steps below were completed on the Windows machine: the reliability
pack is behind api.run / the CLI (--metrics) / MCP (metrics_rows); 324 tests
pass; P0 parity holds; reliability results byte-identical to the P2b record.
See PLATFORM-NOTES.md "P1 complete". The tool's v14.3 was also released
(stageC 6bac410; Downloads/umbra-tool-v14.3.zip, sha256 4a6ccdb38b19265a...).
Current next step for the platform: section 8.7 item 1 (restart noise).

### 8.6 (historical) where I had left off (platform)
Goal of the current step: expose the reliability pack through the
platform's front door so a team calls security, reliability or both the
same way.
Done so far in this step:
- `code/umbra_core/schemas.py`: `ENGINES` gained `"reliability"`
  additively (SCHEMA_VERSION unchanged so security outputs, and the byte
  equality test with the tool, are unaffected). Committed as 196d37d (WIP).
Still to do (in this order):
1. `umbra_platform/api.py`:
   - `list_packs()` also returns `{"id": "reliability", "version": pack().version, "detectors": 10, ...}`.
   - `run()` gains `metrics_rows: list | None = None`. If "reliability" is
     requested: require metrics_rows; `world = assemble(metrics_rows)`;
     `r = engine.run(pack(), world)`; convert to schemas:
     FindingV1(finding_id=content_id("f","reliability",det,key,day,label),
     engine="reliability", agent="Reliability", technique=label,
     sub_technique="", entity=EntityRef("service", key[4:]), date via
     tool_api.day_to_date(day, base_date), pct, raw, weight);
     CaseV1(case_id=content_id("c","reliability",key,day), surfaced_via="corroborated",
     agents=("Reliability",), techniques=labels, verdict=VerdictV1(verdict="suspicious",
     confidence="medium", rubric=(), reason_code=severity, injection_flag=False,
     residual_risk=risk, auto_clear="disabled", explanation=severity),
     proposed_actions=tool_api.propose_actions(cid, ("P0",), entity, "suspicious", "disabled"));
     watchlist entries the same with id prefix "w", surfaced_via="watchlist", no actions.
   - If only "reliability" is requested, do NOT run the security engines
     (events may be empty). If both, merge (security first), engines_run
     gains "reliability", manifest prompt_versions gains the pack version,
     input hash combines the metrics rows hash.
2. CLI: `--metrics ROWS.jsonl` for the reliability pack.
3. MCP: `run_detection` gains optional `metrics_rows` (bounded), or a
   separate `run_reliability` tool (decide; keep the 6-tool contract tests
   updated and still assert no approve tool).
4. Tests: reliability through api (cases == engine.run cases; every case
   passes `schemas.validate_case`; deterministic), CLI, MCP end to end.
5. Run all platform tests + P0 parity + measure_reliability on the fresh
   seeds (must be unchanged: the conversion layer does not change detection).
6. Update PLATFORM-NOTES.md and docs/PLATFORM-ARCHITECTURE.md (phase table).

### 8.7 Platform next phases (after 8.6)
- Fix the residual restart noise (new prereg; crash restarts only).
- P3: minute-level fast path (time-series engine: burn-rate windows 1h/5m
  and 6h/30m, saturation, retries), measured for detection and reset time.
- Port the endpoint and agnostic engines onto the core (security pack
  fully on the platform core), each gated by byte-identical parity with
  the tool.
- P4: network and configuration packs, each with its own benchmark.
- Public-data sanity checks for reliability: NAB (MIT), AIOps 2018 KPI
  (MIT), SMD (MIT repo), LogHub labelled sets (research use). The real
  evaluation is a replay of Moses's own postmortems at work (never in
  this repo).

---------------------------------------------------------------------------

## 9. Open items and decisions for Moses (both versions)

1. Ransomware auto-isolation standing pre-approval (P2 playbook): keep or remove.
2. Auto-clear ships OFF; turning it on needs measurement on real data.
3. Retrain promotion is human-gated.
4. Watchlist routing (second, lower-priority queue).
5. Credential Access depth not built (8/50 pairs): build in-house.
6. Case budget 25/day and the 3-channel gate were tuned on synthetic data:
   re-tune on real data. Perimeter queue is separate (8/day).
7. Perimeter enrichments needed: domain age, Tor relay list, mail/proxy
   content verdict tags.
8. Ask Muse for the v13 results.json (its hash never reproduced).
9. Platform: own repository vs sibling folder; who keeps tool and
   platform in step; first SRE use cases; MCP local (stdio) vs shared HTTP
   (needs OAuth provider); who approves actions per pack.

---------------------------------------------------------------------------

## 10. Gotchas learned the hard way

- (Windows) `pathlib.write_text` writes CRLF: always pass `newline="\n"`.
  `.gitattributes` enforces LF; `tests/test_v14_source_hygiene.py` fails on
  CR or stray control bytes. Not an issue on a Mac, but keep LF.
- Shell heredocs mangle backslashes in Python regexes and line
  continuations (seen many times): edit code with the editor tool, not
  `python -c` / heredoc patch scripts, whenever backslashes are involved.
- `release_manifest.py write` refuses when a working copy's line endings
  differ from the commit (it once hashed a CRLF file the zip did not contain).
- `code_pdf.py` line-number prefixes can be 5+ digits (fixed in v14.2).
- `git cherry-pick` has no `-q` flag.
- MCP SDK v2: `from mcp.server import MCPServer`; tool results use
  snake_case (`is_error`, `structured_content`); a tool annotated `-> dict`
  produces no structured content, use `-> dict[str, Any]`.
- The validation run takes ~35-40 minutes; run two validations, the Linux
  container and the suite IN PARALLEL in the background, and do other work
  meanwhile (Moses expects parallelism).
- Efficiency in the scorecard depends on wall clock (machine load); it is
  excluded from the hash, so do not chase it.
- Never tune on test seeds. If you read test-seed results and then change
  the code, judge on FRESH seeds and say so.

---------------------------------------------------------------------------

## 11. Command cheat sheet (Mac paths)

```bash
cd code
.venv/bin/python -m pytest tests/ -q -p no:cacheprovider           # all tests
.venv/bin/python -m umbra_val.run                                    # validation (prints results hash)
.venv/bin/python tools/quickstart_check.py "$(pwd)"                  # executes the INTEGRATION quick start
.venv/bin/python tools/perim_parity.py out.json                      # P-PERIMWIRE (heavy, ~5M events/world)
.venv/bin/python tools/crawl_bench_eval.py out.json                  # crawler benchmark (test seeds)
.venv/bin/python tools/agnostic_verdict_eval.py out.json             # agnostic verdicts
# platform branch only:
.venv/bin/python tools/platform_p0_parity.py out.json                # P0 parity (must stay all_pass)
.venv/bin/python -m platform_bench.measure_reliability out.json 20261224 20261225 20261226
.venv/bin/python -m pytest tests/test_platform_p0.py tests/test_platform_api.py tests/test_platform_mcp.py -q
.venv/bin/python -m umbra_platform packs
.venv/bin/python -m umbra_platform.mcp_server                        # stdio MCP server
```
