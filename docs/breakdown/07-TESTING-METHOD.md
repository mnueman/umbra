# 07. Testing method: how anything in this project is believed

No em dashes.

## 1. Four kinds of evidence, in increasing order of weight

1. **Automated tests** (`code/tests/`, about 1,800, run in about 11
   minutes): unit tests for every parser, detector, gate and alert rule;
   source hygiene (LF line endings, no control bytes, no syntax warnings);
   hostile-input fuzzing; determinism checks; end-to-end tests (an unknown
   format with a planted spray must alert, 60 quiet days must not; an
   ActionTrail world with a planted cloud attack must alert and 60 quiet
   days must give 0 cases).
2. **The synthetic harness** (`code/umbra_val/`, `code/platform_bench/`):
   seeded worlds with planted attacks, benign twins (benign activity that
   looks like an attack), evasive variants, and a scorecard.
3. **Real public data**, judged on held-out splits: LANL 2015
   authentication, Splunk attack_data Linux auditd, CTU-13 flows, real
   open-source code history, OTRF and Splunk Windows recordings (historical;
   no longer targets).
4. **A lab that produces real logs**: the Kubernetes lab (a real
   kube-apiserver writing its own audit log).

Only the third and fourth say anything about real detection. The first two
say the code does what it claims and does not regress.

## 2. Pre-registration (the rule that makes numbers mean something)

Before any measured change, a `code/PREREG-*.md` file is written and
committed with:
- what is being changed and why (from dev evidence only);
- the data, the split, the evaluator;
- the criteria, as numbers, and what counts as a failure;
- known limits stated in advance.
Its SHA-256 is recorded. Then the measurement runs ONCE on the held-out
data. A miss is recorded as a miss. Changes informed by the judge data are
allowed afterwards but must be judged on NEW data (example: REAL-K8S-1
found two rule gaps; the fixes were judged by REAL-K8S-2 on a fresh cluster,
new seed, new attack days).

Examples of pre-registrations in this repository: PREREG-REAL-LANL-1 (+
AMENDMENT when the red team turned out to operate in the planned training
window, written after reading only label timestamps), PREREG-REAL-LANL-2,
PREREG-REAL-K8S-1, PREREG-REAL-K8S-2, PREREG-REAL-LINUX-1,
PREREG-UNKNOWN-FORMATS-1, PREREG-P-SRCNOVEL, PREREG-REAL-1 to 4,
PREREG-REAL-CODE-1 and 2, PREREG-REAL-NET-1 to 3, and the v14 addenda.

## 3. Dev / test splits used

| Benchmark | Split | Why that split |
|---|---|---|
| LANL 2015 | users by sha256(user) first hex digit (0-7 dev, 8-f test); training month = the red-team-free later month, scored month = the attack month, weekday-aligned | labels never leak across users; weekday alignment matters because baselines are weekday-aware. Limit: one red-team campaign spans both splits |
| Linux auditd (Splunk) | datasets by sha256(YAML path) | both halves share technique families but no datasets |
| Kubernetes lab | a whole new cluster run with a new seed and new attack days | the only fair judge for fixes found on the first run |
| Unknown formats | 8 dev formats, 8 judge formats | the judge formats were seen once |
| OTRF (historical) | recordings split dev / test | test informed two verdicts, so it is no longer clean |

## 4. The synthetic scorecard (security), strict by design

Ten categories, 0 to 100 each, and the WEAKEST caps the overall:
detection recall, false-benign rate (known-bad cases cleared; matters most),
case budget (cases per day vs 25), determinism / replay, efficiency (CPU
time per 10,000 records vs a 5 s target), coverage (ATT&CK tactic /
sub-technique pairs live), precision at budget, adversarial (prompt
injection and benign-cover tests), auto-clear safety, log-source agnostic
(case precision and recall on 5 never-seen formats).
Current values: 82.6, 100, 100, 100, about 72 to 84 (load-dependent), 75.2,
100, 100, 100, 72.7: overall 72.7.

Why "weakest caps": an average hides the failure that matters; a system
that is perfect at nine things and blind at the tenth is blind.

Efficiency moved from wall-clock to CPU time (P-EFFCPU) because a loaded
machine made the overall fall from 72.7 to 36.6 with no code change.

## 5. Determinism checks

- Every release: the full validation runs twice and the results hash must
  be identical.
- Cross-process: 3 Windows processes with different PYTHONHASHSEED values
  plus a Linux python:3.13-slim container on `git archive` of the code
  produce identical bytes.
- Streaming vs batch assembly: identical records (tested).
- Every change that should not move synthetic results is checked by the
  results hash or, when only a manifest listing changes, by every
  scorecard category being identical (the Dec 4 changes: hash moved only
  because onboarding lists new detectors; every category identical).

## 6. The v1.0 release gate (10 steps)

Built when Moses asked for a gate that would stop work being declared done
early: pushed and clean; full suite; two identical validations including a
real OpenSSH log; fuzz and CLI garbage files; cross-process and Linux
determinism; the LANL result recorded; the GitHub tree equals the local
tree; release zips with verified per-file SHA-256 manifests; hygiene (no
datasets, no secrets); a verdict document citing the validation hash with
measured strengths and limits. All 10 passed on Dec 4 for v1.0.

## 7. How each real benchmark was run (reproducible)

| Benchmark | Command | Data location (outside git) |
|---|---|---|
| LANL | `python code/tools/real_lanl.py <lanl_dir> out.json [--proc]` | ~/umbra/realdata/lanl (auth.txt.gz, redteam.txt.gz; registration with LANL required) |
| Linux auditd | `python code/tools/real_linux.py fetch <tree> <dir>` then `eval <dir> out.json dev|test` | ~/umbra/realdata/splunk_linux |
| Kubernetes | `code/labs/k8s/` (see its README) then `python code/tools/real_k8s.py <lab> out.json <prereg>` | ~/umbra/k8slab |
| Sigma | `python code/tools/sigma_compile.py <sigma clone>` | SigmaHQ clone outside git |
| CTU-13 | `python code/tools/real_ctu13.py fetch <dir>` then `eval <dir> out.json` | ~/umbra/realdata/ctu13 |

## 8. What the testing cannot do

- It cannot compare Umbra with other products (none were run on the same
  data).
- It cannot measure cloud audit detection on real attacks (no data).
- It cannot replace weeks of history in Moses's environment, which is the
  condition the anomaly engine is built for.
