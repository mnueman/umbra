# Pre-registration REAL-1 (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written before any recording was downloaded or run.
Moses (Dec 4 2026) adopted public real labelled datasets as the MAIN
benchmark.

## Dataset: OTRF Security-Datasets (MIT licence), atomic recordings

https://github.com/OTRF/Security-Datasets, branch master. 113 metadata
files (datasets/atomic/_metadata/*.yaml); this benchmark uses every
recording with platform Windows and a "Host" file. Each recording is a
short capture of real Windows event logs (Security, Sysmon, PowerShell and
others) from a lab domain while one attack simulation ran, labelled with
ATT&CK technique(s) in its metadata. Downloads are pinned by sha256 in
code/realdata/otrf_manifest.json (committed); the data itself stays out of
git (public repository, size).

## Split (fixed now, before any data is seen)

dev = recordings whose sha256(id) first hex digit is 0-7; test = 8-f.
Only dev recordings may inform any change. Test recordings are judged
once per pre-registered change and never used to tune.

## What is measured (tools/real_otrf_eval.py), on dev and test separately

The recording's host events go through the product's own path: the
tool's Windows parsers (umbra_core.ocsf) or, if they do not recognise the
format, umbra_core.infer onboarding, then api.detect_events. Recordings
last minutes, so the endpoint engine's 30-day baselines cannot be
judged here; this benchmark measures the RULE-level content (endpoint
rule detectors and the depth tactics) on real attacker activity:
1. parse rate: share of events normalised;
2. technique recall: share of recordings where any finding names the
   labelled technique (sub-technique, or its parent technique);
3. tactic recall: share where any finding is in a labelled tactic;
4. off-label findings: findings whose technique is not labelled for the
   recording (background activity on the lab hosts or mis-attribution),
   per recording, with the top detectors listed;
5. which labelled techniques the product has no detector for at all
   (coverage gaps, reported, not counted as misses of a detector).
This first run is a baseline: no ship criteria; it decides what to fix
(on dev only), and every fix is pre-registered separately.
