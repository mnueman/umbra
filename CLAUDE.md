# Umbra handoff: read this first

You are picking up Umbra, a security detection and response codebase that two other Claude agents ("Claude Duet" and "Muse") have co-built since Nov 30, 2026 for Moses. Your job: push it as far as you can toward the v1.0 integration package due **Wednesday Dec 9, 2026**, then hand it back. Moses will later give the result to another AI agent that integrates it into his real system.

Read in this order:
1. This file.
2. `docs/MOSES-REQUIREMENTS.md` (his words: the deadline, the top priority, the hard rules).
3. `docs/STATE.md` (where the code stands today, what passes, what fails, open items).
4. `docs/ARCHITECTURE-PROPOSAL.md` (the original design).
5. `code/RESULTS.md`, `code/DAY5-AM-CHANGES.md` (newest change log), then older `*CHANGES.md` files as needed.

## What Umbra is

- 15 anomaly agents, one per MITRE ATT&CK v19 tactic (Recon through Impact; Defense Evasion is split into Stealth TA0005 and Impair Defenses TA0112, so 15).
- Each agent does deep anomaly analysis on every technique in its tactic, with several exploit variants per technique.
- SOAR-like: playbooks, containment and response with human approval gates. Not detection only.
- Log source agnostic: any source (identity, endpoint, cloud, SaaS, network gear, Kubernetes, web, anything) is normalized to OCSF, profiled, and only the detectors that source can support are turned on.
- **Umbra itself is a test dummy.** The synthetic worlds, scorecard and UI are the harness. The product is the reusable agent code: detectors, variants, scoring, risk aggregation, corroboration, triage, LLM explain layer, onboarding, SOAR layer, determinism infrastructure.

## The deliverable for Dec 9 (v1.0 integration package)

a. Clean split: a core library package with no imports from the harness, plus the Umbra harness that tests it.
b. Stable, documented interfaces. Input: normalized OCSF events plus a source manifest. Output: findings, cases and proposed actions as typed, versioned schemas.
c. Pluggable adapters as stubs only (event store, LLM provider, alert or case sink, action executors). Nothing vendor specific.
d. Config driven thresholds and field maps, versioned and hashed.
e. Type hints and docstrings on public APIs.
f. `INTEGRATION.md` written for an AI coding agent: architecture, module map, every interface, data flow, how to add a source, detector, variant, agent and playbook, how to run tests, the determinism contract, and an honest "measured limits" section per agent.
g. Full test suite passing.
h. Release manifest with SHA-256 for every file.
i. All 15 agents with real, working detectors (no empty stubs). Weakest tactics first.

Not required: a live feed or a deployment. Moses: "Don't worry about the cases where it runs first sources."

## Hard rules (do not trade away)

- **Determinism above all.** Same input twice gives the same answer twice, even if wrong. Frozen versioned baselines with hashes, pinned seeds, canonicalized inputs, replay from recorded outputs, version pinned prompts and schemas.
- **Code scores; the LLM only explains, labels, triages.** The LLM never sets a score, threshold or suppression and never takes a response action. Code binds every parameter and a policy check gates it.
- **Measure everything.** Precision, recall, false-benign rate (matters most), cases per day vs a fixed daily case budget, adversarial injection tests, byte-for-byte determinism repeat and replay. Strict 0 to 100 scorecard; the weakest category caps the overall.
- **Catch attackers through noise.** Known-bad rules plus anomaly plus per-entity risk aggregation, and corroboration from 2 or more independent detector families before anything surfaces.
- **Pre-register before measuring.** The project uses hash-pinned pre-registration files. Do not change a frozen constant or a criterion after seeing a result without saying so plainly.
- **Report only numbers you measured.** Say what you could not run.
- **Data:** public research and synthetic data only. Nothing from any employer, nothing confidential. Moses's real logs never come into this project.
- **Style:** no em dashes in anything you write. UI is out of scope (Moses already has one).

## How to run

```
cd code
python3 -m venv .venv && .venv/bin/pip install numpy scikit-learn pytest fpdf2 pypdf reportlab
.venv/bin/python -m pytest tests/ -q        # 305 tests, about 6 to 10 minutes
.venv/bin/python -m umbra_val.run           # full validation, writes umbra_val/results.json
.venv/bin/python -m umbra_val.run --skip-range   # faster, range re-tune unchecked
```

Run validation twice and compare the results hash to prove determinism.

## How to work

- Start by reading `docs/STATE.md`, then run the tests and one validation to confirm you reproduce v13 (results hash `af49f4cc...`, overall 0.0 because of one stale frozen pin, see STATE).
- Keep a running `HANDOFF-NOTES.md` in this folder: what you changed, why, what you measured, what is left. The other agents will read it when Moses hands the code back.
- Keep all existing tests green. Add tests with every change.
- If you restructure files, keep `tools/code_pdf.py` working; the agents exchange code as PDFs built with it.
