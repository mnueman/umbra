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
