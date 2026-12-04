# Pre-registration, Umbra Platform P0 (Claude Opus 5.5, Dec 4 2026)

No em dashes. Written before any parity run of the code below.

Context: Moses decided on two versions (docs/PLATFORM-ARCHITECTURE.md
section 8): Umbra Tool (v14.x, shipped as is) and Umbra Platform (v0.x,
this worktree, branch "platform", started from a copy of the tool at
8273623). P0 carves the domain-neutral core and ports the security pack.

## P0-A: the generic core reproduces the tool's perimeter engine

Change: umbra_platform/core/spec.py (the pack contract) and
umbra_platform/core/engine.py (score, span-gated corroboration, decayed
risk, gate, resurface suppression, budget queue), generalised from
umbra_core.perimeter with every constant and domain rule moved into the
PackSpec. umbra_platform/packs/security/perimeter.py hands the tool's
detector table, context, sequence rules and verdict to the core unchanged.

Criteria, on the perimeter worlds of seeds 20261130 (scored), 20261201,
20261202, 20261203 (holdouts) and the range world 20261131:
1. Findings identical: same (key, day) set; every finding equal field by
   field (detector, family, channel, tactic, sub-technique, pct, weight,
   day, key, raw), same order.
2. Cases identical: every case dict equal (key, day, risk, families,
   channels, subs, findings, served_day, dropped_by_budget_total), same
   order.
3. Verdicts identical (perimeter.explain on each case).
4. The tool's own code is untouched by P0 (git diff of code/umbra_core
   and code/umbra_val against 8273623 is empty).

Falsifier: any difference. Then the engine is fixed and the run repeated,
and every difference found is reported; nothing in the pack spec may be
special-cased to make a world pass.
