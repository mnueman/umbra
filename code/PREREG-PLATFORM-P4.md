# Pre-registration PLATFORM-P4 (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written before the pack or its benchmark exist.

## P-CODE: the code and config review pack (docs/PLATFORM-ARCHITECTURE.md 6b)

Moses (Dec 4): language agnostic; languages added as we go, set per
repository in configuration; reuse open-source scanners as signal sources.

Pack (umbra_platform/packs/code):
- content.py: the catalogue (platform_bench/p4/code_catalogue.py, checker
  0 failures) frozen as pack content;
- profiles/*.json: one data file per language (extensions, shebangs,
  dangerous-call token lists). Config `languages` per repository selects
  profiles; files of other languages still get the agnostic core;
- scanner.py: executes the catalogue on a change (added and removed lines
  per path, key/value pairs flattened from config files, path and pair
  rules, test-deletion and line-length rules);
- sarif.py: SARIF 2.1.0 results from any scanner -> findings (family
  SCANNER, level error/warning only);
- pack.py: records per author per day (kind "author"); families SECRET,
  CONFIG_WEAKEN, SUPPLY_CHAIN, OBFUSCATION, DANGEROUS_CALL, SCANNER,
  BEHAVIOUR; channels content / scanner / behaviour; behaviour features
  from per-author baselines over the train window (new top-level path
  area, unusual hour, mass deletion, binary added, history rewrite,
  protection-file edit). Gate: 2 or more families, or a SECRET rule anchor
  (a live credential committed is always actionable). Then the platform's
  shared alert layer (dedup, escalation, one global cap).

Benchmark (platform_bench/code_world.py): synthetic repository histories,
60 days (train 0-29, scored 30-59), 3 repositories, about 30 authors,
languages python, go, typescript, java, rust, ruby, terraform, yaml/k8s,
plus one language with NO profile (zig) to prove the agnostic core.
Planted incidents (labelled): secret leak; config weakening + CI edit;
supply chain (registry switch + install hook); obfuscated payload +
dynamic exec (backdoor); insider (new path area + unusual hour + mass
deletion); Trojan Source bidi; each in several languages. Benign twins
(unlabelled, must not become cases): test fixtures with fake keys,
documentation examples, vendored/minified files, dependabot lockfile
updates with their manifest, routine CI edits, single-family changes.
Dev seeds 20261301-03 (may inform changes); TEST seeds 20261311-13 (judge).

Criteria on the TEST seeds:
1. Incident recall (an incident has a case on its author within its days
   + 1) >= 0.90.
2. Case precision >= 0.80; benign twins raise 0 cases.
3. Incidents in the profile-less language are caught by the agnostic core
   (recall >= 0.80 on those).
4. Adding a language profile is data only: a test adds a profile file for
   zig and detection of zig dangerous calls appears with no code change.
5. Alert events within the global cap; determinism over two runs.
6. A SARIF file from a scanner (synthetic but schema-valid SARIF 2.1.0)
   adds SCANNER findings that corroborate content findings.
Falsifier: any fails; reported with numbers.
