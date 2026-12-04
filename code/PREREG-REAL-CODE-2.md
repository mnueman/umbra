# Pre-registration REAL-CODE-2 (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written after REAL-CODE-1, before the change and before the
judge repository is cloned.

REAL-CODE-1: alert load fine (0.07-0.53 per day) but every case came from
a benign class: lockfile refreshes (12), governance files (7), test-fixture
Unicode / minified lines (6), one docs/test value.

Changes (code pack 0.5.0):
F1 a lockfile changed without its manifest is a routine refresh (cargo
   update, uv lock, Renovate) when the change touches ONLY lockfiles; it
   counts as supply-chain evidence only if the same change also adds a
   registry / source / install-hook signal;
F2 obfuscation and dangerous-call checks skip test, fixture, snapshot and
   generated paths, like the secret checks already do;
F3 governance-file edits (CODEOWNERS and similar) are context: they count
   only together with another BEHAV_ACTION signal.

Judge, once, on a repository never used before: encode/httpx, the 60 days
ending at its last commit (same tool). The three REAL-CODE-1 repositories
are reported as dev evidence.
Criteria on the judge: alert events per scored day <= 1.0, and no case
whose only evidence is a benign class (hand-reviewed, reported in
aggregate). Synthetic: the P4D seeds keep recall 1.0 and precision >= 0.95.
Falsifier: any fails; reported.
