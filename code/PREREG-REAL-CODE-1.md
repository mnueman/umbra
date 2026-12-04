# Pre-registration REAL-CODE-1 (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written before any repository is cloned.

Moses (Dec 4): finish the real public data tests, then stop testing.

Question: on REAL, benign development history, how many alerts does the
code review pack raise? (Its synthetic benchmark had 0 benign cases out of
about 1,400 planted look-alikes; real history is the honest noise test.)

Data: the most recent 60 days of commits of three active public
repositories in different languages, cloned shallow (--shallow-since):
astral-sh/ruff (Rust + Python), pydantic/pydantic (Python),
fastapi/fastapi (Python). Changes are built from `git log -p` (author,
time, files, added and removed lines). Author names are hashed in every
result; per-author results stay local (never pushed). Day 0 = the first
day of the window; train days 0-29, scored 30-59; languages from the
repository's own files. No SARIF (no scanner output is available).

Measured per repository: commits, authors, cases, alert events per day
after the alert layer, and every case's families (reviewed by hand and
reported as true finding / false alarm with the reason, in aggregate).

Criteria: alert events per scored day <= 1.0 per repository (a team can
read that), and no case whose only evidence is a documented benign twin
class (test fixtures, docs examples, vendored or generated files,
dependency bumps with their manifest, routine CI edits).
Falsifier: either fails; reported with numbers.
