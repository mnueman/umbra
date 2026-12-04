# Pre-registration v14, addendum 15 (Claude Opus 5.5, Dec 4 2026)

No em dashes. Written before the change below exists.

## P-EFFCPU: Efficiency measured in CPU time, not wall-clock time

Finding (v14.3 release runs, disclosed): the same code scored overall 72.7
on one Windows run and 36.6 on another, with identical results hashes. The
Efficiency category is computed from wall-clock seconds per 10k records
(umbra_core/pipeline.py time.perf_counter), which grows whenever other
programs compete for the CPU (13.674 s vs 6.443 s per 10k on the two runs),
and the weakest category caps the overall score.

Change:
1. pipeline.score_all also measures CPU time of the process
   (time.process_time delta) next to the wall clock, returned as cpu_s.
2. validate reports score_cpu_s_per_10k_records; the wall-clock figure
   stays in the results as information.
3. The scorecard's Efficiency time component uses CPU seconds per 10k
   records. The target stays frozen at 5.0 s (unchanged constant); the LLM
   component is unchanged.
4. The CPU figure is volatile like the wall figure, so it is added to the
   results-hash VOLATILE list.

Criteria:
1. The results hash is unchanged: ead365d0c6c8a3e1c6a53fa1cb4537f0047ee323ccd9a36f8b0133461e25fe31.
2. Stress test: one validation on an otherwise idle machine and one while
   the full test suite runs in parallel on the same machine: the two
   Efficiency scores are within 10 points of each other (today's
   wall-clock spread on the same code: 77.6 vs 36.6).
3. Full test suite green (plus a test for the CPU field).

Reported, no target: the CPU and wall seconds per 10k on both runs, and the
idle-run Efficiency score (it may differ from the wall-clock score if
numpy / scikit-learn use more than one thread: process time sums threads).

Falsifier: criterion 1 or 2 fails. Then the change is reverted and the
wall-clock caveat stays documented.
