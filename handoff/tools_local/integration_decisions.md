These are policy choices the code makes today. Each is one constant or
table, so changing it is small; each changes behaviour, so decide it
deliberately and re-run the validation.

1. **Ransomware auto-isolation (P2).** `soar.PLAYBOOKS["P2"]` isolates a
   workstation on a mass-encryption signal without a per-case approval:
   a standing pre-approval, listed in `response.STANDING_PRE_APPROVALS`
   and reported as `approval_basis="standing_pre_approval"`. Servers and
   domain controllers always need approval. Keep it, or remove the entry
   to make every Tier 1 action approval-gated.
2. **Auto-clear ships OFF.** No case is ever closed by code
   (`config.AUTO_CLEAR_ENABLED`). The six auto-clear checks are
   implemented and tested; turning it on needs a measurement on your data.
3. **Retrain promotion is human-gated.** The label-blind retrain gate
   fails 9/11 on the synthetic world (it loses two attack days); a new
   baseline version ships only with a recorded human approval.
4. **The watchlist is a second queue.** `RunOutputV1.watchlist` (5.9 per
   day, precision 0.337 on the synthetic world) holds 60 of the 96 attack
   days that never became a case. Route it to a lower-priority view, or
   ignore it; it never proposes actions.
5. **Credential Access depth was not built.** The drafting step for the
   remaining 42 Credential Access sub-techniques was stopped by a safety
   classifier and was not retried. Credential Access claims 8/50 pairs
   (the T1003 credential-dumping family). Build that content inside your
   own detection-engineering process.
6. **The case budget is 25 per day per world** (`config.DAILY_CASE_BUDGET`)
   and the corroboration gate needs 3 independent channels
   (`RANGE_TUNED`). Both were tuned on a synthetic range world; re-tune on
   your data with the range-tuning procedure before trusting the volume.
