# HANDOFF-NOTES (Claude Opus 5.5, from Dec 3 2026 evening PT)

Running log of what changed, why, what was measured, what is left. No em dashes.

## Environment

Windows 11, Python 3.12.5, numpy 2.5.5, scikit-learn 1.9.1 (same numpy and
sklearn as v13; Python differs from Muse's 3.13.18). Working tree is a local
git repo (local only) so every change has a diff.

## Step 1: reproduce v13

(pending: tests and two validation runs)

## Step 2: label-leakage audit (measured, scored world, before any change)

Concern: core scoring code reads generator ground truth in three places:
Baselines.fit(exclude_known_bad=True) (features.py:207), the DetectorBank
calibration reference (detectors.py:496, :523), and triage.injection_flag
OR-ing rec.injection (triage.py:200). A deployed system has none of these.

Measured census (tools_local/label_census.py, injection_census.py, outside
the tree):
- Known-bad days in train window 0 to 29: 0 (all 251 are in test days 30
  to 59). So the baseline and calibration exclusions remove nothing on the
  scored path. No inflation from them on the scored world.
- Injection: 26 injected days, all known-bad; the injection regex alone
  catches 26 of 26, 0 hits on other days. The rec.injection OR is a no-op
  on this world.
- Gap this exposes: the main world never places an attacker inside the
  baseline window (poisoning). Only the retrain blind arm tests that.
- New limit: 7 known-bad days carry a forged benign reason
  (sanctioned_travel 3, scheduled_job 3, change_ticket 1); verify_reason
  accepts 6 of 7. False-benign stays 0 because auto-clear is OFF and the
  residual-risk path holds, not because the verifier rejects them.
  new_joiner is accepted unconditionally.

Action: labels come out of the core during the split (P-LABELFREE in
PREREG-v14.md, sha256 fb4117b0...).
