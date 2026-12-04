## 5b. What the core may know: labels, analyst dispositions, retraining

* The core never reads a ground-truth label. `tests/test_core_boundary.py`
  fails on any attribute access, keyword or getattr of a label field in
  `umbra_core`, and on any import of the harness.
* What a deployment does know is analyst dispositions. Pass them as
  `confirmed_bad` (a frozenset of (entity, day)): those days never train
  a baseline, a calibration reference or the gap model, and they seed the
  retrain quarantine.
* Retraining is the dangerous operation. Measured on the synthetic world
  with the scored path label-free (as in production): retraining the
  baseline on a window that contains attack days nobody confirmed cut the
  cases under the new baseline from 196 to 166 and raised the cases lost
  by the version change from 43 to 60. The baseline absorbs the attacker.
  So: never promote a retrained baseline without the retrain gate
  (`validate.retrain_gate_v4`, label-blind arm) passing AND a recorded
  human approval (the gate currently FAILS 9/11 on the synthetic world,
  so promotion is human-gated by design).

## 5c. The command line a rule sees

Real Windows process telemetry (Security 4688, Sysmon 1) writes argv0 as a
quoted full path ('"C:\Windows\System32\net.exe" user /domain'), attackers
use cmd.exe caret escapes ("net us^er") and PowerShell -EncodedCommand.
Every command-line rule therefore matches the union over three views
(`umbra_core/cmdline.py`): raw, normalised (bare argv0, carets removed) and
decoded. The raw view is always present, so normalisation can only add a
match. Your normaliser does not need to do any of this; give the core the
command line as collected.

## 5d. Real data: what has actually been run

One real, public log has been through the code: loghub OpenSSH_2k.log
(LogPAI loghub research dataset; 1999 lines; sha256
1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f;
https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log,
not redistributed here). The inferred-mapping path (format never seen,
roles inferred, mapping approved by hash) and the hand-written parser give
the same 6 findings: brute force against root and password spraying from
103.99.0.0/24, 183.62.140.0/24 and 187.141.143.0/24. To reproduce, set
UMBRA_REAL_OPENSSH to the file and run the validation; the
Log-source agnostic category reports "real OpenSSH inferred path agrees".
Everything else in section 8 is synthetic.
