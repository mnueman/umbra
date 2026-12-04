# Pre-registration REAL-LANL-1 (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written BEFORE any LANL file exists on this machine (the
data needs Moses's registration at https://csr.lanl.gov/data/cyber1/).

Dataset: LANL "Comprehensive, Multi-Source Cyber-Security Events" (Kent,
2015): 58 days of real enterprise Windows authentication (auth.txt.gz,
about 1.05 billion events, de-identified users and computers) and the
labelled red-team compromise events (redteam.txt.gz: time, user, source
computer, destination computer). Vague logs: valid accounts, no malware.
Data stays outside git (~/umbra/realdata/lanl/).

Selection (fixed now; the full data would take about 16 CPU hours at the
measured 17,500 lines per CPU second): every authentication event whose
SOURCE user is either one of the red-team users or one of 2,000 other
users drawn with random.Random(20261204).sample from the sorted list of
users seen in the first 10,000,000 lines. Days = time // 86400.
Train window: days 0-29; scored: days 30-57 (Umbra's 30-day baselines).

Path: each auth line becomes an OCSF authentication event (class 3002:
user = source user, src host = source computer, dst host = destination
computer, logon type, auth type, status), then api.detect_events (the
endpoint engine's per-user daily records and the event-level engine).
Labels are read only after detection.

Measured (baseline, no ship criteria; the first run decides what to build):
1. red-team users with a case on a red-team day (or the next day) /
   red-team users active in the scored window (user recall);
2. red-team (user, day) pairs with a case / all red-team (user, day)
   pairs in the scored window;
3. cases per day overall and on non-red-team users (false-alert load),
   and alerts per day after the alert layer (one global cap);
4. which detectors fire on red-team users vs others.
