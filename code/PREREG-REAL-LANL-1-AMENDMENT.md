# Amendment to PREREG-REAL-LANL-1 (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written after reading ONLY the red-team label timestamps
(redteam.txt.gz), before any authentication data was read or any detection
ran.

Finding: all 749 red-team events (104 users) fall on days 1 to 29
(days 1, 2, 5-9, 12-15, 20-22, 26-29). The pre-registered windows (train
0-29, score 30-57) would put every attack in the TRAINING window and score
none: a meaningless benchmark.

Change (the standard LANL practice: learn normal from the red-team-free
later month): original days 30-57 are the training window and original
days 0-29 are scored, re-indexed so weekdays stay aligned (Umbra's
baselines are weekday-aware): new day = old day - 30 for old 30-57 (new
0-27); new day = old day + 33 for old 0-29 (new 33-62); train_days = 28,
n_days = 63; new days 28-32 are empty. Base date 2026-01-05 (a Monday)
stands in for new day 0. Everything else in PREREG-REAL-LANL-1 and
PREREG-P-AUTHGRAPH stands (selection, measures, dev/test user split by
sha256(user) first hex 0-7 / 8-f).
