"""P-D6PERF criterion 3 (PREREG-v14-ADDENDUM-23): per-command regex cost of
the Credential Access table vs the C2 table on benign command lines."""
import re
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from umbra_core import depth4 as D  # noqa: E402

CMDS = [r"C:\Program Files\App\bin\tool.exe --config C:\ProgramData\App\conf\settings.json --user u123 --mode sync --verbose " * 2,
        r"powershell.exe -nop -c Get-ChildItem C:\Users -Recurse | Out-File x.txt",
        "/usr/bin/python3 /opt/app/run.py --workers 8 --log /var/log/app.log"]
res = {}
for t in ("Command and Control", "Credential Access"):
    pats = [re.compile(r[2], re.I) for rows in D.TACTIC_TABLES[t][0].values() for r in rows]
    t0 = time.process_time()
    for _ in range(3000):
        for c in CMDS:
            for p in pats:
                p.search(c)
    res[t] = (time.process_time() - t0) * 1000 / 3000 / len(CMDS)
    print(t, round(res[t], 4), "ms per cmd,", len(pats), "patterns")
print("ratio", round(res["Credential Access"] / res["Command and Control"], 2))
