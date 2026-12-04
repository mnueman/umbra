"""Assemble umbra_core/depth4.py from the reviewed per-tactic tables.

v14 P-DEPTH4: Discovery, Lateral Movement, Collection, Impact.
v14 P-DEPTH5: + Command and Control (depth5_c2.py, depth5_fixes.py).
v14 P-DEPTH6: + Credential Access (depth6_credaccess.py)."""
import pprint
import runpy
import sys
import pathlib

TL = pathlib.Path(r"C:\Users\okori\umbra\tools_local")
out_path = pathlib.Path(sys.argv[1])
SOURCES = (("DISCOVERY", "depth4_discovery.py"), ("LATERAL", "depth4_lateral.py"),
           ("COLLECTION", "depth4_collection.py"), ("IMPACT", "depth4_impact.py"),
           ("C2", "depth5_c2.py"), ("CREDACCESS", "depth6_credaccess.py"))
tabs = {}
for key, fn in SOURCES:
    d = runpy.run_path(str(TL / fn))
    tabs[key] = {"V": dict(d["VARIANTS"]), "T": {k: list(v) for k, v in d["TWINS"].items()},
                 "S": dict(d["SKIPPED"])}
# P-DEPTH6: shared dual-tactic subs are claimed by Collection (ADDENDUM-21),
# not listed as Credential Access skips (SKIPPED is one global table).
for s in ("T1557.001", "T1557.002", "T1557.003", "T1557.004", "T1056.001", "T1056.002"):
    tabs["CREDACCESS"]["S"].pop(s)
# --- review decisions (pre-measurement, recorded in HANDOFF-NOTES) ---
# 1. anchor the T1518.002 vendor-sweep regex to PowerShell
v = tabs["DISCOVERY"]["V"]["T1518.002"]
v[0] = (v[0][0], v[0][1],
        r"^(powershell|pwsh)(\.exe)?\s.*\b(veeam|acronis|backup ?exec|commvault|arcserve)\|(veeam|acronis|backup ?exec|commvault|arcserve)\b",
        v[0][3])
# 2. T1496.004: the bedrock logging deletion is defense impairment, not
#    resource hijacking; the GPU-fleet variant alone is < 2 variants.
tabs["IMPACT"]["V"].pop("T1496.004")
tabs["IMPACT"]["T"].pop("T1496.004")
tabs["IMPACT"]["S"]["T1496.004"] = ("review: the Bedrock invocation-logging deletion "
    "variant is defense impairment, not resource hijacking, and the remaining GPU-fleet "
    "launch variant alone is below the 2-variant minimum (and is closer to T1496.001)")
# 3. order-independence fixes and new twins (depth4_fixes.py, depth5_fixes.py)
n_fixed = 0
for fixes_file in ("depth4_fixes.py", "depth5_fixes.py"):
    fx = runpy.run_path(str(TL / fixes_file))
    for (key, sub, vid), rx in fx["FIXES"].items():
        rows = tabs[key]["V"][sub]
        idx = [i for i, r in enumerate(rows) if r[0] == vid]
        assert len(idx) == 1, (key, sub, vid)
        i = idx[0]
        rows[i] = (rows[i][0], rows[i][1], rx, rows[i][3])
        n_fixed += 1
    for (key, sub), new_twins in fx["NEW_TWINS"].items():
        tabs[key]["T"][sub] = list(tabs[key]["T"][sub]) + new_twins
print("regex fixes applied", n_fixed)
# v14 P-D6PERF (PREREG-v14-ADDENDUM-23): anchor leading lookaheads per line.
n_anch = 0
for key in tabs:
    for sub_, rows in tabs[key]["V"].items():
        for i, r in enumerate(rows):
            if r[2].startswith("(?="):
                rows[i] = (r[0], r[1], "(?m)^" + r[2], r[3])
                n_anch += 1
print("anchored leading lookaheads", n_anch)
blocks = []
for key, _fn in SOURCES:
    for suffix, k in (("VARIANTS", "V"), ("TWINS", "T"), ("SKIPPED", "S")):
        body = pprint.pformat(dict(sorted(tabs[key][k].items())), width=100, sort_dicts=True)
        blocks.append(f"{key}_{suffix} = {body}\n")
tmpl = (TL / "depth4_core_template.py").read_text(encoding="utf-8")
assert tmpl.count("# @@TABLES@@") == 1
code = tmpl.replace("# @@TABLES@@", "# --- content tables (reviewed; see module docstring) ---\n"
                    + "\n".join(blocks)
                    + "\nSKIPPED = {**DISCOVERY_SKIPPED, **LATERAL_SKIPPED, **COLLECTION_SKIPPED, "
                      "**IMPACT_SKIPPED, **C2_SKIPPED, **CREDACCESS_SKIPPED}\n")
out_path.write_text(code, encoding="utf-8", newline="\n")
print({k: (len(t["V"]), sum(map(len, t["V"].values())), sum(map(len, t["T"].values())), len(t["S"]))
       for k, t in tabs.items()})
