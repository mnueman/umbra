"""One-off generator: revoked/deprecated ATT&CK IDs + revoked-by map from the
v19.2 STIX bundle. Run once; the output is checked in as attack_ids.py so
the harness never needs the 48MB bundle at runtime. Bundle sha256 must
match v19.2-counts provenance (f7eaf37f...)."""
import hashlib, json
from pathlib import Path
BUNDLE = Path("/home/hatch/workspace/goals/umbra-anomaly-triage-agents-daily-build/hidden_files/attack-stix-v19/enterprise-attack-19.2.json")
b = json.loads(BUNDLE.read_text())
print("bundle sha256:", hashlib.sha256(BUNDLE.read_bytes()).hexdigest())
objs = b["objects"]
def extid(o):
    for r in o.get("external_references", []):
        if r.get("source_name") == "mitre-attack":
            return r.get("external_id")
    return None
aps = [o for o in objs if o.get("type") == "attack-pattern"]
byid = {o["id"]: o for o in objs}
revoked = sorted(extid(o) for o in aps if o.get("revoked") and extid(o))
deprecated = sorted(extid(o) for o in aps if o.get("x_mitre_deprecated") and extid(o))
rev_by = {}
for r in objs:
    if r.get("type") == "relationship" and r.get("relationship_type") == "revoked-by":
        src, tgt = byid.get(r["source_ref"]), byid.get(r["target_ref"])
        if src and tgt and src.get("type") == "attack-pattern" and extid(src) and extid(tgt):
            rev_by[extid(src)] = extid(tgt)
out = {"bundle": "enterprise-attack-19.2.json",
       "bundle_sha256": hashlib.sha256(BUNDLE.read_bytes()).hexdigest(),
       "attack_version": "19.2",
       "revoked": revoked, "deprecated": deprecated, "revoked_by": rev_by}
Path("umbra_val/attack_ids.json").write_text(json.dumps(out, indent=2, sort_keys=True) + "\n")
print("revoked:", len(revoked), "deprecated:", len(deprecated), "revoked-by:", len(rev_by))
print("T1562.013 ->", rev_by.get("T1562.013"), "| T1070.001 ->", rev_by.get("T1070.001"),
      "| T1562.001 ->", rev_by.get("T1562.001"), "| T1562 ->", rev_by.get("T1562"))
