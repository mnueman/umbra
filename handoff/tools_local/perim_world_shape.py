"""Shape of the synthetic perimeter world's records (input data, not parity).
Checks subset consistency and per-domain attribute stability."""
import sys
from collections import Counter, defaultdict
sys.path.insert(0, ".")
from umbra_val.perimeter import generate_perimeter
w = generate_perimeter(20261130)
R = w["records"]
print("records", len(R), "kinds", dict(Counter(r.kind for r in R)))
pairs = [("net", "waf_404", "waf_req"), ("net", "waf_vuln", "waf_req"), ("net", "waf_fingerprint", "waf_req"),
         ("net", "dns_nx", "dns_q"), ("net", "dns_ptr", "dns_q"), ("net", "dns_axfr", "dns_q"),
         ("net", "smtp_unknown", "smtp_rcpt"), ("host", "dns_nx", "dns_q"), ("host", "dga_names", "dns_q"),
         ("host", "dns_long_labels", "dns_q"), ("host", "dns_uniq_parent_max", "dns_q"),
         ("dom", "px_dl_exe", "px_visits"), ("dom", "px_cred_form", "px_visits"),
         ("net", "waf_404", "waf_req_plus_bucket")]
for kind, a, b in pairs:
    bad = 0; n = 0
    for r in R:
        if r.kind != kind or not r.f.get(a):
            continue
        n += 1
        sup = r.f.get("waf_req", 0) + r.f.get("bucket_probe", 0) if b == "waf_req_plus_bucket" else r.f.get(b, 0)
        if r.f[a] > sup:
            bad += 1
    print(f"{kind}.{a} > {b}: {bad} of {n}")
# features present per kind, and value types
feat = defaultdict(Counter)
for r in R:
    for k, v in r.f.items():
        feat[(r.kind, k)][type(v).__name__] += 1
for (kind, k), c in sorted(feat.items()):
    vals = [r.f[k] for r in R if r.kind == kind and k in r.f]
    print(f"  {kind:5s} {k:22s} n={len(vals):6d} types={dict(c)} min={min(vals)} max={max(vals)}")
# string attrs: stability per key across days
for sk in ("age", "issuer", "tls_cn", "send_net", "resolved_net", "asn", "display", "age_acct"):
    per = defaultdict(set)
    for r in R:
        if sk in r.s:
            per[r.key].add(r.s[sk])
    multi = sum(1 for v in per.values() if len(v) > 1)
    ex = next(((k, sorted(v)[:4]) for k, v in per.items() if len(v) > 1), None)
    print(f"s.{sk}: keys {len(per)}, keys with >1 value {multi}, example {ex}")
# age vs day: does age increase with day?
ages = defaultdict(list)
for r in R:
    if r.kind == "dom" and "age" in r.s:
        ages[r.key].append((r.day, int(r.s["age"])))
inc = sum(1 for v in ages.values() if len(v) > 1 and all(b[1] - a[1] == b[0] - a[0] for a, b in zip(sorted(v), sorted(v)[1:])))
const = sum(1 for v in ages.values() if len(v) > 1 and len({x[1] for x in v}) == 1)
print("dom age series: total", sum(1 for v in ages.values() if len(v) > 1), "ages advance with day", inc, "constant", const)
print("world keys", sorted(k for k in w if k != "records"))
