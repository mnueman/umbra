import sys
from collections import Counter
sys.path.insert(0, ".")
from umbra_val.perimeter import generate_perimeter, FREEMAIL, WEB_SERVICES, CLOUD_STORAGE, WEBHOOK_SVC
w = generate_perimeter(20261130)
R = w["records"]
keys = Counter(r.key for r in R)
for d in list(FREEMAIL) + list(WEB_SERVICES) + [CLOUD_STORAGE, WEBHOOK_SVC]:
    print(d, "dom records:", keys.get("dom:" + d, 0))
print("acct services:", Counter(r.key.split(":", 1)[1].split("/")[0] for r in R if r.kind == "acct"))
print("snd domains:", Counter(r.key.split("@")[-1] for r in R if r.kind == "snd"))
print("dom keys with '/':", sum(1 for k in keys if k.startswith("dom:") and "/" in k))
print("dom subdomain-of-org examples:", [k for k in keys if k.startswith("dom:") and k.endswith(("umbracorp.com", "umbrapay.com"))][:8])
print("host key examples:", [k for k in keys if k.startswith("host:")][:3])
print("net key examples:", [k for k in keys if k.startswith("net:")][:3])
# Records with mail_in AND px_visits on same dom-day; ct + mail etc.
both = Counter()
for r in R:
    if r.kind == "dom":
        tags = tuple(sorted(x for x in ("mail_in", "px_visits", "ct_certs", "dns_dangling") if r.f.get(x)))
        both[tags] += 1
print("dom roles combos:", dict(both))
# string attrs per kind
sk = Counter((r.kind, k) for r in R for k in r.s)
print("s keys:", dict(sk))
print("secondaries", w["secondaries"], "phish_sim", w["phish_sim"], "tickets", w["tickets"][:2], "inventory n", len(w["inventory"]))
print("adversarial", str(w["adversarial"])[:300])
