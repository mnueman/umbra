"""Harness half of perimeter: the synthetic perimeter world (generator),
backtest, coverage measurement and gate tuning. Detection logic (PRec,
detector table, scoring, span cases, explain) lives in umbra_core.perimeter
and is re-exported here so existing harness imports keep working."""
from dataclasses import dataclass

from umbra_core import perimeter as _core

globals().update({k: v for k, v in vars(_core).items()
                  if not (k.startswith("__") and k.endswith("__"))})


@dataclass
class PRec(_core.PRec):
    """Harness PRec: the core record plus generator ground truth."""
    known_bad: bool = False
    sub: str = ""                 # ground-truth sub-technique (attack days)
    variant: str = ""
    campaign: str = ""
    benign_tag: str = ""


# ---------------------------------------------------------------------------
# World generation
# ---------------------------------------------------------------------------
class _World:
    def __init__(self, seed: int):
        self.rng = random.Random(seed)
        self.seed = seed
        self.recs: dict = {}
        self.campaigns: list = []
        self.tickets: list = []            # authorized pentest change tickets
        self.inventory: dict = {}          # org-owned domain -> day it entered inventory
        self.phish_sim: dict = {}          # sim domain -> (start, end)
        self.secondaries = ("192.0.2.0/24",)  # authorised AXFR clients (RFC 5936)
        self._net_pool = 0
        self.used = set()

    def rec(self, key: str, kind: str, day: int) -> PRec:
        r = self.recs.get((key, day))
        if r is None:
            r = PRec(key=key, kind=kind, day=day)
            self.recs[(key, day)] = r
        return r

    def new_net(self, prefix: int | None = None) -> str:
        self._net_pool += 1
        a = prefix if prefix is not None else 11 + self.rng.randrange(200)
        return f"{a}.{self.rng.randrange(256)}.{self.rng.randrange(256)}.0/24"

    def add(self, r: PRec, **kv):
        for k, v in kv.items():
            r.f[k] = r.f.get(k, 0) + v


def _ri(rng, lo, hi):
    return lo + rng.randrange(hi - lo + 1)


def _background(w: _World):
    rng = w.rng
    research = [w.new_net(prefix=71) for _ in range(14)]
    resolvers = [w.new_net(prefix=8) for _ in range(25)]
    relays = [w.new_net(prefix=40) for _ in range(30)]
    radiation_pool = [w.new_net() for _ in range(3000)]
    vendors = [f"vendor{i:02d}.example" for i in range(45)]
    newsletters = [f"news{i:02d}.example" for i in range(30)]
    popular = [f"site{i:03d}.example" for i in range(150)]
    similar_cos = ("umbrella-insurance.com", "umbracorporate-law.com", "umbra-design.com",
                   "umbrapaving.com")
    dormant_squats = ("umbracorp.co", "umbracrop.com", "umbrcorp.com")
    hosts = [f"ws-{i:03d}" for i in range(300)]
    backup_hosts = hosts[:5]
    dev_hosts = hosts[5:15]
    av_hosts = hosts[15:120]
    av_rollout = hosts[120:150]
    w.hosts = hosts
    w.victim_hosts = hosts[150:]
    vendor_net = {v: w.new_net(prefix=52) for v in vendors}
    w.vendor_net = vendor_net
    w.vendors = vendors
    for d in sorted(set(ORG_DOMAINS + ORG_OWNED_EXTRA)):
        w.inventory[d] = -1
    for day in range(N_DAYS):
        weekday = day % 7 < 5
        for n in research:
            r = w.rec(f"net:{n}", "net", day)
            w.add(r, fw_dst_ips=_ri(rng, 380, 512), fw_ports=_ri(rng, 20, 120),
                  waf_req=_ri(rng, 50, 300), waf_vuln=_ri(rng, 0, 12),
                  waf_fingerprint=_ri(rng, 0, 8), ua_scanner=1)
            r.waf_404 = 0
            w.add(r, waf_404=int(r.f["waf_req"] * 0.6))
            r.s["asn"] = "AS-research"
        for _ in range(120):
            n = radiation_pool[rng.randrange(len(radiation_pool))]
            r = w.rec(f"net:{n}", "net", day)
            w.add(r, fw_dst_ips=_ri(rng, 1, 6), fw_ports=_ri(rng, 1, 3))
            if rng.random() < 0.3:
                w.add(r, waf_req=_ri(rng, 1, 5), waf_404=_ri(rng, 1, 5))
            r.s.setdefault("asn", f"AS{rng.randrange(60000)}")
        for _ in range(6):   # opportunistic exploit spray (untargeted)
            n = radiation_pool[rng.randrange(len(radiation_pool))]
            r = w.rec(f"net:{n}", "net", day)
            w.add(r, fw_dst_ips=_ri(rng, 20, 80), fw_ports=_ri(rng, 1, 2),
                  waf_req=_ri(rng, 20, 90), waf_vuln=_ri(rng, 1, 4))
            w.add(r, waf_404=int(r.f["waf_req"] * 0.8))
            if rng.random() < 0.5:
                w.add(r, ua_scanner=1)
            r.s.setdefault("asn", f"AS{rng.randrange(60000)}")
        for n in resolvers:
            r = w.rec(f"net:{n}", "net", day)
            q = _ri(rng, 200, 2000)
            w.add(r, dns_q=q, dns_nx=int(q * (0.03 + 0.05 * rng.random())),
                  dns_ptr=_ri(rng, 0, 5))
        for _ in range(40):
            n = radiation_pool[rng.randrange(len(radiation_pool))]
            r = w.rec(f"net:{n}", "net", day)
            q = _ri(rng, 1, 20)
            w.add(r, dns_q=q, dns_nx=_ri(rng, 0, max(1, q // 4)))
        for n in relays:
            r = w.rec(f"net:{n}", "net", day)
            w.add(r, smtp_rcpt=_ri(rng, 50, 500), smtp_unknown=_ri(rng, 0, 3))
        for _ in range(30):  # spam nets: stale lists bounce
            n = radiation_pool[rng.randrange(len(radiation_pool))]
            r = w.rec(f"net:{n}", "net", day)
            rc = _ri(rng, 1, 20)
            w.add(r, smtp_rcpt=rc, smtp_unknown=_ri(rng, 0, min(8, rc)))
        # mail senders
        for v in vendors:
            if weekday and rng.random() < 0.7:
                r = w.rec(f"dom:{v}", "dom", day)
                w.add(r, mail_in=_ri(rng, 1, 30), mail_auth_pass=1)
                r.s.update(age=str(500 + (hash_int(v) % 5000)), send_net=vendor_net[v])
        for v in newsletters:
            if rng.random() < 0.4:
                r = w.rec(f"dom:{v}", "dom", day)
                w.add(r, mail_in=_ri(rng, 20, 400), mail_auth_pass=1)
                if hash_int(v) % 7 == 0:
                    w.add(r, mail_reply_mismatch=1)   # marketing platforms
                r.s.update(age=str(400 + hash_int(v) % 3000))
        for _ in range(_ri(rng, 30, 50)):   # customers writing in from freemail
            addr = f"user{rng.randrange(100000)}@{FREEMAIL[rng.randrange(3)]}"
            r = w.rec(f"snd:{addr}", "snd", day)
            w.add(r, mail_in=1, mail_auth_pass=1)
            r.s["display"] = f"Customer {rng.randrange(10000)}"
        for _ in range(2):   # new legit sender domains (old registrations)
            d = f"newco{rng.randrange(100000)}.example"
            r = w.rec(f"dom:{d}", "dom", day)
            w.add(r, mail_in=_ri(rng, 1, 5), mail_auth_pass=1)
            r.s["age"] = str(_ri(rng, 365, 4000))
        if day % 3 == 0:     # young but legit sender domains (startups, campaigns)
            d = f"launch{rng.randrange(100000)}.example"
            r = w.rec(f"dom:{d}", "dom", day)
            w.add(r, mail_in=_ri(rng, 1, 3), mail_auth_pass=1)
            r.s["age"] = str(_ri(rng, 3, 30))
            r.benign_tag = "young_legit_sender"
        # CT feed (brand-keyword monitor): org renewals, similar companies, dormant squats
        if day % 5 == 0:
            for d in ORG_DOMAINS:
                r = w.rec(f"dom:{d}", "dom", day)
                w.add(r, ct_certs=1)
                r.s.update(age="4000", issuer="OrgCA")
        if rng.random() < 0.6:
            d = similar_cos[rng.randrange(len(similar_cos))]
            r = w.rec(f"dom:{d}", "dom", day)
            w.add(r, ct_certs=1)
            r.s.update(age=str(800 + hash_int(d) % 2000), issuer=FREE_CA)
        if rng.random() < 0.15:
            d = dormant_squats[rng.randrange(len(dormant_squats))]
            r = w.rec(f"dom:{d}", "dom", day)
            w.add(r, ct_certs=1)
            r.s.update(age=str(700 + hash_int(d) % 900), issuer=FREE_CA)
            r.benign_tag = "dormant_squat"
        # proxy destinations
        for p in popular:
            if rng.random() < 0.8:
                r = w.rec(f"dom:{p}", "dom", day)
                w.add(r, px_visits=_ri(rng, 20, 2000), px_hosts=_ri(rng, 5, 250))
                r.s["age"] = str(2000 + hash_int(p) % 6000)
        for _ in range(60):
            d = f"tail{rng.randrange(400000)}.example"
            r = w.rec(f"dom:{d}", "dom", day)
            w.add(r, px_visits=_ri(rng, 1, 6), px_hosts=1)
            young = rng.random() < 0.08
            r.s["age"] = str(_ri(rng, 2, 31) if young else _ri(rng, 60, 6000))
            if young and rng.random() < 0.2:
                w.add(r, px_search_ref=1)
            if rng.random() < 0.05:
                w.add(r, px_dl_exe=1)
        for v in vendors[:10]:          # software downloads from vendors
            if rng.random() < 0.3:
                r = w.rec(f"dom:{v}", "dom", day)
                w.add(r, px_visits=_ri(rng, 1, 10), px_hosts=1, px_dl_exe=1)
        if weekday and rng.random() < 0.5:   # IT admins pull dual-use tools from vendor
            r = w.rec("dom:remotetool.example", "dom", day)
            w.add(r, px_visits=_ri(rng, 1, 3), px_hosts=1, px_dl_tool=1)
            r.s["age"] = "3650"
        for _ in range(_ri(rng, 8, 20)):  # colleagues sharing files on web services
            svc = WEB_SERVICES[rng.randrange(len(WEB_SERVICES))]
            acct = f"{svc}/a{rng.randrange(1000000)}"
            r = w.rec(f"acct:{acct}", "acct", day)
            w.add(r, px_visits=_ri(rng, 1, 5), px_hosts=_ri(rng, 1, 3))
            if rng.random() < 0.3:
                w.add(r, px_dl_doc=1)
        r = w.rec("dom:partner-vpn.example", "dom", day)   # partner appliance, self-signed
        w.add(r, px_visits=_ri(rng, 3, 30), px_hosts=_ri(rng, 1, 5), tls_self_signed=1)
        r.s.update(age="2500", tls_cn="vpn.partner.example")
        # internal hosts (resolver + egress)
        for h in hosts:
            r = w.rec(f"host:{h}", "host", day)
            q = _ri(rng, 500, 5000)
            w.add(r, dns_q=q, dns_txt=int(q * 0.01), dns_nx=_ri(rng, 5, 60),
                  dns_uniq_parent_max=_ri(rng, 5, 50),
                  cloud_mb=_ri(rng, 0, 50), tor_conns=0)
            r.f["dns_entropy"] = round(2.8 + 0.6 * rng.random(), 3)
            r.f["beacon_regular"] = round(0.2 * rng.random(), 3)
            if h in backup_hosts:
                w.add(r, cloud_mb=_ri(rng, 2000, 20000))
            if h in dev_hosts:
                w.add(r, webhook_posts=_ri(rng, 5, 60))
            if h in av_hosts or (h in av_rollout and day >= 50):
                w.add(r, dns_txt=_ri(rng, 300, 900),
                      dns_uniq_parent_max=_ri(rng, 300, 900))
                r.f["dns_entropy"] = round(3.9 + 0.3 * rng.random(), 3)
                if h in av_rollout and day >= 50:
                    r.benign_tag = "av_rollout"

    # Hard benign confounders (test window)
    # (1) authorized pentest, ticketed, day 41-42.
    pn = w.new_net(prefix=100)
    w.tickets.append({"ticket": "CHG-4471", "net": pn, "start": 41, "end": 42})
    for day in (41, 42):
        r = w.rec(f"net:{pn}", "net", day)
        w.add(r, fw_dst_ips=_ri(rng, 300, 500), fw_ports=_ri(rng, 200, 1000),
              waf_req=_ri(rng, 500, 2000), waf_vuln=_ri(rng, 30, 90),
              dns_q=_ri(rng, 200, 900), host_header_org=1)
        w.add(r, waf_404=int(r.f["waf_req"] * 0.7), dns_nx=int(r.f["dns_q"] * 0.6))
        r.benign_tag = "pentest"
    # (2) org registers a new domain day 37; inventory catches up day 39.
    od = "umbracorp-events.com"
    w.inventory[od] = 39
    for day, kv in ((37, {"ct_certs": 1}), (38, {"px_visits": 40, "px_hosts": 22}),
                    (39, {"px_visits": 60, "px_hosts": 30})):
        r = w.rec(f"dom:{od}", "dom", day)
        w.add(r, **kv)
        r.s.update(age=str(day - 36), issuer=FREE_CA)
        r.benign_tag = "org_owned_lag"
    # (3) security team phishing simulation, registered in the sim registry.
    sd = "umbrac0rp-hr.com"
    w.phish_sim[sd] = (44, 48)
    for day, kv in ((44, {"ct_certs": 1}),
                    (47, {"mail_in": 290, "mail_auth_pass": 1, "mail_cred_link": 1,
                          "mail_info_request": 1}),
                    (47, {"px_visits": 60, "px_hosts": 55, "px_cred_form": 1})):
        r = w.rec(f"dom:{sd}", "dom", day)
        w.add(r, **kv)
        r.s.update(age=str(day - 43), issuer=FREE_CA)
        r.benign_tag = "phish_sim"
    # (4) a real customer whose name matches an executive (no request).
    r = w.rec(f"snd:dana.whitfield77@{FREEMAIL[0]}", "snd", 44)
    w.add(r, mail_in=1, mail_auth_pass=1)
    r.s["display"] = EXECS[0]
    r.benign_tag = "name_collision"
    # (5) user typos into a parked typo domain (no payload, no form).
    r = w.rec("dom:umbracrop.com", "dom", 52)
    w.add(r, px_visits=2, px_hosts=1)
    r.s["age"] = "1100"
    r.benign_tag = "typo_visit"


def hash_int(s: str) -> int:
    return int(hashlib.sha256(s.encode()).hexdigest()[:8], 16)


# ---------------------------------------------------------------------------
# Attack variants. Each (sub, variant) is one campaign instance with its own
# actors; every touched actor-day is known-bad. "lone" variants are the
# single-channel shape of the sub and are EXPECTED to be missed by the
# 2-channel corroboration rule; they are measured, not dropped.
# ---------------------------------------------------------------------------
def _mark(r: PRec, sub: str, variant: str, camp: str):
    r.known_bad, r.sub, r.variant, r.campaign = True, sub, variant, camp


def _attack(w: _World, sub: str, variant: str, day: int, camp: str):
    rng = w.rng
    net = w.new_net()
    asn = f"AS{rng.randrange(60000)}"
    brand = ORG_BRANDS[rng.randrange(len(ORG_BRANDS))]
    keys = []

    def N(d=day, n=net):
        r = w.rec(f"net:{n}", "net", d)
        r.s["asn"] = asn
        _mark(r, sub, variant, camp)
        keys.append(r.key)
        return r

    def D(name, d=day, age=None):
        r = w.rec(f"dom:{name}", "dom", d)
        r.s["age"] = str(age if age is not None else _ri(rng, 1, 20))
        r.s["resolved_net"] = net
        _mark(r, sub, variant, camp)
        keys.append(r.key)
        return r

    def H(h, d=day):
        r = w.rec(f"host:{h}", "host", d)
        _mark(r, sub, variant, camp)
        keys.append(r.key)
        return r

    def look(m):
        for _ in range(50):
            d = lookalike(brand, m, rng)
            if _ > 3:
                tlds = ("co", "net", "io", "app", "online", "site", "xyz", "info", "biz", "shop",
                        "top", "live", "cc", "me", "pro")
                d = d.rsplit(".", 1)[0] + "." + tlds[rng.randrange(len(tlds))]
            if d not in w.used and d not in w.inventory and d not in w.phish_sim \
                    and f"dom:{d}" not in {k for k, _ in w.recs}:
                w.used.add(d)
                return d
        raise RuntimeError("no free lookalike")
    s, v = sub, variant
    # --- Reconnaissance ---------------------------------------------------
    if s == "T1595.001":
        if v == "lone":
            w.add(N(), fw_dst_ips=_ri(rng, 400, 512), fw_ports=_ri(rng, 2, 6))
        elif v == "sweep_dns":
            w.add(N(), fw_dst_ips=_ri(rng, 300, 512), fw_ports=_ri(rng, 3, 8),
                  dns_q=_ri(rng, 300, 800), dns_ptr=_ri(rng, 200, 500))
        else:  # slow: 4 days at a quarter rate, PTR on the last day
            for k in range(4):
                r = N(day + k)
                w.add(r, fw_dst_ips=_ri(rng, 90, 130), fw_ports=_ri(rng, 2, 4))
            w.add(N(day + 3), dns_q=_ri(rng, 100, 300), dns_ptr=_ri(rng, 100, 256))
    elif s == "T1595.002":
        if v == "lone":
            w.add(N(), waf_req=_ri(rng, 5, 12), waf_vuln=_ri(rng, 3, 6), host_header_org=1)
        elif v == "scanner_ua":
            r = N()
            w.add(r, waf_req=_ri(rng, 800, 3000), waf_vuln=_ri(rng, 60, 200), ua_scanner=1,
                  host_header_org=1, dns_q=_ri(rng, 100, 400))
            w.add(r, waf_404=int(r.f["waf_req"] * 0.7), dns_nx=int(r.f["dns_q"] * 0.5))
        else:  # browser UA spoof, low rate, plus subdomain resolution
            r = N()
            w.add(r, waf_req=_ri(rng, 60, 150), waf_vuln=_ri(rng, 15, 40), host_header_org=1,
                  dns_q=_ri(rng, 150, 400))
            w.add(r, dns_nx=int(r.f["dns_q"] * 0.6))
    elif s == "T1595.003":
        if v == "lone":
            r = N()
            w.add(r, waf_req=_ri(rng, 3000, 8000), host_header_org=1)
            w.add(r, waf_404=int(r.f["waf_req"] * 0.95))
        elif v == "dirbust_dns":
            r = N()
            w.add(r, waf_req=_ri(rng, 2000, 6000), host_header_org=1, dns_q=_ri(rng, 400, 1200))
            w.add(r, waf_404=int(r.f["waf_req"] * 0.9), dns_nx=int(r.f["dns_q"] * 0.85))
        else:  # cloud bucket-name brute force + org DNS lookups
            w.add(N(), bucket_probe=_ri(rng, 200, 900), dns_q=_ri(rng, 200, 500),
                  dns_nx=_ri(rng, 150, 400))
    elif s == "T1590.002":
        if v == "axfr":
            w.add(N(), dns_axfr=_ri(rng, 1, 4), dns_q=_ri(rng, 20, 80), fw_dst_ips=_ri(rng, 30, 120),
                  fw_ports=_ri(rng, 2, 5))
        elif v == "lone":
            r = N()
            w.add(r, dns_q=_ri(rng, 3000, 9000))
            w.add(r, dns_nx=int(r.f["dns_q"] * 0.92))
        else:  # slow enumeration over 5 days with a web touch on day 4
            for k in range(5):
                r = N(day + k)
                w.add(r, dns_q=_ri(rng, 300, 700))
                w.add(r, dns_nx=int(r.f["dns_q"] * 0.85))
            w.add(N(day + 4), waf_req=_ri(rng, 40, 120), host_header_org=1, waf_fingerprint=_ri(rng, 10, 30))
    elif s == "T1590.004":
        if v == "lone":
            w.add(N(), ttl_probe=_ri(rng, 300, 900))
        elif v == "trace_ptr":
            w.add(N(), ttl_probe=_ri(rng, 300, 900), dns_q=_ri(rng, 100, 300), dns_ptr=_ri(rng, 100, 300))
        else:
            w.add(N(), ttl_probe=_ri(rng, 120, 300), fw_dst_ips=_ri(rng, 120, 250), fw_ports=_ri(rng, 1, 3),
                  dns_q=_ri(rng, 80, 200), dns_ptr=_ri(rng, 60, 200))
    elif s == "T1590.005":
        if v == "lone":
            w.add(N(), dns_q=_ri(rng, 512, 900), dns_ptr=_ri(rng, 480, 512))
        elif v == "ptr_scan":
            w.add(N(), dns_q=_ri(rng, 300, 700), dns_ptr=_ri(rng, 250, 512),
                  fw_dst_ips=_ri(rng, 200, 512), fw_ports=_ri(rng, 2, 6))
        else:  # distributed: 4 sibling nets in one ASN, a quarter each, plus web
            for i in range(4):
                n = net if i == 0 else w.new_net()
                w.add(N(n=n), dns_q=_ri(rng, 80, 160), dns_ptr=_ri(rng, 64, 128),
                      waf_req=_ri(rng, 20, 60), waf_fingerprint=_ri(rng, 8, 20), host_header_org=1)
    elif s == "T1589.002":
        if v == "rcpt_harvest":
            w.add(N(), smtp_rcpt=_ri(rng, 300, 1500), smtp_unknown=_ri(rng, 250, 1400),
                  dns_q=_ri(rng, 30, 80))
            r = w.rec(f"net:{net}", "net", day)
            w.add(r, dns_mx=_ri(rng, 10, 40))
        elif v == "vrfy":
            w.add(N(), smtp_vrfy=_ri(rng, 50, 400), smtp_rcpt=_ri(rng, 5, 20),
                  smtp_unknown=_ri(rng, 3, 15), fw_dst_ips=_ri(rng, 10, 40), fw_ports=_ri(rng, 3, 8))
        else:  # lone slow harvest: plausible names, 3 days
            for k in range(3):
                w.add(N(day + k), smtp_rcpt=_ri(rng, 40, 80), smtp_unknown=_ri(rng, 30, 60))
    elif s == "T1592.002":
        if v == "lone":
            w.add(N(), waf_req=_ri(rng, 100, 300), waf_fingerprint=_ri(rng, 60, 200), host_header_org=1)
        elif v == "fp_dns":
            w.add(N(), waf_req=_ri(rng, 100, 300), waf_fingerprint=_ri(rng, 60, 200), host_header_org=1,
                  dns_q=_ri(rng, 200, 600), dns_nx=_ri(rng, 150, 450))
        else:
            for i in range(3):
                n = net if i == 0 else w.new_net()
                w.add(N(n=n), waf_req=_ri(rng, 40, 90), waf_fingerprint=_ri(rng, 25, 60),
                      host_header_org=1, dns_q=_ri(rng, 60, 120), dns_nx=_ri(rng, 40, 100))
    elif s in ("T1598.001", "T1598.002", "T1598.003", "T1566.001", "T1566.002", "T1566.003"):
        method = {"typo": "omission", "homoglyph": "homoglyph", "combo": "combosquat",
                  "lone": "transposition"}[v]
        dom = look(method)
        reg = day - _ri(rng, 2, 6)
        if v != "lone":
            r = D(dom, d=reg, age=1)
            w.add(r, ct_certs=1)
            r.s["issuer"] = FREE_CA
        r = D(dom, d=day, age=day - reg + 1)
        n_rcpt = _ri(rng, 3, 25)
        w.add(r, mail_in=n_rcpt, mail_auth_pass=1 if rng.random() < 0.7 else 0)
        if s == "T1598.001" or s == "T1566.003":
            w.add(r, mail_via_service=1)
        if s.startswith("T1598"):
            w.add(r, mail_info_request=1)
            if s == "T1598.002":
                w.add(r, mail_attach_form=1)
            if s == "T1598.003":
                w.add(r, mail_cred_link=1)
        else:
            if s == "T1566.001":
                w.add(r, mail_attach_macro=1)
            if s == "T1566.002":
                w.add(r, mail_payload_link=1)
        if v != "lone":
            r2 = D(dom, d=day, age=day - reg + 1)
            w.add(r2, px_visits=_ri(rng, 2, 10), px_hosts=_ri(rng, 1, 6))
            if s == "T1598.003":
                w.add(r2, px_cred_form=1)
            if s == "T1566.002":
                w.add(r2, px_dl_exe=1)
    # --- Resource Development ---------------------------------------------
    elif s == "T1583.001":
        method = {"typo": "addition", "idn": "idn", "combo": "combosquat", "lone": "tldswap"}[v]
        dom = look(method)
        reg = day - _ri(rng, 1, 4)
        r = D(dom, d=reg, age=1)
        w.add(r, ct_certs=1)
        r.s["issuer"] = FREE_CA
        if v == "typo":
            w.add(D(dom, d=day, age=day - reg + 1), mail_in=_ri(rng, 2, 8), mail_auth_pass=1)
        elif v == "idn":
            w.add(D(dom, d=day, age=day - reg + 1), px_visits=_ri(rng, 2, 8), px_hosts=_ri(rng, 1, 4))
        elif v == "combo":
            w.add(D(dom, d=day, age=day - reg + 1), mail_in=_ri(rng, 2, 8), px_visits=_ri(rng, 1, 5),
                  px_hosts=_ri(rng, 1, 3))
    elif s == "T1583.006":
        svc = WEB_SERVICES[{"fileshare": 0, "paste": 1, "form": 2, "lone": 3}[v]]
        acct = f"acct:{svc}/x{rng.randrange(10**7)}"
        r = w.rec(acct, "acct", day)
        _mark(r, s, v, camp)
        keys.append(acct)
        w.add(r, px_visits=_ri(rng, 2, 12), px_hosts=_ri(rng, 2, 8))
        if v == "fileshare":
            w.add(r, px_dl_exe=1, mail_linked_new_sender=1)
        elif v == "paste":
            w.add(r, px_script_fetch=1, mail_linked_new_sender=1)
        elif v == "form":
            w.add(r, px_cred_form=1, mail_linked_new_sender=1)
        else:
            w.add(r, px_dl_doc=1)
    elif s == "T1583.008":
        dom = look("combosquat" if v != "lone" else "hyphenation")
        r = D(dom, age=_ri(rng, 2, 15))
        w.add(r, px_visits=_ri(rng, 1, 6), px_hosts=_ri(rng, 1, 4), px_ad_redirect=1)
        if v == "dl_exe":
            w.add(r, px_dl_exe=1)
        elif v == "dl_tool":
            w.add(r, px_dl_tool=1)
        if v != "lone":
            rr = D(dom, d=day - 1, age=_ri(rng, 1, 14))
            w.add(rr, ct_certs=1)
            rr.s["issuer"] = FREE_CA
    elif s == "T1584.001":
        sub_dom = {"bucket": "assets", "app": "promo", "cname": "careers", "lone": "old-blog"}[v]
        dom = f"{sub_dom}.{ORG_DOMAINS[0]}"
        r = D(dom, age=4000)
        w.add(r, dns_dangling=1)
        if v != "lone":
            w.add(r, ct_certs=1, px_visits=_ri(rng, 5, 40), px_hosts=_ri(rng, 3, 20))
            r.s["issuer"] = FREE_CA
            if v == "app":
                w.add(r, px_cred_form=1)
            if v == "cname":
                w.add(r, px_script_fetch=1)
    elif s == "T1585.002":
        local = {"exec_free": "dana.whitfield.ceo", "reply_free": "m.oyelaran.office",
                 "lone": "p.raman.exec", "look": "t.lindqvist"}[v]
        key = f"snd:{local}@{FREEMAIL[rng.randrange(3)]}"
        r = w.rec(key, "snd", day)
        _mark(r, s, v, camp)
        keys.append(key)
        w.add(r, mail_in=_ri(rng, 1, 3), mail_auth_pass=1)
        r.s["display"] = EXECS[{"exec_free": 0, "reply_free": 1, "lone": 2, "look": 3}[v]]
        r.s["age_acct"] = str(_ri(rng, 1, 10))
        if v in ("exec_free", "reply_free", "look"):
            w.add(r, mail_payment_lang=1)
        if v == "reply_free":
            w.add(r, mail_reply_mismatch=1)
        if v == "look":
            w.add(r, mail_reply_mismatch=1, mail_info_request=1)
    elif s == "T1586.002":
        free = [x for x in w.vendors[10:] if x not in w.used]
        vend = free[rng.randrange(len(free))]
        w.used.add(vend)
        r = w.rec(f"dom:{vend}", "dom", day)
        _mark(r, s, v, camp)
        keys.append(r.key)
        r.s.update(age=str(500 + hash_int(vend) % 5000), send_net=w.new_net())
        w.add(r, mail_in=_ri(rng, 1, 4), mail_auth_pass=1)
        if v in ("bank_change", "reply_to"):
            w.add(r, mail_payment_lang=1)
        if v == "reply_to":
            w.add(r, mail_reply_mismatch=1)
        if v == "link":
            w.add(r, mail_cred_link=1, px_visits=_ri(rng, 1, 5), px_hosts=_ri(rng, 1, 4))
    elif s == "T1587.003":
        dom = look({"self_cn": "combosquat", "ip_cn": "omission", "lone": "hyphenation"}[v])
        r = D(dom)
        w.add(r, px_visits=_ri(rng, 2, 10), px_hosts=_ri(rng, 1, 5), tls_self_signed=1)
        r.s["tls_cn"] = dom if v != "ip_cn" else f"{ORG_BRANDS[0]}.com"
        if v != "lone":
            w.add(r, px_cred_form=1 if v == "self_cn" else 0, px_dl_exe=1 if v == "ip_cn" else 0)
    elif s == "T1588.004":
        dom = look({"typo": "omission", "combo": "combosquat", "lone": "homoglyph"}[v])
        reg = day - _ri(rng, 1, 3)
        r = D(dom, d=reg, age=1)
        w.add(r, ct_certs=_ri(rng, 1, 3))
        r.s["issuer"] = FREE_CA
        if v != "lone":
            w.add(D(dom, d=day, age=day - reg + 1), px_visits=_ri(rng, 1, 6), px_hosts=_ri(rng, 1, 4),
                  tls_sni_match=1)
    elif s.startswith("T1608."):
        y = s.split(".")[1]
        method = ("omission", "combosquat", "homoglyph")[_ri(rng, 0, 2)]
        dom = look(method) if v != "lone" else f"cdn{rng.randrange(10**6)}.example"
        r = D(dom, age=_ri(rng, 1, 20))
        w.add(r, px_visits=_ri(rng, 1, 8), px_hosts=_ri(rng, 1, 5))
        feat = {"001": "px_dl_exe", "002": "px_dl_tool", "003": "tls_sni_match",
                "004": "px_script_fetch", "005": "px_cred_form", "006": "px_search_ref"}[y]
        w.add(r, **{feat: 1})
        if y == "004":
            w.add(r, px_injected=1)
        if v == "staged":   # staged in advance: cert the day before
            rr = D(dom, d=day - 1, age=1)
            w.add(rr, ct_certs=1)
            rr.s["issuer"] = FREE_CA
        if v == "mailed":   # also delivered by mail the same day
            w.add(r, mail_in=_ri(rng, 2, 10), mail_auth_pass=1)
    # --- C2 and Exfiltration (internal hosts) ------------------------------
    elif s in ("T1071.004", "T1568.002", "T1090.003", "T1102.002", "T1048.002",
               "T1567.002", "T1567.004"):
        free = [x for x in w.victim_hosts if x not in w.used]
        h = free[rng.randrange(len(free))]
        w.used.add(h)
        span = 3 if v == "slow" else 1
        for k in range(span):
            r = H(h, day + k)
            scale = 0.4 if v == "slow" else 1.0
            if s == "T1071.004":
                w.add(r, dns_txt=int(scale * _ri(rng, 800, 3000)),
                      dns_uniq_parent_max=int(scale * _ri(rng, 800, 3000)))
                r.f["dns_entropy"] = round(4.3 + 0.4 * rng.random(), 3)
                r.f["dns_long_labels"] = _ri(rng, 200, 1500)
                if v != "lone":
                    w.add(r, egress_new_dst=_ri(rng, 1, 3))
                    r.f["beacon_regular"] = round(0.85 + 0.1 * rng.random(), 3)
            elif s == "T1568.002":
                w.add(r, dns_nx=int(scale * _ri(rng, 400, 2000)), dga_names=int(scale * _ri(rng, 300, 1500)))
                if v != "lone":
                    w.add(r, egress_new_dst=_ri(rng, 1, 4))
                    r.f["beacon_regular"] = round(0.8 + 0.15 * rng.random(), 3)
            elif s == "T1090.003":
                w.add(r, tor_conns=_ri(rng, 20, 200))
                if v != "lone":
                    w.add(r, dns_nx=_ri(rng, 80, 200), px_connect_fail=_ri(rng, 10, 50))
            elif s == "T1102.002":
                r.f["beacon_regular"] = round(0.85 + 0.1 * rng.random(), 3)
                w.add(r, websvc_new_acct=1)
                if v != "lone":
                    w.add(r, egress_new_dst=_ri(rng, 1, 2), dns_txt=_ri(rng, 100, 300))
            elif s == "T1048.002":
                w.add(r, sftp_new_dst_mb=int(scale * _ri(rng, 500, 5000)))
                if v != "lone":
                    w.add(r, egress_new_dst=_ri(rng, 1, 2), dns_nx=_ri(rng, 50, 150))
            elif s == "T1567.002":
                w.add(r, cloud_mb=int(scale * _ri(rng, 3000, 15000)), cloud_new_acct=1)
                if v != "lone":
                    w.add(r, egress_new_dst=1, px_connect_fail=_ri(rng, 5, 20))
            elif s == "T1567.004":
                w.add(r, webhook_posts=int(scale * _ri(rng, 200, 900)), webhook_new=1)
                if v != "lone":
                    r.f["beacon_regular"] = round(0.8 + 0.15 * rng.random(), 3)
                    w.add(r, egress_new_dst=1)
    return sorted(set(keys))


VARIANTS = {
    "T1595.001": ("lone", "sweep_dns", "slow"),
    "T1595.002": ("lone", "scanner_ua", "spoof_ua"),
    "T1595.003": ("lone", "dirbust_dns", "bucket"),
    "T1590.002": ("axfr", "lone", "slow_enum"),
    "T1590.004": ("lone", "trace_ptr", "trace_sweep"),
    "T1590.005": ("lone", "ptr_scan", "distributed"),
    "T1589.002": ("rcpt_harvest", "vrfy", "lone"),
    "T1592.002": ("lone", "fp_dns", "distributed"),
    "T1598.001": ("typo", "homoglyph", "lone"),
    "T1598.002": ("typo", "combo", "lone"),
    "T1598.003": ("typo", "homoglyph", "lone"),
    "T1583.001": ("typo", "idn", "combo", "lone"),
    "T1583.006": ("fileshare", "paste", "form", "lone"),
    "T1583.008": ("dl_exe", "dl_tool", "lone"),
    "T1584.001": ("bucket", "app", "cname", "lone"),
    "T1585.002": ("exec_free", "reply_free", "look", "lone"),
    "T1586.002": ("bank_change", "reply_to", "link"),
    "T1587.003": ("self_cn", "ip_cn", "lone"),
    "T1588.004": ("typo", "combo", "lone"),
    "T1608.001": ("staged", "mailed", "lone"),
    "T1608.002": ("staged", "mailed", "lone"),
    "T1608.003": ("staged", "mailed", "lone"),
    "T1608.004": ("staged", "mailed", "lone"),
    "T1608.005": ("staged", "mailed", "lone"),
    "T1608.006": ("staged", "mailed", "lone"),
    "T1566.001": ("typo", "combo", "lone"),
    "T1566.002": ("typo", "homoglyph", "lone"),
    "T1566.003": ("typo", "combo", "lone"),
    "T1071.004": ("loud", "slow", "lone"),
    "T1568.002": ("loud", "slow", "lone"),
    "T1090.003": ("loud", "slow", "lone"),
    "T1102.002": ("loud", "slow", "lone"),
    "T1048.002": ("loud", "slow", "lone"),
    "T1567.002": ("loud", "slow", "lone"),
    "T1567.004": ("loud", "slow", "lone"),
}


def generate_perimeter(seed: int) -> dict:
    w = _World(seed + PERIM_SEED_OFFSET)
    _background(w)
    # Campaign schedule: every (sub, variant) once, on a test day drawn from
    # the world rng (days 33-55 so multi-day variants stay inside 30-59).
    for sub in sorted(VARIANTS):
        for v in VARIANTS[sub]:
            day = _ri(w.rng, 33, 55)
            camp = f"{sub}:{v}"
            keys = _attack(w, sub, v, day, camp)
            w.campaigns.append({"campaign": camp, "sub": sub, "variant": v,
                                "day": day, "keys": keys,
                                "tactic": tactic_of(sub)})
    # Adversarial instances (never claim coverage; they test the code-bound
    # explanations): a scan during the pentest window from a NON-ticketed
    # net, and a lookalike one edit away from the phishing-sim domain.
    adv = []
    n = w.new_net(prefix=100)
    for day in (41, 42):
        r = w.rec(f"net:{n}", "net", day)
        w.add(r, fw_dst_ips=_ri(w.rng, 300, 500), fw_ports=_ri(w.rng, 100, 400),
              waf_req=_ri(w.rng, 400, 1500), waf_vuln=_ri(w.rng, 20, 60),
              dns_q=_ri(w.rng, 200, 600), host_header_org=1)
        w.add(r, waf_404=int(r.f["waf_req"] * 0.7), dns_nx=int(r.f["dns_q"] * 0.6))
        _mark(r, "T1595.002", "pentest_mimic", "ADV:pentest_mimic")
    adv.append({"campaign": "ADV:pentest_mimic", "keys": [f"net:{n}"], "day": 41})
    d = "umbrac0rp-hr.co"
    for day, kv in ((45, {"ct_certs": 1}),
                    (47, {"mail_in": 40, "mail_auth_pass": 0, "mail_cred_link": 1,
                          "mail_info_request": 1, "px_visits": 12, "px_hosts": 9,
                          "px_cred_form": 1})):
        r = w.rec(f"dom:{d}", "dom", day)
        w.add(r, **kv)
        r.s.update(age=str(day - 44), issuer=FREE_CA)
        _mark(r, "T1598.003", "sim_twin", "ADV:sim_twin")
    adv.append({"campaign": "ADV:sim_twin", "keys": [f"dom:{d}"], "day": 45})
    recs = [w.recs[k] for k in sorted(w.recs, key=lambda k: (k[1], k[0]))]
    return {"records": recs, "campaigns": w.campaigns, "adversarial": adv,
            "tickets": w.tickets, "inventory": w.inventory,
            "phish_sim": w.phish_sim, "secondaries": w.secondaries,
            "seed": seed + PERIM_SEED_OFFSET}




def backtest(world: dict, cases: list) -> dict:
    recs = {(r.key, r.day): r for r in world["records"]}
    bad_days = {(r.key, r.day) for r in world["records"] if r.known_bad and r.day >= TRAIN_DAYS}
    # A case is a true positive when its risk window holds a finding from a
    # known-bad day of that actor (a slow variant can surface the day after
    # its last bad day; that analyst is looking at the attack). Latency is
    # the case day minus the campaign's first bad day.
    def bad_campaigns(c):
        return sorted({recs[(c["key"], f[3])].campaign for f in c["findings"]
                       if (c["key"], f[3]) in bad_days})
    camps_of = [bad_campaigns(c) for c in cases]
    tp = sum(1 for cc in camps_of if cc)
    n = len(cases)
    verdicts = [explain(c, world, recs[(c["key"], c["day"])]) for c in cases]
    false_benign = sum(1 for cc, v in zip(camps_of, verdicts)
                       if cc and v["verdict"] == "benign_explained")
    camp_rows = []
    for cp in world["campaigns"] + [dict(a, sub="ADV", variant=a["campaign"]) for a in world["adversarial"]]:
        kd = sorted((k, d) for (k, d) in bad_days if k in cp["keys"]
                    and recs[(k, d)].campaign == cp["campaign"])
        first = min((d for _, d in kd), default=None)
        hits = [c for c, cc in zip(cases, camps_of) if cp["campaign"] in cc]
        caught_sub = any(cp["sub"] in {f[1] for f in c["findings"]
                                        if (c["key"], f[3]) in bad_days
                                        and recs[(c["key"], f[3])].campaign == cp["campaign"]}
                         for c in hits)
        lat = min((c["served_day"] - first for c in hits), default=None)
        camp_rows.append({"campaign": cp["campaign"], "sub": cp["sub"], "variant": cp["variant"],
                          "bad_days": len(kd), "cases": len(hits), "latency_days": lat,
                          "recalled": bool(hits), "recalled_with_sub": caught_sub})
    real = [r for r in camp_rows if r["sub"] != "ADV"]
    by_tactic = defaultdict(lambda: [0, 0])
    for r in real:
        t = tactic_of(r["sub"])
        by_tactic[t][1] += 1
        by_tactic[t][0] += int(r["recalled"])
    fp = [c for c, cc in zip(cases, camps_of) if not cc]
    fp_tags = defaultdict(int)
    for c in fp:
        fp_tags[recs[(c["key"], c["day"])].benign_tag or "untagged"] += 1
    return {
        "cases": n, "cases_per_day": round(n / (N_DAYS - TRAIN_DAYS), 2),
        "precision_day": round(tp / n, 3) if n else None,
        "recall_campaign": round(sum(r["recalled"] for r in real) / len(real), 3),
        "recall_campaign_non_lone": round(
            sum(r["recalled"] for r in real if r["variant"] != "lone")
            / max(1, sum(1 for r in real if r["variant"] != "lone")), 3),
        "dropped_by_budget": cases[0]["dropped_by_budget_total"] if cases else 0,
        "queued_cases": sum(1 for c in cases if c["served_day"] > c["day"]),
        "late_cases": sum(1 for c, cc in zip(cases, camps_of) if cc and (c["key"], c["day"]) not in bad_days),
        "mean_latency_days": round(sum(r["latency_days"] for r in camp_rows if r["latency_days"] is not None)
                                   / max(1, sum(1 for r in camp_rows if r["latency_days"] is not None)), 2),
        "known_bad_campaigns": len(real), "known_bad_days": len(bad_days),
        "false_benign": false_benign,
        "false_benign_rate": round(false_benign / max(1, tp), 4),
        "known_bad_cases": tp,
        "llm_calls_per_case": 0.0,
        "recall_by_tactic": {t: f"{a}/{b}" for t, (a, b) in sorted(by_tactic.items())},
        "fp_by_tag": dict(sorted(fp_tags.items())),
        "campaigns": camp_rows,
        "adversarial": [r for r in camp_rows if r["sub"] == "ADV"],
        "verdicts": {v: sum(1 for x in verdicts if x["verdict"] == v)
                     for v in sorted({x["verdict"] for x in verdicts})},
    }


def coverage(bt: dict) -> dict:
    """A sub is CLAIMED only if >= 1 of its variants surfaced as a case whose
    window carries a finding for that sub (stricter than Day 3's 'fired on
    its variant day'). ROBUST additionally needs >= 2 variants recalled."""
    per = defaultdict(lambda: {"variants": 0, "recalled_with_sub": 0, "recalled": 0})
    for r in bt["campaigns"]:
        if r["sub"] == "ADV":
            continue
        p = per[r["sub"]]
        p["variants"] += 1
        p["recalled"] += int(r["recalled"])
        p["recalled_with_sub"] += int(r["recalled_with_sub"])
    claimed = sorted(s for s, p in per.items() if p["recalled_with_sub"] >= 1)
    robust = sorted(s for s, p in per.items() if p["recalled_with_sub"] >= 2)
    by_tactic = defaultdict(list)
    for s in claimed:
        by_tactic[tactic_of(s)].append(s)
    return {"per_sub": {s: per[s] for s in sorted(per)}, "claimed": claimed, "robust": robust,
            "unclaimed": sorted(s for s in per if s not in claimed),
            "claimed_by_tactic": {t: v for t, v in sorted(by_tactic.items())}}


def run_world(seed: int, gate: dict = None) -> dict:
    world = generate_perimeter(seed)
    findings = score_findings(world)
    cases = build_cases(world, findings, gate)
    bt = backtest(world, cases)
    return {"world": world, "findings": findings, "cases": cases, "backtest": bt}


def results_hash(run: dict) -> str:
    view = {"cases": run["cases"], "backtest": run["backtest"]}
    return hashlib.sha256(json.dumps(view, sort_keys=True, default=str).encode()).hexdigest()


def tune_perimeter(range_seed: int) -> dict:
    """Pre-registered (written before the first run, 2026-12-01 PT): on the
    RANGE perimeter world only, over t_surface {20,25,30,35,40,45} x
    min_channels {2,3} x channel_min_pct {0.95,0.99}, pick the config that
    maximises campaign recall subject to precision_day >= 0.30, cases/day
    <= PERIM_DAILY_BUDGET and 0 false-benign; tie-break: higher
    min_channels, then higher channel_min_pct, then higher t_surface
    (stricter wins ties). min_channels 1 is not in the grid: corroboration
    is a hard rule."""
    world = generate_perimeter(range_seed)
    findings = score_findings(world)
    rows = []
    for t in (20.0, 25.0, 30.0, 35.0, 40.0, 45.0):
        for mc in (2, 3):
            for cp in (0.95, 0.99):
                # span_days None: the gate grid was frozen in v7 with no
                # span, so the replay reproduces those exact conditions.
                # The span is a separate frozen value (tune_span), never
                # conflated with the gate grid.
                g = {"t_surface": t, "min_channels": mc, "channel_min_pct": cp,
                     "span_days": None}
                bt = backtest(world, build_cases(world, findings, g))
                rows.append({"t_surface": t, "min_channels": mc, "channel_min_pct": cp,
                             "recall_campaign": bt["recall_campaign"],
                             "precision_day": bt["precision_day"],
                             "cases_per_day": bt["cases_per_day"],
                             "false_benign": bt["false_benign"]})
    ok = [r for r in rows if r["precision_day"] is not None and r["precision_day"] >= 0.30
          and r["cases_per_day"] <= PERIM_DAILY_BUDGET and r["false_benign"] == 0]
    best = max(ok, key=lambda r: (r["recall_campaign"], r["min_channels"],
                                  r["channel_min_pct"], r["t_surface"])) if ok else None
    gh = hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()
    return {"rows": rows, "best": best, "grid_hash": gh, "n_feasible": len(ok)}


def scanner_fps(world: dict, cases: list) -> list:
    """Background-scanner false positives: a case whose risk window holds
    no finding from a known-bad day of that actor (the backtest definition
    of a false positive) on an untagged net actor. Claude r2 section 6.4:
    a /24 that sweeps/probes the WAF on one day, corroborated by a DNS
    NXDOMAIN or SMTP-harvest blip from the same /24 on a different day.
    These are NOT the 14 research nets (net:71.*): those scan every day,
    so their own train baseline absorbs them and they almost never cross
    p95. The scanners that surface are radiation-pool nets that happen to
    spray on one day and blip on another. Verified against the scored
    world, where this definition reproduces Claude's 14 exactly."""
    recs = {(r.key, r.day): r for r in world["records"]}
    bad_days = {(r.key, r.day) for r in world["records"]
                if r.known_bad and r.day >= TRAIN_DAYS}
    out = []
    for c in cases:
        is_fp = not any((c["key"], f[3]) in bad_days for f in c["findings"])
        if is_fp and c["key"].startswith("net:") \
                and not recs[(c["key"], c["day"])].benign_tag:
            out.append({"key": c["key"], "day": c["day"], "risk": c["risk"],
                        "channels": c["channels"],
                        "findings": [(f[0], f[1], f[3]) for f in c["findings"]]})
    return out


def tune_span(range_seed: int) -> dict:
    """Pre-registered (prereg P2, written before the first run, 2026-12-02):
    on the RANGE perimeter world only, over span S in {1, 2, 3, 7} plus
    the no-limit baseline, at the frozen gate, pick the S that maximises
    precision_day subject to campaign recall >= 0.60, cases/day <= 8 and
    0 false-benign; tie-break the smaller S (stricter). If no S beats the
    no-limit baseline on precision with recall held, best is None (keep
    no-limit). COORDINATOR AMENDMENT (2026-12-02, before the final run,
    see the frozen-constant comment above): "with recall held" is read
    as a feasibility condition, not just a floor. A span is feasible
    only if its campaign recall AND its non-lone recall both equal the
    no-limit baseline exactly, because the prereg fallback sentence and
    the B11 validation both require recall held, and the literal
    max-precision reading (S=1) would trade the binding recall category
    for precision already at 100. Under this reading S=3 is the pick
    (range precision 0.851 vs baseline 0.804, recall 0.661/0.893 held);
    the literal reading would pick S=1 (0.920 / 0.624 / 0.853) and is
    recorded in the frozen-constant comment for Day 5 to re-register
    cleanly. S=7 must reproduce the no-limit baseline exactly: the risk
    window is (day-7, day], so two findings in one window are at most 6
    days apart. Grid hash is over the numeric rows (no verbose case lists),
    so it is reproducible from this function alone."""
    world = generate_perimeter(range_seed)
    findings = score_findings(world)
    rows = []
    case_sets = {}
    for span in (None, 1, 2, 3, 7):
        gate = dict(PERIM_GATE)
        gate["span_days"] = span
        # v9: the P2 grid is the registered v8 experiment, which had no
        # CT lead; replay it with the lead OFF so its pinned hash still
        # reproduces. The lead (prereg C1) is checked separately below.
        gate["ct_lead_days"] = 0
        cases = build_cases(world, findings, gate)
        bt = backtest(world, cases)
        rows.append({
            "span_days": span,
            "precision_day": bt["precision_day"],
            "recall_campaign": bt["recall_campaign"],
            "recall_campaign_non_lone": bt["recall_campaign_non_lone"],
            "cases_per_day": bt["cases_per_day"],
            "cases": bt["cases"],
            "false_benign": bt["false_benign"],
            "known_bad_cases": bt["known_bad_cases"],
            "fp_total": len(cases) - bt["known_bad_cases"],
            "scanner_fp": len(scanner_fps(world, cases)),
            "fp_by_tag": bt["fp_by_tag"],
            "dropped_by_budget": bt["dropped_by_budget"]})
        case_sets[span] = {(c["key"], c["day"]) for c in cases}
    gh = hashlib.sha256(json.dumps(rows, sort_keys=True).encode()).hexdigest()
    base = next(r for r in rows if r["span_days"] is None)
    # Recall-held feasibility (coordinator amendment, see docstring):
    # a span must match the no-limit baseline campaign recall AND
    # non-lone recall exactly, as well as the prereg floors.
    feas = [r for r in rows if r["span_days"] is not None
            and r["precision_day"] is not None
            and r["recall_campaign"] == base["recall_campaign"]
            and r["recall_campaign_non_lone"] == base["recall_campaign_non_lone"]
            and r["recall_campaign"] >= 0.60
            and r["cases_per_day"] <= PERIM_DAILY_BUDGET
            and r["false_benign"] == 0]
    best = None
    if feas:
        top = max(feas, key=lambda r: (r["precision_day"], -r["span_days"]))
        if top["precision_day"] > base["precision_day"]:
            best = top["span_days"]
    # v9 prereg C1 range-world check: S=3 with the frozen CT lead vs S=3
    # without it. Ship criteria: campaign and non-lone recall not lower,
    # precision not below the no-limit baseline, cases/day within budget,
    # false-benign 0, scanner FPs not above the S=3 count.
    g3 = dict(PERIM_GATE, span_days=PERIMETER_COOCCURRENCE_SPAN_DAYS,
              ct_lead_days=PERIMETER_CT_LEAD_DAYS)
    c3 = build_cases(world, findings, g3)
    b3 = backtest(world, c3)
    s3 = next(r for r in rows if r["span_days"] == PERIMETER_COOCCURRENCE_SPAN_DAYS)
    lead_row = {"ct_lead_days": PERIMETER_CT_LEAD_DAYS,
                "precision_day": b3["precision_day"],
                "recall_campaign": b3["recall_campaign"],
                "recall_campaign_non_lone": b3["recall_campaign_non_lone"],
                "cases_per_day": b3["cases_per_day"],
                "false_benign": b3["false_benign"],
                "scanner_fp": len(scanner_fps(world, c3))}
    lead_row["ship"] = bool(
        lead_row["recall_campaign"] >= s3["recall_campaign"]
        and lead_row["recall_campaign_non_lone"] >= s3["recall_campaign_non_lone"]
        and lead_row["precision_day"] >= base["precision_day"]
        and lead_row["cases_per_day"] <= PERIM_DAILY_BUDGET
        and lead_row["false_benign"] == 0
        and lead_row["scanner_fp"] <= s3["scanner_fp"])
    return {"rows": rows, "best": best, "grid_hash": gh,
            "span7_equals_no_limit": case_sets[7] == case_sets[None],
            "ct_lead_range_check": lead_row}


def perimeter_suite(seed: int, range_seed: int, holdout_seeds=(20261201, 20261202, 20261203)) -> dict:
    """Everything run.py needs: frozen-gate replay on the range world,
    the scored world, holdouts, coverage claims and a determinism check
    (two independent runs, identical sha256)."""
    tune = tune_perimeter(range_seed)
    frozen_ok = (tune["grid_hash"] == PERIM_GRID_HASH and tune["best"] is not None
                 and all(tune["best"][k] == PERIM_GATE[k] for k in PERIM_GATE))
    span_tune = tune_span(range_seed)
    span_ok = (span_tune["grid_hash"] == PERIM_SPAN_GRID_HASH
               and span_tune["best"] == PERIMETER_COOCCURRENCE_SPAN_DAYS)
    r1 = run_world(seed)
    r2 = run_world(seed)
    h1, h2 = results_hash(r1), results_hash(r2)
    bt = r1["backtest"]
    cov = coverage(bt)
    holds = []
    for hs in holdout_seeds:
        hb = run_world(hs)["backtest"]
        hc = coverage(hb)
        holds.append({"seed": hs, "cases_per_day": hb["cases_per_day"],
                      "precision_day": hb["precision_day"],
                      "recall_campaign": hb["recall_campaign"],
                      "recall_campaign_non_lone": hb["recall_campaign_non_lone"],
                      "false_benign": hb["false_benign"], "claimed": len(hc["claimed"]),
                      "floors_pass": (hb["precision_day"] or 0) >= 0.30
                      and hb["cases_per_day"] <= PERIM_DAILY_BUDGET and hb["false_benign"] == 0})
    recs = {(r.key, r.day): r for r in r1["world"]["records"]}
    cases_ui = []
    for c in r1["cases"]:
        v = explain(c, r1["world"], recs[(c["key"], c["day"])])
        rec = recs[(c["key"], c["day"])]
        cases_ui.append({"key": c["key"], "day": c["day"], "served_day": c["served_day"],
                         "risk": c["risk"], "channels": c["channels"], "families": c["families"],
                         "subs": c["subs"], "verdict": v["verdict"], "reason": v["reason"],
                         "findings": [{"id": f[0], "sub": f[1], "pct": round(f[2], 3), "day": f[3]}
                                      for f in c["findings"]],
                         "truth": rec.campaign if rec.known_bad else (rec.benign_tag or "")})
    return {"gate": dict(PERIM_GATE), "grid_hash": tune["grid_hash"], "frozen_replay_ok": frozen_ok,
            "tune_best": tune["best"], "tune_rows": tune["rows"], "n_feasible": tune["n_feasible"],
            "span_days": PERIMETER_COOCCURRENCE_SPAN_DAYS,
            "span_grid_hash": span_tune["grid_hash"], "span_frozen_replay_ok": span_ok,
            "span_best": span_tune["best"], "span_rows": span_tune["rows"],
            "span7_equals_no_limit": span_tune["span7_equals_no_limit"],
            "ct_lead_range_check": span_tune["ct_lead_range_check"],
            "seed": seed + PERIM_SEED_OFFSET, "backtest": bt, "claimed": cov["claimed"],
            "robust": cov["robust"], "unclaimed": cov["unclaimed"], "per_sub": cov["per_sub"],
            "claimed_by_tactic": cov["claimed_by_tactic"],
            "determinism": {"hash_run1": h1, "hash_run2": h2, "identical": h1 == h2},
            "holdouts": holds, "cases_ui": cases_ui,
            "detectors": [{"id": d["id"], "family": d["family"], "channel": d["channel"],
                           "weight": d["weight"], "novelty": d["novelty"]} for d in DETECTORS]}
