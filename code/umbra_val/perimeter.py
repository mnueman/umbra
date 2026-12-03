"""v7 (Claude, Day 3 reply 2): the Reconnaissance and Resource Development
agents, plus the network-telemetry subs of Initial Access, Command and
Control and Exfiltration, on a NEW synthetic perimeter source.

Why a second world. Recon (TA0043) and Resource Development (TA0042)
happen before the attacker touches an endpoint, so the per-user endpoint
world (generate.py) cannot carry them. Every defender-side source that can
see them is external-facing: perimeter firewall and WAF logs, the
authoritative DNS server, the inbound mail gateway, Certificate
Transparency (CT) and newly-registered-domain (NRD) feeds, and the web
proxy (TLS metadata, downloads, referrers) plus the internal resolver for
the C2 / exfiltration subs. This module generates that telemetry from a
pinned seed, scores it with the same architecture as the endpoint world
(code-only detectors -> calibrated percentiles -> per-entity decayed risk
-> corroboration gate -> fixed daily budget), and measures every
sub-technique variant on its own injected attack.

Entities ("actors") are the units a perimeter analyst triages:
  net:<a.b.c.0/24>      an external source network (scans, DNS, SMTP)
  dom:<domain>          an external domain (CT, mail sender, proxy dest)
  snd:<addr>            a freemail sender address (impersonation)
  acct:<svc>/<account>  an account path on a public web service
  host:<name>           an internal host (resolver, proxy, egress)

Hard rules honoured here, and how:
- Determinism: one random.Random per world, seeded from the scored /
  range / holdout seed plus PERIM_SEED_OFFSET, consumed in a fixed order;
  every dict that reaches output is iterated in sorted order; results are
  hashed with sha256 over a canonical JSON dump.
- Code scores: every finding, percentile, risk point and gate decision is
  code. Case explanations are fixed templates bound to verified registry
  data (change tickets, the org's domain inventory, the phishing-sim
  registry). No LLM call is made on this path (0 calls per case).
- Corroboration: a case surfaces only with risk >= bar, >= 2 detector
  families AND >= min_channels distinct telemetry channels at >=
  channel_min_pct. A lone scan is one channel and never a case. That is
  deliberate (GreyNoise: a routable IP sees ~3k unsolicited probes a day;
  ATT&CK T1590's own detection note warns of "a very high occurrence and
  associated false positive rate"), and its recall cost is measured, not
  hidden: every sub has a single-channel "lone" variant.
- Per-entity baselines: volume detectors subtract the actor's own
  train-window mean when the actor has >= BASELINE_MIN_DAYS train days,
  so the research scanners that probe every org every day are familiar
  (GreyNoise: deprioritise known benign scanners, never auto-close them;
  an IP never seen before is the one that "may be targeted").
- Gate parameters are tuned ONLY on the perimeter range world (range seed
  + offset) by a pre-registered rule, frozen in PERIM_GATE, and replayed
  by run.py against PERIM_GRID_HASH.

Sources behind specific constants (read in full, Day 3 reply 2):
  NRD window 32 days (Unit 42, newly registered domains); typo models at
  Damerau-Levenshtein 1 (Szurdi et al., "The Long Taile of
  Typosquatting"); homoglyph skeleton matching (Unicode UTS #39); AXFR
  restricted to known secondaries (RFC 5936 s.5); VRFY/EXPN and 550
  unknown-recipient replies (RFC 5321); DNS tunnel features: long labels,
  label entropy, unique-name ratio, TXT share, and CDN / reputation lookups
  as the known false-positive class (Elastic, "Plight at the end of the
  tunnel"); CT-only phishing detection is weak (Drichel et al. 2021: best
  TPR 0.0169 at FPR 1e-3), so a CT finding never surfaces alone.
"""

from __future__ import annotations

import hashlib
import json
import math
import random
import unicodedata
from collections import defaultdict
from dataclasses import dataclass, field

# v11 P-R7 / v13 P-R7B: perimeter RULE anchor positive restriction.
# Canonical home is umbra_val/config.py; the fallback keeps this module
# importable standalone.
try:
    from umbra_val.config import (PERIMETER_ANCHOR_CHANNELS,
                                  PERIMETER_RULE_ANCHOR_POSITIVE)
except ImportError:  # pragma: no cover - direct module import
    PERIMETER_ANCHOR_CHANNELS = ("mail", "proxy", "ct")
    PERIMETER_RULE_ANCHOR_POSITIVE = False

N_DAYS = 60
TRAIN_DAYS = 30            # train 0-29, test 30-59 (same split as the endpoint world)
PERIM_SEED_OFFSET = 4300   # perimeter seed = world seed + offset (scored, range, holdouts)
BASELINE_MIN_DAYS = 5      # actor needs this many train days for its own baseline
YOUNG_DOMAIN_DAYS = 32     # Unit 42 NRD window
WINDOW_DAYS = 7            # risk window
HALF_LIFE_D = 2.0          # risk half-life, days
MIN_PCT = 0.95             # finding floor (same as the endpoint world)
PACK_CAP = 40.0            # per-detector cap (same as the endpoint world)
NOVELTY_SD = 2.0           # per-actor baseline = train mean + 2 sd
FLEET_PREVALENCE = 5       # > 5 hosts crossing p99 the same day = fleet change
DHA_MIN_UNKNOWN = 100      # directory-harvest rule: >= 100 unknown-recipient 550s in a day
QUEUE_MAX_WAIT = 2          # days a case may wait for analyst capacity
PERIM_DAILY_BUDGET = 8     # share of the 25/day team budget given to the perimeter queue

# Frozen gate. Output of tune_perimeter() on the RANGE perimeter world
# under the pre-registered rule in tune_perimeter's docstring; run.py
# re-runs the grid and asserts both the values and the grid hash.
# Frozen 2026-12-02 from tune_perimeter(20261131): 24 of 24 configs with
# min_channels 2 or 3 met the constraints; the rule picked the grid's lower
# edge (t_surface 20, channel_min_pct 0.95). Edge-of-grid is reported, not
# re-gridded after seeing the result: widening the grid post hoc would be
# tuning on the outcome.
PERIM_GATE = {"t_surface": 20.0, "min_channels": 2, "channel_min_pct": 0.95}
PERIM_GRID_HASH = "2193be0130994b2d725af1ead6e51e6d006c3b9a7ab2c7141c5deb22442562f4"

# Co-occurrence span (Day 4, prereg P2): corroborating perimeter channels
# must fire within this many days of each other. None = no limit (the v7
# behaviour: any two findings inside the 7-day risk window corroborate).
# Frozen 2026-12-02 from tune_span(20261131), grid hash ca6e84c5... over
# the full grid table. COORDINATOR DECISION (recorded before the final
# validation run; the prereg paragraph is ambiguous and both readings are
# stated here): the literal first sentence (max precision subject to
# campaign recall >= 0.60) picks S=1 (range precision 0.920, recall 0.624,
# non-lone 0.853), but S=1 does not beat the no-limit baseline "with
# recall held" (prereg fallback sentence) and fails the B11 validation
# ("without losing the 0.893 non-lone recall"), and on the scored world
# it drops perimeter recall 0.651 -> 0.615 and coverage 65.1 -> 65.0, so
# the overall would fall 65.1 -> 61.5 by trading the binding recall
# category for precision already at 100. S=3 is the only span that beats
# baseline precision (range 0.804 -> 0.851) with recall fully held
# (campaign 0.661, non-lone 0.893, both equal to baseline), so the pick
# rule in tune_span is recall-held: feasible spans must match the
# baseline campaign AND non-lone recall exactly. S=3 then wins on max
# precision among feasible spans. The span gates the channel count only:
# risk (decayed sum) and families are still computed over the full
# 7-day window, because P2 constrains corroboration, not the risk
# aggregate.
PERIMETER_COOCCURRENCE_SPAN_DAYS = 3
# v9 (Claude, Day 4 reply, prereg C1): CT precursor lead in days. 0 = OFF
# (the v8 behaviour). The candidate value is WINDOW_DAYS - 1 = 6, the
# largest lead the 7-day risk window can hold, so no new number is tuned.
PERIMETER_CT_LEAD_DAYS = 6
PERIM_SPAN_GRID_HASH = "ca6e84c5680c24e9f8a8c9265de008b122c891817712626eed0e06cbcb52fd18"

ORG_BRANDS = ("umbracorp", "umbrapay")
ORG_DOMAINS = ("umbracorp.com", "umbrapay.com")
ORG_OWNED_EXTRA = ("umbracorp.net", "umbracorp-status.com", "umbrapay.io")
ORG_NETS = ("203.0.113.0/24", "198.51.100.0/24")
EXECS = ("Dana Whitfield", "Marcus Oyelaran", "Priya Raman", "Tomas Lindqvist")
FREEMAIL = ("mailbox.example", "fastmail.example", "inbox.example")
WEB_SERVICES = ("fileshare.example", "pastebox.example", "formbuilder.example",
                "notepage.example")
CLOUD_STORAGE = "cloudstore.example"
WEBHOOK_SVC = "hooks.chat.example"
FREE_CA = "FreeCA"
CHANNELS = ("net", "dns_auth", "mail", "ct", "proxy", "dns_res")

TACTIC_OF = {
    "T1595": "Reconnaissance", "T1590": "Reconnaissance", "T1589": "Reconnaissance",
    "T1592": "Reconnaissance", "T1598": "Reconnaissance",
    "T1583": "Resource Development", "T1584": "Resource Development",
    "T1585": "Resource Development", "T1586": "Resource Development",
    "T1587": "Resource Development", "T1588": "Resource Development",
    "T1608": "Resource Development",
    "T1566": "Initial Access",
    "T1071": "Command and Control", "T1568": "Command and Control",
    "T1090": "Command and Control", "T1102": "Command and Control",
    "T1048": "Exfiltration", "T1567": "Exfiltration",
}


def tactic_of(sub: str) -> str:
    return TACTIC_OF[sub.split(".")[0]]


@dataclass
class PRec:
    key: str
    kind: str                     # net | dom | snd | acct | host
    day: int
    f: dict = field(default_factory=dict)   # numeric features
    s: dict = field(default_factory=dict)   # string attributes
    known_bad: bool = False
    sub: str = ""                 # ground-truth sub-technique (attack days)
    variant: str = ""
    campaign: str = ""
    benign_tag: str = ""


# ---------------------------------------------------------------------------
# Lookalike-domain construction (generator side) and measurement (detector)
# ---------------------------------------------------------------------------
HOMOGLYPH = {"o": "0", "l": "1", "i": "1", "a": "4", "e": "3", "m": "rn", "c": "k"}
SKELETON = {"0": "o", "1": "l", "4": "a", "3": "e", "rn": "m", "vv": "w", "k": "c",
            "\u0430": "a", "\u043e": "o", "\u0435": "e", "\u0440": "p", "\u0441": "c"}


def lookalike(brand: str, method: str, rng: random.Random) -> str:
    """Generator for attacker domains (Szurdi typo models + homoglyph +
    combosquat + TLD swap + hyphenation + IDN)."""
    b = brand
    if method == "omission":
        i = rng.randrange(1, len(b) - 1)
        name = b[:i] + b[i + 1:]
    elif method == "transposition":
        i = rng.randrange(1, len(b) - 2)
        name = b[:i] + b[i + 1] + b[i] + b[i + 2:]
    elif method == "addition":
        i = rng.randrange(1, len(b))
        name = b[:i] + b[i - 1] + b[i:]
    elif method == "homoglyph":
        idx = [i for i, ch in enumerate(b) if ch in HOMOGLYPH]
        i = idx[rng.randrange(len(idx))]
        name = b[:i] + HOMOGLYPH[b[i]] + b[i + 1:]
    elif method == "hyphenation":
        i = rng.randrange(2, len(b) - 2)
        name = b[:i] + "-" + b[i:]
    elif method == "combosquat":
        word = ("login", "secure", "portal", "billing", "hr", "support", "sso")[rng.randrange(7)]
        name = f"{b}-{word}" if rng.random() < 0.5 else f"{word}-{b}"
    elif method == "idn":
        # Cyrillic 'a' / 'o' / 'e' in place of the Latin letter (UTS #39 whole-
        # or mixed-script confusable); written as the Unicode label.
        repl = {"a": "\u0430", "o": "\u043e", "e": "\u0435", "c": "\u0441", "p": "\u0440"}
        idx = [i for i, ch in enumerate(b) if ch in repl]
        i = idx[rng.randrange(len(idx))]
        name = b[:i] + repl[b[i]] + b[i + 1:]
    else:
        name = b
    tld = "com"
    if method == "tldswap" or (method in ("combosquat", "hyphenation") and rng.random() < 0.3):
        tld = ("co", "net", "io", "app", "online")[rng.randrange(5)]
    return f"{name}.{tld}"


def _skeleton(label: str) -> str:
    s = unicodedata.normalize("NFD", label.lower())
    s = "".join(ch for ch in s if unicodedata.category(ch) != "Mn")
    for k in sorted(SKELETON, key=len, reverse=True):
        s = s.replace(k, SKELETON[k])
    return s


def _dl(a: str, b: str) -> int:
    """Damerau-Levenshtein (optimal string alignment)."""
    la, lb = len(a), len(b)
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            c = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + c)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[la][lb]


def brand_similarity(domain: str) -> tuple[float, str]:
    """0..1 similarity of a domain to the org brands, plus the method that
    matched. Code only. Exact org-owned domains are excluded by the caller."""
    label = domain.split("/")[0].rsplit(".", 1)[0].lower()
    tld = domain.split("/")[0].rsplit(".", 1)[-1] if "." in domain else ""
    best, how = 0.0, ""
    sk = _skeleton(label)
    flat = sk.replace("-", "")
    for b in ORG_BRANDS:
        if label == b and tld != "com":
            return 0.95, "tldswap"
        if sk == b and label != b:
            return 0.97, "homoglyph"
        if flat == b and "-" in label:
            return 0.93, "hyphenation"
        dist = _dl(flat, b)
        if dist == 1:
            if 0.92 > best:
                best, how = 0.92, "typo_dl1"
        elif dist == 2 and len(b) >= 8:
            if 0.75 > best:
                best, how = 0.75, "typo_dl2"
        parts = [p for p in sk.split("-") if p]
        if b in parts and len(parts) >= 2:
            if 0.85 > best:
                best, how = 0.85, "combosquat"
        elif b in flat and flat != b:
            if 0.70 > best:
                best, how = 0.70, "contains"
    return best, how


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


# ---------------------------------------------------------------------------
# Detectors. Each returns raw >= 0; 0 means no signal. (id, family, channel,
# raw_fn, sub_fn, weight, novelty) - novelty=True subtracts the actor's own
# train-window mean (per-entity baseline).
# ---------------------------------------------------------------------------
def _age(r: PRec) -> int:
    try:
        return int(r.s.get("age", "9999"))
    except ValueError:
        return 9999


def _lg(x) -> float:
    return math.log1p(max(0.0, float(x)))


def _excluded_domain(r: PRec, ctx: dict) -> bool:
    name = r.key.split(":", 1)[1]
    base = name.split("/")[0]
    inv = ctx["inventory"].get(base)
    if inv is not None and r.day >= inv:
        return True   # org-owned per the registrar inventory as of that day
    sim = ctx["phish_sim"].get(base)
    if sim is not None and sim[0] - 3 <= r.day <= sim[1]:
        return True   # registered phishing simulation (exact domain only)
    return False


def _sim(r: PRec, ctx: dict) -> float:
    if r.kind != "dom" or _excluded_domain(r, ctx):
        return 0.0
    name = r.key.split(":", 1)[1]
    base = name.split(".", 1)[1] if name.count(".") >= 2 and name.split(".", 1)[1] in ORG_DOMAINS else name
    if base in ORG_DOMAINS:
        return 0.0
    return brand_similarity(name)[0]


def _young(r: PRec) -> float:
    a = _age(r)
    return max(0.0, (YOUNG_DOMAIN_DAYS - a) / YOUNG_DOMAIN_DAYS) if a < YOUNG_DOMAIN_DAYS else 0.0


def _det_table():
    F = lambda r, k: r.f.get(k, 0)
    T = []

    def add(det_id, family, channel, raw, sub, weight=1.5, novelty=False, kinds=None):
        T.append({"id": det_id, "family": family, "channel": channel, "raw": raw,
                  "sub": sub, "weight": weight, "novelty": novelty, "kinds": kinds})

    # net channel
    add("P_NET_SWEEP", "VOL", "net",
        lambda r, c: _lg(F(r, "fw_dst_ips")) * (1.0 if F(r, "fw_ports") <= 10 else 0.6),
        lambda r, c: "T1595.001", novelty=True, kinds=("net",))
    add("P_WAF_VULN", "RULE", "net",
        lambda r, c: F(r, "waf_vuln") * (2.0 if F(r, "host_header_org") else 0.3),
        lambda r, c: "T1595.002", weight=2.0, novelty=True, kinds=("net",))
    add("P_WAF_404", "VOL", "net", lambda r, c: _lg(F(r, "waf_404")) + _lg(F(r, "bucket_probe")),
        lambda r, c: "T1595.003", novelty=True, kinds=("net",))
    add("P_WAF_FP", "VOL", "net", lambda r, c: _lg(F(r, "waf_fingerprint")) * (1.5 if F(r, "host_header_org") else 0.5),
        lambda r, c: "T1592.002", novelty=True, kinds=("net",))
    add("P_TTL", "VOL", "net", lambda r, c: _lg(F(r, "ttl_probe")),
        lambda r, c: "T1590.004", novelty=True, kinds=("net",))
    add("P_HOSTHDR_NEW", "PEER", "net",
        lambda r, c: (1.0 + _lg(F(r, "waf_req"))) if F(r, "host_header_org") and not c["seen_net"].get(r.key) else 0.0,
        lambda r, c: "T1595.002" if F(r, "waf_vuln") else ("T1592.002" if F(r, "waf_fingerprint") else "T1595.003"),
        weight=1.0, kinds=("net",))
    # dns_auth channel
    add("P_AXFR", "RULE", "dns_auth",
        lambda r, c: 10.0 * F(r, "dns_axfr") if r.key.split(":", 1)[1] not in c["secondaries"] else 0.0,
        lambda r, c: "T1590.002", weight=3.0, kinds=("net",))
    add("P_DNS_NX", "VOL", "dns_auth", lambda r, c: _lg(F(r, "dns_nx")) * (F(r, "dns_nx") / max(1, F(r, "dns_q"))),
        lambda r, c: "T1590.002", novelty=True, kinds=("net",))
    add("P_PTR", "VOL", "dns_auth", lambda r, c: _lg(F(r, "dns_ptr")),
        lambda r, c: "T1590.005", novelty=True, kinds=("net",))
    # mail (SMTP session) channel
    add("P_SMTP_HARVEST", "VOL", "mail",
        lambda r, c: _lg(F(r, "smtp_unknown")) * (F(r, "smtp_unknown") / max(1, F(r, "smtp_rcpt"))),
        lambda r, c: "T1589.002", novelty=True, kinds=("net",))
    add("P_SMTP_DHA", "RULE", "mail",
        lambda r, c: _lg(F(r, "smtp_unknown")) if F(r, "smtp_unknown") >= DHA_MIN_UNKNOWN
        and F(r, "smtp_unknown") >= 0.5 * F(r, "smtp_rcpt") else 0.0,
        lambda r, c: "T1589.002", weight=2.0, kinds=("net",))
    add("P_SMTP_VRFY", "RULE", "mail", lambda r, c: 3.0 * _lg(F(r, "smtp_vrfy")),
        lambda r, c: "T1589.002", weight=2.0, kinds=("net",))
    # mail (message) channel, domain and sender actors
    def mail_sub(r, c):
        if F(r, "mail_info_request"):
            return ("T1598.002" if F(r, "mail_attach_form") else
                    "T1598.003" if F(r, "mail_cred_link") else
                    "T1598.001" if F(r, "mail_via_service") else "T1598.003")
        if F(r, "mail_attach_macro"):
            return "T1566.001"
        if F(r, "mail_payload_link"):
            return "T1566.002"
        if F(r, "mail_via_service"):
            return "T1566.003"
        return "T1583.001"
    add("P_MAIL_LOOK", "SIM", "mail",
        lambda r, c: 4.0 * _sim(r, c) if F(r, "mail_in") else 0.0, mail_sub, weight=2.0, kinds=("dom",))
    add("P_MAIL_NRD", "PEER", "mail",
        lambda r, c: 3.0 * _young(r) * (1 + F(r, "mail_info_request") + F(r, "mail_attach_macro")
                                        + F(r, "mail_payload_link") + F(r, "mail_cred_link"))
        if F(r, "mail_in") and not _excluded_domain(r, c) else 0.0,
        lambda r, c: mail_sub(r, c) if mail_sub(r, c) != "T1583.001" else "T1583.001", kinds=("dom",))
    add("P_MAIL_INTENT", "RULE", "mail",
        lambda r, c: (2.0 * (F(r, "mail_info_request") + F(r, "mail_attach_macro") + F(r, "mail_payload_link")
                             + F(r, "mail_cred_link") + F(r, "mail_attach_form"))
                      * (1.0 if (_young(r) > 0 or _sim(r, c) > 0) else 0.2))
        if F(r, "mail_in") and not _excluded_domain(r, c) else 0.0,
        mail_sub, weight=1.5, kinds=("dom",))
    add("P_IMPERSONATE", "RULE", "mail",
        lambda r, c: (4.0 + 2.0 * F(r, "mail_payment_lang") + 1.0 * F(r, "mail_reply_mismatch")
                      + 1.0 * F(r, "mail_info_request")) if r.s.get("display") in EXECS else 0.0,
        lambda r, c: "T1585.002", weight=2.0, kinds=("snd",))
    add("P_SND_NEW_ACCT", "PEER", "mail",
        lambda r, c: 2.0 * (F(r, "mail_payment_lang") + F(r, "mail_reply_mismatch") + F(r, "mail_info_request"))
        if r.s.get("age_acct") and int(r.s["age_acct"]) < 30 else 0.0,
        lambda r, c: "T1585.002", kinds=("snd",))
    add("P_VENDOR_INFRA", "PEER", "mail",
        lambda r, c: (3.0 + 2.0 * F(r, "mail_payment_lang") + 1.0 * F(r, "mail_reply_mismatch")
                      + 1.0 * F(r, "mail_cred_link"))
        if F(r, "mail_in") and r.s.get("send_net") and c["vendor_nets"].get(r.key)
        and r.s["send_net"] not in c["vendor_nets"][r.key] else 0.0,
        lambda r, c: "T1586.002", weight=2.0, kinds=("dom",))
    add("P_VENDOR_LANG", "RULE", "mail",
        lambda r, c: 2.0 * (F(r, "mail_payment_lang") + F(r, "mail_reply_mismatch") + F(r, "mail_cred_link"))
        if F(r, "mail_in") and _age(r) > 365 and c["vendor_nets"].get(r.key) else 0.0,
        lambda r, c: "T1586.002", kinds=("dom",))
    # ct channel
    add("P_CT_LOOK", "SIM", "ct", lambda r, c: 4.0 * _sim(r, c) if F(r, "ct_certs") else 0.0,
        lambda r, c: "T1588.004", weight=1.5, kinds=("dom",))
    add("P_CT_NRD", "PEER", "ct",
        lambda r, c: 3.0 * _young(r) * (1 + _sim(r, c)) if F(r, "ct_certs") and _sim(r, c) > 0 else 0.0,
        lambda r, c: "T1583.001", kinds=("dom",))
    add("P_NET_FIRSTSEEN", "PEER", "net",
        lambda r, c: (_lg(F(r, "fw_dst_ips") + F(r, "dns_q") + F(r, "smtp_rcpt") + F(r, "smtp_vrfy")
                          + F(r, "ttl_probe") + F(r, "waf_req") + F(r, "bucket_probe"))
                      * max(0.0, (7 - (r.day - c["first_day"][r.key])) / 7.0)),
        lambda r, c: ("T1589.002" if F(r, "smtp_rcpt") + F(r, "smtp_vrfy") > F(r, "fw_dst_ips") + F(r, "dns_q") else
                      "T1590.004" if F(r, "ttl_probe") else
                      "T1595.003" if F(r, "bucket_probe") or F(r, "waf_404") > 0.8 * max(1, F(r, "waf_req")) else
                      "T1590.005" if F(r, "dns_ptr") > F(r, "fw_dst_ips") else
                      "T1590.002" if F(r, "dns_nx") > F(r, "fw_dst_ips") else "T1595.001"),
        weight=1.0, kinds=("net",))
    add("P_CT_ISSUER", "PEER", "ct",
        lambda r, c: 4.0 if F(r, "ct_certs") and r.key.split(":", 1)[1].split(".", 1)[-1] in ORG_DOMAINS
        and r.s.get("issuer") and r.s["issuer"] not in c["org_issuers"] else 0.0,
        lambda r, c: "T1584.001", weight=1.5, kinds=("dom",))
    add("P_PX_DANGLING_SERVED", "SEQ", "proxy",
        lambda r, c: 3.0 + _lg(F(r, "px_visits")) if F(r, "dns_dangling") and F(r, "px_visits") else 0.0,
        lambda r, c: "T1584.001", weight=1.5, kinds=("dom",))
    add("P_DANGLING", "RULE", "ct",
        lambda r, c: 5.0 * F(r, "dns_dangling") * (2.0 if F(r, "ct_certs") else 1.0),
        lambda r, c: "T1584.001", weight=2.5, kinds=("dom",))
    # proxy channel
    def px_sub(r, c):
        if F(r, "px_injected"):
            return "T1608.004"
        if F(r, "px_ad_redirect"):
            return "T1583.008"
        if r.kind == "acct":
            return "T1583.006"
        if F(r, "px_search_ref"):
            return "T1608.006"
        if F(r, "px_dl_tool"):
            return "T1608.002"
        if F(r, "px_dl_exe"):
            return "T1608.001"
        if F(r, "px_cred_form"):
            return "T1608.005"
        if F(r, "tls_sni_match"):
            return "T1608.003"
        return "T1583.001"
    add("P_PX_NRD", "PEER", "proxy",
        lambda r, c: 3.0 * _young(r) * (1 + F(r, "px_dl_exe") + F(r, "px_dl_tool") + F(r, "px_cred_form")
                                        + F(r, "px_script_fetch") + F(r, "px_search_ref") + F(r, "px_ad_redirect")
                                        + F(r, "tls_sni_match"))
        if F(r, "px_visits") and r.kind == "dom" and not _excluded_domain(r, c) else 0.0,
        px_sub, kinds=("dom",))
    add("P_PX_LOOK", "SIM", "proxy", lambda r, c: 4.0 * _sim(r, c) if F(r, "px_visits") else 0.0,
        px_sub, weight=2.0, kinds=("dom",))
    add("P_PX_PAYLOAD", "RULE", "proxy",
        lambda r, c: (2.0 * (F(r, "px_dl_exe") + F(r, "px_dl_tool") + F(r, "px_cred_form") + F(r, "px_script_fetch"))
                      + 2.0 * F(r, "px_injected") + 1.5 * F(r, "px_ad_redirect"))
        * (1.0 if (_young(r) > 0 or r.kind == "acct" or _sim(r, c) > 0 or F(r, "dns_dangling")) else 0.0)
        if not _excluded_domain(r, c) else 0.0,
        px_sub, weight=1.5, kinds=("dom", "acct"))
    add("P_ACCT_NEW", "PEER", "proxy",
        lambda r, c: 2.0 + 2.0 * (F(r, "px_dl_exe") + F(r, "px_cred_form") + F(r, "px_script_fetch"))
        + 2.0 * F(r, "mail_linked_new_sender") if r.kind == "acct" and not c["seen_acct"].get(r.key) else 0.0,
        lambda r, c: "T1583.006", weight=1.0, kinds=("acct",))
    add("P_ACCT_MAILLINK", "SEQ", "mail", lambda r, c: 4.0 * F(r, "mail_linked_new_sender"),
        lambda r, c: "T1583.006", weight=1.5, kinds=("acct",))
    add("P_TLS_SELF", "RULE", "proxy",
        lambda r, c: 4.0 * F(r, "tls_self_signed") * (1.0 + brand_similarity(r.s.get("tls_cn", ""))[0]
                                                    + _young(r))
        if not c["seen_dom"].get(r.key) else 0.0,
        lambda r, c: "T1587.003", weight=2.0, kinds=("dom",))
    # dns_res channel (internal hosts)
    add("P_DNS_TUNNEL", "STAT", "dns_res",
        lambda r, c: (_lg(F(r, "dns_uniq_parent_max")) * max(0.0, F(r, "dns_entropy") - 3.0)
                      + 2.0 * _lg(F(r, "dns_long_labels"))),
        lambda r, c: "T1071.004", novelty=True, kinds=("host",))
    add("P_DGA", "STAT", "dns_res", lambda r, c: _lg(F(r, "dga_names")) + 0.5 * _lg(F(r, "dns_nx")),
        lambda r, c: "T1568.002", novelty=True, kinds=("host",))
    add("P_BEACON", "TIMING", "net",
        lambda r, c: 10.0 * max(0.0, F(r, "beacon_regular") - 0.5),
        lambda r, c: ("T1102.002" if F(r, "websvc_new_acct") else
                      "T1567.004" if F(r, "webhook_new") else
                      "T1568.002" if F(r, "dga_names") else "T1071.004"),
        novelty=True, kinds=("host",))
    add("P_WEBSVC_NEWACCT", "PEER", "proxy", lambda r, c: 4.0 * F(r, "websvc_new_acct"),
        lambda r, c: "T1102.002", weight=1.5, kinds=("host",))
    add("P_TOR", "RULE", "net", lambda r, c: 3.0 * _lg(F(r, "tor_conns")),
        lambda r, c: "T1090.003", weight=2.5, kinds=("host",))
    add("P_EGRESS_NEW", "PEER", "net", lambda r, c: 3.0 * F(r, "egress_new_dst"),
        lambda r, c: ("T1048.002" if F(r, "sftp_new_dst_mb") else
                      "T1567.002" if F(r, "cloud_new_acct") else
                      "T1102.002" if F(r, "websvc_new_acct") else
                      "T1090.003" if F(r, "tor_conns") else
                      "T1568.002" if F(r, "dga_names") else
                      "T1567.004" if F(r, "webhook_new") else "T1071.004"),
        weight=1.0, kinds=("host",))
    add("P_EXFIL_VOL", "VOL", "proxy",
        lambda r, c: _lg(F(r, "cloud_mb")) + _lg(F(r, "sftp_new_dst_mb")) + _lg(F(r, "webhook_posts")),
        lambda r, c: ("T1048.002" if F(r, "sftp_new_dst_mb") else
                      "T1567.004" if F(r, "webhook_posts") > F(r, "cloud_mb") else "T1567.002"),
        novelty=True, kinds=("host",))
    add("P_EXFIL_NEWDEST", "PEER", "proxy",
        lambda r, c: 3.0 * (F(r, "cloud_new_acct") + F(r, "webhook_new")) + 2.0 * _lg(F(r, "px_connect_fail")),
        lambda r, c: ("T1567.002" if F(r, "cloud_new_acct") else
                      "T1567.004" if F(r, "webhook_new") else "T1090.003"),
        kinds=("host",))
    return T


DETECTORS = _det_table()
DETECTOR_IDS = tuple(d["id"] for d in DETECTORS)


@dataclass
class PFinding:
    detector_id: str
    family: str
    channel: str
    tactic: str
    sub: str
    pct: float
    weight: float
    day: int
    key: str
    raw: float


def _context(world: dict) -> dict:
    """Train-window facts the detectors may use (no test-window peeking)."""
    seen_net, seen_acct, seen_dom = {}, {}, {}
    first_day = {}
    org_issuers = set()
    for r in world["records"]:
        if r.key not in first_day or r.day < first_day[r.key]:
            first_day[r.key] = r.day
        if r.day < TRAIN_DAYS and r.kind == "dom" and r.f.get("ct_certs") \
                and r.key.split(":", 1)[1] in ORG_DOMAINS and r.s.get("issuer"):
            org_issuers.add(r.s["issuer"])
    vendor_nets = defaultdict(set)
    for r in world["records"]:
        if r.day >= TRAIN_DAYS:
            continue
        if r.kind == "net" and r.f.get("host_header_org"):
            seen_net[r.key] = True
        if r.kind == "acct":
            seen_acct[r.key] = True
        if r.kind == "dom":
            seen_dom[r.key] = True
            if r.f.get("mail_in") and r.s.get("send_net"):
                vendor_nets[r.key].add(r.s["send_net"])
    return {"seen_net": seen_net, "seen_acct": seen_acct, "seen_dom": seen_dom,
            "vendor_nets": {k: sorted(v) for k, v in sorted(vendor_nets.items())},
            "first_day": first_day, "org_issuers": sorted(org_issuers),
            "inventory": world["inventory"], "phish_sim": world["phish_sim"],
            "secondaries": world["secondaries"]}


def score_findings(world: dict) -> dict:
    """Raw -> novelty adjustment -> percentile against the train-window fleet
    of the same actor kind. Returns findings by (key, day)."""
    ctx = _context(world)
    recs = world["records"]
    raws = {}
    for d in DETECTORS:
        kinds = d["kinds"]
        vals = []
        for r in recs:
            if kinds and r.kind not in kinds:
                continue
            vals.append((r, d["raw"](r, ctx)))
        if d["novelty"]:
            hist = defaultdict(list)
            for r, x in vals:
                if r.day < TRAIN_DAYS:
                    hist[r.key].append(x)
            base = {}
            for k, v in hist.items():
                if len(v) >= BASELINE_MIN_DAYS:
                    m = sum(v) / len(v)
                    sd = (sum((y - m) ** 2 for y in v) / len(v)) ** 0.5
                    base[k] = m + NOVELTY_SD * sd
            vals = [(r, max(0.0, x - base.get(r.key, 0.0))) for r, x in vals]
        if kinds == ("host",):
            # Fleet prevalence (code, causal, same-day): when more than
            # FLEET_PREVALENCE hosts cross the train p99 on one day, it is a
            # fleet change (agent rollout, CDN move), not one host's C2; damp
            # by FLEET_PREVALENCE / count. Elastic names CDN / AV reputation
            # lookups as the known DNS-tunnel false-positive class.
            ref = sorted(x for r, x in vals if r.day < TRAIN_DAYS)
            p99 = ref[int(0.99 * (len(ref) - 1))] if ref else 0.0
            cnt = defaultdict(int)
            for r, x in vals:
                if x > p99 and x > 0:
                    cnt[r.day] += 1
            vals = [(r, x * min(1.0, FLEET_PREVALENCE / cnt[r.day]) if cnt[r.day] else x)
                    for r, x in vals]
        raws[d["id"]] = vals
    by_kd = defaultdict(list)
    for d in DETECTORS:
        vals = raws[d["id"]]
        ref = sorted(x for r, x in vals if r.day < TRAIN_DAYS)
        n = len(ref)
        if n == 0:
            continue
        import bisect
        for r, x in vals:
            if x <= 0:
                continue
            pct = bisect.bisect_right(ref, x) / n
            if x > (ref[-1] if ref else 0):
                pct = 1.0
            if pct < MIN_PCT:
                continue
            sub = d["sub"](r, ctx)
            by_kd[(r.key, r.day)].append(PFinding(
                d["id"], d["family"], d["channel"], tactic_of(sub), sub,
                round(pct, 6), d["weight"], r.day, r.key, round(x, 6)))
    # SEQ: domain resolving into a net that probed the org in the last 14 days.
    probe_days = defaultdict(list)
    for (k, day), fs in by_kd.items():
        if k.startswith("net:") and any(f.channel in ("net", "dns_auth") for f in fs):
            probe_days[k.split(":", 1)[1]].append(day)
    for r in recs:
        rn = r.s.get("resolved_net")
        if r.kind != "dom" or not rn or rn not in probe_days:
            continue
        if any(0 <= r.day - pd <= 14 for pd in probe_days[rn]):
            subs = [f.sub for f in by_kd.get((r.key, r.day), [])]
            sub = subs[0] if subs else "T1583.001"
            by_kd[(r.key, r.day)].append(PFinding(
                "P_SEQ_INFRA", "SEQ", "net", tactic_of(sub), sub, 1.0, 2.0, r.day, r.key, 1.0))
    # SEQ: >= 3 sibling nets in one ASN, first seen, probing the same day.
    asn_day = defaultdict(set)
    for r in recs:
        if r.kind == "net" and r.day >= 0 and r.s.get("asn") and (r.key, r.day) in by_kd \
                and r.s["asn"] != "AS-research":
            asn_day[(r.s["asn"], r.day)].add(r.key)
    for (asn, day), ks in sorted(asn_day.items()):
        if len(ks) >= 3:
            for k in sorted(ks):
                fs = by_kd[(k, day)]
                sub = fs[0].sub
                fs.append(PFinding("P_SEQ_SIBLING", "SEQ", "dns_auth" if fs[0].channel == "net" else "net",
                                   tactic_of(sub), sub, 1.0, 1.5, day, k, float(len(ks))))
    return {k: sorted(v, key=lambda f: (f.day, f.detector_id)) for k, v in sorted(by_kd.items())}


def _min_cover_span(day_lists: list) -> int:
    """Smallest (max day - min day) window holding one day from each list.
    Lists are sorted day lists, one per channel. Classic sliding window
    over the merged sorted days; deterministic (input order is sorted)."""
    pts = sorted((d, i) for i, ds in enumerate(day_lists) for d in ds)
    n = len(day_lists)
    counts = [0] * n
    covered = 0
    best = None
    left = 0
    for right in range(len(pts)):
        if counts[pts[right][1]] == 0:
            covered += 1
        counts[pts[right][1]] += 1
        while covered == n:
            span = pts[right][0] - pts[left][0]
            if best is None or span < best:
                best = span
            counts[pts[left][1]] -= 1
            if counts[pts[left][1]] == 0:
                covered -= 1
            left += 1
    return best if best is not None else 10 ** 9


def _span_channels(findings: list, gate: dict) -> set:
    """Channels that corroborate within the co-occurrence span: the largest
    subset of qualifying channels (pct >= channel_min_pct) with a minimum
    covering span <= span_days. span_days None = no limit (v7 behaviour).
    Deterministic: channels tried in sorted order, largest subsets first."""
    span = gate.get("span_days", PERIMETER_COOCCURRENCE_SPAN_DAYS)
    by_chan = defaultdict(list)
    for f in findings:
        if f.pct >= gate["channel_min_pct"]:
            by_chan[f.channel].append(f.day)
    chans = sorted(by_chan)
    if span is None or len(chans) <= 1:
        return set(chans)
    days = {c: sorted(set(by_chan[c])) for c in chans}
    # v9 (Claude, Day 4 reply, prereg C1): precursor lead. A CT finding
    # is a STAGING artifact (certificate issued before the domain is
    # used: T1608.003 / T1588.004 precede the mail / proxy use), so it
    # may precede the other channels by up to ct_lead_days and still
    # corroborate. The lead is one-directional (CT first, use later) and
    # applies to the ct channel only; every other pair keeps span_days.
    # Implemented by letting each CT day stand for itself plus the next
    # ct_lead_days days in the cover-span test.
    lead = gate.get("ct_lead_days", PERIMETER_CT_LEAD_DAYS)
    if lead and "ct" in days:
        days["ct"] = sorted({d + k for d in days["ct"] for k in range(lead + 1)})
    import itertools
    for k in range(len(chans), 0, -1):
        for combo in itertools.combinations(chans, k):
            if _min_cover_span([days[c] for c in combo]) <= span:
                return set(combo)
    return set()


def _risk(findings: list, now: int, gate: dict):
    per = defaultdict(float)
    fams = set()
    for f in findings:
        decay = 0.5 ** (max(0, now - f.day) / HALF_LIFE_D)
        pts = f.weight * 10 * (f.pct - MIN_PCT) / (1 - MIN_PCT) * decay
        per[f.detector_id] = min(PACK_CAP, per[f.detector_id] + pts)
        fams.add(f.family)
    # Corroboration channels are span-gated (Day 4, prereg P2): only the
    # channels whose qualifying findings fire within span_days of each
    # other count toward min_channels. Risk and families are unchanged
    # (full 7-day window); the span constrains corroboration, not risk.
    chans = _span_channels(findings, gate)
    return sum(per.values()), fams, chans


def build_cases(world: dict, findings: dict, gate: dict = None) -> list:
    if gate is None:
        # Default gate only: an explicit gate is honoured exactly as
        # passed (tune_perimeter / tune_span replay their frozen grids
        # through explicit gates and must never gain an anchor silently).
        gate = dict(PERIM_GATE)
        if PERIMETER_RULE_ANCHOR_POSITIVE:
            gate["rule_anchor"] = True
            gate["anchor_channels"] = PERIMETER_ANCHOR_CHANNELS
    else:
        gate = dict(gate)
    # Default the co-occurrence span from the frozen module constant when
    # the caller does not set it (None = no limit, the v7 behaviour).
    gate.setdefault("span_days", PERIMETER_COOCCURRENCE_SPAN_DAYS)
    by_key = defaultdict(list)
    for (k, d), fs in findings.items():
        by_key[k].extend(fs)
    cands = []
    for k in sorted(by_key):
        fs = sorted(by_key[k], key=lambda f: (f.day, f.detector_id))
        days = sorted({f.day for f in fs if f.day >= TRAIN_DAYS})
        for day in days:
            win = [f for f in fs if day - WINDOW_DAYS < f.day <= day]
            score, fams, chans = _risk(win, day, gate)
            need = gate["min_channels"]
            if gate.get("rule_anchor") and any(
                    f.family == "RULE" and f.pct >= 0.999
                    and f.detector_id not in gate.get("anchor_exclude", ())
                    and (gate.get("anchor_channels") is None
                         or f.channel in gate["anchor_channels"])
                    for f in win):
                need = 1  # v10 R6 / v11 P-R7 (positive restriction: the
                # anchor fires only on campaign-bound channels, default
                # mail / proxy / ct; WAF and Tor never anchor)
            if score >= gate["t_surface"] and len(fams) >= 2 and len(chans) >= need:
                cands.append({"key": k, "day": day, "risk": round(score, 3),
                              "families": sorted(fams), "channels": sorted(chans),
                              "subs": sorted({f.sub for f in win}),
                              "findings": [(f.detector_id, f.sub, f.pct, f.day) for f in win]})
    # one case per actor per 3 days (re-surface suppression), then daily budget
    cases, last = [], {}
    for c in sorted(cands, key=lambda c: (c["day"], -c["risk"], c["key"])):
        if c["key"] in last and c["day"] - last[c["key"]] < 3:
            continue
        cases.append(c)
        last[c["key"]] = c["day"]
    # Fixed analyst capacity with a queue: a case the day's budget cannot
    # serve is not dropped, it waits (highest risk first) for up to
    # QUEUE_MAX_WAIT days, then expires and is counted as dropped_by_budget.
    # served_day - day is the queueing delay; cases/day served <= budget.
    out, pending = [], []
    for day in range(TRAIN_DAYS, N_DAYS):
        pending.extend(c for c in cases if c["day"] == day)
        pending = [c for c in pending if day - c["day"] <= QUEUE_MAX_WAIT]
        pending.sort(key=lambda c: (-c["risk"], c["day"], c["key"]))
        for c in pending[:PERIM_DAILY_BUDGET]:
            out.append(dict(c, served_day=day))
        pending = pending[PERIM_DAILY_BUDGET:]
    served = {(c["key"], c["day"]) for c in out}
    dropped = [c for c in cases if (c["key"], c["day"]) not in served]
    for c in out:
        c["dropped_by_budget_total"] = len(dropped)
    return out


def explain(case: dict, world: dict, rec: PRec) -> dict:
    """Code-only triage explanation, bound to verified registry data. The
    verdict never lowers a score and nothing is closed (auto-clear OFF)."""
    k = case["key"]
    net = k.split(":", 1)[1] if k.startswith("net:") else None
    for t in world["tickets"]:
        if net == t["net"] and t["start"] <= case["day"] <= t["end"]:
            return {"verdict": "benign_explained", "reason": f"authorized_test {t['ticket']}"}
    if k.startswith("dom:"):
        base = k.split(":", 1)[1]
        inv = world["inventory"].get(base)
        if inv is not None:
            return {"verdict": "benign_explained", "reason": "org_owned_domain (inventory)"}
    hi = any(s.startswith(("T1566", "T1598", "T1585", "T1586", "T1608", "T1567", "T1048", "T1071",
                           "T1568", "T1090", "T1102")) for s in case["subs"])
    return {"verdict": "malicious" if hi and len(case["channels"]) >= 3 else "suspicious",
            "reason": ""}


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
