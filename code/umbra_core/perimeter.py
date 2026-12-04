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
# v14: imported directly from umbra_core.config. The v13 try/except
# fallback silently substituted PERIMETER_RULE_ANCHOR_POSITIVE = False
# whenever the import failed; a config value must never fall back
# silently, so a missing constant is now an ImportError.
from .config import PERIMETER_ANCHOR_CHANNELS, PERIMETER_RULE_ANCHOR_POSITIVE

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


@dataclass(frozen=True)
class OrgProfile:
    """v14 (Claude Opus 5.5): the organisation-specific facts the perimeter
    detectors compare against, as an explicit input instead of module
    constants.

    brands:  brand labels a look-alike domain imitates (no TLD), e.g.
             ("examplecorp",). Read by brand_similarity (P_MAIL_LOOK,
             P_CT_LOOK, P_PX_LOOK, P_CT_NRD, P_TLS_SELF and every _sim use).
    domains: the org's own registrable mail / web domains, e.g.
             ("examplecorp.com",). Exact matches and their subdomains are
             never look-alikes; CT issuers seen on them in the baseline
             window are the org's normal CAs (P_CT_ISSUER).
    execs:   display names an attacker impersonates (P_IMPERSONATE).

    SYNTHETIC_ORG below is the fictional org of the synthetic perimeter
    world; a deployment passes its own profile (api.detect_events refuses
    to run the perimeter engine without one)."""
    brands: tuple = ()
    domains: tuple = ()
    execs: tuple = ()

    def as_dict(self) -> dict:
        """Canonical form for hashing into the run manifest."""
        return {"brands": sorted(self.brands), "domains": sorted(self.domains),
                "execs": sorted(self.execs)}


SYNTHETIC_ORG = OrgProfile(brands=ORG_BRANDS, domains=ORG_DOMAINS, execs=EXECS)


def _org(ctx) -> OrgProfile:
    """The context's org profile; the synthetic org for harness worlds
    built before v14 that carry none (the public API always sets one)."""
    return (ctx or {}).get("org") or SYNTHETIC_ORG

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


def brand_similarity(domain: str, brands: tuple = ORG_BRANDS) -> tuple[float, str]:
    """0..1 similarity of a domain to the org brands, plus the method that
    matched. Code only. Exact org-owned domains are excluded by the caller.
    brands: the OrgProfile's brands (default: the synthetic org's)."""
    label = domain.split("/")[0].rsplit(".", 1)[0].lower()
    tld = domain.split("/")[0].rsplit(".", 1)[-1] if "." in domain else ""
    best, how = 0.0, ""
    sk = _skeleton(label)
    flat = sk.replace("-", "")
    for b in brands:
        # v14 (Claude Opus 5.5): compare skeleton to skeleton. The candidate
        # is skeletonised (k -> c, 0 -> o, rn -> m, ...) but the brand was
        # compared raw, so a brand containing a skeleton character (any
        # "k", "0", "1", "3", "4", "rn", "vv": acmebank, kraken) could never
        # match anything. Invisible on the synthetic brands (umbracorp,
        # umbrapay: skeleton unchanged); found when OrgProfile made the
        # brand an input.
        bs = _skeleton(b)
        if label == b and tld != "com":
            return 0.95, "tldswap"
        if sk == bs and label != b:
            return 0.97, "homoglyph"
        if flat == bs.replace("-", "") and "-" in label:
            return 0.93, "hyphenation"
        b = bs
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
    org = _org(ctx)
    base = name.split(".", 1)[1] if name.count(".") >= 2 and name.split(".", 1)[1] in org.domains else name
    if base in org.domains:
        return 0.0
    return brand_similarity(name, org.brands)[0]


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
                      + 1.0 * F(r, "mail_info_request")) if r.s.get("display") in _org(c).execs else 0.0,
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
        lambda r, c: 4.0 if F(r, "ct_certs") and r.key.split(":", 1)[1].split(".", 1)[-1] in _org(c).domains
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
        lambda r, c: 4.0 * F(r, "tls_self_signed") * (1.0 + brand_similarity(r.s.get("tls_cn", ""), _org(c).brands)[0]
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


def _windows(world: dict) -> tuple:
    """(train_days, n_days) of a world: the module defaults (30, 60) for the
    synthetic worlds, or the values the caller set (api.detect_events sets
    them from Config so the perimeter engine scores the same days as the
    endpoint engine)."""
    return int(world.get("train_days", TRAIN_DAYS)), int(world.get("n_days", N_DAYS))


def _context(world: dict) -> dict:
    """Train-window facts the detectors may use (no test-window peeking).
    v14: also carries the world's OrgProfile (world["org"], default the
    synthetic org) and its train / total day counts."""
    train_days, n_days = _windows(world)
    org = world.get("org") or SYNTHETIC_ORG
    seen_net, seen_acct, seen_dom = {}, {}, {}
    first_day = {}
    org_issuers = set()
    for r in world["records"]:
        if r.key not in first_day or r.day < first_day[r.key]:
            first_day[r.key] = r.day
        if r.day < train_days and r.kind == "dom" and r.f.get("ct_certs") \
                and r.key.split(":", 1)[1] in org.domains and r.s.get("issuer"):
            org_issuers.add(r.s["issuer"])
    vendor_nets = defaultdict(set)
    for r in world["records"]:
        if r.day >= train_days:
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
            "secondaries": world["secondaries"], "org": org,
            "train_days": train_days, "n_days": n_days}


def score_findings(world: dict) -> dict:
    """Raw -> novelty adjustment -> percentile against the train-window fleet
    of the same actor kind. Returns findings by (key, day)."""
    ctx = _context(world)
    TRAIN_DAYS = ctx["train_days"]  # noqa: N806 (shadows the module default on purpose)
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
    TRAIN_DAYS, N_DAYS = _windows(world)  # noqa: N806 (shadow the module defaults on purpose)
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
    for t in world.get("tickets", ()):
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
