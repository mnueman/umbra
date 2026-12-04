"""umbra_core.perim_assemble: normalised perimeter events -> the perimeter
engine's input (PRec records per actor-day plus the context it reads).

The perimeter engine (umbra_core.perimeter: 39 detectors, the Recon and
Resource Development agents plus the network subs of Initial Access, C2
and Exfiltration) reads one PRec per (actor, day). This module is the only
path from events to those records. Pure and deterministic: events are
grouped by (day, actor) in one canonical order, history (first-seen
state) is carried forward day by day, and every multi-valued attribute
has a fixed tie rule. Rules fixed in PREREG-v14-ADDENDUM-10 (P-PERIMWIRE)
before any parity measurement.

Calendar
  day index = (event "day", an ISO date) - base_date, as in
  umbra_core.assemble. Events outside [0, n_days) are ignored. "time"
  (OCSF base attribute, epoch milliseconds) is read only for beacon
  timing. "count" (OCSF base attribute: occurrences this event stands
  for) defaults to 1; every count feature sums it.

Direction
  "inbound": from the internet to the org (scans, authoritative DNS
  queries, requests to the org's web servers, SMTP sessions, mail).
  "outbound": from an internal host (src_host) to the internet (flows,
  resolver queries, proxy requests).

Actors (record kinds)
  net:<a.b.c.0/24>   inbound source network (IPv6: the /48 as a.b.c::/48)
  dom:<fqdn>         an external domain (proxy destination, mail sender
                     domain, CT entry, dangling record); lower case, no port
  snd:<address>      a sender address at a catalog freemail domain
  acct:<host>/<seg>  an account path (first URL path segment) on a catalog
                     web service (file, paste, form, note sharing)
  host:<name>        an internal host (src_host)
  Proxy requests to catalog freemail, web-service, cloud-storage and
  webhook hosts never create dom: records (those hosts are shared
  infrastructure, scored per account or per internal host instead).

Event vocabulary (class_uid, direction, fields read)
  4001 Network Activity, inbound: src_ip, dst_ip, dst_port, ip_ttl,
       src_asn. A packet with ip_ttl <= TTL_PROBE_MAX is a traceroute
       probe (ttl_probe) and is NOT a connection attempt (not in
       fw_dst_ips / fw_ports).
  4001 Network Activity, outbound: src_host, dst_ip, dst_port, bytes_out,
       time.
  4002 HTTP Activity, inbound: src_ip, url_host (the Host header),
       url_path, status_code, src_asn, service ("web", default, or
       "object_storage" for the org's storage access log).
  4002 HTTP Activity, outbound (proxy): src_host, http_method, url_host,
       url_path, status_code, referrer_host, content_type, file_name,
       tags, tls_cn, tls_self_signed, tls_cert_age_days, domain_age_days,
       bytes_out.
  4003 DNS Activity, inbound (the org's authoritative servers): src_ip,
       query, qtype, rcode, src_asn.
  4003 DNS Activity, outbound (the org's resolvers): src_host, query,
       rcode, answer_ip. An answer without src_host (passive DNS) only
       annotates resolved_net.
  4009 Email Activity, activity "smtp_command", inbound: src_ip,
       smtp_command (RCPT, VRFY, EXPN), smtp_reply (int).
  4009 Email Activity, activity "message", inbound: from_addr,
       from_display, reply_to, sending_ip, tags, links,
       sender_domain_age_days, sender_account_age_days.
  CT_CLASS (999001, Umbra extension; OCSF has no Certificate Transparency
       class): domain, issuer, domain_age_days.
  DANGLING_CLASS (999002, Umbra extension: a subdomain-takeover scanner
       finding, a DNS record pointing at an unclaimed target): domain,
       domain_age_days.
  tags are upstream content verdicts (email gateway, proxy content
  inspection), the vocabulary in MAIL_TAGS / PROXY_TAGS. Umbra does not
  classify mail bodies or web pages itself.

net features (inbound, keyed by the source /24)
  fw_dst_ips / fw_ports: distinct dst_ip / dst_port of 4001 events that
  are not TTL probes. ttl_probe: summed count of TTL probes.
  waf_req: requests (4002 inbound, service web). waf_404: of them, status
  404. waf_vuln / waf_fingerprint: url_path matches ocsf.WAF_VULN /
  ocsf.WAF_FP. host_header_org: 1 when any request's url_host is an
  OrgProfile domain or a subdomain of one. bucket_probe: 4002 inbound
  with service object_storage and status 404.
  dns_q / dns_nx / dns_ptr / dns_axfr: 4003 inbound queries, of them
  rcode NXDOMAIN, qtype PTR, qtype AXFR.
  smtp_rcpt / smtp_unknown / smtp_vrfy: RCPT commands, of them reply 550,
  VRFY or EXPN commands.
  s.asn: the most frequent src_asn among the record's events (ties: the
  smallest string).

dom features
  proxy (4002 outbound, not a failed CONNECT, url_host not a catalog
  host): px_visits = summed count. 0/1 flags (set when at least one
  request that day shows it; the detectors were calibrated on 0/1):
  px_dl_tool (file_name matches DUAL_USE_TOOL or tag dual_use_tool),
  px_dl_exe (executable file_name / content_type, and not a dual-use
  tool, so one download never counts twice), px_cred_form (tag
  credential_form), px_script_fetch (javascript content_type),
  px_injected (tag injected_script), px_search_ref (referrer_host is a
  catalog search engine), px_ad_redirect (referrer_host is a catalog ad
  network, or tag ad_redirect), tls_self_signed (tls_self_signed true),
  tls_sni_match (the certificate presented for the SNI is at most
  FRESH_CERT_DAYS old: tls_cert_age_days <= 7).
  s.tls_cn: most frequent tls_cn (ties: smallest).
  mail (4009 message whose from domain is not catalog freemail; the
  record is the from domain): mail_in = summed count; 0/1 flags from
  tags: mail_info_request, mail_attach_form, mail_cred_link,
  mail_attach_macro, mail_payload_link, mail_via_service,
  mail_payment_lang; mail_reply_mismatch = 1 when a message's reply_to
  domain differs from its from domain. s.send_net: /24 of the most
  frequent sending_ip.
  CT: ct_certs = summed count; s.issuer = most frequent issuer.
  dns_dangling: 1 when a DANGLING_CLASS event names the domain.
  s.age: the smallest domain_age_days / sender_domain_age_days among the
  record's events, as a string (absent when none carries it).
  s.resolved_net: /24 of the most frequent resolver answer_ip for the
  domain that day. Answers and ages ANNOTATE records; they never create
  one (a domain record exists only with proxy, mail, CT or dangling
  evidence, so resolution noise cannot dilute the percentile references).

snd features (4009 message from a catalog freemail domain, keyed by the
address): mail_in, the 0/1 flags mail_payment_lang, mail_info_request,
mail_reply_mismatch as above; s.display: a display name equal to an
OrgProfile exec when one is present, else the most frequent (ties:
smallest); s.age_acct: the smallest sender_account_age_days.

acct features (4002 outbound to a catalog web service, method not POST,
keyed by host + first path segment): px_visits, and the 0/1 flags
px_dl_exe, px_dl_tool, px_cred_form, px_script_fetch as for dom.
mail_linked_new_sender: 1 when a message that day from a NEW sender
(an address with no message on an earlier day of the input; the first
day of the mail input is a warm-up on which no sender is new) links to
the account path. Like answers and ages, a mail link annotates an acct
record and never creates one.

host features (internal hosts)
  resolver (4003 outbound with src_host): dns_nx = NXDOMAIN count.
  dns_uniq_parent_max: the largest number of distinct query names under
  one parent (the last two labels). dns_entropy: Shannon entropy in bits
  per character of the pooled characters of the child parts (the name
  left of the parent, dots removed) of the distinct names under that top
  parent (ties: the smallest parent), rounded to 0.001.
  dns_long_labels: summed count of queries with a label of at least
  LONG_LABEL (50) characters. dga_names: summed count of queries whose
  registrable label (the second-to-last label) is_dga().
  flows (4001 outbound): tor_conns = summed count to catalog Tor relays.
  egress_new_dst: distinct dst_ip first contacted by this host today,
  excluding Tor relays and port 22 (those have their own features, so a
  single flow never feeds two detectors). sftp_new_dst_mb: integer MB
  (bytes_out / 1e6, floored) on port 22 to a dst_ip this host first
  contacted on port 22 today. First-seen needs history: on the host's
  first day with flows nothing is new (warm-up).
  beacon_regular: over the day's single connections (count 1, time set)
  per dst_ip with at least BEACON_MIN_CONN connections, regularity =
  1 - min(1, population stdev / mean of the gaps between consecutive
  start times); the host's maximum over dst_ip, rounded to 0.001.
  proxy (4002 outbound with src_host): webhook_posts = POSTs to catalog
  webhook hosts; webhook_new = 1 when one POSTs to a url_host + url_path
  this host never used before; cloud_mb = integer MB of bytes_out to
  catalog cloud-storage hosts; cloud_new_acct = 1 when the host touches a
  storage account (url_host + first path segment) it never used before;
  websvc_new_acct = 1 when the host POSTs to a web-service account path it
  never used before; px_connect_fail = CONNECT requests with status >= 400.
  The proxy warm-up is the host's first day with proxy requests.

Context (PerimeterInputs, converted to day indices with base_date)
  org: OrgProfile. catalog: ServiceCatalog. inventory: {domain: ISO date
  it entered the org's domain inventory, "" = always}. phish_sim:
  {domain: (start ISO, end ISO)} registered phishing simulations.
  secondaries: authorised AXFR client /24s. tickets: authorised test
  tickets {"ticket", "net", "start", "end"}.

Statistics are rounded to 0.001 so a platform's last float bit can never
change a percentile; every other feature is an integer.

Entry points
  assemble_perimeter(events, base_date, inputs): any order, all in memory.
  PerimeterAssembler(base_date, inputs).add_day(d, events) per day in
  increasing order, then .world(): for inputs too large to hold at once
  (it keeps history and records, never events). The function groups by
  day and feeds the class, so both give identical records.
"""
from __future__ import annotations

import math
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date
from typing import Iterable

from .ocsf import WAF_FP, WAF_VULN
from .perimeter import N_DAYS, TRAIN_DAYS, OrgProfile, PRec

PERIM_ASSEMBLE_VERSION = "perim-assemble-1.0.0"

CT_CLASS = 999001
DANGLING_CLASS = 999002
TTL_PROBE_MAX = 2
LONG_LABEL = 50
BEACON_MIN_CONN = 6
FRESH_CERT_DAYS = 7
MAIL_TAGS = {"info_request": "mail_info_request", "form_attachment": "mail_attach_form",
             "credential_link": "mail_cred_link", "macro_attachment": "mail_attach_macro",
             "payload_link": "mail_payload_link", "via_service": "mail_via_service",
             "payment_language": "mail_payment_lang"}
PROXY_TAGS = ("credential_form", "injected_script", "ad_redirect", "dual_use_tool")
EXE_EXT = re.compile(r"(?i)\.(exe|msi|dll|scr|com|bat|cmd|ps1|vbs|jar|hta|lnk|iso|img|dmg|pkg|apk|elf|bin|sh)$")
EXE_MIME = re.compile(r"(?i)^application/(x-msdownload|x-msdos-program|x-msi|x-dosexec|"
                      r"vnd\.microsoft\.portable-executable|x-executable|x-sh|java-archive)")
JS_MIME = re.compile(r"(?i)^(application|text)/(x-)?javascript|^application/ecmascript")
# Public names of remote-access / tunnelling tools that attackers stage
# (CISA AA23-025A on RMM abuse; frozen, small, public knowledge).
DUAL_USE_TOOL = re.compile(r"(?i)(anydesk|screenconnect|connectwise|teamviewer|atera|splashtop|"
                           r"rustdesk|meshagent|netsupport|ngrok|cloudflared|plink|chisel|"
                           r"remcos|radmin|simplehelp|tacticalrmm|remotetool)")
VOWELS = set("aeiou")


@dataclass(frozen=True)
class ServiceCatalog:
    """Shared internet infrastructure the perimeter features treat
    specially. Hostnames match exactly or as a subdomain (a.b.example
    matches b.example). See DEFAULT_CATALOG for public defaults."""
    freemail: tuple = ()
    web_services: tuple = ()
    cloud_storage: tuple = ()
    webhooks: tuple = ()
    search_engines: tuple = ()
    ad_networks: tuple = ()
    tor_relays: frozenset = frozenset()

    def as_dict(self) -> dict:
        """Canonical form for the run manifest hash."""
        return {k: sorted(getattr(self, k)) for k in
                ("freemail", "web_services", "cloud_storage", "webhooks", "search_engines",
                 "ad_networks", "tor_relays")}


# Public-knowledge defaults for a deployment (frozen here, not measured on
# real traffic; extend them, and load tor_relays from the public Tor
# consensus, which changes hourly).
DEFAULT_CATALOG = ServiceCatalog(
    freemail=("gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com",
              "aol.com", "icloud.com", "me.com", "proton.me", "protonmail.com", "gmx.com",
              "gmx.net", "mail.com", "yandex.com", "zoho.com", "tutanota.com"),
    web_services=("pastebin.com", "paste.ee", "ghostbin.co", "gist.github.com", "dropbox.com",
                  "mega.nz", "mediafire.com", "wetransfer.com", "transfer.sh", "file.io",
                  "anonfiles.com", "sendspace.com", "forms.gle", "jotform.com", "typeform.com",
                  "notion.site", "telegra.ph", "glitch.me", "replit.dev"),
    cloud_storage=("s3.amazonaws.com", "storage.googleapis.com", "blob.core.windows.net",
                   "r2.cloudflarestorage.com", "backblazeb2.com", "digitaloceanspaces.com"),
    webhooks=("hooks.slack.com", "discord.com", "discordapp.com", "webhook.office.com",
              "webhook.site", "pipedream.net", "requestbin.net"),
    search_engines=("google.com", "bing.com", "duckduckgo.com", "yahoo.com", "baidu.com",
                    "yandex.ru", "yandex.com", "ecosia.org", "search.brave.com"),
    ad_networks=("doubleclick.net", "googlesyndication.com", "googleadservices.com",
                 "adnxs.com", "taboola.com", "outbrain.com", "criteo.com", "adsrvr.org",
                 "popads.net", "propellerads.com"),
    tor_relays=frozenset())


@dataclass(frozen=True)
class PerimeterInputs:
    """Everything the perimeter engine needs besides events. Dates are ISO
    strings; api.detect_events converts them with base_date."""
    org: OrgProfile
    catalog: ServiceCatalog = DEFAULT_CATALOG
    inventory: dict = field(default_factory=dict)
    phish_sim: dict = field(default_factory=dict)
    secondaries: tuple = ()
    tickets: tuple = ()

    def as_dict(self) -> dict:
        """Canonical form for the run manifest hash."""
        return {"org": self.org.as_dict(), "catalog": self.catalog.as_dict(),
                "inventory": sorted(self.inventory.items()),
                "phish_sim": sorted((k, list(v)) for k, v in self.phish_sim.items()),
                "secondaries": sorted(self.secondaries),
                "tickets": sorted((t["ticket"], t["net"], t["start"], t["end"]) for t in self.tickets)}


# ---------------------------------------------------------------- helpers
def _day(iso: str, base_date: str) -> int:
    return (date.fromisoformat(iso) - date.fromisoformat(base_date)).days


def net_of(ip: str) -> str:
    """'net:a.b.c.0/24' for IPv4, 'net:a:b:c::/48' for IPv6, '' if empty."""
    ip = (ip or "").strip()
    if not ip:
        return ""
    if ":" in ip:
        parts = (ip.split("::")[0].split(":") + ["0", "0", "0"])[:3]
        return "net:" + ":".join(p or "0" for p in parts) + "::/48"
    p = ip.split(".")
    return "net:" + ".".join(p[:3]) + ".0/24" if len(p) == 4 else ""


def _net24(ip: str) -> str:
    n = net_of(ip)
    return n.split(":", 1)[1] if n else ""


def _host(h: str) -> str:
    h = (h or "").strip().lower().rstrip(".")
    return h.split(":")[0] if h.count(":") == 1 else h


def _in(host: str, names) -> bool:
    return any(host == n or host.endswith("." + n) for n in names)


def _segment(path: str) -> str:
    return next((p for p in (path or "").split("?")[0].split("/") if p), "")


def _label_entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def is_dga(query: str) -> bool:
    """Frozen DGA heuristic on the registrable label (second-to-last
    label): at least 12 characters, letters and digits only, vowel share
    at most 0.25, character entropy at least 3.2 bits. Not measured on real
    DGA feeds; documented as a limit."""
    labels = _host(query).split(".")
    if len(labels) < 2:
        return False
    lab = labels[-2]
    if len(lab) < 12 or not lab.isalnum():
        return False
    if sum(ch in VOWELS for ch in lab) / len(lab) > 0.25:
        return False
    return _label_entropy(lab) >= 3.2


def _parent(query: str) -> tuple[str, str]:
    labels = _host(query).split(".")
    if len(labels) < 2:
        return _host(query), ""
    return ".".join(labels[-2:]), "".join(labels[:-2])


def _most(values: list) -> str:
    vals = [v for v in values if v not in (None, "")]
    if not vals:
        return ""
    c = Counter(str(v) for v in vals)
    return min(c, key=lambda v: (-c[v], v))


def _cnt(e: dict) -> int:
    try:
        return max(1, int(e.get("count", 1) or 1))
    except (TypeError, ValueError):
        return 1


def canonical_order(events: Iterable[dict]) -> list:
    """One fixed order for any permutation of the same events."""
    return sorted(events, key=lambda e: repr(sorted((k, repr(v)) for k, v in e.items())))


# ---------------------------------------------------------------- assemble
class PerimeterAssembler:
    """Streaming form of assemble_perimeter: feed each day's events with
    add_day(day_index, events) in increasing day order, then world().
    Holds only history (first-seen sets) and the records, never the
    events, so a long input does not have to fit in memory. Within a day
    the events are put in canonical order first, so any within-day order
    gives the same records."""

    def __init__(self, base_date: str, inputs: PerimeterInputs,
                 train_days: int = TRAIN_DAYS, n_days: int = N_DAYS):
        self.base_date, self.inputs = base_date, inputs
        self.train_days, self.n_days = int(train_days), int(n_days)
        self.recs: dict = {}
        self.last_day = -1
        self.seen_sender: set = set()
        self.mail_started = False
        self.host_first_flow: dict = {}
        self.host_first_proxy: dict = {}
        self.seen_dst: defaultdict = defaultdict(set)      # host -> dst_ip (non-22, non-tor)
        self.seen_dst22: defaultdict = defaultdict(set)    # host -> dst_ip on port 22
        self.seen_hook: defaultdict = defaultdict(set)     # host -> webhook url
        self.seen_store: defaultdict = defaultdict(set)    # host -> storage account
        self.seen_websvc: defaultdict = defaultdict(set)   # host -> web-service account path

    def add_day(self, d: int, day_events: Iterable[dict]) -> None:
        """Process one day's events. Days must arrive in increasing order
        (a day may be skipped); events of other days are a caller error."""
        if d <= self.last_day:
            raise ValueError(f"day {d} after day {self.last_day}: feed days in increasing order")
        self.last_day = d
        if not 0 <= d < self.n_days:
            return
        org, cat = self.inputs.org, self.inputs.catalog
        org_names = tuple(org.domains)
        recs = self.recs
        evs = canonical_order(day_events)

        def R(key: str, kind: str) -> PRec:
            r = recs.get((key, d))
            if r is None:
                r = recs[(key, d)] = PRec(key=key, kind=kind, day=d)
            return r

        def add(r: PRec, k: str, v):
            if v:
                r.f[k] = r.f.get(k, 0) + v

        def flag(r: PRec, k: str):
            r.f[k] = 1

        ann_age: defaultdict = defaultdict(list)
        ann_asn: defaultdict = defaultdict(list)
        ann_issuer: defaultdict = defaultdict(list)
        ann_cn: defaultdict = defaultdict(list)
        ann_send: defaultdict = defaultdict(list)
        ann_disp: defaultdict = defaultdict(list)
        ann_acctage: defaultdict = defaultdict(list)
        answers: defaultdict = defaultdict(list)
        mail_links: list = []
        fw_ips: defaultdict = defaultdict(set)
        fw_ports: defaultdict = defaultdict(set)
        uniq: defaultdict = defaultdict(lambda: defaultdict(set))
        conn_times: defaultdict = defaultdict(list)
        new_dst: defaultdict = defaultdict(set)
        sftp_bytes: defaultdict = defaultdict(int)
        sftp_new: defaultdict = defaultdict(set)
        cloud_bytes: defaultdict = defaultdict(int)
        senders_today: set = set()
        for e in evs:
            if e.get("class_uid") == 4001 and e.get("direction") == "outbound" and e.get("src_host"):
                self.host_first_flow.setdefault(e["src_host"], d)
            if e.get("class_uid") == 4002 and e.get("direction") == "outbound" and e.get("src_host"):
                self.host_first_proxy.setdefault(e["src_host"], d)
        has_mail = any(e.get("class_uid") == 4009 and e.get("activity") == "message" for e in evs)

        for e in evs:
            cls, direc, c = e.get("class_uid"), e.get("direction"), _cnt(e)
            if cls == 4001 and direc == "inbound":
                key = net_of(e.get("src_ip", ""))
                if not key:
                    continue
                r = R(key, "net")
                ann_asn[key].append(e.get("src_asn"))
                ttl = e.get("ip_ttl")
                if ttl is not None and int(ttl) <= TTL_PROBE_MAX:
                    add(r, "ttl_probe", c)
                else:
                    if e.get("dst_ip"):
                        fw_ips[key].add(e["dst_ip"])
                    if e.get("dst_port") is not None:
                        fw_ports[key].add(int(e["dst_port"]))
            elif cls == 4002 and direc == "inbound":
                key = net_of(e.get("src_ip", ""))
                if not key:
                    continue
                r = R(key, "net")
                ann_asn[key].append(e.get("src_asn"))
                if e.get("service", "web") == "object_storage":
                    if int(e.get("status_code", 0) or 0) == 404:
                        add(r, "bucket_probe", c)
                    continue
                add(r, "waf_req", c)
                path = e.get("url_path", "") or ""
                if int(e.get("status_code", 0) or 0) == 404:
                    add(r, "waf_404", c)
                if WAF_VULN.search(path):
                    add(r, "waf_vuln", c)
                if WAF_FP.search(path):
                    add(r, "waf_fingerprint", c)
                if _in(_host(e.get("url_host", "")), org_names):
                    flag(r, "host_header_org")
            elif cls == 4003 and direc == "inbound":
                key = net_of(e.get("src_ip", ""))
                if not key:
                    continue
                r = R(key, "net")
                ann_asn[key].append(e.get("src_asn"))
                add(r, "dns_q", c)
                if str(e.get("rcode", "")).upper() == "NXDOMAIN":
                    add(r, "dns_nx", c)
                qt = str(e.get("qtype", "")).upper()
                if qt == "PTR":
                    add(r, "dns_ptr", c)
                elif qt == "AXFR":
                    add(r, "dns_axfr", c)
            elif cls == 4009 and e.get("activity") == "smtp_command":
                key = net_of(e.get("src_ip", ""))
                if not key:
                    continue
                r = R(key, "net")
                ann_asn[key].append(e.get("src_asn"))
                cmd = str(e.get("smtp_command", "")).upper()
                if cmd == "RCPT":
                    add(r, "smtp_rcpt", c)
                    if int(e.get("smtp_reply", 0) or 0) == 550:
                        add(r, "smtp_unknown", c)
                elif cmd in ("VRFY", "EXPN"):
                    add(r, "smtp_vrfy", c)
            elif cls == 4009 and e.get("activity") == "message":
                addr = (e.get("from_addr", "") or "").strip().lower()
                fdom = addr.rsplit("@", 1)[-1] if "@" in addr else ""
                if not fdom:
                    continue
                is_new = self.mail_started and addr not in self.seen_sender
                senders_today.add(addr)
                if _in(fdom, cat.freemail):
                    key = f"snd:{addr}"
                    r = R(key, "snd")
                    ann_disp[key].append(e.get("from_display", ""))
                    ann_acctage[key].append(e.get("sender_account_age_days"))
                else:
                    key = f"dom:{fdom}"
                    r = R(key, "dom")
                    ann_age[key].append(e.get("sender_domain_age_days"))
                    if e.get("sending_ip"):
                        ann_send[key].append(_net24(e["sending_ip"]))
                add(r, "mail_in", c)
                for t in e.get("tags", ()) or ():
                    if t in MAIL_TAGS:
                        flag(r, MAIL_TAGS[t])
                rt = (e.get("reply_to", "") or "").strip().lower()
                if rt and "@" in rt and rt.rsplit("@", 1)[-1] != fdom:
                    flag(r, "mail_reply_mismatch")
                for url in e.get("links", ()) or ():
                    m = re.match(r"(?i)^[a-z][a-z0-9+.-]*://([^/?#]+)([^?#]*)", url or "")
                    if not m:
                        continue
                    lh = _host(m.group(1))
                    seg = _segment(m.group(2))
                    if seg and _in(lh, cat.web_services):
                        mail_links.append((is_new, f"acct:{lh}/{seg}"))
            elif cls == 4002 and direc == "outbound":
                h = e.get("src_host", "")
                uh = _host(e.get("url_host", ""))
                meth = str(e.get("http_method", "GET")).upper()
                st = int(e.get("status_code", 0) or 0)
                warm = bool(h) and self.host_first_proxy.get(h) == d
                if h:
                    R(f"host:{h}", "host")
                if meth == "CONNECT" and st >= 400:
                    if h:
                        add(R(f"host:{h}", "host"), "px_connect_fail", c)
                    continue
                if _in(uh, cat.webhooks):
                    if h and meth == "POST":
                        hr = R(f"host:{h}", "host")
                        add(hr, "webhook_posts", c)
                        url = uh + (e.get("url_path", "") or "")
                        if not warm and url not in self.seen_hook[h]:
                            flag(hr, "webhook_new")
                        self.seen_hook[h].add(url)
                    continue
                if _in(uh, cat.cloud_storage):
                    if h:
                        hr = R(f"host:{h}", "host")
                        cloud_bytes[h] += int(e.get("bytes_out", 0) or 0)
                        acct = uh + "/" + _segment(e.get("url_path", ""))
                        if not warm and acct not in self.seen_store[h]:
                            flag(hr, "cloud_new_acct")
                        self.seen_store[h].add(acct)
                    continue
                if _in(uh, cat.web_services):
                    seg = _segment(e.get("url_path", ""))
                    path_key = f"acct:{uh}/{seg}" if seg else ""
                    if meth == "POST":
                        if h and path_key:
                            hr = R(f"host:{h}", "host")
                            if not warm and path_key not in self.seen_websvc[h]:
                                flag(hr, "websvc_new_acct")
                            self.seen_websvc[h].add(path_key)
                        continue
                    if not path_key:
                        continue
                    r = R(path_key, "acct")
                    if h:
                        self.seen_websvc[h].add(path_key)
                    add(r, "px_visits", c)
                    _content_flags(r, e, flag, acct=True)
                    continue
                if _in(uh, cat.freemail) or not uh:
                    continue
                key = f"dom:{uh}"
                r = R(key, "dom")
                add(r, "px_visits", c)
                _content_flags(r, e, flag, acct=False)
                ref = _host(e.get("referrer_host", ""))
                tags = e.get("tags", ()) or ()
                if ref and _in(ref, cat.search_engines):
                    flag(r, "px_search_ref")
                if (ref and _in(ref, cat.ad_networks)) or "ad_redirect" in tags:
                    flag(r, "px_ad_redirect")
                if "injected_script" in tags:
                    flag(r, "px_injected")
                if e.get("tls_self_signed") is True:
                    flag(r, "tls_self_signed")
                ca = e.get("tls_cert_age_days")
                if ca is not None and int(ca) <= FRESH_CERT_DAYS:
                    flag(r, "tls_sni_match")
                ann_cn[key].append(e.get("tls_cn"))
                ann_age[key].append(e.get("domain_age_days"))
            elif cls == 4001 and direc == "outbound":
                h = e.get("src_host", "")
                if not h:
                    continue
                hr = R(f"host:{h}", "host")
                dst = e.get("dst_ip", "")
                port = int(e.get("dst_port", 0) or 0)
                warm = self.host_first_flow.get(h) == d
                if dst in cat.tor_relays:
                    add(hr, "tor_conns", c)
                elif port == 22:
                    if dst not in self.seen_dst22[h] and not warm:
                        sftp_new[h].add(dst)
                    if dst in sftp_new[h]:
                        sftp_bytes[h] += int(e.get("bytes_out", 0) or 0)
                    self.seen_dst22[h].add(dst)
                else:
                    if dst and dst not in self.seen_dst[h] and not warm:
                        new_dst[h].add(dst)
                    if dst:
                        self.seen_dst[h].add(dst)
                if c == 1 and e.get("time") is not None and dst:
                    conn_times[(h, dst)].append(int(e["time"]))
            elif cls == 4003 and direc == "outbound":
                h = e.get("src_host", "")
                q = _host(e.get("query", ""))
                if e.get("answer_ip") and q:
                    answers[f"dom:{q}"].append(_net24(e["answer_ip"]))
                if not h or not q:
                    continue
                hr = R(f"host:{h}", "host")
                if str(e.get("rcode", "")).upper() == "NXDOMAIN":
                    add(hr, "dns_nx", c)
                par, _child = _parent(q)
                uniq[h][par].add(q)
                if any(len(lab) >= LONG_LABEL for lab in q.split(".")):
                    add(hr, "dns_long_labels", c)
                if is_dga(q):
                    add(hr, "dga_names", c)
            elif cls == CT_CLASS:
                dn = _host(e.get("domain", ""))
                if not dn:
                    continue
                key = f"dom:{dn}"
                add(R(key, "dom"), "ct_certs", c)
                ann_issuer[key].append(e.get("issuer"))
                ann_age[key].append(e.get("domain_age_days"))
            elif cls == DANGLING_CLASS:
                dn = _host(e.get("domain", ""))
                if dn:
                    key = f"dom:{dn}"
                    flag(R(key, "dom"), "dns_dangling")
                    ann_age[key].append(e.get("domain_age_days"))

        # per-day finalisation (fixed order)
        for key in sorted(fw_ips.keys() | fw_ports.keys()):
            r = recs[(key, d)]
            if fw_ips[key]:
                r.f["fw_dst_ips"] = len(fw_ips[key])
            if fw_ports[key]:
                r.f["fw_ports"] = len(fw_ports[key])
        for h in sorted(uniq):
            hr = recs[(f"host:{h}", d)]
            pars = uniq[h]
            top = min(pars, key=lambda p: (-len(pars[p]), p))
            hr.f["dns_uniq_parent_max"] = len(pars[top])
            pooled = "".join(_parent(n)[1] for n in sorted(pars[top]))
            if pooled:
                hr.f["dns_entropy"] = round(_label_entropy(pooled), 3)
        for h in sorted(new_dst):
            recs[(f"host:{h}", d)].f["egress_new_dst"] = len(new_dst[h])
        for h in sorted(sftp_bytes):
            mb = sftp_bytes[h] // 1_000_000
            if mb:
                recs[(f"host:{h}", d)].f["sftp_new_dst_mb"] = mb
        for h in sorted(cloud_bytes):
            mb = cloud_bytes[h] // 1_000_000
            if mb:
                recs[(f"host:{h}", d)].f["cloud_mb"] = mb
        best: dict = {}
        for (h, dst), ts in sorted(conn_times.items()):
            if len(ts) < BEACON_MIN_CONN:
                continue
            ts = sorted(ts)
            gaps = [b - a for a, b in zip(ts, ts[1:])]
            m = sum(gaps) / len(gaps)
            if m <= 0:
                continue
            sd = math.sqrt(sum((g - m) ** 2 for g in gaps) / len(gaps))
            reg = round(1.0 - min(1.0, sd / m), 3)
            best[h] = max(best.get(h, 0.0), reg)
        for h in sorted(best):
            recs[(f"host:{h}", d)].f["beacon_regular"] = best[h]
        for is_new, key in sorted(mail_links):
            if is_new and (key, d) in recs:
                recs[(key, d)].f["mail_linked_new_sender"] = 1
        # string attributes (annotate existing records only)
        for target, ann in (("asn", ann_asn), ("issuer", ann_issuer), ("tls_cn", ann_cn),
                            ("send_net", ann_send)):
            for key, vals in sorted(ann.items()):
                v = _most(vals)
                if v and (key, d) in recs:
                    recs[(key, d)].s[target] = v
        for key, vals in sorted(ann_disp.items()):
            ex = sorted(v for v in vals if v in org.execs)
            v = ex[0] if ex else _most(vals)
            if v:
                recs[(key, d)].s["display"] = v
        for target, ann in (("age_acct", ann_acctage), ("age", ann_age)):
            for key, vals in sorted(ann.items()):
                ints = [int(v) for v in vals if v not in (None, "")]
                if ints and (key, d) in recs:
                    recs[(key, d)].s[target] = str(min(ints))
        for key, vals in sorted(answers.items()):
            if (key, d) in recs:
                v = _most(vals)
                if v:
                    recs[(key, d)].s["resolved_net"] = v
        if has_mail:
            self.mail_started = True
            self.seen_sender |= senders_today

    def world(self) -> dict:
        """The world dict umbra_core.perimeter.score_findings / build_cases
        / explain read: {"records": [PRec sorted by (day, key)],
        "inventory", "phish_sim", "secondaries", "tickets", "org",
        "train_days", "n_days"}."""
        bd, inputs = self.base_date, self.inputs
        inv = {dn: (-1 if not iso else _day(iso, bd)) for dn, iso in sorted(inputs.inventory.items())}
        sims = {dn: (_day(a, bd), _day(b, bd)) for dn, (a, b) in sorted(inputs.phish_sim.items())}
        tickets = [{"ticket": t["ticket"], "net": t["net"], "start": _day(t["start"], bd),
                    "end": _day(t["end"], bd)} for t in inputs.tickets]
        return {"records": sorted(self.recs.values(), key=lambda r: (r.day, r.key)),
                "inventory": inv, "phish_sim": sims, "secondaries": tuple(inputs.secondaries),
                "tickets": tickets, "org": inputs.org,
                "train_days": self.train_days, "n_days": self.n_days}


def assemble_perimeter(events: Iterable[dict], base_date: str, inputs: PerimeterInputs,
                       train_days: int = TRAIN_DAYS, n_days: int = N_DAYS) -> dict:
    """Events (any order) -> the perimeter world dict (see
    PerimeterAssembler.world). Groups the events by day and feeds a
    PerimeterAssembler, so both entry points give identical records.
    Events whose "day" is not an ISO date are ignored."""
    by_day = defaultdict(list)
    for e in events:
        try:
            d = _day(str(e.get("day", "")), base_date)
        except ValueError:
            continue
        if 0 <= d < n_days:
            by_day[d].append(e)
    asm = PerimeterAssembler(base_date, inputs, train_days, n_days)
    for d in sorted(by_day):
        asm.add_day(d, by_day[d])
    return asm.world()



def _content_flags(r: PRec, e: dict, flag, acct: bool) -> None:
    """Download / form / script flags shared by dom and acct records."""
    tags = e.get("tags", ()) or ()
    fn = e.get("file_name", "") or ""
    ct = e.get("content_type", "") or ""
    tool = bool(DUAL_USE_TOOL.search(fn)) or "dual_use_tool" in tags
    if tool:
        flag(r, "px_dl_tool")
    elif (fn and EXE_EXT.search(fn)) or (ct and EXE_MIME.search(ct)):
        flag(r, "px_dl_exe")
    if "credential_form" in tags:
        flag(r, "px_cred_form")
    if ct and JS_MIME.search(ct):
        flag(r, "px_script_fetch")
