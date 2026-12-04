"""Harness: render a synthetic perimeter world (umbra_val.perimeter) as the
normalised events umbra_core.perim_assemble reads, so P-PERIMWIRE
(PREREG-v14-ADDENDUM-10 / 11) can check that events -> records -> engine
reproduces the engine's measured input.

The generator draws every perimeter feature independently, so a few
records cannot exist as real events (more 404s than requests, ...).
project() applies the pre-registered projection P (raise the superset to
the subset) and drops the features no detector reads; the renderer then
writes events for P(world). Nothing here is product code.

Rendering rules (one per feature; each is the minimal real-world event
shape that the core's documented definition maps back to the value):
  net   flows to distinct org IPs / ports; TTL probes with ip_ttl 1; WAF
        requests split into exploit / fingerprint / both / plain paths
        with the first waf_404 answered 404; storage 404s; authoritative
        DNS split by qtype (PTR, AXFR, A) with the first dns_nx answered
        NXDOMAIN; SMTP RCPT 550 / 250 and VRFY. src_asn on every event.
  dom   proxy GETs (one carrying the content flags, one the dual-use tool,
        the rest plain), messages (one carrying the tags), CT entries,
        dangling findings, passive-DNS answers for resolved_net; age on
        every event.
  snd   messages from the address with the display name and account age.
  acct  proxy GETs on the account path; mail_linked_new_sender as a link
        inside a message that day from a sender first seen that day.
  host  resolver queries: N distinct names under one parent whose pooled
        characters have the record's entropy (a precomputed count vector,
        scaled; entropy is invariant under scaling), one of them with a
        52-character label queried dns_long_labels times, DGA names,
        an NXDOMAIN carrier; 7 connections to a fixed per-host
        destination whose gaps alternate g - d, g + d (regularity
        1 - d / g exactly); Tor, first-seen and SFTP flows to fresh IPs;
        a daily storage request carrying cloud_mb (also the proxy
        warm-up), webhook POSTs, web-service POSTs and failed CONNECTs.
"""
from __future__ import annotations

import math
import random
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta, timezone

from umbra_core.perim_assemble import (CT_CLASS, DANGLING_CLASS, PerimeterInputs, ServiceCatalog,
                                       _label_entropy, is_dga)
from umbra_core.perimeter import (CLOUD_STORAGE, FREEMAIL, SYNTHETIC_ORG, WEB_SERVICES, WEBHOOK_SVC,
                                  PRec)

BASE_DATE = "2026-11-02"   # a Monday, the endpoint world's epoch too
TOR_RELAYS = frozenset(f"185.220.{i // 256}.{i % 256}" for i in range(1, 300))
SYNTHETIC_CATALOG = ServiceCatalog(
    freemail=tuple(FREEMAIL), web_services=tuple(WEB_SERVICES),
    cloud_storage=(CLOUD_STORAGE,), webhooks=(WEBHOOK_SVC,),
    search_engines=("search.example",), ad_networks=("ads.example",),
    tor_relays=TOR_RELAYS)

# Features some detector reads (or that make a record exist), per kind.
# Everything else the generator writes (ua_scanner, dns_mx, px_hosts,
# mail_auth_pass, px_dl_doc, dns_txt, host dns_q) is read by no detector.
READ = {
    "net": ("fw_dst_ips", "fw_ports", "waf_req", "waf_vuln", "waf_404", "waf_fingerprint",
            "host_header_org", "bucket_probe", "ttl_probe", "dns_q", "dns_nx", "dns_ptr",
            "dns_axfr", "smtp_rcpt", "smtp_unknown", "smtp_vrfy"),
    "dom": ("ct_certs", "dns_dangling", "mail_in", "mail_info_request", "mail_attach_form",
            "mail_cred_link", "mail_attach_macro", "mail_payload_link", "mail_via_service",
            "mail_payment_lang", "mail_reply_mismatch", "px_visits", "px_dl_exe", "px_dl_tool",
            "px_cred_form", "px_script_fetch", "px_search_ref", "px_ad_redirect", "px_injected",
            "tls_sni_match", "tls_self_signed"),
    "snd": ("mail_in", "mail_payment_lang", "mail_reply_mismatch", "mail_info_request"),
    "acct": ("px_visits", "px_dl_exe", "px_dl_tool", "px_cred_form", "px_script_fetch",
             "mail_linked_new_sender"),
    "host": ("dns_nx", "dns_uniq_parent_max", "dns_entropy", "dns_long_labels", "dga_names",
             "beacon_regular", "egress_new_dst", "websvc_new_acct", "webhook_posts", "webhook_new",
             "tor_conns", "sftp_new_dst_mb", "cloud_mb", "cloud_new_acct", "px_connect_fail"),
}
STR_ATTRS = ("age", "issuer", "tls_cn", "send_net", "resolved_net", "asn", "display", "age_acct")
MAIL_FLAG_TAG = {"mail_info_request": "info_request", "mail_attach_form": "form_attachment",
                 "mail_cred_link": "credential_link", "mail_attach_macro": "macro_attachment",
                 "mail_payload_link": "payload_link", "mail_via_service": "via_service",
                 "mail_payment_lang": "payment_language"}
ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
CONSONANTS_DIGITS = "bcdfghjklmnpqrstvwxz0123456789"


def iso(d: int) -> str:
    return (date.fromisoformat(BASE_DATE) + timedelta(days=d)).isoformat()


def epoch_ms(d: int) -> int:
    dt = datetime.fromisoformat(BASE_DATE).replace(tzinfo=timezone.utc) + timedelta(days=d)
    return int(dt.timestamp() * 1000)


# ---------------------------------------------------------------- projection
def project(world: dict) -> list:
    """P(world): core PRecs with only the READ features (absent = 0) and the
    pre-registered superset projection applied. String attributes copied."""
    out = []
    for r in world["records"]:
        f = {k: v for k, v in r.f.items() if k in READ[r.kind] and v}
        if r.kind == "net":
            req = max(f.get("waf_req", 0), f.get("waf_404", 0), f.get("waf_vuln", 0),
                      f.get("waf_fingerprint", 0))
            if req:
                f["waf_req"] = req
            q = max(f.get("dns_q", 0), f.get("dns_nx", 0), f.get("dns_ptr", 0) + f.get("dns_axfr", 0))
            if q:
                f["dns_q"] = q
            rc = max(f.get("smtp_rcpt", 0), f.get("smtp_unknown", 0))
            if rc:
                f["smtp_rcpt"] = rc
        out.append(PRec(key=r.key, kind=r.kind, day=r.day, f=dict(sorted(f.items())), s=dict(r.s)))
    return out


def projected_world(world: dict) -> dict:
    """The generator world with P applied (same context keys)."""
    w = {k: v for k, v in world.items() if k != "records"}
    w["records"] = project(world)
    return w


def perimeter_inputs(world: dict) -> PerimeterInputs:
    """The world's context as the API takes it (ISO dates)."""
    return PerimeterInputs(
        org=SYNTHETIC_ORG, catalog=SYNTHETIC_CATALOG,
        inventory={d: ("" if v < 0 else iso(v)) for d, v in sorted(world["inventory"].items())},
        phish_sim={d: (iso(a), iso(b)) for d, (a, b) in sorted(world["phish_sim"].items())},
        secondaries=tuple(world["secondaries"]),
        tickets=tuple({"ticket": t["ticket"], "net": t["net"], "start": iso(t["start"]),
                       "end": iso(t["end"])} for t in world["tickets"]))


# ---------------------------------------------------------------- entropy
_ENTROPY_TABLE: dict = {}


def _entropy_table() -> dict:
    """round(H, 3) -> smallest count vector (two count levels over up to 36
    symbols) whose entropy is within 0.0004 of that 3-decimal value. Built
    once; deterministic."""
    if _ENTROPY_TABLE:
        return _ENTROPY_TABLE
    best: dict = {}
    for k in range(2, 37):
        for m in range(1, k + 1):
            for a in range(1, 41):
                for b in range(0, a):
                    if m == k and b:
                        continue
                    counts = [a] * m + [b] * (k - m)
                    counts = [c for c in counts if c]
                    tot = sum(counts)
                    h = -sum(c / tot * math.log2(c / tot) for c in counts)
                    t = round(h, 3)
                    if abs(h - t) > 0.0004:
                        continue
                    if t not in best or tot < sum(best[t]):
                        best[t] = tuple(counts)
    _ENTROPY_TABLE.update(best)
    return _ENTROPY_TABLE


def entropy_names(n: int, target: float, long_label: bool, rng: random.Random) -> list:
    """n distinct child strings (each one DNS label) whose pooled characters
    have Shannon entropy rounding to target; the first is 52 characters
    long when long_label. Raises if the target is not in the table."""
    table = _entropy_table()
    t = round(target, 3)
    if t not in table:
        raise ValueError(f"no count vector for entropy {t}")
    base = table[t]
    need = 12 * n + (40 if long_label else 0)
    scale = max(1, -(-need // sum(base)))
    syms = list(ALPHABET)
    rng.shuffle(syms)
    for attempt in range(20):
        pool = [syms[i] for i, c in enumerate(base) for _ in range(c * scale)]
        rng.shuffle(pool)
        tot = len(pool)
        lens = []
        if long_label:
            lens.append(52)
        rest = tot - sum(lens)
        k = n - len(lens)
        lens += [rest // k + (1 if i < rest % k else 0) for i in range(k)]
        if any(x < 1 for x in lens):
            raise ValueError(f"cannot split {tot} characters into {n} names")
        names, i = [], 0
        for j, x in enumerate(lens):
            s = "".join(pool[i:i + x])
            i += x
            if long_label and j == 0:
                labels = [s[:52]] + [s[52 + p:52 + p + 40] for p in range(0, len(s) - 52, 40)]
            else:
                labels = [s[p:p + 40] for p in range(0, len(s), 40)]
            name = ".".join(lab for lab in labels if lab)
            if len(name) > 200:
                raise ValueError(f"name of {len(name)} characters for entropy {t}, n {n}")
            names.append(name)
        if len(set(names)) == n:
            pooled = "".join(nm.replace(".", "") for nm in sorted(names))
            if round(_label_entropy(pooled), 3) != t:
                raise ValueError(f"entropy {t} not reproduced")
            return names
    raise ValueError("could not make distinct names")


# ---------------------------------------------------------------- renderer
class Renderer:
    """Renders P(world) day by day. Keeps the fresh-address counters and
    the per-host fixed destinations, so the first-seen features come out
    exactly as the records say."""

    def __init__(self, world: dict, only_keys: set | None = None):
        """only_keys: render only these actors (every day of each), for
        fast tests. Every feature is computed from the actor's own events
        except mail_linked_new_sender (needs the senders seen before), so
        include the snd actors a test relies on."""
        self.world = world
        self.recs = project(world)
        self.by_day = defaultdict(list)
        for r in self.recs:
            if only_keys is None or r.key in only_keys:
                self.by_day[r.day].append(r)
        self.fresh = 0
        hosts = sorted({r.key for r in self.recs if r.kind == "host"})
        self.host_idx = {h: i for i, h in enumerate(hosts)}
        # first day each sender address has a message (for new-sender links)
        self.first_mail: dict = {}
        for r in self.recs:
            addr = self._sender(r)
            if addr and r.f.get("mail_in"):
                self.first_mail[addr] = min(self.first_mail.get(addr, r.day), r.day)
        self.first_mail_day = min(self.first_mail.values()) if self.first_mail else None
        self.dga_seq = 0

    @staticmethod
    def _sender(r: PRec) -> str:
        if r.kind == "snd":
            return r.key.split(":", 1)[1]
        if r.kind == "dom":
            return "mail@" + r.key.split(":", 1)[1]
        return ""

    def _fresh_ip(self) -> str:
        self.fresh += 1
        n = self.fresh
        return f"198.18.{(n // 256) % 256}.{n % 256}" if n < 65536 else f"198.19.{(n // 256) % 256}.{n % 256}"

    def day_events(self, d: int) -> list:
        """All events of day d (rendering order; the assembler canonicalises)."""
        out = []
        recs = sorted(self.by_day.get(d, []), key=lambda r: r.key)
        links = self._links_for_day(d, recs)
        for r in recs:
            rng = random.Random(f"{r.key}|{d}")
            if r.kind == "net":
                out += self._net(r, d)
            elif r.kind == "dom":
                out += self._dom(r, d)
            elif r.kind == "snd":
                out += self._snd(r, d, links.get(r.key, ()))
            elif r.kind == "acct":
                out += self._acct(r, d)
            elif r.kind == "host":
                out += self._host(r, d, rng)
        return out

    def days(self):
        """(day, events) for every day with records, in increasing order."""
        for d in sorted(self.by_day):
            yield d, self.day_events(d)

    # ---- net
    def _net(self, r: PRec, d: int) -> list:
        f, ev = r.f, []
        base = r.key.split(":", 1)[1].rsplit(".", 1)[0]
        common = {"day": iso(d), "direction": "inbound", "src_ip": f"{base}.7"}
        if r.s.get("asn"):
            common["src_asn"] = r.s["asn"]
        n_ip, n_port = f.get("fw_dst_ips", 0), f.get("fw_ports", 0)
        for j in range(max(n_ip, n_port)):
            e = dict(common, class_uid=4001)
            if n_ip:
                k = j % n_ip
                e["dst_ip"] = f"203.0.113.{k}" if k < 256 else f"198.51.100.{k - 256}"
            if n_port:
                e["dst_port"] = 1 + (j % n_port)
            ev.append(e)
        if f.get("ttl_probe"):
            ev.append(dict(common, class_uid=4001, dst_ip="203.0.113.1", ip_ttl=1, count=f["ttl_probe"]))
        req = f.get("waf_req", 0)
        if req:
            v, fp, n404 = f.get("waf_vuln", 0), f.get("waf_fingerprint", 0), f.get("waf_404", 0)
            both = max(0, v + fp - req)
            cats = [("/index.html", req - (v - both) - (fp - both) - both), ("/.env", v - both),
                    ("/server-status", fp - both), ("/phpinfo/../etc/passwd", both)]
            host = "www." + SYNTHETIC_ORG.domains[0] if f.get("host_header_org") else "203.0.113.10"
            left404 = n404
            for path, cnt in cats:
                if cnt <= 0:
                    continue
                k404 = min(cnt, left404)
                left404 -= k404
                for st, c in ((404, k404), (200, cnt - k404)):
                    if c:
                        ev.append(dict(common, class_uid=4002, url_host=host, url_path=path,
                                       status_code=st, http_method="GET", count=c))
        if f.get("bucket_probe"):
            ev.append(dict(common, class_uid=4002, service="object_storage", url_path="/backup",
                           status_code=404, count=f["bucket_probe"]))
        q = f.get("dns_q", 0)
        if q:
            ptr, axfr, nx = f.get("dns_ptr", 0), f.get("dns_axfr", 0), f.get("dns_nx", 0)
            left = nx
            for qt, cnt in (("A", q - ptr - axfr), ("PTR", ptr), ("AXFR", axfr)):
                if cnt <= 0:
                    continue
                knx = min(cnt, left)
                left -= knx
                for rc, c in (("NXDOMAIN", knx), ("NOERROR", cnt - knx)):
                    if c:
                        ev.append(dict(common, class_uid=4003, query="www." + SYNTHETIC_ORG.domains[0],
                                       qtype=qt, rcode=rc, count=c))
        rc_n, unk = f.get("smtp_rcpt", 0), f.get("smtp_unknown", 0)
        for reply, c in ((550, unk), (250, rc_n - unk)):
            if c:
                ev.append(dict(common, class_uid=4009, activity="smtp_command", smtp_command="RCPT",
                               smtp_reply=reply, count=c))
        if f.get("smtp_vrfy"):
            ev.append(dict(common, class_uid=4009, activity="smtp_command", smtp_command="VRFY",
                           smtp_reply=252, count=f["smtp_vrfy"]))
        return ev

    # ---- dom
    def _dom(self, r: PRec, d: int) -> list:
        f, s, ev = r.f, r.s, []
        fq = r.key.split(":", 1)[1]
        age = {"domain_age_days": int(s["age"])} if s.get("age") else {}
        v = f.get("px_visits", 0)
        px_flags = [k for k in ("px_dl_exe", "px_cred_form", "px_script_fetch", "px_search_ref",
                                "px_ad_redirect", "px_injected") if f.get(k)]
        if (px_flags or f.get("px_dl_tool")) and not v:
            raise ValueError(f"{r.key} day {d}: proxy flags without visits")
        if v:
            pcom = {"class_uid": 4002, "direction": "outbound", "day": iso(d), "src_host": "ws-299",
                    "url_host": fq, "http_method": "GET", "status_code": 200, **age}
            if f.get("tls_self_signed"):
                pcom["tls_self_signed"] = True
            if s.get("tls_cn"):
                pcom["tls_cn"] = s["tls_cn"]
            if f.get("tls_sni_match"):
                pcom["tls_cert_age_days"] = 1
            used = 0
            # A dual-use tool rides on the flagged request unless that
            # request already carries an ordinary executable (trial 1 found
            # a 1-visit malvertising record carrying both ad_redirect and
            # the tool).
            tool_alone = bool(f.get("px_dl_tool")) and bool(f.get("px_dl_exe"))
            if px_flags or (f.get("px_dl_tool") and not tool_alone):
                e = dict(pcom, url_path="/landing")
                tags = []
                if f.get("px_dl_exe"):
                    e["file_name"] = "setup.exe"
                elif f.get("px_dl_tool"):
                    e["file_name"] = "remotetool-setup.exe"
                if f.get("px_script_fetch"):
                    e["content_type"] = "application/javascript"
                if f.get("px_cred_form"):
                    tags.append("credential_form")
                if f.get("px_injected"):
                    tags.append("injected_script")
                if f.get("px_search_ref"):
                    e["referrer_host"] = "search.example"
                if f.get("px_ad_redirect"):
                    e["referrer_host"] = "ads.example" if not f.get("px_search_ref") else e["referrer_host"]
                    if f.get("px_search_ref"):
                        tags.append("ad_redirect")
                if tags:
                    e["tags"] = tags
                ev.append(e)
                used += 1
            if tool_alone:
                ev.append(dict(pcom, url_path="/dl", file_name="remotetool-setup.exe"))
                used += 1
            if v - used < 0:
                raise ValueError(f"{r.key} day {d}: {v} visits cannot carry {used} flagged requests")
            if v - used:
                ev.append(dict(pcom, url_path="/", count=v - used))
        m = f.get("mail_in", 0)
        if m:
            mcom = {"class_uid": 4009, "activity": "message", "direction": "inbound", "day": iso(d),
                    "from_addr": "mail@" + fq}
            if s.get("age"):
                mcom["sender_domain_age_days"] = int(s["age"])
            if s.get("send_net"):
                mcom["sending_ip"] = s["send_net"].rsplit(".", 1)[0] + ".25"
            tags = [MAIL_FLAG_TAG[k] for k in MAIL_FLAG_TAG if f.get(k)]
            used = 0
            if tags or f.get("mail_reply_mismatch"):
                e = dict(mcom)
                if tags:
                    e["tags"] = tags
                if f.get("mail_reply_mismatch"):
                    e["reply_to"] = "billing@elsewhere.example"
                ev.append(e)
                used = 1
            if m - used:
                ev.append(dict(mcom, count=m - used))
        if f.get("ct_certs"):
            e = {"class_uid": CT_CLASS, "day": iso(d), "domain": fq, "count": f["ct_certs"], **age}
            if s.get("issuer"):
                e["issuer"] = s["issuer"]
            ev.append(e)
        if f.get("dns_dangling"):
            ev.append({"class_uid": DANGLING_CLASS, "day": iso(d), "domain": fq, **age})
        if s.get("resolved_net"):
            ev.append({"class_uid": 4003, "direction": "outbound", "day": iso(d), "query": fq,
                       "rcode": "NOERROR", "answer_ip": s["resolved_net"].rsplit(".", 1)[0] + ".9"})
        return ev

    # ---- snd
    def _snd(self, r: PRec, d: int, links=()) -> list:
        f, s = r.f, r.s
        addr = r.key.split(":", 1)[1]
        m = max(1, f.get("mail_in", 0))
        com = {"class_uid": 4009, "activity": "message", "direction": "inbound", "day": iso(d),
               "from_addr": addr}
        if s.get("display"):
            com["from_display"] = s["display"]
        if s.get("age_acct"):
            com["sender_account_age_days"] = int(s["age_acct"])
        tags = [MAIL_FLAG_TAG[k] for k in ("mail_payment_lang", "mail_info_request") if f.get(k)]
        ev, used = [], 0
        if tags or f.get("mail_reply_mismatch") or links:
            e = dict(com)
            if tags:
                e["tags"] = tags
            if f.get("mail_reply_mismatch"):
                e["reply_to"] = "office@elsewhere.example"
            if links:
                e["links"] = list(links)
            ev.append(e)
            used = 1
        if m - used:
            ev.append(dict(com, count=m - used))
        return ev

    def _links_for_day(self, d: int, recs: list) -> dict:
        """acct records flagged mail_linked_new_sender -> a link placed in a
        message from a sender first seen today (a snd record)."""
        need = [r for r in recs if r.kind == "acct" and r.f.get("mail_linked_new_sender")]
        if not need:
            return {}
        if self.first_mail_day is None or d <= self.first_mail_day:
            raise ValueError(f"day {d}: no mail history before a new-sender link")
        new_snd = sorted(r.key for r in recs if r.kind == "snd"
                         and self.first_mail.get(r.key.split(":", 1)[1]) == d)
        if not new_snd:
            raise ValueError(f"day {d}: no new sender to carry the link")
        out = defaultdict(list)
        for i, r in enumerate(need):
            svc, seg = r.key.split(":", 1)[1].split("/", 1)
            out[new_snd[i % len(new_snd)]].append(f"https://{svc}/{seg}/file")
        return out

    # ---- acct
    def _acct(self, r: PRec, d: int) -> list:
        f = r.f
        svc, seg = r.key.split(":", 1)[1].split("/", 1)
        v = f.get("px_visits", 0)
        com = {"class_uid": 4002, "direction": "outbound", "day": iso(d), "src_host": "ws-298",
               "url_host": svc, "http_method": "GET", "status_code": 200}
        ev, used = [], 0
        flags = [k for k in ("px_dl_exe", "px_cred_form", "px_script_fetch") if f.get(k)]
        tool_alone = bool(f.get("px_dl_tool")) and bool(f.get("px_dl_exe"))
        if flags or (f.get("px_dl_tool") and not tool_alone):
            e = dict(com, url_path=f"/{seg}/item")
            if f.get("px_dl_exe"):
                e["file_name"] = "invoice.exe"
            elif f.get("px_dl_tool"):
                e["file_name"] = "remotetool.exe"
            if f.get("px_script_fetch"):
                e["content_type"] = "application/javascript"
            if f.get("px_cred_form"):
                e["tags"] = ["credential_form"]
            ev.append(e)
            used += 1
        if tool_alone:
            ev.append(dict(com, url_path=f"/{seg}/tool", file_name="remotetool.exe"))
            used += 1
        if v - used < 0:
            raise ValueError(f"{r.key} day {d}: visits {v} < flagged requests {used}")
        if v - used:
            ev.append(dict(com, url_path=f"/{seg}/", count=v - used))
        return ev

    # ---- host
    def _host(self, r: PRec, d: int, rng: random.Random) -> list:
        f = r.f
        h = r.key.split(":", 1)[1]
        idx = self.host_idx[r.key]
        ev = []
        dns = {"class_uid": 4003, "direction": "outbound", "day": iso(d), "src_host": h}
        n = f.get("dns_uniq_parent_max", 0)
        ll = f.get("dns_long_labels", 0)
        if n:
            names = entropy_names(n, f.get("dns_entropy", 0.0), bool(ll), rng)
            parent = f"cdn-{h}.example"
            for i, child in enumerate(names):
                c = ll if (ll and i == 0) else 1
                ev.append(dict(dns, query=f"{child}.{parent}", rcode="NOERROR", count=c))
        elif ll or f.get("dns_entropy"):
            raise ValueError(f"{r.key} day {d}: entropy / long labels without names")
        nx = f.get("dns_nx", 0)
        dga = f.get("dga_names", 0)
        if dga:
            k = min(dga, 20)
            per = [dga // k + (1 if i < dga % k else 0) for i in range(k)]
            left = nx
            for c in per:
                while True:
                    self.dga_seq += 1
                    lab_rng = random.Random(f"dga|{self.dga_seq}")
                    lab = "".join(lab_rng.choice(CONSONANTS_DIGITS) for _ in range(14))
                    if is_dga(lab + ".com"):
                        break
                knx = min(c, left)
                left -= knx
                for rc, cc in (("NXDOMAIN", knx), ("NOERROR", c - knx)):
                    if cc:
                        ev.append(dict(dns, query=f"{lab}.com", rcode=rc, count=cc))
            nx = left
        if nx:
            ev.append(dict(dns, query=f"miss.lookup-{h}.example", rcode="NXDOMAIN", count=nx))
        # flows
        t0 = epoch_ms(d) + 3_600_000
        flow = {"class_uid": 4001, "direction": "outbound", "day": iso(d), "src_host": h}
        b = f.get("beacon_regular", 0.0)
        g = 3_600_000
        dd = round((1000 - round(b * 1000)) * g / 1000)
        t = t0
        bdst = f"100.64.{idx // 256}.{idx % 256}"
        for i in range(7):
            ev.append(dict(flow, dst_ip=bdst, dst_port=443, time=t, bytes_out=800))
            t += (g - dd) if i % 2 == 0 else (g + dd)
        if f.get("tor_conns"):
            relay = sorted(TOR_RELAYS)[idx % len(TOR_RELAYS)]
            ev.append(dict(flow, dst_ip=relay, dst_port=9001, count=f["tor_conns"]))
        for i in range(f.get("egress_new_dst", 0)):
            ev.append(dict(flow, dst_ip=self._fresh_ip(), dst_port=443, time=t0 + 7 * g + i * 1000,
                           bytes_out=1200))
        if f.get("sftp_new_dst_mb"):
            ev.append(dict(flow, dst_ip=self._fresh_ip(), dst_port=22, time=t0 + 8 * g,
                           bytes_out=f["sftp_new_dst_mb"] * 1_000_000))
        # proxy
        px = {"class_uid": 4002, "direction": "outbound", "day": iso(d), "src_host": h, "status_code": 200}
        ev.append(dict(px, url_host=CLOUD_STORAGE, url_path=f"/bk-{h}/obj", http_method="PUT",
                       bytes_out=f.get("cloud_mb", 0) * 1_000_000))
        if f.get("cloud_new_acct"):
            self.fresh += 1
            ev.append(dict(px, url_host=CLOUD_STORAGE, url_path=f"/n{self.fresh}/obj",
                           http_method="PUT", bytes_out=0))
        w = f.get("webhook_posts", 0)
        if w:
            if f.get("webhook_new"):
                self.fresh += 1
                path = f"/T{self.fresh}/hook"
            else:
                path = f"/T-{h}/hook"
            ev.append(dict(px, url_host=WEBHOOK_SVC, url_path=path, http_method="POST", count=w))
        elif f.get("webhook_new"):
            raise ValueError(f"{r.key} day {d}: webhook_new without posts")
        if f.get("websvc_new_acct"):
            self.fresh += 1
            ev.append(dict(px, url_host=WEB_SERVICES[0], url_path=f"/c2{self.fresh}/u", http_method="POST"))
        if f.get("px_connect_fail"):
            ev.append(dict(px, url_host="relay.example", http_method="CONNECT", status_code=502,
                           count=f["px_connect_fail"]))
        return ev


# ---------------------------------------------------------------- compare
def compare(expected: list, got: list) -> dict:
    """Field parity between two PRec lists (absent == 0). s.issuer is
    compared only where ct_certs > 0 (PREREG-v14-ADDENDUM-11); issuer
    differences elsewhere are counted separately."""
    E = {(r.key, r.day): r for r in expected}
    G = {(r.key, r.day): r for r in got}
    missing = sorted(set(E) - set(G))
    extra = sorted(set(G) - set(E))
    feat = Counter()
    attr = Counter()
    issuer_unread = 0
    examples = []
    for k in sorted(set(E) & set(G)):
        a, b = E[k], G[k]
        for name in sorted(set(a.f) | set(b.f)):
            if (a.f.get(name, 0) or 0) != (b.f.get(name, 0) or 0):
                feat[f"{a.kind}.{name}"] += 1
                if len(examples) < 25:
                    examples.append((k, name, a.f.get(name, 0), b.f.get(name, 0)))
        for name in STR_ATTRS:
            va, vb = a.s.get(name, ""), b.s.get(name, "")
            if va == vb:
                continue
            if name == "issuer" and not a.f.get("ct_certs"):
                issuer_unread += 1
                continue
            attr[f"{a.kind}.{name}"] += 1
            if len(examples) < 25:
                examples.append((k, "s." + name, va, vb))
    return {"records_expected": len(E), "records_got": len(G), "missing": len(missing),
            "extra": len(extra), "missing_examples": missing[:10], "extra_examples": extra[:10],
            "feature_disagreements": dict(sorted(feat.items())),
            "attribute_disagreements": dict(sorted(attr.items())),
            "issuer_on_records_without_ct": issuer_unread,
            "total_disagreements": len(missing) + len(extra) + sum(feat.values()) + sum(attr.values()),
            "examples": [list(map(str, x)) for x in examples]}
