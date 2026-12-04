"""v14 P-PERIMWIRE: perimeter events -> PRec world -> engine, and the API
wiring (PREREG-v14-ADDENDUM-10 / 11). Full-world parity is measured by
tools/perim_parity.py and tools/perim_api_parity.py (several million
events); these tests pin every assembly rule on small inputs and run exact
field parity on the scored world's attack actors."""
import random

import pytest

from umbra_core.api import detect_events, detect_perimeter, perimeter_entity
from umbra_core.perim_assemble import (CT_CLASS, DANGLING_CLASS, DEFAULT_CATALOG, PerimeterAssembler,
                                       PerimeterInputs, ServiceCatalog, assemble_perimeter, is_dga,
                                       net_of)
from umbra_core.perimeter import (SYNTHETIC_ORG, OrgProfile, brand_similarity, build_cases,
                                  score_findings)
from umbra_core.schemas import validate_case

BD = "2026-11-02"
CAT = ServiceCatalog(freemail=("free.example",), web_services=("share.example",),
                     cloud_storage=("store.example",), webhooks=("hooks.example",),
                     search_engines=("search.example",), ad_networks=("ads.example",),
                     tor_relays=frozenset({"9.9.9.1"}))
INP = PerimeterInputs(org=SYNTHETIC_ORG, catalog=CAT)


def _rec(world, key, day):
    for r in world["records"]:
        if r.key == key and r.day == day:
            return r
    return None


def _day(d):
    from datetime import date, timedelta
    return (date.fromisoformat(BD) + timedelta(days=d)).isoformat()


# ---------------------------------------------------------------- net rules
def test_ttl_probes_are_not_connection_attempts():
    ev = [{"class_uid": 4001, "direction": "inbound", "day": _day(1), "src_ip": "5.6.7.8",
           "dst_ip": "203.0.113.1", "dst_port": 80},
          {"class_uid": 4001, "direction": "inbound", "day": _day(1), "src_ip": "5.6.7.9",
           "dst_ip": "203.0.113.2", "dst_port": 33434, "ip_ttl": 1, "count": 40}]
    r = _rec(assemble_perimeter(ev, BD, INP), "net:5.6.7.0/24", 1)
    assert r.f == {"fw_dst_ips": 1, "fw_ports": 1, "ttl_probe": 40}


def test_waf_features_and_host_header():
    ev = [{"class_uid": 4002, "direction": "inbound", "day": _day(2), "src_ip": "1.2.3.4",
           "url_host": "shop.umbracorp.com", "url_path": "/.env", "status_code": 404, "count": 3},
          {"class_uid": 4002, "direction": "inbound", "day": _day(2), "src_ip": "1.2.3.5",
           "url_host": "203.0.113.9", "url_path": "/server-status", "status_code": 200},
          {"class_uid": 4002, "direction": "inbound", "day": _day(2), "src_ip": "1.2.3.6",
           "service": "object_storage", "url_path": "/b", "status_code": 404, "count": 7}]
    r = _rec(assemble_perimeter(ev, BD, INP), "net:1.2.3.0/24", 2)
    assert r.f == {"waf_req": 4, "waf_404": 3, "waf_vuln": 3, "waf_fingerprint": 1,
                   "host_header_org": 1, "bucket_probe": 7}


def test_authoritative_dns_and_smtp_counts_and_asn_tie_rule():
    ev = [{"class_uid": 4003, "direction": "inbound", "day": _day(3), "src_ip": "7.7.7.7",
           "query": "x.umbracorp.com", "qtype": "PTR", "rcode": "NXDOMAIN", "count": 5, "src_asn": "AS2"},
          {"class_uid": 4003, "direction": "inbound", "day": _day(3), "src_ip": "7.7.7.8",
           "query": "umbracorp.com", "qtype": "AXFR", "rcode": "REFUSED", "src_asn": "AS1"},
          {"class_uid": 4009, "activity": "smtp_command", "direction": "inbound", "day": _day(3),
           "src_ip": "7.7.7.9", "smtp_command": "RCPT", "smtp_reply": 550, "count": 4, "src_asn": "AS1"},
          {"class_uid": 4009, "activity": "smtp_command", "direction": "inbound", "day": _day(3),
           "src_ip": "7.7.7.9", "smtp_command": "EXPN", "smtp_reply": 252, "src_asn": "AS2"}]
    r = _rec(assemble_perimeter(ev, BD, INP), "net:7.7.7.0/24", 3)
    assert r.f == {"dns_q": 6, "dns_nx": 5, "dns_ptr": 5, "dns_axfr": 1, "smtp_rcpt": 4,
                   "smtp_unknown": 4, "smtp_vrfy": 1}
    assert r.s["asn"] == "AS1"     # 2 events each; the tie goes to the smaller string


def test_ipv6_sources_key_by_48():
    assert net_of("2001:db8:1:2::5") == "net:2001:db8:1::/48"
    assert net_of("10.1.2.3") == "net:10.1.2.0/24"
    assert net_of("") == ""


# ---------------------------------------------------------------- mail rules
def test_mail_routing_freemail_to_sender_others_to_domain():
    ev = [{"class_uid": 4009, "activity": "message", "direction": "inbound", "day": _day(4),
           "from_addr": "Boss@free.example", "from_display": "Dana Whitfield",
           "sender_account_age_days": 3, "tags": ["payment_language"],
           "reply_to": "x@other.example"},
          {"class_uid": 4009, "activity": "message", "direction": "inbound", "day": _day(4),
           "from_addr": "billing@vendor.example", "sending_ip": "52.1.2.3",
           "sender_domain_age_days": 900, "tags": ["credential_link", "not_a_tag"], "count": 4}]
    w = assemble_perimeter(ev, BD, INP)
    s = _rec(w, "snd:boss@free.example", 4)
    assert s.f == {"mail_in": 1, "mail_payment_lang": 1, "mail_reply_mismatch": 1}
    assert s.s == {"display": "Dana Whitfield", "age_acct": "3"}
    d = _rec(w, "dom:vendor.example", 4)
    assert d.f == {"mail_in": 4, "mail_cred_link": 1}
    assert d.s == {"age": "900", "send_net": "52.1.2.0/24"}
    assert _rec(w, "dom:free.example", 4) is None


def test_exec_display_is_preferred_over_the_most_frequent():
    ev = [{"class_uid": 4009, "activity": "message", "direction": "inbound", "day": _day(4),
           "from_addr": "a@free.example", "from_display": "Someone", "count": 9},
          {"class_uid": 4009, "activity": "message", "direction": "inbound", "day": _day(4),
           "from_addr": "a@free.example", "from_display": "Priya Raman"}]
    assert _rec(assemble_perimeter(ev, BD, INP), "snd:a@free.example", 4).s["display"] == "Priya Raman"


def test_mail_link_from_new_sender_annotates_acct_only_after_warmup():
    visit = lambda d: {"class_uid": 4002, "direction": "outbound", "day": _day(d), "src_host": "h1",
                       "url_host": "share.example", "url_path": "/acc1/f", "http_method": "GET"}
    msg = lambda d, a: {"class_uid": 4009, "activity": "message", "direction": "inbound",
                        "day": _day(d), "from_addr": a, "links": ["https://share.example/acc1/f"]}
    # day 0 is the mail warm-up: nobody is new yet
    w = assemble_perimeter([visit(0), msg(0, "n0@free.example")], BD, INP)
    assert "mail_linked_new_sender" not in _rec(w, "acct:share.example/acc1", 0).f
    w = assemble_perimeter([msg(0, "old@free.example"), visit(5), msg(5, "new@free.example"),
                            visit(6), msg(6, "new@free.example")], BD, INP)
    assert _rec(w, "acct:share.example/acc1", 5).f["mail_linked_new_sender"] == 1
    assert "mail_linked_new_sender" not in _rec(w, "acct:share.example/acc1", 6).f   # seen on day 5
    # a link alone never creates an account record
    w = assemble_perimeter([msg(0, "old@free.example"), msg(5, "x@free.example")], BD, INP)
    assert _rec(w, "acct:share.example/acc1", 5) is None


# ---------------------------------------------------------------- proxy rules
def test_proxy_content_flags_and_tool_is_not_also_an_exe():
    base = {"class_uid": 4002, "direction": "outbound", "day": _day(6), "src_host": "h1",
            "url_host": "evil.example", "http_method": "GET", "domain_age_days": 4}
    ev = [dict(base, file_name="AnyDesk.exe", referrer_host="www.ads.example"),
          dict(base, content_type="application/javascript", tags=["credential_form", "injected_script"],
               tls_self_signed=True, tls_cn="evil.example", tls_cert_age_days=2),
          dict(base, referrer_host="search.example", domain_age_days=9, count=3)]
    r = _rec(assemble_perimeter(ev, BD, INP), "dom:evil.example", 6)
    assert r.f == {"px_visits": 5, "px_dl_tool": 1, "px_ad_redirect": 1, "px_script_fetch": 1,
                   "px_cred_form": 1, "px_injected": 1, "tls_self_signed": 1, "tls_sni_match": 1,
                   "px_search_ref": 1}
    assert r.s == {"age": "4", "tls_cn": "evil.example"}


def test_shared_infrastructure_never_becomes_a_domain_record():
    base = {"class_uid": 4002, "direction": "outbound", "day": _day(1), "src_host": "h1"}
    ev = [dict(base, url_host="store.example", url_path="/bk/o", http_method="PUT", bytes_out=5_000_000),
          dict(base, url_host="hooks.example", url_path="/T1/x", http_method="POST"),
          dict(base, url_host="share.example", url_path="/acc9/u", http_method="POST"),
          dict(base, url_host="www.free.example", url_path="/inbox")]
    w = assemble_perimeter(ev, BD, INP)
    assert {r.kind for r in w["records"]} == {"host"}
    assert _rec(w, "host:h1", 1).f == {"cloud_mb": 5, "webhook_posts": 1}   # day 1 is h1's warm-up


def test_host_first_seen_proxy_features_respect_warmup():
    base = {"class_uid": 4002, "direction": "outbound", "src_host": "h1"}
    ev = [dict(base, day=_day(0), url_host="store.example", url_path="/bk/o", http_method="GET"),
          dict(base, day=_day(0), url_host="hooks.example", url_path="/T1/x", http_method="POST"),
          dict(base, day=_day(3), url_host="store.example", url_path="/bk/o", http_method="PUT"),
          dict(base, day=_day(3), url_host="store.example", url_path="/other/o", http_method="PUT"),
          dict(base, day=_day(3), url_host="hooks.example", url_path="/T1/x", http_method="POST"),
          dict(base, day=_day(3), url_host="hooks.example", url_path="/T2/x", http_method="POST"),
          dict(base, day=_day(3), url_host="share.example", url_path="/acct/u", http_method="POST"),
          dict(base, day=_day(3), url_host="relay.example", http_method="CONNECT", status_code=502, count=4)]
    w = assemble_perimeter(ev, BD, INP)
    assert _rec(w, "host:h1", 0).f == {"webhook_posts": 1}
    assert _rec(w, "host:h1", 3).f == {"cloud_new_acct": 1, "webhook_posts": 2, "webhook_new": 1,
                                       "websvc_new_acct": 1, "px_connect_fail": 4}


# ---------------------------------------------------------------- flow rules
def test_flows_tor_egress_sftp_and_warmup():
    base = {"class_uid": 4001, "direction": "outbound", "src_host": "h2"}
    ev = [dict(base, day=_day(0), dst_ip="8.8.8.8", dst_port=443),
          dict(base, day=_day(1), dst_ip="8.8.8.8", dst_port=443),          # seen before
          dict(base, day=_day(1), dst_ip="1.1.1.1", dst_port=443),          # new
          dict(base, day=_day(1), dst_ip="9.9.9.1", dst_port=443, count=12),  # tor, not egress
          dict(base, day=_day(1), dst_ip="4.4.4.4", dst_port=22, bytes_out=7_500_000),  # sftp, not egress
          dict(base, day=_day(2), dst_ip="4.4.4.4", dst_port=22, bytes_out=9_000_000)]  # no longer new
    w = assemble_perimeter(ev, BD, INP)
    assert "egress_new_dst" not in _rec(w, "host:h2", 0).f     # warm-up day
    assert _rec(w, "host:h2", 1).f == {"egress_new_dst": 1, "tor_conns": 12, "sftp_new_dst_mb": 7}
    assert _rec(w, "host:h2", 2).f == {}


@pytest.mark.parametrize("target", [0.0, 0.123, 0.5, 0.873, 0.95, 1.0])
def test_beacon_regularity_is_exact_at_three_decimals(target):
    g = 3_600_000
    d = round((1000 - round(target * 1000)) * g / 1000)
    t, ev = 0, []
    for i in range(7):
        ev.append({"class_uid": 4001, "direction": "outbound", "day": _day(4), "src_host": "h3",
                   "dst_ip": "6.6.6.6", "dst_port": 443, "time": 1_000_000 + t})
        t += (g - d) if i % 2 == 0 else (g + d)
    assert _rec(assemble_perimeter(ev, BD, INP), "host:h3", 4).f["beacon_regular"] == target


def test_beacon_needs_six_single_connections():
    ev = [{"class_uid": 4001, "direction": "outbound", "day": _day(4), "src_host": "h3",
           "dst_ip": "6.6.6.6", "dst_port": 443, "time": 1000 * i} for i in range(5)]
    assert "beacon_regular" not in _rec(assemble_perimeter(ev, BD, INP), "host:h3", 4).f


# ---------------------------------------------------------------- resolver rules
def test_resolver_entropy_uniq_parent_long_labels_dga():
    base = {"class_uid": 4003, "direction": "outbound", "day": _day(2), "src_host": "h4"}
    kids = ["aaaa", "abab", "abcd", "x" * 55]
    ev = [dict(base, query=f"{k}.tunnel.example", rcode="NOERROR") for k in kids]
    ev.append(dict(base, query="xk7qzt9vbn2lpw.com", rcode="NXDOMAIN", count=6))
    ev.append(dict(base, query="www.ordinary.example", rcode="NOERROR"))
    r = _rec(assemble_perimeter(ev, BD, INP), "host:h4", 2)
    from umbra_core.perim_assemble import _label_entropy
    pooled = "".join(sorted(["aaaa", "abab", "abcd", "x" * 55]))
    assert r.f["dns_uniq_parent_max"] == 4
    assert r.f["dns_entropy"] == round(_label_entropy(pooled), 3)
    assert r.f["dns_long_labels"] == 1 and r.f["dga_names"] == 6 and r.f["dns_nx"] == 6


def test_dga_heuristic_examples():
    assert is_dga("xk7qzt9vbn2lpw.com")
    for benign in ("updates.microsoft.com", "umbracorp-login.com", "shortname.com",
                   "internationalization.org", "cdn-ws-001.example"):
        assert not is_dga(benign), benign


def test_answers_and_ages_annotate_but_never_create_records():
    ev = [{"class_uid": 4003, "direction": "outbound", "day": _day(1), "query": "only-resolved.example",
           "answer_ip": "45.1.2.3"},
          {"class_uid": CT_CLASS, "day": _day(1), "domain": "seen.example", "issuer": "FreeCA",
           "domain_age_days": 2},
          {"class_uid": 4003, "direction": "outbound", "day": _day(1), "query": "seen.example",
           "answer_ip": "45.1.2.3"},
          {"class_uid": DANGLING_CLASS, "day": _day(1), "domain": "old.umbracorp.com",
           "domain_age_days": 4000}]
    w = assemble_perimeter(ev, BD, INP)
    assert _rec(w, "dom:only-resolved.example", 1) is None
    r = _rec(w, "dom:seen.example", 1)
    assert r.f == {"ct_certs": 1} and r.s == {"issuer": "FreeCA", "age": "2", "resolved_net": "45.1.2.0/24"}
    assert _rec(w, "dom:old.umbracorp.com", 1).s == {"age": "4000"}


# ---------------------------------------------------------------- determinism
def test_order_independence_and_streaming_equal_function():
    ev = []
    for d in range(4):
        ev += [{"class_uid": 4001, "direction": "inbound", "day": _day(d), "src_ip": f"5.5.{d}.1",
                "dst_ip": f"203.0.113.{i}", "dst_port": 80 + i % 3} for i in range(6)]
        ev += [{"class_uid": 4001, "direction": "outbound", "day": _day(d), "src_host": "h",
                "dst_ip": f"8.8.{d}.{i}", "dst_port": 443} for i in range(3)]
        ev += [{"class_uid": 4009, "activity": "message", "direction": "inbound", "day": _day(d),
                "from_addr": f"u{d}@free.example", "from_display": "X"}]
    view = lambda w: [(r.key, r.day, sorted(r.f.items()), sorted(r.s.items())) for r in w["records"]]
    base = view(assemble_perimeter(ev, BD, INP))
    for s in (1, 2, 3):
        e2 = list(ev)
        random.Random(s).shuffle(e2)
        assert view(assemble_perimeter(e2, BD, INP)) == base
    asm = PerimeterAssembler(BD, INP)
    for d in range(4):
        asm.add_day(d, [e for e in ev if e["day"] == _day(d)])
    assert view(asm.world()) == base
    with pytest.raises(ValueError):
        asm.add_day(2, [])


# ---------------------------------------------------------------- org profile
def test_org_profile_drives_lookalikes_and_impersonation():
    acme = OrgProfile(brands=("acmebank",), domains=("acmebank.com",), execs=("Jo Chief",))
    assert brand_similarity("acmebank-login.com", acme.brands)[0] > 0.8
    assert brand_similarity("acmebank-login.com")[0] == 0.0          # synthetic org default
    inp = PerimeterInputs(org=acme, catalog=CAT)
    ev = [{"class_uid": 4009, "activity": "message", "direction": "inbound", "day": _day(d),
           "from_addr": f"p{d}@free.example", "from_display": "Jo Chief" if d == 40 else "Pat"}
          for d in range(60)]
    w = assemble_perimeter(ev, BD, inp)
    assert w["org"] is acme
    fs = score_findings(w)
    assert any(f.detector_id == "P_IMPERSONATE" for f in fs.get(("snd:p40@free.example", 40), []))


def test_default_catalog_is_public_and_tor_list_is_left_to_the_deployer():
    assert "gmail.com" in DEFAULT_CATALOG.freemail and "hooks.slack.com" in DEFAULT_CATALOG.webhooks
    assert DEFAULT_CATALOG.tor_relays == frozenset()


# ---------------------------------------------------------------- API
def test_detect_events_empty_input_no_longer_crashes():
    out = detect_events([], BD, {})
    assert out.findings == () and out.cases == ()
    assert out.manifest.engines_run == ("agnostic",)


def test_perimeter_entity_kinds():
    assert perimeter_entity("net:1.2.3.0/24").kind == "network"
    assert perimeter_entity("dom:x.example").kind == "domain"
    assert perimeter_entity("snd:a@b.example").kind == "sender"
    assert perimeter_entity("acct:s.example/u").kind == "account"
    assert perimeter_entity("host:ws-1").id == "ws-1"


@pytest.fixture(scope="module")
def scored_world():
    from umbra_val.perimeter import generate_perimeter
    return generate_perimeter(20261130)


def test_field_parity_on_every_attack_actor_of_the_scored_world(scored_world):
    """Exact P-PERIMWIRE field parity on every actor that is known-bad on
    any day (all their days), plus the day-0 senders (mail warm-up) and
    the senders that carry new-sender links."""
    from umbra_val.render_perimeter import BASE_DATE, Renderer, compare, perimeter_inputs, project
    w = scored_world
    bad = {r.key for r in w["records"] if r.known_bad}
    links = {r.day for r in w["records"] if r.f.get("mail_linked_new_sender")}
    snd = {r.key for r in w["records"] if r.kind == "snd" and (r.day == 0 or r.day in links)}
    keys = bad | snd
    ren = Renderer(w, only_keys=keys)
    asm = PerimeterAssembler(BASE_DATE, perimeter_inputs(w))
    for d, evs in ren.days():
        asm.add_day(d, evs)
    exp = [r for r in project(w) if r.key in keys]
    # the renderer's proxy visits come from fixed internal hosts outside
    # the subset; those host records are out of scope here
    got = [r for r in asm.world()["records"] if r.key in keys]
    res = compare(exp, got)
    assert len(bad) > 100
    assert res["total_disagreements"] == 0, res


def test_detect_perimeter_cases_are_valid_and_deterministic(scored_world):
    """A 12-day slice of the scored world through the public API: every
    perimeter case passes validate_case, playbook P0 only, auto-clear off,
    and two runs give the same output hash."""
    from umbra_core.config import DEFAULT
    from dataclasses import replace
    from umbra_val.render_perimeter import BASE_DATE, Renderer, perimeter_inputs
    w = scored_world
    links = {r.day for r in w["records"] if r.f.get("mail_linked_new_sender")}
    keys = {r.key for r in w["records"] if r.known_bad} | {
        r.key for r in w["records"] if r.kind == "net" and r.key.startswith("net:71.")} | {
        r.key for r in w["records"] if r.kind == "snd" and (r.day == 0 or r.day in links)}
    cfg = replace(DEFAULT, n_days=60)
    outs = []
    for _ in range(2):
        asm = PerimeterAssembler(BASE_DATE, perimeter_inputs(w))
        for d, evs in Renderer(w, only_keys=keys).days():
            asm.add_day(d, evs)
        outs.append(detect_perimeter(asm, BASE_DATE, perimeter_inputs(w), cfg))
    a, b = outs
    assert a.manifest.output_sha256 == b.manifest.output_sha256
    assert a.cases, "attack actors should surface perimeter cases"
    for c in a.cases:
        assert validate_case(c) == []
        assert c.engine == "perimeter" and c.verdict.auto_clear == "disabled"
        assert {x.action_id for x in c.proposed_actions} <= {"enrich_identity", "snapshot_evidence",
                                                             "open_case"}
        assert all(fid in {f.finding_id for f in a.findings} for fid in c.finding_ids)


@pytest.mark.parametrize("domain,how", [("acmebanc.com", "homoglyph"), ("acrnebank.com", "homoglyph"),
                                        ("acmebnak.com", "typo_dl1"), ("acme-bank.com", "hyphenation"),
                                        ("acmebank.net", "tldswap"),
                                        ("login-acmebank.com", "combosquat")])
def test_brand_with_skeleton_characters_matches_lookalikes(domain, how):
    """v14 bug fix: a brand containing a skeleton character (here k) was
    compared raw against a skeletonised candidate and never matched."""
    assert brand_similarity(domain, ("acmebank",))[1] == how


def test_synthetic_brands_are_their_own_skeletons():
    """Why the brand fix cannot move a synthetic-world number."""
    from umbra_core.perimeter import ORG_BRANDS, _skeleton
    assert all(_skeleton(b) == b for b in ORG_BRANDS)


def test_onboarding_profile_names_the_perimeter_feeds():
    """A sample of normalised mail-gateway or CT events turns on the
    perimeter detectors that read them (before v14 no event could)."""
    from umbra_core import ocsf
    from umbra_core.perim_assemble import CT_CLASS
    norm = {"formats": ["x"], "lines": 2, "unparsed_lines": [],
            "events": [{"class_uid": 4009, "user": "", "activity": "message"},
                       {"class_uid": CT_CLASS, "user": "", "domain": "a.example"}]}
    prof = ocsf.profile(norm)
    assert {"email_gateway", "ct_feed"} <= set(prof["attrs"])
    cap = ocsf.perimeter_capability({int(c) for c in prof["classes"]}, set(prof["attrs"]))
    assert {"P_IMPERSONATE", "P_SMTP_DHA", "P_CT_LOOK"} <= set(cap["detectors"])


def test_endpoint_engine_survives_an_input_with_no_scored_days():
    """v14.1 bug fix: records only in the baseline window (a newly
    onboarded source) crashed the isolation-forest batch scorer."""
    from umbra_core.detectors import DetectorBank
    bank = DetectorBank.__new__(DetectorBank)
    bank.iforest = object()          # fitted; an empty batch must not reach it
    assert bank.multi_raw_batch([]) == []


# ---------------------------------------------------------------- P-AGNVERDICT
@pytest.mark.parametrize("case,tickets,expected", [
    ({"entity": "host:web1", "families": ["rule", "volume"], "anchor": "rule"}, {("web1", 40)},
     ("benign_explained", "change_ticket")),
    ({"entity": "host:web1", "families": ["rule", "volume"], "anchor": "rule"}, set(),
     ("malicious", "rule_corroborated")),
    ({"entity": "10.0.0.5", "families": ["rule"], "anchor": "rule"}, set(), ("suspicious", "rule_anchor")),
    ({"entity": "alice", "families": ["novelty", "temporal", "volume"], "anchor": "corroborated"}, set(),
     ("suspicious", "three_families")),
    ({"entity": "alice", "families": ["novelty", "volume"], "anchor": "corroborated"}, set(),
     ("needs_human", "corroborated")),
])
def test_agnostic_verdict_decision_table(case, tickets, expected):
    from umbra_core.agnostic import verdict
    v = verdict(case, frozenset(tickets), 40)
    assert (v["verdict"], v["reason"]) == expected


def test_agnostic_ticket_only_explains_its_own_host_and_day():
    from umbra_core.agnostic import verdict
    c = {"entity": "host:web1", "families": ["rule", "volume"], "anchor": "rule"}
    assert verdict(c, frozenset({("web1", 41)}), 40)["verdict"] == "malicious"
    assert verdict(c, frozenset({("web2", 40)}), 40)["verdict"] == "malicious"


def test_peer_z_without_any_baseline_is_zero_not_a_crash():
    from umbra_core.features import Baselines
    b = Baselines.__new__(Baselines)
    b.peer, b.org = {}, {}
    rec = type("R", (), {"team": "t", "failed_logons": 7})()
    assert b.peer_z(rec, "failed_logons") == 0.0


def test_endpoint_cases_carry_the_entity_kind_of_their_key():
    """v14.3 bug fix (found by the platform's MCP test): every endpoint
    finding and case was labelled kind "user", hosts and IPs included."""
    from umbra_core.api import entity_kind
    assert entity_kind("host:crawl-03") == "host"
    assert entity_kind("10.1.2.3") == "ip"
    assert entity_kind("alice") == "user"
    import inspect
    from umbra_core import api
    src = inspect.getsource(api.detect_records)
    assert "entity_kind=entity_kind(c.user_id)" in src and "entity_kind=entity_kind(f.user_id)" in src
