"""v12 (Claude, Day 4 3 AM reply, 2026-12-03): unknown-source onboarding (infer.py) and the
source-agnostic detectors (agnostic.py). TOP PRIORITY (Moses, Dec 2 2026
4:06 PM): any log source in, the scan says which TTPs it can support,
only those modules turn on, every other one is a named gap."""

import json

from umbra_val import agnostic as A
from umbra_val import agnostic_eval as E
from umbra_val import infer as I
from umbra_val import sources_synth as S

SRC = S.all_sources(20261205)


def _scan(name):
    text, _lab = SRC[name]
    return I.scan(text, name)


def test_containers_sniffed():
    got = {n: _scan(n)["container"]["container"] for n in SRC}
    assert got == {"vpcflow": "ssv", "fortigate": "kv", "netdev": "syslog_kv", "github": "json",
                   "crawler": "json"}


def test_headerless_flow_positional_roles():
    m = _scan("vpcflow")["mapping"]
    assert m["roles"]["src_ip"] == "col3" and m["roles"]["dst_ip"] == "col4"
    assert m["roles"]["src_port"] == "col5" and m["roles"]["dst_port"] == "col6"
    assert m["roles"]["packets"] == "col8" and m["roles"]["bytes_out"] == "col9"
    assert m["roles"]["time"] == "col10" and m["roles"]["outcome"] == "col12"
    assert "positional" in m["why"]["src_ip"]


def test_split_date_clock_and_constants():
    m = _scan("fortigate")["mapping"]
    assert m["roles"]["time_date"] == "date" and m["roles"]["time_clock"] == "time"
    assert "devid" in m["constant_fields"]
    m = _scan("github")["mapping"]
    assert m["roles"]["resource"] == "repo"          # org is constant, not the resource
    assert "org" in m["constant_fields"]


def test_mapping_hash_stable_and_approval_gate():
    a, b = _scan("netdev")["mapping"], _scan("netdev")["mapping"]
    assert a["sha256"] == b["sha256"] == I.mapping_hash(a)
    text = SRC["netdev"][0].splitlines()
    assert I.apply_mapping(text, a, approval="0" * 64)["status"] == "REFUSED"
    edited = json.loads(json.dumps(a))
    edited["roles"]["user"] = "src"                  # edited after approval
    assert I.apply_mapping(text, edited, approval=a["sha256"])["status"] == "REFUSED"
    assert I.apply_mapping(text, a, approval=a["sha256"])["status"] == "APPLIED"


def test_matcher_turns_on_only_supported():
    def on(name):
        text, _ = SRC[name]
        m = I.scan(text, name)["mapping"]
        return A.match(I.apply_mapping(text.splitlines(), m, I.mapping_hash(m))["events"])
    v = on("vpcflow")
    assert "NET_BEACON" in v["on"] and "WEB_IMDS" not in v["on"]
    assert any("class 4002" in x for x in v["off"]["WEB_IMDS"])
    g = on("github")
    assert "API_SENSITIVE_RARE" in g["on"] and "NET_BEACON" not in g["on"]
    assert "Discovery" not in g["agents_on"]


def test_internal_range_is_not_is_private():
    assert A._internal("10.1.2.3") and A._internal("100.64.0.1")
    assert not A._internal("203.0.113.7") and not A._internal("198.51.100.1")


def test_case_needs_a_claim():
    fs = [{"detector": "NOVEL_COUNTERPARTY", "entity": "h", "day": "d", "sub": "none", "tactic": "support",
           "family": "novelty", "score": 1, "evidence": {}},
          {"detector": "OFF_HOURS", "entity": "h", "day": "d", "sub": "none", "tactic": "support",
           "family": "temporal", "score": 1, "evidence": {}}]
    assert A.cases(fs) == []


def test_change_ticket_twin_never_fires():
    r = E.evaluate_source("netdev", SRC["netdev"][0], SRC["netdev"][1], S._day(7))
    # the two ticketed twin days run the same risky commands; only the
    # unticketed emergency change (hard benign) may fire off-label
    assert r["rule_fires_off_label"] == 1
    assert r["recall_case"] == 1.0


def test_spray_slash24_key_and_botnet_gap():
    def ev(i, ip):
        return {"class_uid": 3002, "source_format": "t", "line": i, "user": f"u{i}", "day": "2026-12-01",
                "status": "failure", "src_ip": ip, "epoch": 0, "hour": 1}
    split = [ev(i, f"203.0.113.{10 + i % 10}") for i in range(60)]
    assert [f["entity"] for f in A.run(split, "2026-12-01", ["AUTH_SPRAY"])] == ["net:203.0.113.0/24"]
    botnet = [ev(i, f"{20 + i}.{i}.1.1") for i in range(60)]
    assert A.run(botnet, "2026-12-01", ["AUTH_SPRAY"]) == []   # documented gap


def test_eval_deterministic_and_floor():
    a, b = E.evaluate_all(20261205), E.evaluate_all(20261205)
    assert a["hash"] == b["hash"]
    for n, r in a["results"].items():
        assert r["recall_case"] >= 0.9, n
        assert r["precision_case"] >= 0.7, n
        assert r["unparsed_lines"] <= 1, n         # vpcflow's NODATA record


def test_freetext_never_claims_http_on_paths():
    text = "\n".join(f"2016-11-21 0{i % 10}:00:00,123 - INFO [main] java.class.path=/opt/zk/lib/x{i}.jar"
                     for i in range(40))
    m = I.scan(text, "zk")["mapping"]
    assert 4002 not in [c["class_uid"] for c in m["classes"]]


def test_distributed_spray_closes_botnet_gap():
    def ev(i, ip, user, t):
        return {"class_uid": 3002, "source_format": "t", "line": i, "user": user, "day": "2026-12-01",
                "status": "failure", "src_ip": ip, "epoch": t, "hour": 1}
    botnet = [ev(i, f"{20 + i}.{i}.1.1", f"u{i}", 1_800_000_000 + i) for i in range(60)]
    got = A.run(botnet, "2026-12-01", ["AUTH_SPRAY", "AUTH_SPRAY_DIST"])
    assert [(f["detector"], f["entity"]) for f in got] == [("AUTH_SPRAY_DIST", "fleet:auth")]
    # fleet entity, one family: no case without corroboration
    assert A.cases(got) == []
    # a Monday-morning style spike inside the baseline bound does not fire
    base = []
    for d in range(12):
        base += [dict(ev(1000 * d + i, f"{30 + i}.0.0.{d}", f"v{i}", 1_700_000_000 + d * 86400 + i),
                      day="2026-11-%02d" % (10 + d)) for i in range(40)]
    spike = [ev(5000 + i, f"{40 + i}.2.2.2", f"w{i}", 1_800_100_000 + i) for i in range(35)]
    assert A.run(base + spike, "2026-12-01", ["AUTH_SPRAY_DIST"]) == []


def test_beacon_persistence_mode_catches_exponential_sleeps():
    import random
    r, t, ev = random.Random(7), 1_800_000_000, []
    while t < 1_800_000_000 + 86400:
        ev.append({"class_uid": 4001, "source_format": "t", "line": len(ev), "src_ip": "10.0.0.5",
                   "dst_ip": "198.51.100.9", "dst_port": 443, "epoch": t, "day": "2027-01-15", "hour": 0})
        t += r.expovariate(1 / 600)
    got = A.run(ev, "2027-01-15", ["NET_BEACON"])
    assert len(got) == 1 and got[0]["evidence"]["mode"] == "persistence"
    # a few bursts in a handful of hours is not persistence
    short = [e for e in ev if (e["epoch"] - 1_800_000_000) < 6 * 3600]
    assert A.run(short, "2027-01-15", ["NET_BEACON"]) == []


def test_one_day_sample_keeps_the_date_column():
    t = SRC["fortigate"][0]
    full = I.scan(t, "f")["mapping"]["roles"]
    sample = I.scan("\n".join(t.splitlines()[:2000]), "f")["mapping"]["roles"]
    assert sample == full and sample["time_date"] == "date"
