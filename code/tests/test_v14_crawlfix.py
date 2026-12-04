"""v14 P-CRAWLFIX (PREREG-v14-ADDENDUM-14): crawler fetch logs through the
unknown-source path. Each fix pinned on small inputs; the benchmark itself
is tools/crawl_bench_eval.py."""
import pytest

from umbra_core import agnostic as A
from umbra_core import infer as I


@pytest.mark.parametrize("h,want", [("2852039166", "169.254.169.254"), ("0xa9fea9fe", "169.254.169.254"),
                                    ("0251.0376.0251.0376", "169.254.169.254"), ("169.254.43518", "169.254.169.254"),
                                    ("::ffff:169.254.169.254", "169.254.169.254"), ("[::ffff:a9fe:a9fe]", "169.254.169.254"),
                                    ("0x7f.1", "127.0.0.1"), ("example.com", "example.com"), ("10.0.0.1", "10.0.0.1"),
                                    ("999999999999", "999999999999")])
def test_canonical_host_forms(h, want):
    assert A.canonical_host(h) == want


@pytest.mark.parametrize("url,hit", [("http://127.0.0.1:2375/containers/json", True),
                                     ("http://10.2.3.4:8080/v1.41/containers/json", True),
                                     ("https://kubernetes.default.svc/api/v1/secrets", True),
                                     ("https://10.0.0.9:10250/pods", True),
                                     ("https://news.example.com/containers/json-guide", False),
                                     ("https://shop.example.com/images/json", False),
                                     ("https://docs.docker.example.com/engine/api/v1.41/", False)])
def test_cluster_api_rule(url, hit):
    assert bool(A.CLUSTER_API.match(url)) is hit


def _ev(day, url, host="w1", dst_ip="", epoch=0.0, path=None):
    e = {"class_uid": 4002, "day": day, "host": host, "url": url, "dst_ip": dst_ip, "epoch": epoch,
         "dst_host": url.split("://", 1)[1].split("/", 1)[0].split(":")[0]}
    e["url_path"] = path if path is not None else "/" + url.split("://", 1)[1].split("/", 1)[-1]
    return e


def test_internal_fanout_ignores_baseline_internal_dests():
    ctx = {"first_scored_day": "2026-12-10"}
    ev = [_ev("2026-12-01", f"http://10.0.0.{i}:8080/health") for i in range(1, 20)]
    ev += [_ev("2026-12-10", f"http://10.0.0.{i}:8080/health") for i in range(1, 20)]          # all seen before
    assert A.web_internal_fanout(ev, ctx) == []
    ev += [_ev("2026-12-11", f"http://192.168.1.{i}:{p}/") for i in range(1, 5) for p in (22, 6379)]
    out = A.web_internal_fanout(ev, ctx)
    assert [(f["entity"], f["day"]) for f in out] == [("host:w1", "2026-12-11")]


def test_web_beacon_requires_repeated_resources():
    ctx = {"first_scored_day": "2026-12-10"}
    polite = [_ev("2026-12-10", f"https://site.example/p/{k}", epoch=1000 + 10 * k) for k in range(60)]
    assert A.web_beacon(polite, ctx) == []                       # periodic, but 60 distinct pages
    beacon = [_ev("2026-12-10", "https://c2.example/p.gif", epoch=1000 + 120 * k) for k in range(60)]
    assert len(A.web_beacon(beacon, ctx)) == 1


def test_remote_ip_in_a_client_fetch_log_is_the_destination():
    rows = ["time,fetcher,method,url,http_status,remote_ip"] + [
        f"2026-12-0{d}T10:00:0{i}Z,crawl-0{i},GET,https://s{i}.example.com/a,200,93.184.216.{i + 1}"
        for d in range(1, 4) for i in range(5)]
    m = I.scan("\n".join(rows) + "\n", "x")["mapping"]
    assert m["roles"].get("dst_ip") == "remote_ip" and "src_ip" not in m["roles"]
    assert m["roles"].get("host") == "fetcher"


def test_remote_ip_in_a_server_log_stays_the_source():
    rows = ["time,remote_ip,method,path,status"] + [
        f"2026-12-0{d}T10:00:0{i}Z,198.51.100.{i + 1},GET,/a/{i},200" for d in range(1, 4) for i in range(5)]
    m = I.scan("\n".join(rows) + "\n", "x")["mapping"]
    assert m["roles"].get("src_ip") == "remote_ip"


def test_heritrix_crawl_log_is_read_as_columns_with_the_thread_as_entity():
    from umbra_val import crawl_bench as CB
    fetches, _ = CB.generate(CB.DEV_SEED)
    text = CB.render(fetches[:3000], "heritrix")
    sc = I.scan(text, "heritrix")
    assert sc["container"]["container"] == "ssv"
    roles = sc["mapping"]["roles"]
    assert roles.get("url") and roles.get("time") and roles.get("host")
    ev = I.apply_mapping(text.splitlines(), sc["mapping"], approval=I.mapping_hash(sc["mapping"]))["events"]
    assert ev and all(e.get("host", "").startswith("#") for e in ev[:50])


def test_real_syslog_is_not_reread_as_columns():
    lines = [f"2026-12-0{d}T10:00:0{i}Z host{i} sshd[12{i}]: Failed password for root from 1.2.3.{i} port 22 ssh2"
             for d in range(1, 4) for i in range(5)]
    sc = I.scan("\n".join(lines) + "\n", "ssh")
    assert sc["container"]["container"] == "syslog"
