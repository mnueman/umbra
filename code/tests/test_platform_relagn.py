"""PREREG-PLATFORM-P5 (P-RELAGN): the reliability pack's log-source agnostic
intake. World-level parity: platform_bench/measure_relagn.py."""
import json

from umbra_platform.packs.reliability import intake as IN
from umbra_platform.packs.reliability.pack import assemble


def _access_log():
    lines = []
    for i in range(200):
        st = 503 if i % 50 == 0 else 200
        lines.append(json.dumps({"time": f"2026-11-02T10:{i // 60:02d}:{i % 60:02d}Z", "service": "checkout",
                                 "status": st, "request_time": round(0.010 + 0.001 * i, 3)}))
    return "\n".join(lines) + "\n"


def test_request_level_log_rolls_up_counts_and_nearest_rank_p99():
    text = _access_log()
    m = IN.scan(text, "nginx-json")
    assert not m["needs_review"] and m["kinds"] == ["request"]
    assert m["roles"]["request_time"] == "latency_s"
    out = IN.apply([(text, m, m["sha256"])], "2026-11-02")
    (row,) = out["rows"]
    assert row["requests"] == 200 and row["errors"] == 4
    lat = sorted(0.010 + 0.001 * i for i in range(200))
    assert row["p99_ms"] == round(lat[197] * 1000, 3)       # nearest rank: ceil(0.99*200) = 198th
    assert "mem_max_mb" not in row and "restarts" not in row  # absent, never zero


def test_unapproved_or_edited_mapping_is_refused():
    text = _access_log()
    m = IN.scan(text, "nginx-json")
    assert IN.apply([(text, m, "0" * 64)], "2026-11-02")["refused"] == ["nginx-json"]
    edited = dict(m, roles=dict(m["roles"], status="level"))
    assert IN.apply([(text, edited, m["sha256"])], "2026-11-02")["refused"] == ["nginx-json"]


def test_small_three_column_csv_is_recognised():
    text = "time,deployment,reason\n" + "\n".join(
        f"2026-11-02T10:00:{i:02d}Z,api,{'OOMKilled' if i == 0 else 'Killing'}" for i in range(5)) + "\n"
    m = IN.scan(text, "k8s-events.csv")
    assert m["container"] == "csv" and m["kinds"] == ["event"] and not m["needs_review"]
    (row,) = IN.apply([(text, m, m["sha256"])], "2026-11-02")["rows"]
    assert (row["oom_kills"], row["crash_restarts"], row["restarts"]) == (1, 1, 5)


def test_absent_cert_and_disk_never_fire():
    rows = [{"service": "a", "day": d, "requests": 1000, "errors": 1} for d in range(60)]
    w = assemble(rows)
    assert all("cert_days_left" not in r.f and "disk_days_to_full" not in r.f for r in w["records"])
    from umbra_platform.core import engine
    from umbra_platform.packs.reliability.pack import pack
    r = engine.run(pack(), w)
    dets = {t[0] for c in r["cases"] + r["watchlist"] for t in c["findings"]}
    assert not dets & {"R_CERT", "R_DISK_FORECAST", "R_DISK_USED"}


def test_platform_run_accepts_raw_reliability_sources():
    from umbra_platform import api as P
    from platform_bench import reliability_render as R
    from platform_bench.reliability_world import generate
    rows = generate(20261233)[0]
    slos = {r["service"]: r["slo"] for r in rows}
    rendered = R.render(rows, "kv")
    srcs = []
    for name in ("metrics", "events"):
        m = P.scan_reliability_source(rendered[name], name)
        srcs.append((rendered[name], m, m["sha256"]))
    a = P.run(["reliability"], [], R.BASE_DATE, reliability_sources=srcs, slos=slos)
    b = P.run(["reliability"], [], R.BASE_DATE, metrics_rows=rows)
    assert [(c.entity.id, c.day, c.families) for c in a.cases] == [(c.entity.id, c.day, c.families) for c in b.cases]
    assert a.incidents and len(a.incidents) == len(b.incidents)
