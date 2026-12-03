"""v10: the streaming ingest gives the batch path's answer whatever the
chunking, and the watermark releases finished days exactly once."""

import random
from pathlib import Path

from umbra_val import ocsf as O
from umbra_val.config import DEFAULT
from umbra_val.generate import generate
from umbra_val.roundtrip import render_ecs
from umbra_val.stream import StreamIngest


def _lines():
    base = Path(O.__file__).parent / "samples"
    out = []
    for name in O.SAMPLES:
        out += (base / name).read_text().splitlines()
    _e, recs, _r = generate(DEFAULT)
    test = [r for r in recs if r.day >= DEFAULT.train_days]
    for r in test[:120]:
        out += render_ecs(r)
    return out


def test_stream_equals_batch_for_any_chunking():
    lines = _lines()
    norm = O.normalise("\n".join(lines))
    want = O.aggregate(norm["events"])
    rng = random.Random(7)
    for _trial in range(3):
        s = StreamIngest()
        i = 0
        while i < len(lines):
            k = rng.randint(1, 4000)
            s.feed(lines[i:i + k])
            i += k
        assert s.close() == want
        assert s.unparsed == len(norm["unparsed_lines"])


def test_watermark_releases_each_day_once():
    lines = _lines()
    s = StreamIngest()
    s.feed(lines)
    got = {}
    for day in sorted({k.split("|")[1] for k in O.aggregate(O.normalise("\n".join(lines))["events"])}) + ["9999-12-31"]:
        part = s.release_before(day)
        assert not set(part) & set(got)
        got.update(part)
    assert got == O.aggregate(O.normalise("\n".join(lines))["events"])
    assert s.close() == {}


def test_auditd_hosts_interleaved_with_node_prefix():
    base = (Path(O.__file__).parent / "samples" / "auditd.log").read_text().splitlines()
    a = ["node=web01 " + ln for ln in base]
    b = ["node=db02 " + ln for ln in base]
    mixed = [x for pair in zip(a, b) for x in pair]  # line by line interleave
    norm = O.normalise("\n".join(mixed))
    assert not norm["unparsed_lines"]
    want = O.aggregate(norm["events"])
    s = StreamIngest()
    s.feed(mixed)
    assert s.close() == want
    single = O.aggregate(O.normalise("\n".join(base))["events"])
    # two hosts, same users and days: every count doubles
    for k, v in single.items():
        for f, n in v.items():
            if f not in ("lsass_access", "distinct_apis", "distinct_egress_dests"):
                assert want[k][f] == 2 * n, (k, f)
    hits = O.rule_pass(norm["events"])
    assert len(hits) == 2 * len(O.rule_pass(O.normalise("\n".join(base))["events"]))


def test_stream_receipt_equals_batch_and_keeps_hosts_apart():
    base = Path(O.__file__).parent / "samples"
    aud = (base / "auditd.log").read_text().splitlines()
    ios = (base / "cisco_ios.log").read_text().splitlines()
    two = [x for pair in zip(["node=web01 " + l for l in aud], ["node=db02 " + l for l in aud]) for x in pair]
    fwd = [l for l in two if not (l.startswith("node=db02 ") and ":4151)" in l)]
    host_text, fwd_text = "\n".join(two + ios), "\n".join(fwd + ios)
    want = O.receipt_metrics(host_text, fwd_text)
    h, f = StreamIngest(), StreamIngest()
    h.feed(two + ios)
    f.feed(fwd + ios)
    assert h.receipt(f) == want
    keys = sorted(want)
    assert any(k.startswith("auditd:web01|") for k in keys) and any(k.startswith("auditd:db02|") for k in keys)
    db = [v for k, v in want.items() if k.startswith("auditd:db02|")][0]
    web = [v for k, v in want.items() if k.startswith("auditd:web01|")][0]
    assert db["recon_missing_interior"] == 1 and web["recon_missing_interior"] == 0
