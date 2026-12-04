"""CLI path for RAW logs (Moses will run Umbra on his real logs):
onboard -> (review mapping) -> normalise -> run. Known formats need no
mapping; unknown formats only with the reviewed mapping's sha256; an
edited mapping is refused."""
import json
from pathlib import Path

from umbra_platform.__main__ import main

SAMPLES = Path(__file__).resolve().parents[1] / "umbra_core" / "samples"

ARGUS = "StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,State,TotPkts,TotBytes,SrcBytes\n" + "\n".join(
    f"2026/12/01 10:{i % 60:02d}:00.000000,0.1,tcp,10.0.0.{5 + i % 4},5{i:04d},   ->,10.0.1.{i % 9},443,FSPA_FSPA,8,900,300"
    for i in range(80)) + "\n"


def test_known_format_normalise_then_run(tmp_path):
    raw = SAMPLES / "linux_auth.log"
    ev = tmp_path / "e.jsonl"
    assert main(["normalise", "--source", str(raw), "--out", str(ev)]) == 0
    lines = ev.read_text(encoding="utf-8").splitlines()
    assert lines and all(json.loads(x)["class_uid"] for x in lines)
    out = tmp_path / "o.json"
    assert main(["run", "--pack", "security", "--events", str(ev), "--base-date", "2026-10-26",
                 "--out", str(out)]) == 0
    assert "findings" in json.loads(out.read_text(encoding="utf-8"))


def test_unknown_format_onboard_mapping_normalise(tmp_path):
    raw = tmp_path / "flows.csv"
    raw.write_text(ARGUS, encoding="utf-8")
    rep = tmp_path / "rep.json"
    assert main(["onboard", "--source", str(raw), "--name", "argus", "--out", str(rep)]) == 0
    r = json.loads(rep.read_text(encoding="utf-8"))
    m = r["proposed_mapping"]
    assert m["roles"].get("src_ip") == "SrcAddr" and not m.get("needs_review")
    mp = tmp_path / "m.json"
    mp.write_text(json.dumps(m), encoding="utf-8")
    ev = tmp_path / "e.jsonl"
    assert main(["normalise", "--source", str(raw), "--mapping", str(mp), "--out", str(ev)]) == 0
    assert len(ev.read_text(encoding="utf-8").splitlines()) == 80
    bad = dict(m, roles=dict(m["roles"], src_ip="DstAddr"))       # edited after approval
    mp.write_text(json.dumps(bad), encoding="utf-8")
    assert main(["normalise", "--source", str(raw), "--mapping", str(mp), "--out", str(ev)]) == 2
