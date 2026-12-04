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


def test_cli_never_tracebacks_on_bad_files(tmp_path):
    """v1.0: undecodable bytes, missing files and broken JSON give a clean
    error (exit 2) or a result, never a traceback."""
    import subprocess
    import sys
    from pathlib import Path
    code = Path(__file__).resolve().parents[1]
    bad = tmp_path / "bad.log"
    bad.write_bytes(b"\xff\xfe\x00\xbb garbage \x00" * 50)
    js = tmp_path / "broken.json"
    js.write_text("{not json", encoding="utf-8")
    ev = tmp_path / "ev.jsonl"
    ev.write_text('{"class_uid": 3002, "day": "2026-12-01", "user": "a"}\nnot json\n[1,2]\n', encoding="utf-8")
    cmds = [["scan-network", "--source", str(bad), "--name", "b"],
            ["onboard", "--source", str(bad), "--name", "b"],
            ["normalise", "--source", str(bad), "--out", str(tmp_path / "o.jsonl")],
            ["run", "--pack", "security", "--events", str(tmp_path / "missing.jsonl")],
            ["run", "--pack", "security", "--events", str(ev), "--registries", str(js)],
            ["run", "--pack", "security", "--events", str(ev)]]
    for c in cmds:
        p = subprocess.run([sys.executable, "-m", "umbra_platform", *c], cwd=code, capture_output=True, text=True)
        assert "Traceback" not in p.stderr, (c, p.stderr[-400:])
        assert p.returncode in (0, 1, 2), (c, p.returncode)


def test_normalise_bad_mappings_exit_2_without_traceback(tmp_path):
    import json
    import subprocess
    import sys
    from pathlib import Path
    code = Path(__file__).resolve().parents[1]
    src = tmp_path / "x.log"
    src.write_text("a,b,c\n1,2,3\n", encoding="utf-8")
    from umbra_core.infer import mapping_hash
    selfhashed = {"roles": {}}
    selfhashed["sha256"] = mapping_hash(selfhashed)
    for content in ("{broken", "[1, 2]", json.dumps({"sha256": "x"}), json.dumps(selfhashed)):
        mp = tmp_path / "m.json"
        mp.write_text(content, encoding="utf-8")
        p = subprocess.run([sys.executable, "-m", "umbra_platform", "normalise", "--source", str(src), "--out",
                            str(tmp_path / "o.jsonl"), "--mapping", str(mp)], cwd=code, capture_output=True, text=True)
        assert "Traceback" not in p.stderr and p.returncode == 2, (content, p.stderr[-300:])
