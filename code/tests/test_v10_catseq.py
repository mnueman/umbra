"""v10 catseq: category order from raw lines (Claude, Day 4 cont.)."""
from umbra_val import catseq, ocsf
from umbra_val.generate import CATEGORIES


def _samples():
    return "\n".join(open(f"umbra_core/samples/{f}").read().rstrip("\n") for f in ocsf.SAMPLES)


def test_every_sample_log_line_has_a_time():
    lines = [ln for ln in _samples().splitlines() if ln.strip()]
    untimed = [ln for ln in lines if catseq.line_epoch(ln) is None]
    assert untimed == ["this line is not a log line"]


def test_time_forms():
    assert catseq.line_epoch("type=EXECVE msg=audit(1764583200.123:42): argc=1") == 1764583200
    assert catseq.line_epoch('{"ts":1764583200.5,"id.orig_h":"10.0.0.1"}') == 1764583200
    assert catseq.line_epoch("CEF:0|a|b|1|2|n|5|rt=1764583200000 src=1.2.3.4") == 1764583200
    assert catseq.line_epoch('{"@timestamp":"2025-12-01T10:00:00Z"}') == 1764583200
    assert catseq.line_epoch('1.2.3.4 - - [01/Dec/2025:10:00:00 +0000] "GET / HTTP/1.1" 200 1') == 1764583200
    assert catseq.line_epoch("Dec  1 10:00:00 host sshd[1]: x", 2025) == 1764583200


def test_symbols_in_alphabet_and_order_by_time():
    seqs = catseq.from_text(_samples())
    assert all(c in CATEGORIES for s in seqs.values() for c in s)
    # lines given out of time order come back in time order
    a = '{"@timestamp":"2026-12-01T11:00:00Z","event":{"category":["process"],"type":["start"]},"user":{"name":"u"},"process":{"name":"cmd.exe","command_line":"cmd.exe /c whoami"}}'
    b = '{"@timestamp":"2026-12-01T09:00:00Z","event":{"category":["authentication"],"type":["start"],"outcome":"success"},"user":{"name":"u"}}'
    assert catseq.from_text(a + "\n" + b)["u|2026-12-01"] == ["logon", "discovery"]


def test_collapse_merges_runs_only():
    evs = [{"class_uid": 1007, "process": "x.exe", "user": "u", "day": "d", "line": i} for i in range(5)]
    evs.append({"class_uid": 3002, "user": "u", "day": "d", "line": 9})
    assert catseq.sequences(evs, {}, collapse=True)["u|d"] == ["exec", "logon"]
    assert len(catseq.sequences(evs, {})["u|d"]) == 6
