"""PREREG-PLATFORM-P4: the built-in scanner reproduces the catalogue's own
positives and twins, the lexicon works per language profile, unknown
languages still get the agnostic core, and adding a language is data only."""
import json

from umbra_platform.packs.code import content as C
from umbra_platform.packs.code import scanner as S

P = S.load_profiles()


def _change_for(i: dict) -> dict | None:
    path = i.get("path", "config/app.yaml")
    if "line" in i:
        return {"files": [{"path": path, "status": i.get("change_type", "modified"), "added": [i["line"]]}]}
    if "key" in i:
        return {"files": [{"path": path, "status": "modified", "added": [f"{i['key']}: {i['value']}"]}]}
    if "changed_paths" in i:
        return {"files": [{"path": p, "status": "modified", "added": []} for p in i["changed_paths"]]}
    if "removed_line" in i:
        path = i.get("path", "requirements.txt")      # pins live in dependency manifests
        return {"files": [{"path": path, "status": "modified", "added": [i["added_line"]], "removed": [i["removed_line"]]}]}
    if "line_length" in i:
        return {"files": [{"path": path, "status": "modified", "added": ["x" * i["line_length"]]}]}
    if "deleted_paths" in i:
        return {"files": [{"path": p, "status": "deleted"} for p in i["deleted_paths"]]
                + [{"path": p, "status": "modified", "added": ["x"]} for p in i["modified_paths"]]
                + [{"path": p, "status": "added", "added": ["x"]} for p in i.get("added_paths", [])]}
    return None


def test_every_rule_positive_fires_through_the_scanner():
    miss = []
    for s in C.SIGNALS:
        pe = s.get("positive_example")
        if not s.get("rule_style") or not pe or s["match"]["kind"] == "lexicon":
            continue
        ch = _change_for(pe)
        if ch is None:
            continue
        if s["id"] not in {h["signal"] for h in S.scan_change(ch, P)}:
            miss.append(s["id"])
    assert miss == []


def test_no_benign_twin_fires():
    fired = []
    for t in C.TWINS:
        ch = _change_for(t["input"])
        if ch is not None and t["signal_id"] in {h["signal"] for h in S.scan_change(ch, P)}:
            fired.append(t["signal_id"])
    assert fired == []


def test_lexicon_examples_and_twins_per_language():
    ext = {lang: (P[lang]["extensions"] or [".x"])[0] for lang in P}
    for lang, cat, line in C.DANGEROUS_CALL_EXAMPLES:
        ch = {"files": [{"path": f"src/mod{ext[lang]}", "status": "modified", "added": [line]}]}
        fams = {h["family"] for h in S.scan_change(ch, P)}
        assert "DANGEROUS_CALL" in fams, (lang, line)
    for lang, cat, line, _why in C.DANGEROUS_CALL_TWINS:
        ch = {"files": [{"path": f"src/mod{ext[lang]}", "status": "modified", "added": [line]}]}
        sigs = {h["signal"] for h in S.scan_change(ch, P) if h["family"] == "DANGEROUS_CALL"}
        cat_sig = {s["id"] for s in C.SIGNALS if (s.get("match") or {}).get("category") == cat}
        assert not (sigs & cat_sig), (lang, line)


def test_unknown_language_still_gets_the_agnostic_core():
    key = "AKIA" + "Z7Q4" * 4          # split so the source never holds a key-shaped literal
    ch = {"files": [{"path": "src/net.zig", "status": "modified",
                     "added": [f'const k = "{key}";', "verify_ssl = false"]}]}
    fams = {h["family"] for h in S.scan_change(ch, P)}
    assert {"SECRET", "CONFIG_WEAKEN"} <= fams


def test_adding_a_language_profile_is_data_only(tmp_path):
    line = 'const r = std.ChildProcess.exec(.{ .argv = argv });'
    ch = {"files": [{"path": "src/run.zig", "status": "modified", "added": [line]}]}
    before = {h["family"] for h in S.scan_change(ch, S.load_profiles())}
    (tmp_path / "zig.json").write_text(json.dumps({
        "profile_version": "1", "language": "zig", "extensions": [".zig"], "shebangs": [],
        "dangerous_calls": {"dynamic_exec": [], "process_spawn": [r"\bstd\.ChildProcess\.(exec|init|spawn)\b"],
                            "unsafe_deserialize": [], "network_egress": [r"\bstd\.net\.tcpConnectTo"]}}))
    after = {h["family"] for h in S.scan_change(ch, S.load_profiles(extra_dir=tmp_path))}
    assert "DANGEROUS_CALL" not in before and "DANGEROUS_CALL" in after


def test_secret_in_test_fixture_does_not_fire():
    key = "AKIA" + "Z7Q4" * 4
    ch = {"files": [{"path": "tests/fixtures/creds.py", "status": "added", "added": [f'KEY = "{key}"']}]}
    assert not [h for h in S.scan_change(ch, P) if h["family"] == "SECRET"]


def test_profiles_hash_is_stable():
    assert S.profiles_sha256(S.load_profiles()) == S.profiles_sha256(S.load_profiles())
