"""UNKNOWN-FORMATS-1 (infer-1.1.0): W3C #Fields headers, slash dates with
the day / month order decided from the data (or the operator), and the
dev formats mapped right. Synthetic, seeded."""
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import unknown_formats as U  # noqa: E402
from umbra_core import infer  # noqa: E402

NL = "\n"


def test_dev_formats_all_roles_right_and_deterministic():
    rows = U.evaluate(U.DEV)
    assert [r["format"] for r in rows if not r["all_roles"]] == []
    assert all(r["deterministic"] for r in rows)


def test_w3c_fields_directive_is_the_header():
    lines = ["#Software: x", "#Fields: date time c-ip cs-username cs-method cs-uri-stem sc-status"]
    lines += [f"2026-11-0{d} 10:00:0{d} 10.0.0.{d} bob GET /owa 200" for d in range(1, 9)]
    text = NL.join(lines)
    m = infer.scan(text, "w3c")["mapping"]
    assert m["container"]["header"] == ["date", "time", "c-ip", "cs-username", "cs-method", "cs-uri-stem",
                                        "sc-status"]
    ev = infer.apply_mapping(text.splitlines(), m, approval=m["sha256"])["events"]
    assert len(ev) == 8 and ev[0]["day"] == "2026-11-01" and ev[0]["user"] == "bob"


def _slash(day_first: bool, days) -> str:
    rows = ["when|who|ip|what"]
    for d in days:
        for h in range(0, 24, 3):
            a, b = (d, 11) if day_first else (11, d)
            rows.append(f"{a:02d}/{b:02d}/2026 {h:02d}:00:00|u{h}|10.0.0.{h + 1}|{('view', 'export')[h % 2]}")
    return NL.join(rows)


def test_slash_date_order_from_values_and_from_chronology():
    m = infer.scan(_slash(True, [13, 14]), "s")["mapping"]          # a day > 12 decides directly
    assert m["date_order"] == "dmy" and not m["needs_review"]
    text = _slash(True, [2, 3, 4])                                    # all <= 12: chronology decides
    m = infer.scan(text, "s")["mapping"]
    assert m["date_order"] == "dmy" and not m["needs_review"]
    ev = infer.apply_mapping(text.splitlines(), m, approval=m["sha256"])["events"]
    assert sorted({e["day"] for e in ev}) == ["2026-11-02", "2026-11-03", "2026-11-04"]
    assert infer.scan(_slash(False, [2, 3, 4]), "s")["mapping"]["date_order"] == "mdy"


def test_undecidable_slash_dates_are_flagged_and_operator_can_decide():
    text = "when|who|ip|what" + NL + NL.join(f"05/06/2026 1{h}:00:00|u|10.0.0.1|view" for h in range(8))
    m = infer.scan(text, "s")["mapping"]
    assert m["date_order"] == "mdy" and any(r["role"] == "time" for r in m["needs_review"])
    m2 = infer.scan(text, "s", date_order="dmy")["mapping"]
    assert m2["date_order"] == "dmy" and not m2["needs_review"]
    ev = infer.apply_mapping(text.splitlines(), m2, approval=m2["sha256"])["events"]
    assert ev[0]["day"] == "2026-06-05"


def test_scan_never_returns_raw_value_samples():
    text, _ = U.nginx_json(random.Random(1))
    s = infer.scan(text, "n")
    assert all("sample_values" not in v for v in s["fields"].values())


def test_post_judge_domain_user_and_spaced_headers():
    """infer-1.1.1 (post-judge, UNKNOWN-FORMATS-1 misses): DOMAIN backslash
    user is a user; spaced CSV header names (Windows DHCP) are a header."""
    from umbra_core.infer import value_types
    assert "domain_user" in value_types("CORP" + chr(92) + "bob.ng")
    rows = U.evaluate([U.paloalto_csv, U.dhcp_csv])
    assert all(r["primary"] for r in rows)


def test_mapped_formats_produce_events_not_just_mappings():
    """infer-1.2.0: a right mapping that yields no events is a total miss
    for detection. Every format with an entity yields events for every
    line; DHCP (no user, no destination) is context only and yields none."""
    for f in U.FORMATS:
        text, _ = f(random.Random(f"{U.SEED}:{f.__name__}"))
        m = infer.scan(text, f.__name__)["mapping"]
        ev = infer.apply_mapping(text.splitlines(), m, approval=m["sha256"])["events"]
        lines = {e["line"] for e in ev}
        if f is U.dhcp_csv:
            assert not ev
        else:
            assert len(lines) >= 300, (f.__name__, len(lines))


def test_auth_source_needs_evidence_and_never_guesses_success():
    text, _ = U.azure_signin(random.Random(3))        # numeric result codes
    m = infer.scan(text, "az")["mapping"]
    assert m.get("auth_source")
    ev = infer.apply_mapping(text.splitlines(), m, approval=m["sha256"])["events"]
    assert ev and {e["status"] for e in ev} == {"unknown"}
    text, _ = U.fortinet_kv(random.Random(3))         # firewall with a user column: not an auth source
    assert not infer.scan(text, "fw")["mapping"].get("auth_source")


def test_review_findings_infer_1_2_1():
    """Independent review of v1.0 (Dec 4): substring auth evidence, negated
    auth wording, "user's" as a user name, a changing W3C #Fields header."""
    from umbra_core.infer import _freetext_record
    assert _freetext_record("pam: user bob not authenticated")["msg.result"] == "failed"
    assert _freetext_record("request could not be authorized for alice")["msg.result"] == "failed"
    assert "msg.user" not in _freetext_record("the user's session expired")
    proxy = "ts,user,src_ip,dst_ip,dst_port,processor,action" + NL + NL.join(
        f"2026-11-0{d % 9 + 1}T10:00:0{d % 9}Z,u{d},10.0.0.{d},52.1.1.{d},443,cpu{d % 3},allow" for d in range(40))
    m = infer.scan(proxy, "proxy")["mapping"]
    assert not m.get("auth_source") and 3002 not in [c["class_uid"] for c in m["classes"]]
    assert infer.apply_mapping(["x"], {"roles": None}, approval="")["status"] == "REFUSED"
