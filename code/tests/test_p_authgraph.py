"""P-AUTHGRAPH: auth-graph novelty fields from authentication events, the
four detectors, and the capability-aware channel gate."""
import dataclasses

from umbra_core import api
from umbra_core.assemble import assemble
from umbra_core.config import DEFAULT


def _auth(day, user, dst, src, typ="Kerberos", n=0):
    return {"class_uid": 3002, "source_format": "t", "line": n, "user": user, "day": day,
            "status": "success", "logon_type": "3", "host": dst, "src_host": src, "auth_type": typ}


def test_auth_graph_fields_count_new_hosts_and_protocols():
    ev = [_auth("2026-11-02", "u1", "c1", "w1", n=1), _auth("2026-11-02", "u1", "c2", "w1", n=2),
          _auth("2026-11-03", "u1", "c1", "w1", n=3), _auth("2026-11-03", "u1", "c9", "w7", "NTLM", n=4),
          _auth("2026-11-03", "u1", "c8", "w1", n=5)]
    r = {x.day: x for x in assemble(ev, "2026-11-02")}
    assert (r[0].dest_hosts, r[0].new_dest_hosts, r[0].new_src_hosts, r[0].new_auth_types) == (2, 2, 1, 1)
    assert (r[1].dest_hosts, r[1].new_dest_hosts, r[1].new_src_hosts, r[1].new_auth_types) == (3, 2, 1, 1)


def test_capability_gate_unchanged_for_full_telemetry_and_lowered_for_auth_only():
    from umbra_val.generate import generate
    _e, recs, _r = generate(DEFAULT)
    assert api.capability_gate(recs, DEFAULT) is DEFAULT              # every channel: unchanged
    from umbra_core.detectors import DETECTOR_ROOT_EVIDENCE
    fields = {f for fs in DETECTOR_ROOT_EVIDENCE.values() for f in fs} - {"failed_logons"}
    def strip(r):
        kw = {}
        for f in fields:
            v = getattr(r, f, None)
            if v is None:
                continue
            kw[f] = type(v)() if not isinstance(v, bool) else False
        return dataclasses.replace(r, **kw)
    auth_only = [strip(r) for r in recs]          # a source with failed-logon counts only
    assert len(api.source_channels(auth_only)) < DEFAULT.min_channels
    g = api.capability_gate(auth_only, DEFAULT)
    assert g.min_channels < DEFAULT.min_channels and g.min_channels >= 2
