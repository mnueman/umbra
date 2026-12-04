"""REAL-NET-2 / REAL-NET-3 O1: Argus / NetFlow exports onboard unattended
(slash-dated timestamps; SrcBytes / TotBytes / TotPkts vocabulary; bytes
back derived as total - out)."""
from umbra_core import infer as I

ARGUS = """StartTime,Dur,Proto,SrcAddr,Sport,Dir,DstAddr,Dport,State,sTos,dTos,TotPkts,TotBytes,SrcBytes
2011/08/16 13:51:24.049047,1.2,tcp,10.0.0.5,51000,   ->,10.0.0.9,443,FSPA_FSPA,0,0,12,4200,1200
2011/08/16 13:51:25.100000,0.0,tcp,10.0.0.5,51001,   ->,10.0.0.8,445,S_,0,0,1,60,60
""" + "\n".join(f"2011/08/16 13:5{2 + i % 7}:{i % 60:02d}.000000,0.1,udp,10.0.0.{5 + i % 3},5{i:04d},  <->,10.0.1.{i % 9},53,CON,0,0,2,180,80"
                for i in range(60)) + "\n"


def test_slash_dated_argus_flows_onboard_unattended():
    sc = I.scan(ARGUS, "argus")
    m = sc["mapping"]
    assert not m.get("needs_review"), m.get("needs_review")
    assert m["roles"].get("time") == "StartTime"
    ev = I.apply_mapping(ARGUS.splitlines(), m, approval=I.mapping_hash(m))["events"]
    assert ev and all(e["day"] == "2011-08-16" for e in ev)


def test_bytes_back_derived_from_total_minus_out():
    m = I.scan(ARGUS, "argus")["mapping"]
    roles = m["roles"]
    assert roles.get("bytes_out") == "SrcBytes" and roles.get("bytes_total") == "TotBytes"
    ev = I.apply_mapping(ARGUS.splitlines(), m, approval=I.mapping_hash(m))["events"]
    first = next(e for e in ev if e.get("dst_port") == 443)
    syn = next(e for e in ev if e.get("dst_port") == 445)
    assert first["bytes_in"] == 3000 and syn["bytes_in"] == 0     # SYN with no reply
