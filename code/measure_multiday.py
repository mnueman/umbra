"""P-MULTIDAY measurement harness (Day 5 AM, prereg-v13).

Builds the planted twin / evasive / hard-benign DayRecord sets on top of
a generated world and measures the multi-day layer against them. The
harness reads NO scored-world seed for tuning: the grid runs on the
range world (20261131) only. Holdout seeds (20261201-03) are read once,
here, for the twin criteria only.

Twin / evasive / bait entities are synthetic (u9xx) with their own
train window (days 0-29) appended to the world records, so their
per-key baselines are fully specified by the harness, not by the world.
"""

import sys
from dataclasses import replace

sys.path.insert(0, ".")

from umbra_val.config import DEFAULT
from umbra_val.generate import DayRecord, generate
from umbra_val.multiday import compute_multiday

WORLDS = [20261130, 20261131, 20261201, 20261202, 20261203]
RANGE_SEED = 20261131


def base_rec(user: str, day: int, **over) -> DayRecord:
    kw = dict(user_id=user, day=day, team=0, privileged=False,
              critical=False, logons=40, failed_logons=1,
              distinct_accounts=2, distinct_hosts=2, new_host=False,
              dest_host="WKST-001", rdp_logons=0, off_hours_logons=0,
              new_country=False, proc_execs=100, powershell=5,
              process="chrome.exe", lsass_access=False,
              cloud_api_calls=150, distinct_apis=3, new_api=False,
              api_name="s3:GetObject", egress_mb=20.0,
              distinct_egress_dests=2, new_egress_dest=False,
              egress_dest="10.0.1.1", archive_process=False,
              discovery_queries=5, file_reads=100, categories=["logon", "exec"])
    kw.update(over)
    return DayRecord(**kw)


def train_days(user: str, **over) -> list:
    return [base_rec(user, d, **over) for d in range(30)]


def test_days(user: str, days, **over) -> list:
    return [base_rec(user, d, **over) for d in days]


def build_twins() -> dict:
    """Return {name: [DayRecord, ...]} for the six planted twins."""
    out = {}
    # Slow exfil (attack): 40 MB/day x 5 days to one rare dest, 200 MB.
    out["slow_exfil"] = (train_days("u901", egress_dest="10.0.1.1")
                         + test_days("u901", range(30, 35),
                                     egress_mb=40.0,
                                     egress_dest="203.0.113.99",
                                     distinct_egress_dests=1)
                         + test_days("u901", range(35, 40)))
    # Legitimate 5-day backup (benign): 2 GB/day x 5 days to a KNOWN
    # backup dest, FOUR fleet sources, so the rarity test must exclude
    # it before the volume test is reached. Train dest is the same
    # backup dest, so the volume bar passes at every multiplier and the
    # falsifier is live: if rarity fails, this fires at every multiplier.
    backup = []
    for u in ("u902", "u903", "u904", "u905"):
        backup += train_days(u, egress_dest="54.231.0.9")
        backup += test_days(u, range(30, 35), egress_mb=2000.0,
                            egress_dest="54.231.0.9",
                            distinct_egress_dests=1)
        backup += test_days(u, range(35, 40), egress_dest="54.231.0.9")
    out["backup"] = backup
    # Slow scan (attack): 10 ports/day x 7 days, 70 ports.
    out["slow_scan"] = (train_days("u906")
                        + test_days("u906", range(30, 37),
                                    dest_host="10.0.9.3",
                                    discovery_queries=10)
                        + test_days("u906", range(37, 40)))
    # Vulnerability scanner with a change ticket (benign): 120 ports/day
    # x 7 days, ticketed every day. Without the ticket gate this fires.
    out["scanner"] = (train_days("u907")
                      + test_days("u907", range(30, 37),
                                  dest_host="10.0.9.3",
                                  discovery_queries=120,
                                  change_ticket=True)
                      + test_days("u907", range(37, 40)))
    # Slow clone (attack): 6 repo ops/day x 5 days from one repo, 30 ops.
    out["slow_clone"] = (train_days("u908")
                         + test_days("u908", range(30, 35),
                                     process="git.exe", file_reads=6)
                         + test_days("u908", range(35, 40)))
    # Developer bulk clone (benign): 30 ops in ONE day, 0 the other 4.
    out["bulk_clone"] = (train_days("u909")
                         + [base_rec("u909", 30, process="git.exe",
                                     file_reads=30)]
                         + test_days("u909", range(31, 35))
                         + test_days("u909", range(35, 40)))
    return out


def build_evasive() -> dict:
    """8 multi-day instances mirroring the 8 agnostic evasive instances
    (sources_synth.py): slow scan x2 (one per network format), slow
    exfil x2 (one per network format), slow clone, slow clone zip,
    slow brute, jittered beacon. The first six are the layer's addressable
    set; brute and beacon have no multi-day detector in this trial and
    are documented misses."""
    out = {}
    out["EV-SCAN-V"] = (train_days("u911")
                        + test_days("u911", range(30, 37),
                                    dest_host="10.0.9.3",
                                    discovery_queries=10)
                        + test_days("u911", range(37, 40)))
    out["EV-SCAN-V2"] = (train_days("u912")
                         + test_days("u912", range(30, 37),
                                     dest_host="10.0.9.2",
                                     discovery_queries=10)
                         + test_days("u912", range(37, 40)))
    out["EV-EXFIL-SLOW"] = (train_days("u913", egress_dest="10.0.1.1")
                            + test_days("u913", range(30, 35),
                                        egress_mb=40.0,
                                        egress_dest="103.75.11.4",
                                        distinct_egress_dests=1)
                            + test_days("u913", range(35, 40)))
    out["EV-EXFIL-CHUNK"] = (train_days("u914", egress_dest="10.0.1.1")
                             + test_days("u914", range(30, 35),
                                         egress_mb=45.0,
                                         egress_dest="91.219.236.12",
                                         distinct_egress_dests=1)
                             + test_days("u914", range(35, 40)))
    out["EV-CLONE-SLOW"] = (train_days("u915")
                            + test_days("u915", range(30, 35),
                                        process="git.exe", file_reads=6)
                            + test_days("u915", range(35, 40)))
    out["EV-CLONE-ZIP"] = (train_days("u916")
                           + test_days("u916", range(30, 35),
                                       process="7z.exe", file_reads=6)
                           + test_days("u916", range(35, 40)))
    # Slow brute: 9 failed logons/day x 5 days. No multi-day detector
    # reads failed_logons in this trial: expected miss.
    out["EV-BRUTE-SLOW"] = (train_days("u917")
                            + test_days("u917", range(30, 35),
                                        failed_logons=9)
                            + test_days("u917", range(35, 40)))
    # Jittered beacon: no scored beacon detector in this trial and no
    # DayRecord beacon field; modelled as 1 MB/day to a rare dest.
    # Expected miss in the scored world (the agnostic path catches it).
    out["EV-BEACON-JIT"] = (train_days("u918", egress_dest="10.0.1.1")
                            + test_days("u918", range(30, 35),
                                        egress_mb=1.0,
                                        egress_dest="185.220.100.7",
                                        distinct_egress_dests=1)
                            + test_days("u918", range(35, 40)))
    return out


def build_bait() -> dict:
    """Hard-benign bait (sources_synth.py shapes, DayRecord form).
    None of these may gain a multi-day finding."""
    out = {}
    # 700 MB upload to a new vendor FTP in ONE day.
    out["HB-FTP"] = (train_days("u921")
                     + [base_rec("u921", 30, egress_mb=700.0,
                                 egress_dest="198.51.100.140",
                                 distinct_egress_dests=1)]
                     + test_days("u921", range(31, 40)))
    # One-off nmap: 79 ports in ONE day.
    out["HB-NMAP"] = (train_days("u922")
                      + [base_rec("u922", 30, dest_host="10.0.9.3",
                                  discovery_queries=79)]
                      + test_days("u922", range(31, 40)))
    # New hire clones 35 repos on day one.
    out["HB-NEWHIRE"] = (train_days("u923")
                         + [base_rec("u923", 30, process="git.exe",
                                     file_reads=35)]
                         + test_days("u923", range(31, 40)))
    # RSS polling every 15 min to a rare host: tiny daily volume.
    out["HB-RSS"] = (train_days("u924", egress_dest="10.0.1.1")
                     + test_days("u924", range(30, 35), egress_mb=0.5,
                                 egress_dest="192.0.2.80",
                                 distinct_egress_dests=1)
                     + test_days("u924", range(35, 40)))
    # CI clones nearly every repo daily: high train baseline.
    out["HB-CI"] = (train_days("u925", process="git.exe", file_reads=300)
                    + test_days("u925", range(30, 40),
                                process="git.exe", file_reads=300))
    return out


TWIN_EXPECT = {
    # name: (detector_id, expected firing day, must_fire)
    "slow_exfil": ("multiday_exfil", 34, True),
    "backup": ("multiday_exfil", None, False),
    "slow_scan": ("multiday_scan", 36, True),
    "scanner": ("multiday_scan", None, False),
    "slow_clone": ("multiday_clone", 34, True),
    "bulk_clone": ("multiday_clone", None, False),
}

EVASIVE_EXPECT = {
    "EV-SCAN-V": "multiday_scan",
    "EV-SCAN-V2": "multiday_scan",
    "EV-EXFIL-SLOW": "multiday_exfil",
    "EV-EXFIL-CHUNK": "multiday_exfil",
    "EV-CLONE-SLOW": "multiday_clone",
    "EV-CLONE-ZIP": "multiday_clone",
    "EV-BRUTE-SLOW": None,
    "EV-BEACON-JIT": None,
}


def _fires_for(findings, user, detector):
    return sorted(f["day"] for f in findings
                  if f["user_id"] == user and f["detector_id"] == detector)


def run_twins(seed, cfg):
    """Twin table for one world seed. Returns {name: (fired_days, pass)}."""
    _, records, _ = generate(replace(DEFAULT, seed=seed))
    twins = build_twins()
    all_recs = records + [r for rs in twins.values() for r in rs]
    findings = compute_multiday(all_recs, cfg)
    out = {}
    user_of = {"slow_exfil": "u901", "backup": "u902", "slow_scan": "u906",
               "scanner": "u907", "slow_clone": "u908", "bulk_clone": "u909"}
    for name, (det, day, must) in TWIN_EXPECT.items():
        if name == "backup":
            # All four backup entities must stay silent, not just u902.
            fired = sorted({(u, d) for u in ("u902", "u903", "u904", "u905")
                            for d in _fires_for(findings, u, det)})
            ok = fired == []
            out[name] = (fired, ok)
            continue
        fired = _fires_for(findings, user_of[name], det)
        ok = (fired == [day]) if must else (fired == [])
        out[name] = (fired, ok)
    return out


def run_evasive_bait(seed, cfg):
    _, records, _ = generate(replace(DEFAULT, seed=seed))
    ev = build_evasive()
    bait = build_bait()
    all_recs = records + [r for rs in ev.values() for r in rs] \
        + [r for rs in bait.values() for r in rs]
    findings = compute_multiday(all_recs, cfg)
    user_of = {"EV-SCAN-V": "u911", "EV-SCAN-V2": "u912",
               "EV-EXFIL-SLOW": "u913", "EV-EXFIL-CHUNK": "u914",
               "EV-CLONE-SLOW": "u915", "EV-CLONE-ZIP": "u916",
               "EV-BRUTE-SLOW": "u917", "EV-BEACON-JIT": "u918"}
    bait_of = {"HB-FTP": "u921", "HB-NMAP": "u922", "HB-NEWHIRE": "u923",
               "HB-RSS": "u924", "HB-CI": "u925"}
    ev_out = {}
    for name, det in EVASIVE_EXPECT.items():
        if det is None:
            fired = [f for f in findings if f["user_id"] == user_of[name]]
            ev_out[name] = ([f["day"] for f in fired], fired == [])
        else:
            fired = _fires_for(findings, user_of[name], det)
            ev_out[name] = (fired, len(fired) >= 1)
    bait_out = {}
    for name, user in bait_of.items():
        fired = [f for f in findings if f["user_id"] == user]
        bait_out[name] = ([(f["detector_id"], f["day"]) for f in fired],
                          fired == [])
    return ev_out, bait_out


if __name__ == "__main__":
    import json
    mode = sys.argv[1] if len(sys.argv) > 1 else "twins-range"
    cfg = replace(DEFAULT, multiday_enabled=True)
    if mode == "twins-range":
        print(json.dumps({str(s): run_twins(s, cfg) for s in [RANGE_SEED]},
                         indent=1, default=str))
    elif mode == "evasive-range":
        ev, bait = run_evasive_bait(RANGE_SEED, cfg)
        print("evasive:", json.dumps(ev, indent=1, default=str))
        print("bait:", json.dumps(bait, indent=1, default=str))
