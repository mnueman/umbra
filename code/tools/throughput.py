"""Throughput budget (measurement only, no ship criteria): CPU seconds per
stage, single process, on this machine.

1. security: real Windows events (OTRF dev recordings, PREREG-REAL-1
   data, local only) through umbra_core.ocsf.normalise and
   api.detect_events;
2. reliability intake: rendered raw metrics + events lines;
3. network intake: rendered telemetry + syslog lines;
4. code scanner: synthetic changes.
Reported as items per CPU second, so a deployment can size workers:
workers ~= daily volume / (items per CPU second x 86,400 x utilisation).

    python code/tools/throughput.py <otrf_data_dir> <out.json>
"""
from __future__ import annotations

import json
import sys
import tarfile
import time
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def _cpu(fn):
    t0 = time.process_time()
    out = fn()
    return out, time.process_time() - t0


def security(data_dir: Path) -> dict:
    from umbra_core import api, ocsf
    from tools.real_otrf_eval import _base_for
    man = json.loads((ROOT / "realdata" / "otrf_manifest.json").read_text(encoding="utf-8"))
    lines = events = 0
    t_norm = t_det = 0.0
    for rid, rec in man["recordings"].items():
        if rec["split"] != "dev":
            continue
        texts = []
        for f in rec["files"]:
            p = data_dir / rid / f.get("name", "")
            if not p.is_file():
                continue
            if zipfile.is_zipfile(p):
                z = zipfile.ZipFile(p)
                texts += [z.read(n).decode("utf-8", "replace") for n in z.namelist() if n.lower().endswith(".json")]
            elif tarfile.is_tarfile(p):
                with tarfile.open(p) as tf:
                    texts += [tf.extractfile(m).read().decode("utf-8", "replace") for m in tf.getmembers()
                              if m.isfile() and m.name.lower().endswith(".json")]
        if not texts:
            continue
        text = "\n".join(texts)
        norm, dt = _cpu(lambda: ocsf.normalise(text))
        t_norm += dt
        lines += norm.get("lines", 0)
        evs = norm["events"]
        days = sorted({e["day"] for e in evs if e.get("day")})
        if not evs or not days:
            continue
        events += len(evs)
        _o, dt = _cpu(lambda: api.detect_events(evs, _base_for(days[0]), {}))
        t_det += dt
    return {"raw_lines": lines, "events": events, "normalise_cpu_s": round(t_norm, 2), "detect_cpu_s": round(t_det, 2),
            "lines_per_cpu_s_normalise": round(lines / max(t_norm, 1e-9)),
            "events_per_cpu_s_detect": round(events / max(t_det, 1e-9)),
            "lines_per_cpu_s_end_to_end": round(lines / max(t_norm + t_det, 1e-9))}


def reliability() -> dict:
    from umbra_platform.packs.reliability import intake as IN
    from platform_bench import reliability_render as R
    from platform_bench.reliability_world import generate
    rr = R.render(generate(20261233)[0], "json")
    n = sum(len(t.splitlines()) for t in rr.values() if t)
    maps = {k: IN.scan(v, k) for k, v in rr.items() if v}
    _o, dt = _cpu(lambda: IN.apply([(rr[k], m, m["sha256"]) for k, m in maps.items()], R.BASE_DATE))
    return {"lines": n, "cpu_s": round(dt, 2), "lines_per_cpu_s": round(n / max(dt, 1e-9))}


def network() -> dict:
    from umbra_platform.packs.network import intake as NI
    from platform_bench import net_render as NR
    from platform_bench.net_world import generate
    rr = NR.render(generate(20261401)["rows"], "csv")
    n = sum(len(t.splitlines()) for t in rr.values() if t)
    maps = {k: NI.scan(v, k) for k, v in rr.items() if v}
    _o, dt = _cpu(lambda: NI.apply([(rr[k], m, m["sha256"]) for k, m in maps.items()], NR.BASE_DATE))
    return {"lines": n, "cpu_s": round(dt, 2), "lines_per_cpu_s": round(n / max(dt, 1e-9))}


def code() -> dict:
    from umbra_platform.packs.code import scanner as S
    from platform_bench.code_world import generate
    g = generate(20261301)
    prof = S.load_profiles()
    _o, dt = _cpu(lambda: [S.scan_change(c, prof) for c in g["changes"]])
    lines = sum(len(f.get("added", []) or []) for c in g["changes"] for f in c["files"])
    return {"changes": len(g["changes"]), "added_lines": lines, "cpu_s": round(dt, 2),
            "changes_per_cpu_s": round(len(g["changes"]) / max(dt, 1e-9)),
            "added_lines_per_cpu_s": round(lines / max(dt, 1e-9))}


def main(argv: list) -> int:
    res = {"note": "single process, this machine; measurement only (no criteria)",
           "security_real_windows": security(Path(argv[0])), "reliability_intake": reliability(),
           "network_intake": network(), "code_scanner": code()}
    Path(argv[1]).write_text(json.dumps(res, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(res, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
