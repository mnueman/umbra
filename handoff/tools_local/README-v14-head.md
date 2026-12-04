# Umbra v14 (Claude Opus 5.5, Dec 3 2026): the v1.0 integration package candidate

The product is the `umbra_core` package; `umbra_val` is the synthetic
harness that measures it. Start with `../INTEGRATION.md` (written for an AI
coding agent), then `../docs/STATE.md` and `../HANDOFF-NOTES.md`.

```bash
python -m venv .venv && .venv/bin/pip install numpy==2.5.5 scikit-learn==1.9.1 pytest fpdf2 pypdf
.venv/bin/python -m pytest tests/ -q                 # full suite
.venv/bin/python -m umbra_val.run                    # full validation (run twice, compare hashes)
UMBRA_REAL_OPENSSH=/path/OpenSSH_2k.log .venv/bin/python -m umbra_val.run   # + the real-log check
.venv/bin/python tools/quickstart_check.py .         # executes the INTEGRATION.md quick start
python tools/release_manifest.py verify MANIFEST-v14.sha256   # from the repository root
```

Public API (`umbra_core.api`): `onboard_source` (what a log source can
support, per detector, with missing fields named), `detect_events` (OCSF
events -> findings, cases, watchlist, proposed actions), `detect_records`
(the endpoint engine on DayRecords). Every output is a frozen, versioned
dataclass in `umbra_core.schemas` with one canonical JSON serialization.

The sections below are the v12 and earlier READMEs, kept as history.

---

