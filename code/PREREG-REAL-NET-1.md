# Pre-registration REAL-NET-1 (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written before any CTU-13 file is downloaded.

Moses (Dec 4): the logs we will receive do not scream malware; detection
must come from anomaly in vague logs such as network flows with irregular
patterns. OTRF tests loud rule content; this benchmark tests the quiet
case.

Dataset: CTU-13 (Stratosphere Lab, Czech Technical University; Garcia et
al. 2014), bidirectional NetFlow files (.binetflow) with a label per flow:
From-Botnet / To-Botnet (traffic of known infected hosts), From-Normal /
To-Normal (known clean hosts), Background (unknown). Data stays outside
git; only a manifest (URLs, sha256, sizes) is committed. Selection, fixed
now: the CTU-13 scenarios whose labelled .binetflow is at most 150 MB,
in scenario order.

Path, unchanged product code: the raw .binetflow CSV goes through
umbra_core.infer onboarding (no hand mapping: the proposed mapping is
applied with its own sha256 as approval), then api.detect_events. The
labels are read only after detection.

Honest framing, stated before measuring: captures last hours, so
per-entity day-over-day baselines cannot form; what can work is peer
comparison inside the capture and pattern detectors (periodicity, fan-out,
rare destinations, volume). This first run is a BASELINE (no ship
criteria). Measured per scenario:
1. onboarding: roles mapped, events produced, needs_review;
2. host-level detection: infected hosts (sources of From-Botnet flows)
   with at least one case or finding (recall), known normal hosts with a
   case (false positives), background hosts with a case (unlabelled,
   reported);
3. which detectors fire on infected vs normal hosts;
4. cases per hour of capture.
The result decides what to build next for anomaly detection in vague
network logs; every change after it is pre-registered separately, with a
held-out scenario split fixed before it is used.
