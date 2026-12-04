# Pre-registration REAL-NET-3 / P-FLOW (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written after the REAL-NET-2 anomaly baseline (CTU-13:
0/15 infected hosts with a case), before any of the code below.

Moses (Dec 4): detection in vague logs has to come from anomaly, and it
must stay deterministic.

## Changes

O1 Onboarding vocabulary (umbra_core.infer): SrcBytes -> bytes_out,
   DstBytes -> bytes_in, TotBytes -> new role bytes_total (bytes_in is
   derived as total - out when not given), TotPkts -> packets.
P  P-FLOW peer detectors (umbra_core.agnostic), on network flows (4001),
   per source host per day, each host scored against ALL hosts with at
   least FLOW_MIN_FLOWS = 50 flows that day (its peers), robust z
   (median / MAD) and rank; a feature fires when z >= FLOW_Z = 4.0 and
   the host is in the top FLOW_TOP = 1% (at least the top 1 host):
   FLOW_FANOUT (family breadth): distinct destination addresses;
   FLOW_PORTS (family breadth): distinct destination ports;
   FLOW_NORESP (family failure): share of flows with no bytes back
       (needs bytes_in or bytes_total);
   FLOW_RHYTHM (family periodicity): (src, dst) pairs with >= 10
       connections whose inter-arrival coefficient of variation <= 0.2;
   FLOW_RARE (family rarity): destinations contacted by no other host.
   Pure functions of the input, sorted iteration: deterministic. Breadth
   features count as ONE family, so a case needs breadth plus failure,
   periodicity or rarity (the 2-family rule).

## Split (fixed now)

DEV (may inform changes): CTU-13 scenarios 5, 7, 11.
TEST (judged once, after the code is frozen): scenarios 6 and 12, plus
scenarios 4, 10, 13 (never downloaded yet; fetched only after the freeze).

## Criteria on TEST

1. Infected-host recall (host has a case): >= 0.50 over all test
   scenarios' infected hosts.
2. Known normal hosts with a case: at most 1 per scenario.
3. Cases per scenario <= 10 (the alert economy holds).
4. Determinism: identical output on two runs; synthetic validation
   results not worse (scored world precision_day, recall_entity,
   false-benign) and the full suite passes.
Falsifier: any fails; reported with numbers.
