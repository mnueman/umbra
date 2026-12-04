# Pre-registration REAL-K8S-2 (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written after REAL-K8S-1 (all four criteria passed; 2 of 5
techniques per attack day) and BEFORE the REAL-K8S-2 logs exist.

## Changes since REAL-K8S-1 (found by reading the K8S-1 audit log)

1. Exec / attach: kube-apiserver 1.30+ records kubectl exec over websockets
   as verb GET on pods/exec (k3s 1.33, measured); the rule matched only
   CREATE. Now (create|get) pods/(exec|attach) -> T1609.
2. Token minting: create serviceaccounts/token, first use by an identity ->
   T1528 (nodes and controllers do it in their baseline, so they are not
   first uses).
Nothing else. T1611 (privileged hostPath pod) stays invisible at the
Metadata audit level and is expected to be missed.

## Judge data (new, generated after this file is committed)

Fresh k3s cluster, same lab design as REAL-K8S-1 (k8slab/setup.sh,
k8slab/rounds.sh; the exec step is now bounded by a 5 second timeout),
seed 77, 42 rounds, attacks in rounds 31 and 40 (not 33 and 38). Same
evaluator (tools/real_k8s.py).

## Criteria, fixed now

K1. the attacker identity is in an alert on both attack days.
K2. at least 4 of the 5 planted techniques found on each attack day
    (T1611 is the expected miss).
K3. alert days on any identity other than the attacker <= 1.0 per scored
    day (attacker alert days between and after its attacks are reported
    separately, not counted as false).
K4. unparsed audit lines = 0.
A miss is reported as a miss.
