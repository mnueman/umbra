# Pre-registration REAL-K8S-1 (Claude Opus 5.5, Dec 4 2026 UTC)

No em dashes. Written after the lab logs were generated and BEFORE any
detection was run on them. No product change was made for this benchmark.

## Why a lab

No public Kubernetes audit dataset with labelled attacks and benign
background exists (searched Dec 4: GitHub, Kaggle, Falco). Moses runs
Kubernetes, so the next best evidence is a real kube-apiserver's own audit
log with attacks at recorded times.

## Data (stays outside git, ~/umbra/k8slab)

- k3s v1.33.4 in one container, kube-apiserver audit policy: every request
  at level Metadata (no request bodies), RequestReceived stage omitted.
- Identities (service-account tokens, token-only authentication):
  team-a/alice and team-b/bob (edit in their namespace), ops/carol (view,
  cluster wide), ci/deployer (cluster-admin, the CI identity). Plus the
  cluster's own control-plane and node identities.
- 42 rounds (k8slab/rounds.sh, seed 20261204): each round every identity
  does its seeded, varied routine (reads, logs, describe, env updates,
  occasional 403 into another team, occasional own-namespace secret read).
- Attacks in rounds 33 and 38, with the stolen CI identity (ci/deployer):
  list secrets in all namespaces (T1552.007), exec into a pod (T1609),
  privileged hostPath pod in kube-system (T1611), clusterrolebinding to
  cluster-admin (T1098.006), mint a service-account token (T1528).
  Ground truth: k8slab/attacks.txt.

Stated deviations from reality: (1) time compression, one round (about 7
seconds of real activity) is one simulated day; (2) a lab cluster, not
production traffic; (3) at Metadata level the privileged hostPath spec is
invisible (it looks like an ordinary "create pods"), so T1611 is expected
to be missed; it is reported, not engineered around; (4) I wrote the
attacks, so no rule was added for them: the product is measured as it is
(commit of this file).

## Measured once (tools/real_k8s.py), criteria fixed now

K1. the attacker identity is in an ALERT on both attack days (or the next).
K2. at least 2 of the 5 planted techniques appear in findings on the
    attacker on each attack day (reported per technique).
K3. false load on the 14 scored days: alert days on any identity other
    than the attacker on its attack days <= 1.0 per scored day.
K4. every audit line parses (unparsed lines = 0).
A miss is reported as a miss.
