# Kubernetes audit lab (REAL-K8S-1 / REAL-K8S-2)

No em dashes. This folder rebuilds the Kubernetes benchmark used in
PREREG-REAL-K8S-1.md and PREREG-REAL-K8S-2.md. It is a LAB: a single k3s
node in one container, a few service accounts, scripted benign work and a
scripted attack. Every audit line it produces is written by a real
kube-apiserver; everything else about it (time compression, small cluster,
attack author = rule author) is stated in the pre-registrations.

Nothing here is a credential. Service-account tokens are minted at run time
into the lab folder (never into git); the one secret value is the literal
string `lab-only`.

## Files

- `audit-policy.yaml`: kube-apiserver audit policy, every request at level
  Metadata (no request bodies), RequestReceived stage omitted. Metadata is
  the common production default and the reason T1611 (privileged hostPath
  pod) is invisible here. Log `pods` at level Request to see pod specs.
- `setup.sh`: namespaces team-a, team-b, ci, ops; service accounts alice
  (edit in team-a), bob (edit in team-b), carol (view, cluster wide),
  deployer (cluster-admin, the CI identity); a deployment, config map and
  secret per team; 48 h tokens into /lab/tokens.
- `rounds.sh FIRST LAST "ATTACK_ROUNDS" SEED`: one round = one simulated
  day. Benign routine per identity (seeded, varied: reads, logs, describe,
  env updates, occasional 403 into another team, occasional own-namespace
  secret read). Attack rounds add, with the stolen CI token: list secrets in
  all namespaces (T1552.007), exec into a pod (T1609), privileged hostPath
  pod in kube-system (T1611), clusterrolebinding to cluster-admin
  (T1098.006), mint a service-account token (T1528). Writes rounds.txt
  (round start/end epochs) and attacks.txt (ground truth).

## Run it (Docker; Git Bash needs MSYS_NO_PATHCONV=1)

```
export MSYS_NO_PATHCONV=1
LAB=/path/outside/git/k8slab        # copy the three files here first
docker run -d --name umbra-k3s --privileged -v "$LAB:/lab" rancher/k3s:v1.33.4-k3s1 server \
  --kube-apiserver-arg=audit-policy-file=/lab/audit-policy.yaml \
  --kube-apiserver-arg=audit-log-path=/lab/audit.log --kube-apiserver-arg=audit-log-maxsize=2000
docker exec umbra-k3s sh /lab/setup.sh
docker exec umbra-k3s sh /lab/rounds.sh 0 41 "31 40" 77
python code/tools/real_k8s.py $LAB out.json PREREG-REAL-K8S-2.md
```

Two lessons from building it (both cost a run):
1. `kubectl` inside the container also loads the admin kubeconfig, whose
   client certificate wins over `--token`: every request was logged as
   system:admin. The scripts use an empty kubeconfig so only the token
   authenticates.
2. The `pause` image's binary never exits, so `kubectl exec` hung; the
   exec is bounded with `timeout 5` (the API server has already logged the
   request, which is what the benchmark needs).
