#!/bin/sh
# REAL-K8S-1 lab setup (runs inside the k3s container). Lab only.
set -e
k() { kubectl "$@"; }
for ns in team-a team-b ci ops; do k create namespace $ns --dry-run=client -o yaml | k apply -f - >/dev/null; done
k -n team-a create serviceaccount alice --dry-run=client -o yaml | k apply -f - >/dev/null
k -n team-b create serviceaccount bob --dry-run=client -o yaml | k apply -f - >/dev/null
k -n ops create serviceaccount carol --dry-run=client -o yaml | k apply -f - >/dev/null
k -n ci create serviceaccount deployer --dry-run=client -o yaml | k apply -f - >/dev/null
k -n team-a create rolebinding alice-edit --clusterrole=edit --serviceaccount=team-a:alice --dry-run=client -o yaml | k apply -f - >/dev/null
k -n team-b create rolebinding bob-edit --clusterrole=edit --serviceaccount=team-b:bob --dry-run=client -o yaml | k apply -f - >/dev/null
k create clusterrolebinding carol-view --clusterrole=view --serviceaccount=ops:carol --dry-run=client -o yaml | k apply -f - >/dev/null
k create clusterrolebinding deployer-admin --clusterrole=cluster-admin --serviceaccount=ci:deployer --dry-run=client -o yaml | k apply -f - >/dev/null
for ns in team-a team-b; do
  k -n $ns create deployment web --image=rancher/mirrored-pause:3.6 --replicas=2 --dry-run=client -o yaml | k apply -f - >/dev/null
  k -n $ns create configmap app-config --from-literal=mode=prod --dry-run=client -o yaml | k apply -f - >/dev/null
  k -n $ns create secret generic db-cred --from-literal=password=lab-only --dry-run=client -o yaml | k apply -f - >/dev/null
done
mkdir -p /lab/tokens
for id in team-a:alice team-b:bob ops:carol ci:deployer; do
  ns=${id%%:*}; sa=${id##*:}
  k -n $ns create token $sa --duration=48h > /lab/tokens/$sa
done
echo setup-done
