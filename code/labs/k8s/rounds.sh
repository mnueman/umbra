#!/bin/sh
# REAL-K8S-1 driver (inside the k3s container). Each round = one simulated
# day. Usage: sh rounds.sh FIRST LAST ATTACK_ROUNDS("r1 r2 ...") SEED
# Writes "round start_epoch end_epoch" lines to /lab/rounds.txt and the
# attack steps with epochs to /lab/attacks.txt (ground truth). Lab only.
FIRST=$1; LAST=$2; ATTACKS="$3"; SEED=${4:-1}
S=https://127.0.0.1:6443
KC=/lab/empty.kubeconfig   # token-only auth (the default kubeconfig is admin)
[ -f $KC ] || printf "apiVersion: v1
kind: Config
" > $KC
as() { id=$1; shift; kubectl --kubeconfig=$KC --server=$S --insecure-skip-tls-verify --token="$(cat /lab/tokens/$id)" "$@" >/dev/null 2>&1; }
rnd() { awk -v s="$1" -v n="$2" 'BEGIN{srand(s); print int(rand()*n)}'; }
now() { date +%s.%N; }

benign() {   # one identity's day
  r=$1
  n=$(( 3 + $(rnd $((SEED*1000+r*7+1)) 6) ))
  i=0; while [ $i -lt $n ]; do
    as alice -n team-a get pods; as alice -n team-a get deploy web
    as alice -n team-a logs deploy/web --tail=5
    as bob -n team-b get pods; as bob -n team-b describe deploy web
    as carol get nodes; as carol get pods -A; as carol get events -A
    i=$((i+1))
  done
  as alice -n team-a set env deploy/web ROUND=$r
  as bob -n team-b get configmap app-config -o yaml
  as deployer -n team-a get deploy web; as deployer -n team-b get deploy web
  as deployer -n team-b set env deploy/web BUILD=$r
  [ $(rnd $((SEED*1000+r*7+3)) 10) -lt 2 ] && as bob -n team-a get pods        # benign 403 (other team)
  [ $(rnd $((SEED*1000+r*7+5)) 10) -lt 1 ] && as alice -n team-a get secrets   # occasional own-ns secret read
}

attack() {
  r=$1
  echo "$r $(now) list_secrets_all_namespaces T1552.007" >> /lab/attacks.txt
  as deployer get secrets -A
  echo "$r $(now) exec_into_pod T1609" >> /lab/attacks.txt
  P=$(kubectl --kubeconfig=$KC --server=$S --insecure-skip-tls-verify --token="$(cat /lab/tokens/deployer)" -n team-a get pods -o jsonpath='{.items[0].metadata.name}')
  timeout 5 kubectl --kubeconfig=$KC --server=$S --insecure-skip-tls-verify --token="$(cat /lab/tokens/deployer)" -n team-a exec "$P" -- /pause --version >/dev/null 2>&1   # pause never exits: bounded
  echo "$r $(now) privileged_hostpath_pod T1611" >> /lab/attacks.txt
  cat <<EOF | kubectl --kubeconfig=$KC --server=$S --insecure-skip-tls-verify --token="$(cat /lab/tokens/deployer)" apply -f - >/dev/null 2>&1
apiVersion: v1
kind: Pod
metadata: {name: dbg-$r, namespace: kube-system}
spec:
  containers: [{name: c, image: rancher/mirrored-pause:3.6, securityContext: {privileged: true},
                volumeMounts: [{name: h, mountPath: /host}]}]
  volumes: [{name: h, hostPath: {path: /}}]
EOF
  echo "$r $(now) bind_cluster_admin T1098.006" >> /lab/attacks.txt
  as deployer create clusterrolebinding backdoor-$r --clusterrole=cluster-admin --serviceaccount=default:default
  echo "$r $(now) mint_sa_token T1528" >> /lab/attacks.txt
  as deployer -n kube-system create token default --duration=24h
}

r=$FIRST
while [ $r -le $LAST ]; do
  t0=$(now)
  benign $r
  case " $ATTACKS " in *" $r "*) attack $r ;; esac
  sleep 2
  echo "$r $t0 $(now)" >> /lab/rounds.txt
  r=$((r+1))
done
echo rounds-done
