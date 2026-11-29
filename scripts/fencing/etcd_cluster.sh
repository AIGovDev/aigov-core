#!/usr/bin/env bash
# Local three-member etcd quorum for the fencing reference deployment. Not a system service; everything lives under $DIR.
#   etcd_cluster.sh start|stop|status|kill <member>
# Members: m1 m2 m3. Client ports 23791-23793, peer ports 23801-23803. Data: $DIR/<member>.
set -euo pipefail
DIR="${FENCING_DIR:?set FENCING_DIR to a writable directory for this cluster}"
ETCD="${ETCD_BIN:-/opt/homebrew/opt/etcd/bin/etcd}"
ETCDCTL="${ETCDCTL_BIN:-/opt/homebrew/bin/etcdctl}"
if [ "$(uname -s)" = "Darwin" ]; then export ETCD_UNSUPPORTED_ARCH="${ETCD_UNSUPPORTED_ARCH:-arm64}"; fi
CLUSTER="m1=http://127.0.0.1:23801,m2=http://127.0.0.1:23802,m3=http://127.0.0.1:23803"
client_port() { case "$1" in m1) echo 23791;; m2) echo 23792;; m3) echo 23793;; *) echo "unknown member $1" >&2; exit 2;; esac; }
peer_port() { case "$1" in m1) echo 23801;; m2) echo 23802;; m3) echo 23803;; esac; }
member_pids() {
  # The live etcd process for a member, found by its name and data directory (a stored PID goes stale across restarts).
  pgrep -f -- "$ETCD --name $1 --data-dir $DIR/$1/data( |\$)" || true
}
start_member() {
  local m=$1
  if [ -n "$(member_pids "$m")" ]; then echo "$m is already running" >&2; return 0; fi
  mkdir -p "$DIR/$m"
  nohup "$ETCD" --name "$m" --data-dir "$DIR/$m/data" \
    --initial-advertise-peer-urls "http://127.0.0.1:$(peer_port "$m")" \
    --listen-peer-urls "http://127.0.0.1:$(peer_port "$m")" \
    --listen-client-urls "http://127.0.0.1:$(client_port "$m")" \
    --advertise-client-urls "http://127.0.0.1:$(client_port "$m")" \
    --initial-cluster "$CLUSTER" --initial-cluster-state new --initial-cluster-token aigov-fencing \
    --auto-compaction-mode=periodic --auto-compaction-retention=1m --quota-backend-bytes=536870912 \
    > "$DIR/$m/etcd.log" 2>&1 &
}
case "${1:-}" in
  start) for m in m1 m2 m3; do start_member "$m"; done; echo "started" ;;
  kill)  m=${2:?member}; for pid in $(member_pids "$m"); do kill -9 "$pid" 2>/dev/null || true; done; echo "killed $m" ;;
  restart) m=${2:?member}; start_member "$m"; echo "restarted $m" ;;
  stop)  for m in m1 m2 m3; do for pid in $(member_pids "$m"); do kill "$pid" 2>/dev/null || true; done; done; echo "stopped" ;;
  status)
    ENDPOINTS="$(for m in m1 m2 m3; do printf 'http://127.0.0.1:%s,' "$(client_port "$m")"; done)"
    ETCDCTL_API=3 "$ETCDCTL" --endpoints="${ENDPOINTS%,}" endpoint status --write-out=table 2>&1 || true ;;
  *) echo "usage: $0 start|stop|status|kill <m>|restart <m>"; exit 2 ;;
esac
