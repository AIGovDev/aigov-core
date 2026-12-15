#!/usr/bin/env bash
# Local three-member etcd quorum for the fencing reference deployment. Not a system service. Every resource is derived from the
# invocation's own settings, so independent invocations cannot share ports, directories, or processes:
#   FENCING_DIR        the directory that holds this cluster's data. Unique per invocation.
#   FENCING_PORT_BASE  first port of this cluster's range. Client ports are base+0..2, peer ports base+10..12. Unique per invocation.
#   FENCING_CLUSTER_ID the cluster token, so members of different clusters never join each other.
# Usage: etcd_cluster.sh start|stop|status|kill <member>|restart <member>
# Only processes whose command line names this cluster's own data directory are ever signalled.
set -euo pipefail
DIR="${FENCING_DIR:?set FENCING_DIR to a directory owned by this invocation}"
BASE="${FENCING_PORT_BASE:-23790}"
TOKEN="${FENCING_CLUSTER_ID:-aigov-fencing-${BASE}}"
ETCD="${ETCD_BIN:-/opt/homebrew/opt/etcd/bin/etcd}"
ETCDCTL="${ETCDCTL_BIN:-/opt/homebrew/bin/etcdctl}"
if [ "$(uname -s)" = "Darwin" ]; then export ETCD_UNSUPPORTED_ARCH="${ETCD_UNSUPPORTED_ARCH:-arm64}"; fi
index() { case "$1" in m1) echo 0;; m2) echo 1;; m3) echo 2;; *) echo "unknown member $1" >&2; exit 2;; esac; }
client_port() { echo $(( BASE + $(index "$1") )); }
peer_port() { echo $(( BASE + 10 + $(index "$1") )); }
CLUSTER="m1=http://127.0.0.1:$(peer_port m1),m2=http://127.0.0.1:$(peer_port m2),m3=http://127.0.0.1:$(peer_port m3)"
member_pids() {
  # Live processes of this member of this cluster, identified by name and by this invocation's data directory.
  pgrep -f -- "$ETCD --name $1 --data-dir $DIR/$1/data( |\$)" || true
}
# Every start, kill, restart and stop is recorded with its time and the member's pids, in this cluster's own directory. A quorum failure
# is then explained by what happened to each member, not only by the members' final logs.
event() {
  mkdir -p "$DIR"
  printf '%s %s %s pids=[%s]\n' "$(date -u +%Y-%m-%dT%H:%M:%S.%3NZ 2>/dev/null || date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "$2" "$(member_pids "$2" | tr '\n' ' ')" >> "$DIR/cluster-events.log"
}
# Returns when the member's process has exited and neither of its ports accepts connections. SIGKILL returns before the kernel releases
# the sockets, so a restart issued at once can fail to bind and die with "address already in use" (observed in the fencing suite).
wait_member_gone() {
  local m=$1 i
  for i in $(seq 1 100); do
    if [ -z "$(member_pids "$m")" ] && ! port_busy "$(client_port "$m")" && ! port_busy "$(peer_port "$m")"; then return 0; fi
    sleep 0.1
  done
  return 1
}
start_member() {
  local m=$1
  if [ -n "$(member_pids "$m")" ]; then echo "$m is already running" >&2; event already-running "$m"; return 0; fi
  if ! wait_member_gone "$m"; then
    # Record who holds the ports before starting, so a bind failure can be explained from the event log.
    event port-busy "$m"
    lsof -nP -iTCP:"$(client_port "$m")" -iTCP:"$(peer_port "$m")" -sTCP:LISTEN >> "$DIR/cluster-events.log" 2>&1 || true
  fi
  event start "$m"
  mkdir -p "$DIR/$m"
  nohup "$ETCD" --name "$m" --data-dir "$DIR/$m/data" \
    --initial-advertise-peer-urls "http://127.0.0.1:$(peer_port "$m")" \
    --listen-peer-urls "http://127.0.0.1:$(peer_port "$m")" \
    --listen-client-urls "http://127.0.0.1:$(client_port "$m")" \
    --advertise-client-urls "http://127.0.0.1:$(client_port "$m")" \
    --initial-cluster "$CLUSTER" --initial-cluster-state new --initial-cluster-token "$TOKEN" \
    --auto-compaction-mode=periodic --auto-compaction-retention=1m --quota-backend-bytes=536870912 \
    > "$DIR/$m/etcd.log" 2>&1 &
}
# A port that accepts a connection is in use. Starting on it would fail inside etcd while this script still reported success
# (observed: two clusters on one base; the second cluster's members died with "address already in use").
port_busy() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
# Quorum is the start condition: at least two of three members must answer a health check, or the start fails.
wait_quorum() {
  local deadline=$((SECONDS + 40)) healthy m
  while [ "$SECONDS" -lt "$deadline" ]; do
    healthy=0
    for m in m1 m2 m3; do
      if ETCDCTL_API=3 "$ETCDCTL" --endpoints="http://127.0.0.1:$(client_port "$m")" endpoint health >/dev/null 2>&1; then
        healthy=$((healthy + 1))
      fi
    done
    [ "$healthy" -ge 2 ] && return 0
    sleep 1
  done
  return 1
}
case "${1:-}" in
  start)
    for m in m1 m2 m3; do
      if [ -n "$(member_pids "$m")" ]; then continue; fi
      for p in "$(client_port "$m")" "$(peer_port "$m")"; do
        if port_busy "$p"; then
          echo "port $p is already in use; refusing to start base=$BASE (choose another FENCING_PORT_BASE)" >&2
          exit 1
        fi
      done
    done
    for m in m1 m2 m3; do start_member "$m"; done
    if wait_quorum; then
      echo "started base=$BASE dir=$DIR (quorum healthy)"
    else
      echo "quorum did not form for base=$BASE; member logs follow" >&2
      for m in m1 m2 m3; do echo "--- $m" >&2; tail -n 5 "$DIR/$m/etcd.log" >&2 2>/dev/null || true; done
      exit 1
    fi
    ;;
  kill)  m=${2:?member}; event kill "$m"; for pid in $(member_pids "$m"); do kill -9 "$pid" 2>/dev/null || true; done; wait_member_gone "$m" || event kill-not-released "$m"; echo "killed $m" ;;
  restart) m=${2:?member}; start_member "$m"; echo "restarted $m" ;;
  # Graceful stop of one member: SIGTERM, wait for the process to exit (its WAL is then closed cleanly), SIGKILL only as a last resort.
  stop-member)
    m=${2:?member}; event stop-member "$m"
    for pid in $(member_pids "$m"); do kill -TERM "$pid" 2>/dev/null || true; done
    for _ in $(seq 1 100); do [ -z "$(member_pids "$m")" ] && break; sleep 0.1; done
    for pid in $(member_pids "$m"); do kill -9 "$pid" 2>/dev/null || true; done
    echo "stopped $m" ;;
  stop)  for m in m1 m2 m3; do event stop "$m"; for pid in $(member_pids "$m"); do kill "$pid" 2>/dev/null || true; done; done; echo "stopped base=$BASE" ;;
  status)
    ENDPOINTS="$(for m in m1 m2 m3; do printf 'http://127.0.0.1:%s,' "$(client_port "$m")"; done)"
    ETCDCTL_API=3 "$ETCDCTL" --endpoints="${ENDPOINTS%,}" endpoint status --write-out=table 2>&1 || true ;;
  *) echo "usage: $0 start|stop|status|kill <m>|restart <m>"; exit 2 ;;
esac
