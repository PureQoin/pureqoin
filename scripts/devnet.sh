#!/usr/bin/env bash
# devnet.sh start|stop|status|start-one N|stop-one N
# Four separate pqn-node processes, separate keys, ports and data dirs.
source "$(dirname "$0")/common.sh"
peers_for() {
  local me=$1 n=${2:-4} out=""
  for j in $(seq 0 $((n-1))); do [ "$j" != "$me" ] && out="$out --peer 127.0.0.1:$((P2P_BASE + j))"; done
  echo "$out"
}
start_one() {
  local i=$1 extra="${2:-}"
  local d="$DEVNET/v$i"
  mkdir -p "$d/data"
  if [ -f "$d/pid" ] && kill -0 "$(cat "$d/pid")" 2>/dev/null; then echo "v$i already running"; return; fi
  local keyarg=""; [ -d "$d/key" ] && keyarg="--key $d/key"
  nohup "$NODE" --genesis "$DEVNET/genesis.json" --listen "127.0.0.1:$((P2P_BASE + i))" \
    --http "127.0.0.1:$((HTTP_BASE + i))" --data "$d/data" $keyarg $(peers_for "$i" "${NVAL:-4}") \
    --explorer "$ROOT/explorer" --heartbeat-ms "${HEARTBEAT_MS:-5000}" $extra ${NODE_ARGS:-} >>"$d/node.log" 2>&1 & disown $! 2>/dev/null || true
  echo $! >"$d/pid"
  echo "v$i pid $(cat "$d/pid") p2p $((P2P_BASE + i)) http $((HTTP_BASE + i))"
}
stop_one() {
  local d="$DEVNET/v$1"
  if [ -f "$d/pid" ]; then kill "$(cat "$d/pid")" 2>/dev/null || true; rm -f "$d/pid"; fi
}
case "${1:-}" in
  start) ensure_built; [ -f "$DEVNET/genesis.json" ] || "$ROOT/scripts/bootstrap.sh"
         for i in $(seq 0 $((${NVAL:-4}-1))); do start_one "$i"; done ;;
  stop) for d in "$DEVNET"/v* "$DEVNET"/n*; do [ -d "$d" ] && [ -f "$d/pid" ] && { kill "$(cat "$d/pid")" 2>/dev/null || true; rm -f "$d/pid"; }; done; echo stopped ;;
  start-one) start_one "$2" "${3:-}";;
  stop-one) stop_one "$2";;
  status) for i in $(seq 0 $((${NVAL:-4}-1))); do printf "v%s " "$i"; (status_of "$i" | python3 -I -c "import json,sys;d=json.load(sys.stdin);print('h=%s supply=%s peers=%s mode=%s'%(d['height'],d['display']['supply'],d['peer_count'],d['mode']))") 2>/dev/null || echo down; done;;
  *) echo "usage: $0 start|stop|status|start-one N|stop-one N"; exit 1;;
esac
