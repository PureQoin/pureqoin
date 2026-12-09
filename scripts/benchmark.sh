#!/usr/bin/env bash
# make benchmark: TVK/2 performance profile (resumable, disk-safe).
#   L1: validators {4,8,16,32} x WAN profiles x offered rate x DUR each.
#   L2: {1,8,32,128} independent channels (conditional) and multi-hop routing.
# Validator sets > 4 are reached through the protocol's own stake transition
# (extra validators register, declare validator keys, bond 1 PQN; equal weights).
# WAN profiles use the node's APPLICATION-LAYER link emulation (labeled). All nodes
# run on one machine (virtual nodes, not independent operators).
#
# Disk safety (lesson from the TVK/1 run that filled the disk):
#  * after setup + sender funding, each network's data dirs are saved once as a
#    small "golden" copy; EVERY run starts from a fresh copy and its data is
#    deleted afterwards (the measured storage growth is recorded first);
#  * a run is refused if free disk space is below MIN_FREE_GB (default 30).
# Override: VALS="4" WANS="0/0" RATES="100 1000" DUR=120 scripts/benchmark.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"
BIN="$ROOT/target/release"; PQN="$BIN/pqn"; NODE="$BIN/pqn-node"
RUN_ID="${RUN_ID:-tvk2-$(date +%Y%m%d)}"
RES="$ROOT/benchmarks/results/$RUN_ID"; mkdir -p "$RES"
VALS="${VALS:-4 8 16 32}"
WANS="${WANS:-0/0 20/0 80/0 150/0 20/1 80/1}"
RATES="${RATES:-10 50 100 250 500 1000}"
DUR="${DUR:-600}"
SENDERS="${SENDERS:-3000}"
L2="${L2:-1 8 32 128}"
MIN_FREE_GB="${MIN_FREE_GB:-30}"
HEARTBEAT_MS="${HEARTBEAT_MS:-30000}"
# Memory (lesson from 2026-12-09: 32 nodes reached 42 GiB on a 36 GB Mac and it
# hard-reset). All nodes of a network share NODE_MEM_MB (default 40% of RAM):
# each gets network buffers and a mempool budget from it (node flags, not
# consensus rules). A watchdog stops a run if the nodes' summed RSS passes
# RSS_LIMIT_MB (default 60% of RAM) and marks it ABORTED-memory.
RAM_MB=$(( $(sysctl -n hw.memsize 2>/dev/null || awk '/MemTotal/{print $2*1024}' /proc/meminfo) / 1048576 ))
NODE_MEM_MB="${NODE_MEM_MB:-$(( RAM_MB * 40 / 100 ))}"
RSS_LIMIT_MB="${RSS_LIMIT_MB:-$(( RAM_MB * 60 / 100 ))}"
node_budget() { # N -> "net_mb mempool_mb": per node, minus ~130 MB base + future buffer; net buffers add half again for inbound
  local per=$(( NODE_MEM_MB / $1 - 130 )); local b=$(( per * 2 / 5 ))
  [ "$b" -gt 256 ] && b=256; [ "$b" -lt 16 ] && b=16; echo "$b $b"
}
P2P_BASE=30600; HTTP_BASE=31600
api() { echo "http://127.0.0.1:$((HTTP_BASE + $1))"; }
H() { curl -sf "$(api "$1")/v1/status" | python3 -I -c "import json,sys;print(json.load(sys.stdin)['height'])" 2>/dev/null || echo -1; }
log() { printf '\n[%s] %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$RES/run.log"; }
idof() { python3 -I -c "import sys;from pathlib import Path;print(Path(sys.argv[1]).read_text().split('\"')[1])" "$1/identity.pub"; }
free_gb() { df -Pk "${PQN_DATA:-$HOME}" | awk 'NR==2{print int($4/1048576)}'; }
guard_disk() {
  local f; f=$(free_gb)
  if [ "$f" -lt "$MIN_FREE_GB" ]; then log "REFUSING to continue: only ${f} GB free (< MIN_FREE_GB=$MIN_FREE_GB)"; stop_net 2>/dev/null || true; exit 3; fi
}
# Chain data outside the (iCloud-synced) repository; see scripts/common.sh.
PQN_DATA="${PQN_DATA:-$HOME/.pureqoin-data}"; mkdir -p "$PQN_DATA"
safe_rm() { case "$1" in "$PQN_DATA"/devnet-bench-*) rm -rf -- "$1";; *) echo "refusing to delete $1"; exit 1;; esac; }

(cd "$ROOT" && cargo build --release --workspace -q)
cat >"$RES/config.json" <<EOF
{"run_id":"$RUN_ID","protocol":"TVK/2","validators":"$VALS","wan_profiles_rtt_ms_slash_loss_pct":"$WANS","rates_tps":"$RATES","duration_s":$DUR,"senders":$SENDERS,"l2_pairs":"$L2",
 "pacing":"adaptive: >=500 ms after commit when a tx waits, heartbeat ${HEARTBEAT_MS} ms","block_tx_cap":4096,"anchor_ms":300000,
 "wan_emulation":"application-layer (node --emulate-rtt-ms/--emulate-loss-pct): in-order one-way delay rtt/2 per frame; loss modeled as TCP retransmission stall max(200ms,2*rtt)",
 "topology":"full mesh, one TCP connection per pair (lower index dials), relay disabled","sender_policy":"ML-DSA-44","validator_policy":"vote ML-DSA-87; anchors SLH-DSA-SHA2-256f + SLH-DSA-SHAKE-256s",
 "storage":"each run starts from a golden copy of the funded setup chain and its data is deleted afterwards; storage growth is measured before deletion",
 "memory":"nodes share NODE_MEM_MB=$NODE_MEM_MB (per node: --net-buffer-mb/--mempool-mb $(for v in $VALS; do printf 'v%s=%s ' "$v" "$(node_budget "$v" | tr ' ' /)"; done| sed 's/ $//')); watchdog RSS_LIMIT_MB=$RSS_LIMIT_MB",
 "git":"$(cd "$ROOT" && git rev-parse --short HEAD)","started":"$(date -u +%FT%TZ)"}
EOF

start_net() { # N rtt loss
  local n=$1 rtt=$2 loss=$3 nb mb
  read -r nb mb <<<"$(node_budget "$n")"
  for i in $(seq 0 $((n-1))); do
    local d="$DN/v$i"; mkdir -p "$d/data"
    local pa=""; for j in $(seq 0 $((i-1))); do pa="$pa --peer 127.0.0.1:$((P2P_BASE + j))"; done
    nohup "$NODE" --genesis "$DN/genesis.json" --listen "127.0.0.1:$((P2P_BASE + i))" --http "127.0.0.1:$((HTTP_BASE + i))" \
      --data "$d/data" --key "$d/key" $pa --no-relay --heartbeat-ms "${HB:-$HEARTBEAT_MS}" --emulate-rtt-ms "$rtt" --emulate-loss-pct "$loss" \
      --net-buffer-mb "$nb" --mempool-mb "$mb" >>"$d/node.log" 2>&1 &
    echo $! >"$d/pid"; disown $! 2>/dev/null || true
  done
}
wait_up() { # N: every node answers /v1/status (was a fixed `sleep 6`, which raced node start-up at N>=16)
  local n=$1 t
  for t in $(seq 1 180); do
    local ok=1 i; for i in $(seq 0 $((n-1))); do curl -sf -m 2 "$(api "$i")/v1/status" >/dev/null || { ok=0; break; }; done
    [ $ok = 1 ] && { sleep 2; return 0; }; sleep 1
  done
  log "nodes not up after 180 s"; return 1
}
nodes_rss_mb() { # N: summed RSS of this network's nodes
  local pids; pids=$(for i in $(seq 0 $(($1-1))); do cat "$DN/v$i/pid" 2>/dev/null; done | paste -sd, -)
  { [ -n "$pids" ] && ps -o rss= -p "$pids" 2>/dev/null; true; } | awk '{s+=$1} END{print int(s/1024)}'
}
mem_guard() { # N marker: background; stops the nodes if RSS passes RSS_LIMIT_MB
  local n=$1 m=$2 r
  while sleep 5; do
    r=$(nodes_rss_mb "$n")
    if [ "$r" -gt "$RSS_LIMIT_MB" ]; then
      echo "nodes RSS ${r} MB > RSS_LIMIT_MB=$RSS_LIMIT_MB at $(date +%T)" >"$m"
      for i in $(seq 0 $((n-1))); do kill "$(cat "$DN/v$i/pid" 2>/dev/null)" 2>/dev/null || true; done; return
    fi
  done
}
stop_net() {
  for i in $(seq 0 $((NV-1))); do local d="$DN/v$i"; [ -f "$d/pid" ] && { kill "$(cat "$d/pid")" 2>/dev/null || true; rm -f "$d/pid"; }; done
  sleep 2
}
NV=4
restore_golden() { # fresh copy of the funded setup chain for every run
  for i in $(seq 0 $((NV-1))); do rm -rf -- "$DN/v$i/data"; cp -R "$DN/golden/v$i" "$DN/v$i/data"; done
}
wipe_data() { for i in $(seq 0 $((NV-1))); do rm -rf -- "$DN/v$i/data"; done; }

setup_validators() { # N: fresh genesis (4) + stake transition to N equal-weight validators + funded senders
  local n=$1
  safe_rm "$DN"; mkdir -p "$DN"
  for i in 0 1 2 3; do "$PQN" keygen --validator --out "$DN/v$i/key" >/dev/null; done
  if [ "$n" -gt 4 ]; then for i in $(seq 4 $((n-1))); do "$PQN" keygen --suites 3 --out "$DN/v$i/key" >/dev/null; done; fi
  "$PQN" genesis --label "test-bench-v$n" --out "$DN/genesis.json" "$DN"/v{0,1,2,3}/key/identity.pub >/dev/null
  HB=1000 start_net "$n" 0 0; wait_up "$n"
  local A; A=$(api 0)
  "$PQN" --node "$A" wait-height 2 --timeout-s 300 >/dev/null
  if [ "$n" -gt 4 ]; then
    log "stake transition setup: $((n-4)) extra validators register, get funded, declare validator keys"
    for i in $(seq 4 $((n-1))); do "$PQN" --node "$A" --wallet "$DN/v$i/key" register >/dev/null; done
    for i in $(seq 4 $((n-1))); do until curl -sf "$A/v1/account/$(idof "$DN/v$i/key")" >/dev/null; do sleep 1; done; done
    local k=0
    for i in $(seq 4 $((n-1))); do
      local f=$((k % 4)); k=$((k+1))
      until "$PQN" --node "$A" --wallet "$DN/v$f/key" send --to "$(idof "$DN/v$i/key")" --amount 1.02PQN --wait >/dev/null 2>&1; do sleep 2; done
    done
    for i in $(seq 4 $((n-1))); do "$PQN" --node "$A" --wallet "$DN/v$i/key" validator-keys --wait >/dev/null; done
  fi
  log "bonding 1 PQN on all $n validators (equal weights)"
  for i in 0 1 2 3; do until [ "$(curl -sf "$A/v1/account/$(idof "$DN/v$i/key")" | python3 -I -c "import json,sys;print(int(json.load(sys.stdin)['liquid'])>101000000)")" = True ]; do sleep 2; done; done
  for i in $(seq 0 $((n-1))); do "$PQN" --node "$A" --wallet "$DN/v$i/key" bond --amount 1PQN --wait >/dev/null & done; wait
  local h; h=$(H 0); local boundary=$(( (h / 20 + 1) * 20 ))
  log "waiting for epoch boundary $boundary"
  "$PQN" --node "$A" wait-height "$((boundary + 1))" --timeout-s 1800 >/dev/null
  local nv; nv=$(curl -sf "$A/v1/status" | python3 -I -c "import json,sys;d=json.load(sys.stdin);print(len(d['validators']),d['mode'])")
  log "active set now: $nv"
  case "$nv" in "$n stake") ;; *) echo "stake transition to $n failed: $nv"; exit 1;; esac
  log "creating $SENDERS funded ML-DSA-44 sender accounts (secrets stay in $DN)"
  "$BIN/pqn-bench" accounts --node "$A" $(for i in 0 1 2 3; do echo --funder "$DN/v$i/key"; done) --count "$SENDERS" --amount 2000000 --out "$DN/accounts.secret" >>"$RES/run.log" 2>&1
  stop_net
  mkdir -p "$DN/golden"; for i in $(seq 0 $((n-1))); do cp -R "$DN/v$i/data" "$DN/golden/v$i"; done
  wipe_data
  du -sh "$DN/golden" | tee -a "$RES/run.log"
  echo "$nv" >"$DN/ready"
}

for N in $VALS; do
  DN="$PQN_DATA/devnet-bench-$N"; NV=$N
  guard_disk
  if [ ! -f "$DN/ready" ]; then log "== setting up $N-validator network"; setup_validators "$N"; fi
  for W in $WANS; do
    RTT=${W%/*}; LOSS=${W#*/}
    TAG="v$N-rtt$RTT-loss$LOSS"
    for R in $RATES; do
      O="$RES/$TAG/rate$R"; [ -f "$O/summary.json" ] && continue
      [ -f "$O/ABORTED-memory" ] && [ -z "${RETRY_ABORTED:-}" ] && { log "skip $TAG rate $R (ABORTED-memory; RETRY_ABORTED=1 to retry)"; continue; }
      guard_disk
      mkdir -p "$O"; log "-- $TAG rate $R TPS for $DUR s (fresh copy of the setup chain)"
      restore_golden; start_net "$N" "$RTT" "$LOSS"
      if ! wait_up "$N"; then log "run failed (nodes did not start): $TAG rate $R"; stop_net; wipe_data; continue; fi
      rm -f "$O/ABORTED-memory"; mem_guard "$N" "$O/ABORTED-memory" & GUARD=$!
      NODES=$(for i in 0 1 2 3; do printf '%s,' "$(api $i)"; done); NODES=${NODES%,}
      "$BIN/pqn-bench" l1 --nodes "$NODES" --accounts "$DN/accounts.secret" --rate "$R" --duration "$DUR" --out "$O" --seed "$((N*1000+RTT*10+LOSS+R))" \
        --label "$TAG rate $R" $(for i in $(seq 0 $((N-1))); do echo --pid "$DN/v$i/pid" --data "$DN/v$i/data"; done) --drain 90 >"$O.stdout" 2>>"$RES/run.log" || log "run failed (kept): $TAG rate $R"
      kill "$GUARD" 2>/dev/null || true; wait "$GUARD" 2>/dev/null || true
      [ -f "$O/ABORTED-memory" ] && { log "ABORTED by memory guard: $(cat "$O/ABORTED-memory")"; rm -f "$O/summary.json"; }
      stop_net
      for i in $(seq 0 $((N-1))); do du -sk "$DN/v$i/data"; done | awk '{s+=$1} END {print "{\"node_data_kb_total\":" s ",\"nodes\":" NR "}"}' >"$O/storage.json"
      wipe_data
      python3 -I -c "import json;d=json.load(open('$O/summary.json'));s=json.load(open('$O/storage.json'));print('   finalized TPS %.2f  p95 %.0f ms  admitted %d/%d  stable=%s  data %.1f MB/node'%(d['tps']['finalized_in_window'],d['latency_ms_offer_to_final']['p95'],d['counts']['admitted_202'],d['counts']['offered'],d['stable_load_criterion']['pass'],s['node_data_kb_total']/1024/s['nodes']))" | tee -a "$RES/run.log" || true
    done
  done
done

# L2 sweeps on the 4-validator network.
DN="$PQN_DATA/devnet-bench-4"; NV=4
if [ -f "$DN/ready" ]; then
  restore_golden; start_net 4 0 0; wait_up 4
  for P in $L2; do
    O="$RES/l2/pairs$P"; [ -f "$O/summary.json" ] && continue
    mkdir -p "$O"; log "-- L2 $P channels x 200 updates"
    "$BIN/pqn-bench" channels --node "$(api 0)" $(for i in 0 1 2 3; do echo --funder "$DN/v$i/key"; done) --pairs "$P" --updates 200 --no-settle --out "$O" --label "L2 pairs $P" >"$O.stdout" 2>>"$RES/run.log" || log "L2 run failed: $P"
  done
  O="$RES/l2/hops"; if [ ! -f "$O/summary.json" ]; then mkdir -p "$O"; log "-- L2 multi-hop routing"
    "$BIN/pqn-bench" hops --node "$(api 0)" $(for i in 0 1 2 3; do echo --funder "$DN/v$i/key"; done) --payments 2000 --out "$O" --label "hops" >"$O.stdout" 2>>"$RES/run.log" || log "hops failed"; fi
  stop_net; wipe_data
fi
python3 -I "$ROOT/benchmarks/report.py" "$RES" | tee "$RES/REPORT.md"
log "benchmark complete: $RES"
