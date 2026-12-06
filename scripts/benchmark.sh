#!/usr/bin/env bash
# make benchmark: TVK/1 section 11 performance profile (resumable).
#   L1: validators {4,8,16,32} x WAN {localhost, 20/80/150 ms RTT x loss 0/1 %}
#       x offered rate {1,10,25,50,100} TPS x DUR (default 600 s) each.
#   L2: {1,8,32,128} independent channels, same signature costs, conditional.
# Validator sets > 4 are reached through the protocol's own stake transition
# (extra validators register, get funded, bond 1 PQN; equal weights) — no
# benchmark-only manifest. WAN profiles use the node's APPLICATION-LAYER link
# emulation (labeled). All nodes run on one machine (virtual, not independent).
# Override: VALS="4" WANS="0/0" RATES="1 10" DUR=60 scripts/benchmark.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export PATH="$HOME/.cargo/bin:$PATH"
BIN="$ROOT/target/release"; PQN="$BIN/pqn"; NODE="$BIN/pqn-node"
RUN_ID="${RUN_ID:-$(date +%Y%m%d)}"
RES="$ROOT/benchmarks/results/$RUN_ID"; mkdir -p "$RES"
VALS="${VALS:-4 8 16 32}"
WANS="${WANS:-0/0 20/0 20/1 80/0 80/1 150/0 150/1}"
RATES="${RATES:-1 10 25 50 100}"
DUR="${DUR:-600}"
SENDERS="${SENDERS:-800}"
L2="${L2:-1 8 32 128}"
P2P_BASE=30600; HTTP_BASE=31600
api() { echo "http://127.0.0.1:$((HTTP_BASE + $1))"; }
H() { curl -sf "$(api "$1")/v1/status" | python3 -I -c "import json,sys;print(json.load(sys.stdin)['height'])" 2>/dev/null || echo -1; }
log() { printf '\n[%s] %s\n' "$(date +%H:%M:%S)" "$*" | tee -a "$RES/run.log"; }
idof() { python3 -I -c "import sys;from pathlib import Path;print(Path(sys.argv[1]).read_text().split('\"')[1])" "$1/identity.pub"; }

(cd "$ROOT" && cargo build --release --workspace -q)
cat >"$RES/config.json" <<EOF
{"run_id":"$RUN_ID","validators":"$VALS","wan_profiles_rtt_ms_slash_loss_pct":"$WANS","rates_tps":"$RATES","duration_s":$DUR,"senders":$SENDERS,"l2_pairs":"$L2",
 "pacing_ms":2000,"block_tx_cap":256,"wan_emulation":"application-layer (node --emulate-rtt-ms/--emulate-loss-pct): in-order one-way delay rtt/2 per frame; loss modeled as TCP retransmission stall max(200ms,2*rtt)",
 "topology":"full mesh, one TCP connection per pair (lower index dials), relay disabled","sender_policy":"single-suite SLH-DSA-SHA2-256f","validator_policy":"dual SLH-DSA-SHA2-256f + SLH-DSA-SHAKE-256s",
 "git":"$(cd "$ROOT" && git rev-parse --short HEAD)","started":"$(date -u +%FT%TZ)"}
EOF

start_net() { # N rtt loss
  local n=$1 rtt=$2 loss=$3
  for i in $(seq 0 $((n-1))); do
    local d="$DN/v$i"; mkdir -p "$d/data"
    local pa=""; for j in $(seq 0 $((i-1))); do pa="$pa --peer 127.0.0.1:$((P2P_BASE + j))"; done
    nohup "$NODE" --genesis "$DN/genesis.json" --listen "127.0.0.1:$((P2P_BASE + i))" --http "127.0.0.1:$((HTTP_BASE + i))" \
      --data "$d/data" --key "$d/key" $pa --no-relay --emulate-rtt-ms "$rtt" --emulate-loss-pct "$loss" >>"$d/node.log" 2>&1 &
    echo $! >"$d/pid"; disown $! 2>/dev/null || true
  done
}
stop_net() {
  for d in "$DN"/v*; do [ -f "$d/pid" ] && { kill "$(cat "$d/pid")" 2>/dev/null || true; rm -f "$d/pid"; }; done
  sleep 2
}

setup_validators() { # N: fresh genesis (4) + stake transition to N equal-weight validators
  local n=$1
  rm -rf -- "$DN"; mkdir -p "$DN"
  for i in $(seq 0 $((n-1))); do "$PQN" keygen --out "$DN/v$i/key" --suites 1,2 >/dev/null; done
  "$PQN" genesis --label "test-bench-v$n-$RUN_ID" --out "$DN/genesis.json" "$DN"/v{0,1,2,3}/key/identity.pub >/dev/null
  # Genesis validators must be v0..v3 in sorted order? No: any 4 keys; extra keys are v4..vN-1.
  start_net "$n" 0 0
  local A; A=$(api 0)
  "$PQN" --node "$A" wait-height 2 --timeout-s 300 >/dev/null
  if [ "$n" -gt 4 ]; then
    log "stake transition setup: registering $((n-4)) extra validators"
    for i in $(seq 4 $((n-1))); do "$PQN" --node "$A" --wallet "$DN/v$i/key" register >/dev/null; done
    # wait until all registered
    for i in $(seq 4 $((n-1))); do
      until curl -sf "$A/v1/account/$(idof "$DN/v$i/key")" >/dev/null; do sleep 2; done
    done
    # need 1 PQN bond + fees each: fund 1.01 PQN from genesis validators (one tx per sender per block)
    log "funding extra validators"
    local need=$(( (n-4) * 101000000 ))
    until [ "$(curl -sf "$A/v1/status" | python3 -I -c "import json,sys;print(json.load(sys.stdin)['height'])")" -ge $(( 4 + need / 160000000 * 4 / 4 + 8 )) ]; do sleep 3; done
    local k=0
    for i in $(seq 4 $((n-1))); do
      local f=$((k % 4)); k=$((k+1))
      "$PQN" --node "$A" --wallet "$DN/v$f/key" send --to "$(idof "$DN/v$i/key")" --amount 101000000 --wait >/dev/null
    done
  fi
  log "bonding 1 PQN on all $n validators (equal weights)"
  "$PQN" --node "$A" wait-height 4 --timeout-s 300 >/dev/null
  for i in $(seq 0 $((n-1))); do "$PQN" --node "$A" --wallet "$DN/v$i/key" bond --amount 1PQN >/dev/null & done; wait
  local h; h=$(H 0); local boundary=$(( (h / 20 + 1) * 20 ))
  log "waiting for epoch boundary $boundary"
  "$PQN" --node "$A" wait-height "$((boundary + 1))" --timeout-s 1800 >/dev/null
  local nv; nv=$(curl -sf "$A/v1/status" | python3 -I -c "import json,sys;d=json.load(sys.stdin);print(len(d['validators']),d['mode'])")
  log "active set now: $nv"
  case "$nv" in "$n stake"|"4 bootstrap") ;; *) [ "$n" -eq 4 ] || { echo "stake transition to $n failed: $nv"; exit 1; } ;; esac
  stop_net
  echo "$nv" >"$DN/ready"
}

for N in $VALS; do
  DN="$ROOT/devnet-bench-$N"
  if [ ! -f "$DN/ready" ]; then log "== setting up $N-validator network"; setup_validators "$N"; fi
  for W in $WANS; do
    RTT=${W%/*}; LOSS=${W#*/}
    TAG="v$N-rtt$RTT-loss$LOSS"
    todo=0; for R in $RATES; do [ -f "$RES/$TAG/rate$R/summary.json" ] || todo=1; done
    [ $todo = 1 ] || continue
    log "== $TAG: starting nodes"
    start_net "$N" "$RTT" "$LOSS"
    sleep 8
    if [ ! -f "$DN/accounts.secret" ]; then
      log "creating $SENDERS funded sender accounts (secrets stay in $DN)"
      "$BIN/pqn-bench" accounts --node "$(api 0)" $(for i in 0 1 2 3; do echo --funder "$DN/v$i/key"; done) --count "$SENDERS" --amount 3000000 --out "$DN/accounts.secret" >>"$RES/run.log" 2>&1
    fi
    NODES=$(for i in 0 1 2 3; do printf '%s,' "$(api $i)"; done); NODES=${NODES%,}
    for R in $RATES; do
      O="$RES/$TAG/rate$R"; [ -f "$O/summary.json" ] && continue
      mkdir -p "$O"; log "-- $TAG rate $R TPS for $DUR s"
      "$BIN/pqn-bench" l1 --nodes "$NODES" --accounts "$DN/accounts.secret" --rate "$R" --duration "$DUR" --out "$O" --seed "$((N*1000+RTT*10+LOSS+R))" \
        --label "$TAG rate $R" $(for i in $(seq 0 $((N-1))); do echo --pid "$DN/v$i/pid" --data "$DN/v$i/data"; done) --drain 90 >"$O.stdout" 2>>"$RES/run.log" || log "run failed (kept): $TAG rate $R"
      python3 -I -c "import json;d=json.load(open('$O/summary.json'));print('   finalized TPS %.2f  p95 %.0f ms  admitted %d/%d  stable=%s'%(d['tps']['finalized_in_window'],d['latency_ms_offer_to_final']['p95'],d['counts']['admitted_202'],d['counts']['offered'],d['stable_load_criterion']['pass']))" | tee -a "$RES/run.log" || true
    done
    stop_net
  done
done

# L2 channel sweep on the 4-validator network.
DN="$ROOT/devnet-bench-4"
if [ -f "$DN/ready" ]; then
  start_net 4 0 0; sleep 8
  for P in $L2; do
    O="$RES/l2/pairs$P"; [ -f "$O/summary.json" ] && continue
    mkdir -p "$O"; log "-- L2 $P channels x 200 updates"
    "$BIN/pqn-bench" channels --node "$(api 0)" $(for i in 0 1 2 3; do echo --funder "$DN/v$i/key"; done) --pairs "$P" --updates 200 --no-settle --out "$O" --label "L2 pairs $P" >"$O.stdout" 2>>"$RES/run.log" || log "L2 run failed: $P"
  done
  stop_net
fi
python3 -I "$ROOT/benchmarks/report.py" "$RES" | tee "$RES/REPORT.md"
log "benchmark complete: $RES"
