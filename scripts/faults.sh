#!/usr/bin/env bash
# make faults: operational fault tests on a SEPARATE devnet (devnet-faults,
# ports 28600+/29600+) with real processes, keys and signatures.
#  1 one validator down: 3/4 still finalize      5 restart + sync, no conflicting finality
#  2 two validators down: no quorum, no finality  6 late join with fresh data dir (full replay)
#  3 2/2 partition: no finality; heal => resumes  7 forged/insufficient QC, tampered block, missing block
#  4 crash (SIGKILL) mid-height + restart         8 malformed / oversize / wrong-chain frames
#  9 equivocation detected + evidence tx          10 malformed / unknown-suite / overflow txs
set -euo pipefail
export DEVNET="${PQN_DATA:-$HOME/.pureqoin-data}/devnet-faults" P2P_BASE=28600 HTTP_BASE=29600
source "$(dirname "$0")/common.sh"
ensure_built
EVID="${EVID:-$ROOT/evidence/latest}"; mkdir -p "$EVID"; OUT="$EVID/faults.json"; echo '{}' >"$OUT"
record() { fact faults "$1" "$2"; echo "  -> $1: $2"; }
H() { curl -sf "$(api "$1")/v1/status" | jget "['height']" 2>/dev/null || echo -1; }
BID() { curl -sf "$(api "$1")/v1/block/$2" | jget "['block_id']" 2>/dev/null || echo none; }

start() { # idx "peer idx list" [extra args]
  local i=$1 peers=$2; shift 2
  local d="$DEVNET/v$i"; mkdir -p "$d/data"
  local pa=""; for j in $peers; do pa="$pa --peer 127.0.0.1:$((P2P_BASE + j))"; done
  local ka=""; [ -d "$d/key" ] && ka="--key $d/key"
  nohup "$NODE" --genesis "$DEVNET/genesis.json" --listen "127.0.0.1:$((P2P_BASE + i))" --http "127.0.0.1:$((HTTP_BASE + i))" \
    --data "$d/data" $ka $pa --heartbeat-ms 2000 "$@" >>"$d/node.log" 2>&1 &
  echo $! >"$d/pid"; disown $! 2>/dev/null || true
}
stop() { local d="$DEVNET/v$1"; [ -f "$d/pid" ] && { kill "${2:--TERM}" "$(cat "$d/pid")" 2>/dev/null || true; rm -f "$d/pid"; }; sleep 0.5; }
stopall() { for d in "$DEVNET"/v*; do [ -f "$d/pid" ] && { kill "$(cat "$d/pid")" 2>/dev/null || true; rm -f "$d/pid"; }; done; sleep 1; }
progress() { # node seconds -> number of new finalized blocks
  local a=$(H "$1"); sleep "$2"; local b=$(H "$1"); echo $((b - a))
}
trap stopall EXIT

log "fresh fault-test network"
"$ROOT/scripts/bootstrap.sh" >/dev/null
for i in 0 1 2 3; do start $i "$(echo 0 1 2 3 | tr ' ' '\n' | grep -v "^$i$" | tr '\n' ' ')"; done
wait_height 0 3 120

log "1. one validator unavailable (v3 stopped): 3 of 4 must keep finalizing"
stop 3
n=$(progress 0 15); record one_down_new_blocks_15s "$n"; [ "$n" -ge 2 ] || { echo FAIL; exit 1; }

log "2. two validators unavailable (v2,v3 stopped): no quorum, no finality"
stop 2; sleep 4
n=$(progress 0 15); record two_down_new_blocks_15s "$n"; [ "$n" -eq 0 ] || { echo FAIL; exit 1; }

log "5a. restart v2,v3: they sync and finality resumes"
start 2 "0 1 3"; start 3 "0 1 2"
sleep 12
n=$(progress 0 15); record after_restart_new_blocks_15s "$n"; [ "$n" -ge 2 ] || { echo FAIL; exit 1; }
for i in 2 3; do record "v${i}_height_after_restart" "$(H $i)"; done

log "3. 2/2 partition (v0,v1 | v2,v3): no finality on either side"
stopall
start 0 "1"; start 1 "0"; start 2 "3"; start 3 "2"
sleep 8
a=$(progress 0 15); b=$(progress 2 1)
record partition_side_a_new_blocks_15s "$a"; record partition_side_b_new_blocks "$b"
[ "$a" -eq 0 ] && [ "$b" -eq 0 ] || { echo FAIL; exit 1; }
log "3b. heal partition: finality resumes; all nodes agree on block ids"
stopall
for i in 0 1 2 3; do start $i "$(echo 0 1 2 3 | tr ' ' '\n' | grep -v "^$i$" | tr '\n' ' ')"; done
sleep 10
n=$(progress 0 15); record healed_new_blocks_15s "$n"; [ "$n" -ge 2 ] || { echo FAIL; exit 1; }
HH=$(( $(H 0) - 1 ))
ids=$(for i in 0 1 2 3; do BID $i "$HH"; done | sort -u | wc -l | tr -d ' ')
record healed_distinct_block_ids_at_same_height "$ids"; [ "$ids" = 1 ] || { echo FAIL; exit 1; }

log "4. crash (SIGKILL) v1 mid-height, restart from persisted vote state"
stop 1 -KILL; start 1 "0 2 3"; sleep 10
n=$(progress 1 12); record crash_restart_v1_new_blocks_12s "$n"; [ "$n" -ge 2 ] || { echo FAIL; exit 1; }
eq=$(cat "$DEVNET"/v*/node.log | grep -c "EQUIVOCATION" || true)
record equivocations_detected_after_crash "$eq"; [ "$eq" = 0 ] || { echo "FAIL: restart caused conflicting votes"; exit 1; }
grep -h "restoring consensus state" "$DEVNET/v1/node.log" | tail -1 || true

log "6. late join: non-validator full node with a fresh data dir replays from genesis"
mkdir -p "$DEVNET/v9"; start 9 "0 1 2 3"
T=$(H 0); sleep 3; wait_height 9 "$T" 180
r9=$(curl -sf "$(api 9)/v1/state/$T" | jget "['root']"); r0=$(curl -sf "$(api 0)/v1/state/$T" | jget "['root']")
record late_join_synced_to "$T"; [ "$r9" = "$r0" ] && record late_join_root_matches true || { echo FAIL; exit 1; }

log "7. forged QCs / tampered block / missing block against a fresh peerless node"
mkdir -p "$DEVNET/v8"; start 8 ""; sleep 2
R=$(python3 -I "$ROOT/tests/net_faults.py" forged_qc "127.0.0.1:$((P2P_BASE + 8))" "$(api 8)" "$(api 0)"); echo "$R"
record forged_qc "$R"; echo "$R" | grep -q '"ok": true' || { echo FAIL; exit 1; }
stop 8

log "8. malformed, oversize, zero-length, wrong-chain and pre-hello frames"
R=$(python3 -I "$ROOT/tests/net_faults.py" malformed "127.0.0.1:$P2P_BASE" "$(api 0)"); echo "$R"
record malformed_frames "$R"; echo "$R" | grep -q '"ok": true' || { echo FAIL; exit 1; }

log "10. malformed / overflow / unknown-suite / duplicate-signature transactions"
R=$(python3 -I "$ROOT/tests/net_faults.py" bad_txs "127.0.0.1:$P2P_BASE" "$(api 0)"); echo "$R"
record bad_txs "$R"; echo "$R" | grep -q '"ok": true' || { echo FAIL; exit 1; }

log "9. equivocation: v3 signs two conflicting prevotes for the current height"
det=""
for attempt in 1 2 3 4 5; do  # blocks are fast: sign for the next height and retry if it passed already
  HN=$(( $(H 0) + 1 ))
  "$PQN" --node "$(api 3)" --wallet "$DEVNET/v3/key" debug-equivocate --height "$HN" --round 7 >"$DEVNET/equiv.lines"
  python3 -I "$ROOT/tests/net_faults.py" equivocate "127.0.0.1:$P2P_BASE" "$(api 0)" "$DEVNET/equiv.lines" >/dev/null || true
  sleep 1
  det=$(grep -h "EQUIVOCATION detected" "$DEVNET"/v0/node.log | tail -1 || true)
  [ -n "$det" ] && break
done
echo "$det"; [ -n "$det" ] || { echo "FAIL: not detected"; exit 1; }
record equivocation_detected "\"$(echo "$det" | sed 's/"//g')\""
ls "$DEVNET/v0/data/evidence/" | head -3
# The detecting validator submits an evidence tx (zero slash in bootstrap: no bond; offence recorded).
t0=$SECONDS; found=0
while [ $((SECONDS - t0)) -lt 60 ]; do
  n=$(curl -sf "$(api 0)/v1/state/$(H 0)" | python3 -I -c "import json,sys;d=json.load(sys.stdin);print(len(d['state'][9]) if 'state' in d else -1)" || echo -1)
  [ "$n" -ge 1 ] && { found=1; break; }; sleep 1
done
record evidence_offences_in_state "$n"; [ "$found" = 1 ] || { echo "FAIL: evidence not recorded"; exit 1; }

record final_heights "\"$(for i in 0 1 2 3; do printf '%s ' "$(H $i)"; done)\""
log "faults OK"
