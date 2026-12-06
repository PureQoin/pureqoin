#!/usr/bin/env bash
# make demo: zero-supply issuance proof (blocks 1 and 4 from finalized
# historical state) + first registration and signed payment.
source "$(dirname "$0")/common.sh"
ensure_built; ensure_devnet
rm -f "$EVID/demo.json"
log "waiting for finalized height 4"
wait_height 1 4 120
for h in 0 1 4; do
  s=$(curl -sf "$(api 1)/v1/state/$h" | python3 -I -c "import json,sys;d=json.load(sys.stdin);print(d['supply'])")
  echo "finalized state at height $h: supply $s atoms"
  fact demo "supply_at_height_$h" "\"$s\""
done
[ "$(curl -sf "$(api 2)/v1/state/1" | jget "['supply']")" = 200000000 ] || { echo "FAIL block 1 supply"; exit 1; }
[ "$(curl -sf "$(api 3)/v1/state/4" | jget "['supply']")" = 800000000 ] || { echo "FAIL block 4 supply"; exit 1; }
B1=$(curl -sf "$(api 0)/v1/block/1" | python3 -I -c "import json,sys;d=json.load(sys.stdin);print(len(d['qc']),'signers round',d['qc'][0][1])")
echo "block 1 QC: $B1"; fact demo block1_qc "\"$B1\""

log "register a fresh recipient wallet (single suite SLH-DSA-SHA2-256f)"
mkdir -p "$W"
pqn keygen --out "$W/alice" --suites 1 >/dev/null
ALICE=$(idof "$W/alice")
pqn --wallet "$W/alice" register --wait
log "validator v0 pays alice 1.5 PQN (dual-signed)"
before=$(bal "$(idof "$DEVNET/v0/key")")
R=$(pqn --wallet "$DEVNET/v0/key" send --to "$ALICE" --amount 1.5PQN --wait)
echo "$R"; fact demo payment "$R"
A=$(bal "$ALICE" 2)
echo "alice finalized balance (queried from node v2): $A atoms"
[ "$A" = 150000000 ] || { echo FAIL; exit 1; }
fact demo alice_balance "\"$A\""
fact demo alice_address "\"$(pqn --wallet "$W/alice" address)\""
log "demo OK"
