#!/usr/bin/env bash
# make demo (TVK/2): zero-supply time-based issuance checked against finalized
# block times on several nodes; first registration (ML-DSA-44 everyday key with
# a hash-based recovery commitment) and a signed payment reported first as
# FINAL (ML-DSA quorum certificate), then as ANCHORED (SLH-DSA certificate).
source "$(dirname "$0")/common.sh"
ensure_built; ensure_devnet
rm -f "$EVID/demo.json"
log "waiting for finalized height 3"
wait_height 1 3 120
python3 -I - "$(api 0)" "$(api 2)" "$EVID/demo.json" <<'PY'
import json,sys,urllib.request
a,b,out=sys.argv[1:4]
get=lambda u: json.load(urllib.request.urlopen(u))
g=get(a+"/v1/state/0")
assert g["supply"]=="0", "genesis supply must be 0"
prev=int(g["time"]); total=0; rows=[]
for h in (1,2,3):
    s1=get(a+f"/v1/state/{h}"); s2=get(b+f"/v1/state/{h}")
    assert s1["root"]==s2["root"] and s1["supply"]==s2["supply"], "nodes disagree"
    t=int(s1["time"]); dt=min(t-prev,60000); total+=dt*100000; prev=t
    assert int(s1["supply"])==total, f"supply at {h}: {s1['supply']} != {total}"
    rows.append({"height":h,"block_time_ms":t,"capped_dt_ms":dt,"supply_atoms":s1["supply"]})
    print(f"height {h}: +{dt} ms of consensus time -> supply {int(s1['supply'])/1e8:.8f} PQN (two nodes agree)")
d=json.load(open(out)) if False else {}
d["issuance"]={"rule":"1 PQN per second of consensus time, max 60 s per block; genesis supply 0","heights":rows}
json.dump(d,open(out,"w"),indent=1)
PY
B1=$(curl -sf "$(api 0)/v1/block/1" | python3 -I -c "import json,sys;d=json.load(sys.stdin);print(len(d['qc']),'ML-DSA-87 precommits, round',d['qc'][0][1])")
echo "block 1 QC: $B1"; fact demo block1_qc "\"$B1\""

log "register alice: everyday ML-DSA-44 key + offline SLH-DSA recovery key (commitment only)"
mkdir -p "$W"
rm -rf "$W/alice" "$W/alice-recovery"
pqn keygen --out "$W/alice" --suites 3 --recovery-out "$W/alice-recovery" >/dev/null
ALICE=$(idof "$W/alice")
pqn --wallet "$W/alice" register --wait
log "validator v0 pays alice 1.5 PQN"
R=$(pqn --wallet "$DEVNET/v0/key" send --to "$ALICE" --amount 1.5PQN --wait)
echo "$R"; fact demo payment "$R"
TX=$(echo "$R" | jget "['txid']")
A=$(bal "$ALICE" 2)
echo "alice finalized balance (queried from node v2): $A atoms"
[ "$A" = 150000000 ] || { echo FAIL; exit 1; }
fact demo alice_balance "\"$A\""
fact demo alice_address "\"$(pqn --wallet "$W/alice" address)\""
log "waiting until the payment is ANCHORED (SLH-DSA certificate from >2/3 of validators)"
AN=$(pqn wait-anchored "$TX" --timeout-s 300); echo "$AN"; fact demo anchored "$AN"
curl -sf "$(api 3)/v1/status" | python3 -I -c "import json,sys;d=json.load(sys.stdin);print('node v3: height',d['height'],'anchored_height',d['anchored_height'],'|',d['finality'])"
log "demo OK"
