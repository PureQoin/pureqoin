#!/usr/bin/env bash
# make interop (TVK/2): GOLD GATE — two independently written full clients (Rust
# pqn-node + Go pqn-go) run ONE TVK/2 chain from ONE externally supplied genesis
# manifest. 2 Rust + 2 Go validators: every quorum (3 of 4) needs both clients;
# ML-DSA-87 votes from both; SLH-DSA anchor certificates signed across clients.
# Checks: same block ids/roots on all nodes; QCs signed by both clients;
# Go-led rounds accepted by Rust and vice versa; txs submitted to one client
# finalize on the other; a Go node killed and restarted resyncs from Rust peers;
# exports from each client verified by all three verifiers (Rust, Go, Python).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
GO="${PQN_GO:-$ROOT/../pureqoin-go/pqn-go}"
export DEVNET="${PQN_DATA:-$HOME/.pureqoin-data}/devnet-interop" P2P_BASE=32600 HTTP_BASE=33600
source "$ROOT/scripts/common.sh"
ensure_built
[ -x "$GO" ] || { echo "Go client not found at $GO (build pureqoin-go first)"; exit 1; }
EVID="${EVID:-$ROOT/evidence/latest}"; mkdir -p "$EVID"; echo '{}' >"$EVID/interop.json"
rec() { fact interop "$1" "$2"; echo "  -> $1: $2"; }
H() { curl -sf "$(api "$1")/v1/status" | jget "['height']" 2>/dev/null || echo -1; }
BID() { curl -sf "$(api "$1")/v1/block/$2" | jget "['block_id']" 2>/dev/null || echo none; }
peers() { for j in 0 1 2 3; do [ "$j" != "$1" ] && printf -- '--peer 127.0.0.1:%s ' $((P2P_BASE + j)); done; }
start() {
  local i=$1; local d="$DEVNET/v$i"; mkdir -p "$d/data"
  if [ "$i" -lt 2 ]; then
    nohup "$NODE" --genesis "$DEVNET/genesis.json" --listen "127.0.0.1:$((P2P_BASE + i))" --http "127.0.0.1:$((HTTP_BASE + i))" \
      --data "$d/data" --key "$d/key" --heartbeat-ms 3000 $(peers "$i") >>"$d/node.log" 2>&1 &
  else
    nohup "$GO" node --genesis "$DEVNET/genesis.json" --listen "127.0.0.1:$((P2P_BASE + i))" --http "127.0.0.1:$((HTTP_BASE + i))" \
      --data "$d/data" --key "$d/key" --heartbeat-ms 3000 $(peers "$i") >>"$d/node.log" 2>&1 &
  fi
  echo $! >"$d/pid"; disown $! 2>/dev/null || true
}
stop() { if [ -f "$DEVNET/v$1/pid" ]; then kill "$(cat "$DEVNET/v$1/pid")" 2>/dev/null || true; rm -f "$DEVNET/v$1/pid"; fi; sleep 1; }
trap 'for i in 0 1 2 3; do stop $i || true; done' EXIT
waitup() { # node minheight timeout
  local t0=$SECONDS
  until [ "$(H "$1")" -ge "$2" ]; do
    if [ $((SECONDS - t0)) -gt "${3:-120}" ]; then
      echo "TIMEOUT: node v$1 not at height $2 (at $(H "$1")); pid $(cat "$DEVNET/v$1/pid" 2>/dev/null) alive=$(kill -0 "$(cat "$DEVNET/v$1/pid" 2>/dev/null)" 2>/dev/null && echo yes || echo no)"
      tail -25 "$DEVNET/v$1/node.log"; exit 1
    fi
    sleep 1
  done
}

for port in $(seq $P2P_BASE $((P2P_BASE+3))) $(seq $HTTP_BASE $((HTTP_BASE+3))); do
  if lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1; then echo "port $port already in use (stale node?) — stop it first"; exit 1; fi
done
log "fresh mixed genesis: v0,v1 keys from Rust pqn; v2,v3 keys from Go pqn-go (separate processes, separate keys)"
safe_rm_devnet; mkdir -p "$DEVNET"
"$PQN" keygen --validator --out "$DEVNET/v0/key" >/dev/null; "$PQN" keygen --validator --out "$DEVNET/v1/key" >/dev/null
"$GO" keygen --validator --out "$DEVNET/v2/key" >/dev/null; "$GO" keygen --validator --out "$DEVNET/v3/key" >/dev/null
LABEL="test-interop-$(openssl rand -hex 3)"
GT=$(python3 -I -c "import time;print(int(time.time()*1000))")
GARGS=(--label "$LABEL" --time "$GT" --anchor-ms 30000 --dispute-ms 20000 --verify-ms 30000)
"$PQN" genesis "${GARGS[@]}" --out "$DEVNET/genesis.json" "$DEVNET"/v{0,1,2,3}/key/identity.pub >/dev/null
"$GO" genesis "${GARGS[@]}" --out "$DEVNET/genesis.go.json" "$DEVNET"/v{0,1,2,3}/key/identity.pub >/dev/null
if cmp -s "$DEVNET/genesis.json" "$DEVNET/genesis.go.json"; then rec genesis_bytes_identical_rust_vs_go true; else echo "FAIL genesis bytes differ"; exit 1; fi
rec genesis_sha256 "\"$(shasum -a 256 "$DEVNET/genesis.json" | cut -d' ' -f1)\""
RUST_IDS="$(idof "$DEVNET/v0/key") $(idof "$DEVNET/v1/key")"; GO_IDS="$(idof "$DEVNET/v2/key") $(idof "$DEVNET/v3/key")"
for i in 0 1 2 3; do start $i; done

log "waiting for height 8 on all four nodes (both clients)"
for i in 0 1 2 3; do wait_height_any() { local t0=$SECONDS; until [ "$(H "$1")" -ge "$2" ]; do [ $((SECONDS - t0)) -gt 240 ] && { echo "timeout node $1"; tail -20 "$DEVNET/v$1/node.log"; exit 1; }; sleep 1; done; }; wait_height_any $i 8; done
rec supply_at_1_rust_api "\"$(curl -sf "$(api 0)/v1/state/1" | jget "['supply']")\""
rec supply_at_4_rust_api "\"$(curl -sf "$(api 1)/v1/state/4" | jget "['supply']")\""

log "same finalized block id at every height 1..8 on Rust AND Go nodes"
python3 -I - "$HTTP_BASE" "$EVID/interop-blocks.json" "$RUST_IDS" "$GO_IDS" <<'PY'
import json,sys,urllib.request
base=int(sys.argv[1]); rust=set(sys.argv[3].split()); go=set(sys.argv[4].split())
def get(i,p): return json.load(urllib.request.urlopen(f"http://127.0.0.1:{base+i}{p}",timeout=20))
rows=[]; ok=True
for h in range(1,9):
    ids={i:get(i,f"/v1/block/{h}")["block_id"] for i in range(4)}
    b=get(0,f"/v1/block/{h}")
    qc=b["qc"]; signers={v[4] for v in qc}; rnd=qc[0][1]
    vals=sorted(rust|go); leader=vals[(h-1+int(rnd))%4]
    if len(set(ids.values()))!=1: print("MISMATCH",h,{i:v[:16] for i,v in ids.items()})
    row={"height":h,"same_id_all_4":len(set(ids.values()))==1,"qc_round":rnd,"qc_signers":len(signers),
         "qc_has_rust":bool(signers&rust),"qc_has_go":bool(signers&go),"round_leader_client":"go" if leader in go else "rust"}
    ok&=row["same_id_all_4"] and row["qc_has_rust"] and row["qc_has_go"]
    rows.append(row)
json.dump(rows,open(sys.argv[2],"w"),indent=1)
for r in rows: print(r)
print("go-led blocks finalized:",sum(r["round_leader_client"]=="go" for r in rows),"rust-led:",sum(r["round_leader_client"]=="rust" for r in rows))
sys.exit(0 if ok else 1)
PY
rec blocks_1_8_agree_and_cross_signed true
rec go_status_root_matches_rust "$(python3 -I -c "
import json,urllib.request
g=json.load(urllib.request.urlopen('$(api 2)/v1/status'));r=json.load(urllib.request.urlopen('$(api 0)/v1/state/'+str(g['height'])))
print('true' if g['root']==r['root'] else 'false')")"

log "cross-client transactions: Rust wallet -> Go node API; Go CLI -> Rust node API"
mkdir -p "$DEVNET/wallets"; "$PQN" keygen --out "$DEVNET/wallets/dave" --suites 3 >/dev/null; DAVE=$(idof "$DEVNET/wallets/dave")
R=$("$PQN" --node "$(api 2)" --wallet "$DEVNET/wallets/dave" register --wait); echo "$R"
rec rust_signed_register_via_go_node "$R"
GOV=$(idof "$DEVNET/v2/key")
"$GO" tx --key "$DEVNET/v2/key" --http "127.0.0.1:$((HTTP_BASE + 0))" pay "$DAVE" 7000000 | tail -2
t0=$SECONDS; until [ "$(curl -sf "$(api 1)/v1/account/$DAVE" | jget "['liquid']")" = 7000000 ]; do [ $((SECONDS-t0)) -gt 90 ] && { echo "FAIL go-signed payment not finalized"; exit 1; }; sleep 1; done
rec go_signed_payment_via_rust_node_finalized "\"dave liquid 7000000 on rust v1\""
R=$("$PQN" --node "$(api 3)" --wallet "$DEVNET/v0/key" send --to "$DAVE" --amount 1000000 --wait); echo "$R"
rec rust_validator_payment_via_go_node "$R"

log "anchors: SLH-DSA anchor certificates signed by validators of BOTH clients"
t0=$SECONDS; until [ "$(curl -sf "$(api 2)/v1/status" | jget "['anchored_height']")" -ge 1 ] && [ "$(curl -sf "$(api 0)/v1/status" | jget "['anchored_height']")" -ge 1 ]; do
  [ $((SECONDS-t0)) -gt 150 ] && { echo "FAIL no anchor certified"; exit 1; }; sleep 2; done
python3 -I - "$HTTP_BASE" "$RUST_IDS" "$GO_IDS" "$EVID/interop-anchors.json" <<'PY'
import json,sys,urllib.request
base=int(sys.argv[1]); rust=set(sys.argv[2].split()); go=set(sys.argv[3].split())
get=lambda i,p: json.load(urllib.request.urlopen(f"http://127.0.0.1:{base+i}{p}",timeout=20))
tip=get(0,"/v1/status")["height"]; found=[]
for h in range(1,tip+1):
    b=get(0,f"/v1/block/{h}")["block"]
    if b[2]:
        signers={x[0] for x in b[2][2]}
        found.append({"block":h,"target":int(b[2][0]),"signers":len(signers),"rust":bool(signers&rust),"go":bool(signers&go)})
json.dump(found,open(sys.argv[4],"w"),indent=1)
print(found)
sys.exit(0 if any(f["rust"] and f["go"] for f in found) else 1)
PY
rec anchor_cert_cross_signed true
rec anchored_height_go_node "$(curl -sf "$(api 3)/v1/status" | jget "['anchored_height']")"

log "kill Go validator v3: 2 Rust + 1 Go must keep finalizing; restart: v3 resyncs"
stop 3; a=$(H 0); sleep 15; b=$(H 0); rec three_of_four_mixed_new_blocks_15s "$((b-a))"; [ $((b-a)) -ge 2 ] || { echo FAIL; exit 1; }
start 3; T=$(H 0); waitup 3 "$T" 120; for i in 0 1 2; do waitup $i "$T" 60; done
rec go_v3_resynced_to "$T"
log "kill Rust validator v0: 1 Rust + 2 Go must keep finalizing"
stop 0; a=$(H 1); sleep 15; b=$(H 1); rec three_of_four_go_majority_new_blocks_15s "$((b-a))"; [ $((b-a)) -ge 2 ] || { echo FAIL; exit 1; }
start 0; waitup 0 "$(H 1)" 120

log "exports from each client verified by Rust, Go and Python verifiers"
T=$(H 1); for i in 0 1 2 3; do waitup $i "$T" 120; done
rm -rf "$DEVNET/exp-rust" "$DEVNET/exp-go"
"$PQN" --node "$(api 1)" export --out "$DEVNET/exp-rust" --genesis "$DEVNET/genesis.json" >/dev/null
"$GO" export --http "127.0.0.1:$((HTTP_BASE + 2))" --out "$DEVNET/exp-go" >/dev/null
for e in exp-rust exp-go; do
  r=$("$PQN" verify "$DEVNET/$e" | jget "['state_root']" | cut -c1-24)
  p=$(python3 -I "$ROOT/verifier/pqn_verify.py" "$DEVNET/$e" --quiet | jget "['summary']['final_root']" | cut -c1-24)
  g=$("$GO" verify "$DEVNET/$e" 2>&1 | grep '^state_root ' | awk '{print $2}' | cut -c1-16 || true)
  echo "$e: rust-verify $r | python $p | go-verify $g"
  [ "${r:0:16}" = "${p:0:16}" ] && [ "${r:0:16}" = "$g" ] || { echo "FAIL: verifiers disagree"; exit 1; }
  rec "verify_${e}" "\"rust=$r python=$p go=${g:-n/a}\""
done
rec final_heights "\"$(for i in 0 1 2 3; do printf '%s ' "$(H $i)"; done)\""
log "interop (gold gate) OK"
