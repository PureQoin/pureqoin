#!/usr/bin/env bash
# Benchmark four real servers (set up with setup-server.sh) from your computer.
#
#   RUN_ID=oci-20261208 bash deploy/testnet/remote-bench.sh
#
# * Validator keys are generated ON the servers (validator-key.sh); only
#   identity.pub files come back. A throwaway benchmark genesis is built here.
# * The node APIs stay on localhost. The load generator (pqn-bench, a Linux
#   build in $PQN_BENCH_BIN) runs on every server, offering rate/4 to its own
#   local node from its own quarter of the sender accounts, like wallets that use
#   their nearest node. Its CPU cost is part of each server's load and the
#   per-server CPU is reported. (A single remote client was tried first: from
#   the operator's home connection it could not offer even 100 TPS through SSH,
#   so it measured the client link, not the chain.)
# * Funding and the sender accounts are created on pqn-v1; their secrets stay
#   on the servers.
# * Wide-area latency is emulated in the servers' kernels (netem.sh), on
#   validator-to-validator traffic only.
# * At the end the benchmark chain is deleted on every server and netem removed,
#   leaving the servers ready for the real testnet genesis.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd); REPO=$(cd "$HERE/../.." && pwd)
PQN_DATA=${PQN_DATA:-$HOME/.pureqoin-data}
HOSTS=${HOSTS:-$PQN_DATA/oci-hosts.txt}
RUN_ID=${RUN_ID:-oci-$(date +%Y%m%d)}
RTTS=${RTTS:-"0 20 80 150"}
RATES=${RATES:-"100 200 300 500"}
DUR=${DUR:-300}
SENDERS=${SENDERS:-3000}
B=$REPO/target/release
PQN_BENCH_BIN=${PQN_BENCH_BIN:-$PQN_DATA/linux-build/release/pqn-bench}
[ -x "$PQN_BENCH_BIN" ] || { echo "need a Linux build of pqn-bench at $PQN_BENCH_BIN"; exit 1; }
OUT=$REPO/benchmarks/results/$RUN_ID
WORK=$PQN_DATA/remote-bench-$RUN_ID          # public keys and genesis only
mkdir -p "$OUT" "$WORK"
log() { printf '[%s] %s\n' "$(date '+%H:%M:%S')" "$*" | tee -a "$OUT/run.log"; }
S() { ssh -n -o BatchMode=yes -o ServerAliveInterval=30 "ubuntu@$1" "$2"; }
D=/home/ubuntu/pureqoin/deploy/testnet

mapfile_compat() { NAMES=(); IPS=(); while read -r n ip; do [ -n "$n" ] && NAMES+=("$n") && IPS+=("$ip"); done <"$HOSTS"; }
mapfile_compat
[ ${#IPS[@]} -eq 4 ] || { echo "need 4 hosts in $HOSTS"; exit 1; }
PRIV=(); for ip in "${IPS[@]}"; do PRIV+=("$(S "$ip" "hostname -I | awk '{print \$1}'")"); done
log "servers: ${NAMES[*]} (private ${PRIV[*]})"

for i in 0 1 2 3; do S "${IPS[$i]}" "sudo docker image inspect pureqoin:testnet >/dev/null" || { echo "${NAMES[$i]}: image missing; run setup-server.sh"; exit 1; }; done

log "validator keys (generated on the servers if missing)"
for i in 0 1 2 3; do
  S "${IPS[$i]}" "sudo test -f /srv/pureqoin/key/secret.key || sudo bash $D/validator-key.sh >/dev/null"
  S "${IPS[$i]}" "sudo cat /srv/pureqoin/key/identity.pub" >"$WORK/v$i.pub"
done
"$B/pqn" genesis --label "test-$RUN_ID" --out "$WORK/genesis.json" --anchor-ms 30000 --dispute-ms 60000 --verify-ms 60000 \
  "$WORK"/v{0,1,2,3}.pub >"$WORK/genesis.out"
cp "$WORK/genesis.json" "$OUT/genesis.json"
printf '%s:26600\n' "${PRIV[@]}" >"$WORK/peers.txt"

log "starting nodes (fresh chain, heartbeat 1 s)"
for i in 0 1 2 3; do
  scp -q -o BatchMode=yes "$WORK/genesis.json" "$WORK/peers.txt" "ubuntu@${IPS[$i]}:/tmp/"
  S "${IPS[$i]}" "sudo docker rm -f pqn-node pqn-faucet >/dev/null 2>&1; sudo rm -rf /srv/pureqoin/chain; sudo bash $D/netem.sh 0 >/dev/null
    sudo cp /tmp/genesis.json /tmp/peers.txt /srv/pureqoin/
    printf 'SELF_ADDR=%s:26600\nNODE_ARGS=\"--heartbeat-ms 1000\"\n' ${PRIV[$i]} | sudo tee /srv/pureqoin/testnet.env >/dev/null
    sudo bash $D/start-node.sh >/dev/null"
done

# pqn-bench runs inside the node image (same OpenSSL), from /home/ubuntu/bench.
BR="sudo docker run --rm --network host -v /home/ubuntu/bench:/b -v /srv/pureqoin:/data"
PB="$BR --entrypoint /b/pqn-bench pureqoin:testnet"
PQ="$BR --entrypoint pqn pureqoin:testnet --node http://127.0.0.1:27600"
for i in 0 1 2 3; do
  S "${IPS[$i]}" "sudo rm -rf /home/ubuntu/bench; mkdir -p /home/ubuntu/bench/out; chmod -R 777 /home/ubuntu/bench"
  scp -q -o BatchMode=yes "$PQN_BENCH_BIN" "ubuntu@${IPS[$i]}:/home/ubuntu/bench/pqn-bench"
done
V1=${IPS[0]}
S "$V1" "until curl -sf http://127.0.0.1:27600/v1/status >/dev/null; do sleep 2; done; $PQ wait-height 3 --timeout-s 300 >/dev/null"

log "funding on pqn-v1: validators -> funder wallet -> $SENDERS sender accounts (secrets stay on the servers)"
S "$V1" "$PQ keygen --out /b/funder >/dev/null && $PQ --wallet /b/funder register --wait >/dev/null"
FID=$(S "$V1" "cat /home/ubuntu/bench/funder/identity.pub" | python3 -c "import json,sys;print(json.load(sys.stdin)[0])")
need=$((25 * 100000000))
for i in 0 1 2 3; do
  vid=$(python3 -c "import json;print(json.load(open('$WORK/v$i.pub'))[0])")
  S "${IPS[$i]}" "until curl -sf http://127.0.0.1:27600/v1/account/$vid | python3 -c 'import json,sys; sys.exit(0 if int(json.load(sys.stdin)[\"liquid\"]) > $need else 1)'; do sleep 5; done
    $PQ --wallet /data/key send --to $FID --amount 25PQN --wait >/dev/null"
done
S "$V1" "$PB accounts --node http://127.0.0.1:27600 --funder /b/funder --count $SENDERS --amount 2000000 --out /b/accounts.secret" >>"$OUT/run.log" 2>&1
Q=$((SENDERS / 4))
for i in 0 1 2 3; do
  S "$V1" "sudo sed -n '$((i * Q + 1)),$(((i + 1) * Q))p' /home/ubuntu/bench/accounts.secret" \
    | ssh -o BatchMode=yes "ubuntu@${IPS[$i]}" "cat > /home/ubuntu/bench/acc.secret; chmod 644 /home/ubuntu/bench/acc.secret"
done
S "$V1" "sudo rm -f /home/ubuntu/bench/accounts.secret"

# Every run starts from a copy of this funded chain, so an overloaded run
# cannot leave a backlog (or a crashed node) for the next one.
log "saving the funded setup chain on every server"
for ip in "${IPS[@]}"; do S "$ip" "sudo docker stop -t 10 pqn-node >/dev/null" & done; wait
for ip in "${IPS[@]}"; do S "$ip" "sudo rm -rf /srv/pureqoin/chain-setup && sudo cp -a /srv/pureqoin/chain /srv/pureqoin/chain-setup" & done; wait
fresh_chain() {
  for ip in "${IPS[@]}"; do
    S "$ip" "sudo docker rm -f pqn-node >/dev/null 2>&1; sudo rm -rf /srv/pureqoin/chain && sudo cp -a /srv/pureqoin/chain-setup /srv/pureqoin/chain && sudo bash $D/start-node.sh >/dev/null" &
  done
  wait
  # Ready when every node has 3 peers and has committed past the setup height.
  local h0; h0=$(S "$V1" "curl -s --retry 30 --retry-connrefused --retry-delay 2 http://127.0.0.1:27600/v1/status" | python3 -c "import json,sys;print(json.load(sys.stdin)['height'])")
  for ip in "${IPS[@]}"; do
    S "$ip" "for k in \$(seq 120); do curl -s http://127.0.0.1:27600/v1/status | python3 -c 'import json,sys; s=json.load(sys.stdin); sys.exit(0 if s[\"peer_count\"]>=3 and s[\"height\"]>=$h0+2 else 1)' 2>/dev/null && exit 0; sleep 2; done; exit 1" \
      || log "warning: $ip not ready after 240 s"
  done
}

cpu_snap() { for ip in "${IPS[@]}"; do S "$ip" "head -1 /proc/stat"; done; }
cat >"$OUT/config.json" <<CFG
{"run_id":"$RUN_ID","protocol":"TVK/2","validators":4,"servers":"Oracle Cloud Always Free VM.Standard.A1.Flex, 1 OCPU (Ampere Altra), 6 GB, Ubuntu 24.04, Docker image (Debian 13, OpenSSL 3.5), one validator per server, region ap-melbourne-1",
 "client":"pqn-bench on every server, offering rate/4 to its local node from its own quarter of the senders (signing included); latency = local node commit time - scheduled offer time on the same machine",
 "wan_emulation":"kernel tc netem on each server: delay rtt/2 on egress of TCP port 26600 traffic only (validator links); base latency between the servers is the real intra-region network",
 "rtts_ms":"$RTTS","rates_tps":"$RATES","duration_s":$DUR,"senders":$SENDERS,"heartbeat_ms":1000,"mode":"bootstrap (genesis validators, equal weights)"}
CFG

for RTT in $RTTS; do
  for ip in "${IPS[@]}"; do S "$ip" "sudo bash $D/netem.sh $RTT" >>"$OUT/run.log"; done
  for R in $RATES; do
    O="$OUT/v4-rtt$RTT/rate$R"; [ -f "$O/summary.json" ] && continue
    mkdir -p "$O"; log "-- rtt $RTT ms, $R TPS ($((R / 4)) per server) for $DUR s"
    fresh_chain
    r0=$(for ip in "${IPS[@]}"; do S "$ip" "sudo docker inspect -f '{{.RestartCount}}' pqn-node"; done | tr '\n' ' ')
    for i in 0 1 2 3; do
      S "${IPS[$i]}" "nohup timeout $((DUR + 75)) sh -c 'while :; do printf \"%s \" \$(date +%s); curl -s -m 4 http://127.0.0.1:27600/v1/status | tr -d \"\\n\"; echo; sleep 5; done' >/home/ubuntu/bench/out/load-c$i.txt 2>/dev/null &"
    done
    c0=$(cpu_snap)
    for i in 0 1 2 3; do
      S "${IPS[$i]}" "$PB l1 --nodes http://127.0.0.1:27600 --accounts /b/acc.secret --rate $((R / 4)) --duration $DUR --out /b/out/c$i --seed $((RTT * 10 + R + i)) --label oci-v4-rtt$RTT-rate$R-client$i --threads 4 --drain 60" >"$O/client$i.stdout" 2>>"$OUT/run.log" &
    done
    wait
    c1=$(cpu_snap)
    r1=$(for ip in "${IPS[@]}"; do S "$ip" "sudo docker inspect -f '{{.RestartCount}}' pqn-node"; done | tr '\n' ' ')
    python3 -c "import sys;a,b=sys.argv[1].split(),sys.argv[2].split();print(' '.join(str(int(y)-int(x)) for x,y in zip(a,b)))" "$r0" "$r1" >"$O/restarts.txt"
    disk=$(for ip in "${IPS[@]}"; do S "$ip" "sudo du -sk /srv/pureqoin/chain | cut -f1"; done | tr '\n' ' ')
    for i in 0 1 2 3; do
      mkdir -p "$O/client$i"; scp -q -r -o BatchMode=yes "ubuntu@${IPS[$i]}:/home/ubuntu/bench/out/c$i/*" "$O/client$i/" || true
      scp -q -o BatchMode=yes "ubuntu@${IPS[$i]}:/home/ubuntu/bench/out/load-c$i.txt" "$O/" || true
      S "${IPS[$i]}" "sudo pkill -f 'timeout [0-9]* sh -c' || true; sudo rm -rf /home/ubuntu/bench/out/c$i /home/ubuntu/bench/out/load-c$i.txt"
    done
    python3 "$HERE/merge_clients.py" "$O" "$c0" "$c1" "$disk" "$R" "$DUR" | tee -a "$OUT/run.log"
  done
done

log "cleanup: netem off, benchmark chain deleted on all servers"
for ip in "${IPS[@]}"; do S "$ip" "sudo bash $D/netem.sh 0 >/dev/null; sudo docker rm -f pqn-node >/dev/null; sudo rm -rf /srv/pureqoin/chain /srv/pureqoin/chain-setup /srv/pureqoin/genesis.json /srv/pureqoin/testnet.env /home/ubuntu/bench"; done
log "done: $OUT"
