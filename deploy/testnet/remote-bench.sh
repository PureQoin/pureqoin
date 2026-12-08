#!/usr/bin/env bash
# Benchmark four real servers (set up with setup-server.sh) from your computer.
#
#   RUN_ID=oci-20261208 bash deploy/testnet/remote-bench.sh
#
# * Validator keys are generated ON the servers (validator-key.sh); only
#   identity.pub files come back. A throwaway benchmark genesis is built here.
# * The node APIs stay on localhost; this script reaches them through SSH
#   tunnels (local ports 45600-45603).
# * The load generator (pqn-bench) runs on this computer and signs every
#   payment as it is offered, so the 1-core validators do not share CPU with it.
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
RATES=${RATES:-"100 500 1000"}
DUR=${DUR:-300}
SENDERS=${SENDERS:-3000}
B=$REPO/target/release
OUT=$REPO/benchmarks/results/$RUN_ID
WORK=$PQN_DATA/remote-bench-$RUN_ID          # funder + sender secrets: never in the repo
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

log "SSH tunnels to the node APIs"
pkill -f 'ssh .* -L 4560[0-3]:127.0.0.1:27600' 2>/dev/null || true
for i in 0 1 2 3; do ssh -f -N -o BatchMode=yes -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -L "4560$i:127.0.0.1:27600" "ubuntu@${IPS[$i]}"; done
trap "pkill -f 'ssh .* -L 4560[0-3]:127.0.0.1:27600' 2>/dev/null || true" EXIT
A=http://127.0.0.1:45600
NODES=$(printf 'http://127.0.0.1:4560%s,' 0 1 2 3); NODES=${NODES%,}
until curl -sf "$A/v1/status" >/dev/null; do sleep 2; done
"$B/pqn" --node "$A" wait-height 3 --timeout-s 300 >/dev/null

log "funding: validators -> funder wallet -> $SENDERS sender accounts"
rm -rf "$WORK/funder"; "$B/pqn" keygen --out "$WORK/funder" >/dev/null
"$B/pqn" --node "$A" --wallet "$WORK/funder" register --wait >/dev/null
FID=$(python3 -c "import json;print(json.load(open('$WORK/funder/identity.pub'))[0])")
need=$((25 * 100000000))
for i in 0 1 2 3; do
  vid=$(python3 -c "import json;print(json.load(open('$WORK/v$i.pub'))[0])")
  until [ "$(curl -sf "$A/v1/account/$vid" | python3 -c "import json,sys;print(int(json.load(sys.stdin)['liquid'])>$need)")" = True ]; do sleep 5; done
  S "${IPS[$i]}" "sudo docker run --rm --network host -v /srv/pureqoin:/data --entrypoint pqn pureqoin:testnet --node http://127.0.0.1:27600 --wallet /data/key send --to $FID --amount 25PQN --wait" >/dev/null
done
"$B/pqn-bench" accounts --node "$A" --funder "$WORK/funder" --count "$SENDERS" --amount 2000000 --out "$WORK/accounts.secret" >>"$OUT/run.log" 2>&1

cpu_snap() { for ip in "${IPS[@]}"; do S "$ip" "head -1 /proc/stat"; done; }
cat >"$OUT/config.json" <<EOF
{"run_id":"$RUN_ID","protocol":"TVK/2","validators":4,"servers":"Oracle Cloud Always Free VM.Standard.A1.Flex, 1 OCPU (Ampere Altra), 6 GB, Ubuntu 24.04, Docker image (Debian 13, OpenSSL 3.5), one validator per server, region ap-melbourne-1",
 "client":"pqn-bench on the operator's computer, reaching the four node APIs through SSH tunnels; offers are signed on the client",
 "wan_emulation":"kernel tc netem on each server: delay rtt/2 on egress of TCP port 26600 traffic only (validator links); base latency between the servers is the real intra-region network",
 "rtts_ms":"$RTTS","rates_tps":"$RATES","duration_s":$DUR,"senders":$SENDERS,"heartbeat_ms":1000,"mode":"bootstrap (genesis validators, equal weights)"}
EOF

for RTT in $RTTS; do
  for ip in "${IPS[@]}"; do S "$ip" "sudo bash $D/netem.sh $RTT" >>"$OUT/run.log"; done
  for R in $RATES; do
    O="$OUT/v4-rtt$RTT/rate$R"; [ -f "$O/summary.json" ] && continue
    mkdir -p "$O"; log "-- rtt $RTT ms, $R TPS for $DUR s"
    c0=$(cpu_snap)
    "$B/pqn-bench" l1 --nodes "$NODES" --accounts "$WORK/accounts.secret" --rate "$R" --duration "$DUR" --out "$O" \
      --seed "$((RTT * 10 + R))" --label "oci v4 rtt$RTT rate $R" --drain 60 >"$O.stdout" 2>>"$OUT/run.log" || log "run failed (kept)"
    c1=$(cpu_snap)
    disk=$(for ip in "${IPS[@]}"; do S "$ip" "sudo du -sk /srv/pureqoin/chain | cut -f1"; done | tr '\n' ' ')
    python3 - "$O" "$c0" "$c1" "$disk" <<'PY'
import json, sys
o, c0, c1, disk = sys.argv[1:]
def busy(a, b):
    x = [int(v) for v in a.split()[1:]]; y = [int(v) for v in b.split()[1:]]
    d = [j - i for i, j in zip(x, y)]; tot = sum(d); idle = d[3] + d[4]
    return round(100 * (tot - idle) / tot, 1) if tot else None
cpu = [busy(a, b) for a, b in zip(c0.splitlines(), c1.splitlines())]
p = o + "/summary.json"
try:
    s = json.load(open(p))
except FileNotFoundError:
    sys.exit(0)
s["client_hardware"] = s.pop("hardware", None)   # pqn-bench describes the machine it runs on
s["hardware"] = {"servers": 4, "per_server": "Oracle VM.Standard.A1.Flex 1 OCPU / 6 GB, Ubuntu 24.04 aarch64",
                 "note": "four separate virtual machines, one validator each, same region; client separate",
                 "server_cpu_busy_pct_during_run": cpu, "server_chain_kb_after_run": [int(x) for x in disk.split()]}
json.dump(s, open(p, "w"), indent=1)
print("   finalized TPS %.2f  p50 %s  p95 %s ms  server CPU %s %%" % (s["tps"]["finalized_in_window"], s["latency_ms_offer_to_final"]["p50"], s["latency_ms_offer_to_final"]["p95"], cpu))
PY
  done | tee -a "$OUT/run.log"
done

log "cleanup: netem off, benchmark chain deleted on all servers"
for ip in "${IPS[@]}"; do S "$ip" "sudo bash $D/netem.sh 0 >/dev/null; sudo docker rm -f pqn-node >/dev/null; sudo rm -rf /srv/pureqoin/chain /srv/pureqoin/genesis.json /srv/pureqoin/testnet.env"; done
log "done: $OUT"
