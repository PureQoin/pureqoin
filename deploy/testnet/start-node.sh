#!/usr/bin/env bash
# Start (or restart) this server's node. Needs $ROOT/genesis.json and
# $ROOT/peers.txt (one host:port per line; your own address is skipped).
#   sudo bash start-node.sh [--public]      --public also serves the explorer
# Extra node flags (e.g. NODE_ARGS="--heartbeat-ms 1000") can be set in testnet.env.
. "$(dirname "$0")/lib.sh"
need_root
EXTRA=()
[ "${1:-}" = "--public" ] && EXTRA+=(--explorer /opt/pureqoin/explorer)
[ -f "$ROOT/genesis.json" ] || die "missing $ROOT/genesis.json"
[ -f "$ROOT/peers.txt" ] || die "missing $ROOT/peers.txt"
SELF=${SELF_ADDR:-}
PEERS=()
while read -r p; do
  p=${p%%#*}; p=$(echo "$p" | tr -d '[:space:]')
  [ -z "$p" ] && continue
  [ -n "$SELF" ] && [ "$p" = "$SELF" ] && continue
  PEERS+=(--peer "$p")
done < "$ROOT/peers.txt"
KEY=()
[ -f "$ROOT/key/secret.key" ] && KEY=(--key /data/key)
mkdir -p "$ROOT/chain" && chown "$UID_PQN" "$ROOT/chain" "$ROOT/genesis.json"
docker rm -f pqn-node >/dev/null 2>&1 || true
docker run -d --name pqn-node --restart unless-stopped --network host \
  --log-opt max-size=20m --log-opt max-file=3 \
  -v "$ROOT:/data" "$IMAGE" \
  --genesis /data/genesis.json --data /data/chain "${KEY[@]}" \
  --listen "0.0.0.0:$P2P_PORT" --http "$API" "${PEERS[@]}" "${EXTRA[@]}" ${NODE_ARGS:-}
sleep 5
docker logs --tail 5 pqn-node
echo "status: curl -s http://$API/v1/status | head -c 400"
