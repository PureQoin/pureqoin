#!/usr/bin/env bash
# Run the faucet next to a node (normally on the public server).
# First run creates and registers the faucet wallet and prints its address;
# fund it from a validator with fund-faucet.sh, then run this again.
#   sudo bash start-faucet.sh
. "$(dirname "$0")/lib.sh"
need_root
AMOUNT=${FAUCET_AMOUNT:-0.5PQN}      # below MIN_BOND (1 PQN): faucet coins alone cannot make a validator
CAP=${FAUCET_DAILY_CAP:-500PQN}
if [ ! -f "$ROOT/faucet-wallet/secret.key" ]; then
  say "Creating the faucet wallet"
  pqn keygen --out /data/faucet-wallet >/dev/null
  pqn --wallet /data/faucet-wallet register --wait
fi
addr=$(pqn --wallet /data/faucet-wallet address)
echo "faucet address: $addr"
docker rm -f pqn-faucet >/dev/null 2>&1 || true
docker run -d --name pqn-faucet --restart unless-stopped --network host \
  --log-opt max-size=10m --log-opt max-file=3 \
  -v "$ROOT:/data" --entrypoint pqn "$IMAGE" \
  --node "http://$API" --wallet /data/faucet-wallet \
  faucet --listen "$FAUCET_LISTEN" --amount "$AMOUNT" --daily-cap "$CAP" \
  --state /data/faucet-state.json --trust-cf --public-api "$PUBLIC_API"
sleep 2
curl -s "http://$FAUCET_LISTEN/health"; echo
echo "If the balance is 0, run on a validator:  sudo bash fund-faucet.sh $addr 5000PQN"
