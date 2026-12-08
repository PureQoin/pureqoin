#!/usr/bin/env bash
# Bond this validator's earned block rewards, keeping a small liquid reserve.
# Founding validators must keep their bonded stake far above anything the
# faucet could give out: once 4 accounts have bonded, the validator set is
# chosen by bond size (TVK/2 T7).
#   sudo bash auto-bond.sh             bond now
#   sudo bash auto-bond.sh --install   also run it every hour (cron)
. "$(dirname "$0")/lib.sh"
need_root
RESERVE_ATOMS=${RESERVE_ATOMS:-10000000000}   # keep 100 PQN liquid for fees and payments
if [ "${1:-}" = "--install" ]; then
  echo "17 * * * * root bash $(cd "$(dirname "$0")" && pwd)/auto-bond.sh >> /var/log/pqn-auto-bond.log 2>&1" > /etc/cron.d/pqn-auto-bond
  echo "installed /etc/cron.d/pqn-auto-bond (hourly)"
fi
[ -f "$ROOT/key/secret.key" ] || die "no validator key at $ROOT/key"
liquid=$(pqn --wallet /data/key balance | json_get liquid)
amount=$(( liquid - RESERVE_ATOMS ))
if [ "$amount" -le 100000000 ]; then
  echo "$(date -u +%FT%TZ) nothing to bond (liquid $liquid atoms)"
  exit 0
fi
echo "$(date -u +%FT%TZ) bonding $amount atoms"
pqn --wallet /data/key bond --amount "$amount" --wait
