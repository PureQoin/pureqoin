#!/usr/bin/env bash
# Send test PQN from this validator's account to the faucet.
#   sudo bash fund-faucet.sh <faucet tvkt: address> [amount, default 5000PQN]
. "$(dirname "$0")/lib.sh"
need_root
[ $# -ge 1 ] || die "usage: $0 <faucet address> [amount]"
pqn --wallet /data/key send --to "$1" --amount "${2:-5000PQN}" --wait
