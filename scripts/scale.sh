#!/usr/bin/env bash
# make scale: >=8 independent funded bilateral channels updated concurrently
# off-chain (real signatures), stale close challenged by the counterparty,
# early settle / stale re-challenge rejected, settlement after the 100-block
# dispute window, totals verified. L2 numbers are CONDITIONAL, not L1 finality.
source "$(dirname "$0")/common.sh"
ensure_built; ensure_devnet
PAIRS=${PAIRS:-8}; UPDATES=${UPDATES:-100}
"$BIN/pqn-bench" channels --node "$(api 0)" --funder "$DEVNET/v0/key" --funder "$DEVNET/v1/key" --funder "$DEVNET/v2/key" --funder "$DEVNET/v3/key" \
  --pairs "$PAIRS" --updates "$UPDATES" --dispute --out "$EVID/scale" --label "make-scale" | tee "$EVID/scale.json"
log "scale OK"
