#!/usr/bin/env bash
# make scale (TVK/2): horizontal capacity beside the chain.
#  1. >=8 independent funded bilateral channels updated concurrently off-chain
#     (ML-DSA-44 signatures), stale close challenged, early settle / stale
#     re-challenge rejected, settlement after the time-based dispute window, totals.
#  2. Multi-hop hash-locked payments A -> hub -> B (pay anyone through a hub);
#     the last payment is left unresolved and settled ON CHAIN by a preimage
#     reveal (hash-based, post-quantum). L2 numbers are CONDITIONAL, not L1 finality.
source "$(dirname "$0")/common.sh"
ensure_built; ensure_devnet
PAIRS=${PAIRS:-8}; UPDATES=${UPDATES:-200}; PAYMENTS=${PAYMENTS:-500}
F=(--funder "$DEVNET/v0/key" --funder "$DEVNET/v1/key" --funder "$DEVNET/v2/key" --funder "$DEVNET/v3/key")
log "1/2 $PAIRS bilateral channels x $UPDATES updates"
"$BIN/pqn-bench" channels --node "$(api 0)" "${F[@]}" --pairs "$PAIRS" --updates "$UPDATES" --dispute --out "$EVID/scale" --label "make-scale" | tee "$EVID/scale.json"
log "2/2 multi-hop: $PAYMENTS routed payments A -> hub -> B, last one settled on chain by a preimage reveal"
"$BIN/pqn-bench" hops --node "$(api 0)" "${F[@]}" --payments "$PAYMENTS" --dispute --out "$EVID/hops" --label "make-scale-hops" | tee "$EVID/hops.json"
log "scale OK"
