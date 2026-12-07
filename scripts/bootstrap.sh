#!/usr/bin/env bash
# Generate a FRESH zero-supply genesis from four independently generated
# validator identities (each in its own directory; only public halves are
# combined). Keys stay under devnet/ (gitignored) and never enter evidence.
source "$(dirname "$0")/common.sh"
ensure_built
"$ROOT/scripts/devnet.sh" stop >/dev/null 2>&1 || true
safe_rm_devnet
mkdir -p "$DEVNET"
# Each validator: vote key ML-DSA-87 + anchor keys SLH-DSA-SHA2-256f/SHAKE-256s.
for i in 0 1 2 3; do
  "$PQN" keygen --validator --out "$DEVNET/v$i/key" >/dev/null
done
LABEL="test-devnet-$(openssl rand -hex 4)"
# Devnet windows are short so demos finish quickly (recommended: 300000/600000/600000).
"$PQN" genesis --label "$LABEL" --out "$DEVNET/genesis.json" \
  --anchor-ms "${ANCHOR_MS:-30000}" --dispute-ms "${DISPUTE_MS:-20000}" --verify-ms "${VERIFY_MS:-30000}" \
  "$DEVNET"/v{0,1,2,3}/key/identity.pub | tee "$DEVNET/genesis.info.json"
echo "genesis: $DEVNET/genesis.json (sha256 $(shasum -a 256 "$DEVNET/genesis.json" | cut -c1-16)...)"
