#!/usr/bin/env bash
# Generate a FRESH zero-supply genesis from four independently generated
# validator identities (each in its own directory; only public halves are
# combined). Keys stay under devnet/ (gitignored) and never enter evidence.
source "$(dirname "$0")/common.sh"
ensure_built
"$ROOT/scripts/devnet.sh" stop >/dev/null 2>&1 || true
safe_rm_devnet
mkdir -p "$DEVNET"
for i in 0 1 2 3; do
  "$PQN" keygen --out "$DEVNET/v$i/key" --suites 1,2 >/dev/null
done
LABEL="test-devnet-$(openssl rand -hex 4)"
"$PQN" genesis --label "$LABEL" --out "$DEVNET/genesis.json" "$DEVNET"/v{0,1,2,3}/key/identity.pub | tee "$DEVNET/genesis.info.json"
echo "genesis: $DEVNET/genesis.json (sha256 $(shasum -a 256 "$DEVNET/genesis.json" | cut -c1-16)...)"
