#!/usr/bin/env bash
# Coordinator step (any machine with the image or a built `pqn`): combine the
# four validators' identity.pub files into genesis.json.
#   bash make-genesis.sh v1.pub v2.pub v3.pub v4.pub [label]
set -euo pipefail
[ $# -ge 4 ] || { echo "usage: $0 v1.pub v2.pub v3.pub v4.pub [label]"; exit 1; }
LABEL=${5:-test-pureqoin-1}   # TVK/2 genesis labels must start with "test-"
OUT=${OUT:-genesis.json}
here=$(pwd)
if command -v pqn >/dev/null; then
  PQN=(pqn)
elif [ -x "$(dirname "$0")/../../target/release/pqn" ]; then
  PQN=("$(dirname "$0")/../../target/release/pqn")
else
  PQN=(docker run --rm -u "$(id -u)" -v "$here:/w" -w /w --entrypoint pqn "${IMAGE:-pureqoin:testnet}")
fi
# Testnet timing: anchors every 5 min; channel disputes and inference checks 10 min.
"${PQN[@]}" genesis --label "$LABEL" --out "$OUT" --anchor-ms 300000 --dispute-ms 600000 --verify-ms 600000 "${@:1:4}"
echo
echo "genesis sha256: $(shasum -a 256 "$OUT" 2>/dev/null | cut -c1-64 || sha256sum "$OUT" | cut -c1-64)"
echo "Publish this hash (e.g. on pureqoin.com) and copy $OUT to $([ -n "${PQN_ROOT:-}" ] && echo "$PQN_ROOT" || echo /srv/pureqoin)/genesis.json on every server."
