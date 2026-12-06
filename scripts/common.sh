#!/usr/bin/env bash
# Shared helpers. All generated data lives under $DEVNET (default ./devnet).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEVNET="${DEVNET:-$ROOT/devnet}"
BIN="$ROOT/target/release"
PQN="$BIN/pqn"
NODE="$BIN/pqn-node"
P2P_BASE=${P2P_BASE:-26600}
HTTP_BASE=${HTTP_BASE:-27600}
export PATH="$HOME/.cargo/bin:$PATH"

api() { echo "http://127.0.0.1:$((HTTP_BASE + $1))"; }

# Delete only our generated directory, never anything outside it.
safe_rm_devnet() {
  case "$DEVNET" in
    "$ROOT"/devnet*|/tmp/*|/private/tmp/*) ;;
    *) echo "refusing to delete $DEVNET (outside generated area)"; exit 1;;
  esac
  [ -d "$DEVNET" ] && rm -rf -- "$DEVNET"
  return 0
}

ensure_built() {
  if [ ! -x "$PQN" ] || [ ! -x "$NODE" ]; then
    (cd "$ROOT" && cargo build --release -p pqn-node -p pqn-wallet -q)
  fi
}

jget() { python3 -I -c "import json,sys; d=json.load(sys.stdin); print(eval('d'+sys.argv[1]))" "$1"; }

status_of() { curl -sf "$(api "$1")/v1/status"; }

wait_height() { # node height timeout_s
  "$PQN" --node "$(api "$1")" wait-height "$2" --timeout-s "${3:-300}" >/dev/null
}

log() { printf '\n\033[1;36m== %s\033[0m\n' "$*"; }
