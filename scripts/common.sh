#!/usr/bin/env bash
# Shared helpers. All generated data lives under $DEVNET (default ./devnet).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Generated chain data lives OUTSIDE the repository by default: on this machine
# ~/Documents is synced by iCloud Drive, which duplicated folders ("v0 2") and
# would upload test keys and gigabytes of benchmark data.
PQN_DATA="${PQN_DATA:-$HOME/.pureqoin-data}"
DEVNET="${DEVNET:-$PQN_DATA/devnet}"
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
    "$ROOT"/devnet*|"$PQN_DATA"/devnet*|/tmp/*|/private/tmp/*) ;;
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

W="$DEVNET/wallets"
EVID="${EVID:-$ROOT/evidence/latest}"
mkdir -p "$EVID" 2>/dev/null || true

ensure_devnet() {
  if ! status_of 0 >/dev/null 2>&1; then
    [ -f "$DEVNET/genesis.json" ] || "$ROOT/scripts/bootstrap.sh"
    "$ROOT/scripts/devnet.sh" start
    sleep 3
  fi
}
pqn() { "$PQN" --node "${PQN_NODE:-$(api 0)}" "$@"; }
idof() { python3 -I -c "import sys;from pathlib import Path;print(Path(sys.argv[1]).read_text().split('\"')[1])" "$1/identity.pub"; }
bal() { curl -sf "$(api "${2:-1}")/v1/account/$1" | python3 -I -c "import json,sys;print(json.load(sys.stdin)['liquid'])"; }
# Record a key=value fact (JSON-encoded value) for the evidence summary.
fact() { python3 -I - "$EVID/$1.json" "$2" "$3" <<'PY'
import json,sys,os
p,k,v=sys.argv[1:4]
d=json.load(open(p)) if os.path.exists(p) else {}
try: v=json.loads(v)
except Exception: pass
d[k]=v
json.dump(d,open(p,'w'),indent=1,sort_keys=True)
PY
}
expect_reject() { # label cmd... : command must fail
  local label=$1; shift
  if out=$("$@" 2>&1); then echo "UNEXPECTED SUCCESS: $label"; echo "$out"; exit 1; fi
  echo "rejected as expected ($label): $(echo "$out" | grep -o '"reason":"[^"]*"' | head -1)"
}
