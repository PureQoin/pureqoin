# Shared settings for the PureQoin testnet server scripts. Sourced, not run.
# Override any of these in /srv/pureqoin/testnet.env (KEY=value lines).
set -euo pipefail
ROOT=${PQN_ROOT:-/srv/pureqoin}
[ -f "$ROOT/testnet.env" ] && . "$ROOT/testnet.env"
IMAGE=${IMAGE:-pureqoin:testnet}
REPO=${REPO:-https://github.com/PureQoin/pureqoin.git}
P2P_PORT=${P2P_PORT:-26600}
API=${API:-127.0.0.1:27600}
FAUCET_LISTEN=${FAUCET_LISTEN:-127.0.0.1:8090}
PUBLIC_API=${PUBLIC_API:-https://testnet.pureqoin.com}
UID_PQN=10001

say() { printf '\n== %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }
need_root() { [ "$(id -u)" = 0 ] || die "run with sudo"; }

# Run the wallet CLI inside the image, against the local node, with $ROOT at /data.
pqn() { docker run --rm --network host -v "$ROOT:/data" --entrypoint pqn "$IMAGE" --node "http://$API" "$@"; }

# Read one JSON field from stdin (python3 is on every supported image).
json_get() { python3 -c 'import json,sys; v=json.load(sys.stdin); 
for k in sys.argv[1].split("."): v=v[k]
print(v)' "$1"; }
