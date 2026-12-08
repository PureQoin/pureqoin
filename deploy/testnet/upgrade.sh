#!/usr/bin/env bash
# Rebuild the image at a git ref and restart what runs here. Chain data and
# keys are kept. Coordinate upgrades: all validators must run compatible code.
#   sudo bash upgrade.sh [git-ref] [--public]
. "$(dirname "$0")/lib.sh"
need_root
bash "$(dirname "$0")/setup-server.sh" "${1:-main}"
bash "$(dirname "$0")/start-node.sh" ${2:-}
docker ps --format '{{.Names}}' | grep -qx pqn-faucet && bash "$(dirname "$0")/start-faucet.sh" || true
