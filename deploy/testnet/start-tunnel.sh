#!/usr/bin/env bash
# Run Cloudflare Tunnel (free) so the explorer/API and faucet are reachable at
# https://testnet.pureqoin.com and https://faucet.pureqoin.com without opening
# any inbound port. Create the tunnel in the Cloudflare dashboard (see
# README.md) and pass its token once; it is stored in $ROOT/tunnel.env (0600).
#   sudo bash start-tunnel.sh <token>     first time
#   sudo bash start-tunnel.sh             restart with the stored token
. "$(dirname "$0")/lib.sh"
need_root
if [ $# -ge 1 ]; then
  umask 077
  printf 'TUNNEL_TOKEN=%s\n' "$1" > "$ROOT/tunnel.env"
fi
[ -f "$ROOT/tunnel.env" ] || die "no token: run with the tunnel token from the Cloudflare dashboard"
docker rm -f cloudflared >/dev/null 2>&1 || true
docker run -d --name cloudflared --restart unless-stopped --network host \
  --log-opt max-size=10m --log-opt max-file=3 \
  --env-file "$ROOT/tunnel.env" cloudflare/cloudflared:latest tunnel --no-autoupdate run
sleep 5
docker logs --tail 5 cloudflared
