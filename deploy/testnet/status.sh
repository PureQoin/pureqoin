#!/usr/bin/env bash
# One-screen health view of this server.
. "$(dirname "$0")/lib.sh"
docker ps --format 'table {{.Names}}\t{{.Status}}' | grep -E 'NAMES|pqn|cloudflared' || true
echo
curl -s "http://$API/v1/health" || echo "node API not answering"
echo
curl -s "http://$API/v1/status" | python3 -c 'import json,sys; s=json.load(sys.stdin)
print("height", s["height"], "| anchored", s["anchored_height"], "| peers", s["peer_count"], "| mode", s["mode"], "| mempool", s["mempool"])
print("validators", [(v[0][:8], v[1]) for v in s["validators"]])' 2>/dev/null || true
df -h "$ROOT" | tail -1
du -sh "$ROOT/chain" 2>/dev/null || true
