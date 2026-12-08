#!/usr/bin/env bash
# One-time setup of a fresh testnet server (Ubuntu 24.04+/Debian 12+/Oracle Linux 9,
# ARM or x86). Installs Docker, opens the peer port, builds the image.
#   sudo bash setup-server.sh [git-ref]        (default: main)
. "$(dirname "$0")/lib.sh"
need_root
REF=${1:-main}

# A fresh VM runs cloud-init and unattended upgrades at first boot; wait so
# apt is not locked.
command -v cloud-init >/dev/null && cloud-init status --wait >/dev/null 2>&1 || true
export DEBIAN_FRONTEND=noninteractive
APT_WAIT=(-o DPkg::Lock::Timeout=900)
apt-get "${APT_WAIT[@]}" -qq update >/dev/null
apt-get "${APT_WAIT[@]}" -qq install -y git curl >/dev/null

say "Docker"
if ! command -v docker >/dev/null; then
  curl -fsSL https://get.docker.com | sh
fi
systemctl enable --now docker

say "Firewall: allow TCP $P2P_PORT (peer-to-peer) on this host"
if command -v firewall-cmd >/dev/null && systemctl is-active --quiet firewalld; then
  firewall-cmd --permanent --add-port="$P2P_PORT/tcp" && firewall-cmd --reload
elif command -v iptables >/dev/null; then
  # Oracle's Ubuntu images ship iptables rules that reject everything but SSH.
  if ! iptables -C INPUT -p tcp --dport "$P2P_PORT" -j ACCEPT 2>/dev/null; then
    iptables -I INPUT 1 -p tcp --dport "$P2P_PORT" -j ACCEPT
  fi
  if command -v netfilter-persistent >/dev/null; then netfilter-persistent save; fi
fi
echo "Also allow TCP $P2P_PORT in your cloud firewall (Oracle: VCN security list / NSG ingress rule)."
echo "Do NOT open 27600 (API) or 8090 (faucet): they stay on localhost behind the tunnel."

say "Source and image ($REF)"
mkdir -p "$ROOT"
if [ -d "$ROOT/src/.git" ]; then
  git -C "$ROOT/src" fetch --tags origin && git -C "$ROOT/src" checkout -q "$REF" && git -C "$ROOT/src" pull -q --ff-only || true
else
  git clone -q "$REPO" "$ROOT/src" && git -C "$ROOT/src" checkout -q "$REF"
fi
docker build -t "$IMAGE" "$ROOT/src"
docker run --rm --entrypoint pqn-node "$IMAGE" --help >/dev/null
chown "$UID_PQN" "$ROOT"
chmod 700 "$ROOT"
echo "ok: image $IMAGE built from $(git -C "$ROOT/src" rev-parse --short HEAD)"
