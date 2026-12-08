#!/usr/bin/env bash
# Generate this server's validator identity (once). The secret never leaves
# the server; send only identity.pub to the genesis coordinator.
#   sudo bash validator-key.sh
. "$(dirname "$0")/lib.sh"
need_root
[ -e "$ROOT/key/secret.key" ] && die "$ROOT/key already holds a key; refusing to overwrite"
pqn keygen --validator --out /data/key >/dev/null
chmod 700 "$ROOT/key"
say "Validator identity created"
echo "secret (stays here):      $ROOT/key/secret.key"
echo "public (send this file):  $ROOT/key/identity.pub"
echo "sha256: $(sha256sum "$ROOT/key/identity.pub" | cut -c1-64)"
echo "Copy it off with:  scp <server>:$ROOT/key/identity.pub ./v<N>.pub"
