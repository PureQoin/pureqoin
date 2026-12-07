#!/usr/bin/env bash
# make upgrade (TVK/2): cryptography evolves, ownership stays.
#  * everyday ML-DSA-44 account with an offline SLH-DSA recovery commitment
#  * rotate to a hybrid AND policy (SLH-DSA-SHAKE-256s + ML-DSA-65); old key rejected
#  * lost everyday key: regain control with the offline recovery key (`recover`)
#  * change the recovery commitment (needs the current recovery key)
#  * encrypted backup/restore, offline signing, dual-hash state commitment check
# The emergency sunset of a whole signature family is `make sunset` (own network).
source "$(dirname "$0")/common.sh"
ensure_built; ensure_devnet
rm -f "$EVID/upgrade.json"
mkdir -p "$W"
V0=$(idof "$DEVNET/v0/key")
rm -rf "$W/carol" "$W/carol-recovery" "$W/carol-old" "$W/carol-recovery2"
pqn keygen --out "$W/carol" --suites 3 --recovery-out "$W/carol-recovery" >/dev/null; CAROL=$(idof "$W/carol")
pqn --wallet "$W/carol" register --wait >/dev/null
pqn --wallet "$DEVNET/v2/key" send --to "$CAROL" --amount 0.5PQN --wait >/dev/null
curl -sf "$(api 1)/v1/account/$CAROL" | python3 -I -c "import json,sys;d=json.load(sys.stdin);print('carol suites',d['suites'],'recovery commitment',d['recovery'][:24]+'..')"
mkdir -p "$W/carol-old"; cp "$W/carol/secret.key" "$W/carol/identity.pub" "$W/carol-old/"

log "rotate carol: ML-DSA-44 -> hybrid AND policy SLH-DSA-SHAKE-256s + ML-DSA-65 (consent by the new keys)"
R=$(pqn --wallet "$W/carol" rotate --to 2,4 --wait); echo "$R"; fact upgrade rotate "$R"
curl -sf "$(api 1)/v1/account/$CAROL" | python3 -I -c "import json,sys;d=json.load(sys.stdin);print('policy_version',d['policy_version'],'suites',d['suites'])"
log "old ML-DSA-44 key must be rejected"
expect_reject obsolete-policy pqn --wallet "$W/carol-old" send --to "$V0" --amount 1
log "hybrid policy spends (both signatures required)"
pqn --wallet "$W/carol" send --to "$V0" --amount 1000 --wait >/dev/null && echo "hybrid payment finalized"

log "lost key: carol deletes her everyday keys and recovers with the OFFLINE recovery key"
rm -rf "$W/carol-lost"; mv "$W/carol" "$W/carol-lost"; mkdir -p "$W/carol"
R=$(pqn --wallet "$W/carol" recover --recovery "$W/carol-recovery" --to 3 --wait | tail -1); echo "$R"; fact upgrade recover "$R"
expect_reject lost-key-after-recovery pqn --wallet "$W/carol-lost" send --to "$V0" --amount 1
pqn --wallet "$W/carol" send --to "$V0" --amount 1000 --wait >/dev/null && echo "recovered account spends with its new keys"

log "change the recovery commitment (requires the current recovery key)"
pqn keygen --out "$W/carol-recovery2" --suites 1,2 >/dev/null
expect_reject recovery-change-without-old-key pqn --wallet "$W/carol" set-recovery --new "$W/carol-recovery2"
R=$(pqn --wallet "$W/carol" set-recovery --new "$W/carol-recovery2" --recovery "$W/carol-recovery" --wait); echo "$R"; fact upgrade set_recovery "$R"
expect_reject old-recovery-key-retired pqn --wallet "$W/carol" recover --recovery "$W/carol-recovery" --to 3

log "encrypted backup (Argon2id + AES-256-GCM) and restore"
export PQN_RECOVERY_SECRET=$(openssl rand -hex 32)
pqn --wallet "$W/carol" backup --out "$W/carol.backup"
rm -rf "$W/carol-restored"; pqn restore --in "$W/carol.backup" --out "$W/carol-restored"
cmp -s "$W/carol/secret.key" "$W/carol-restored/secret.key" && echo "restored secret identical"
PQN_RECOVERY_SECRET=wrong-secret-wrong-secret-wrong-secret expect_reject wrong-backup-secret "$PQN" restore --in "$W/carol.backup" --out "$W/should-not-exist"

log "offline signing: online builds unsigned tx, offline (restored) wallet checks chain/fields and signs"
CHAIN=$(status_of 0 | jget "['chain']")
pqn tx build-pay --from "$CAROL" --to "$V0" --amount 2000 --out "$W/unsigned.tvk"
expect_reject wrong-chain-offline "$PQN" --wallet "$W/carol-restored" tx sign --in "$W/unsigned.tvk" --out "$W/signed.tvk" --chain "test-wrong" --yes
"$PQN" --wallet "$W/carol-restored" tx sign --in "$W/unsigned.tvk" --out "$W/signed.tvk" --chain "$CHAIN" --yes
R=$(pqn tx submit "$W/signed.tvk" --wait); echo "$R"; fact upgrade offline_signed_payment "$R"

log "dual commitment check: recompute both SHA-512 and SHA3-512 halves of the tip state root"
for _ in 1 2 3 4 5; do
  H=$(status_of 2 | jget "['height']")
  if curl -sf "$(api 2)/v1/state/$H" | python3 -I -c "
import json,sys,hashlib
d=json.load(sys.stdin)
if 'state' not in d: sys.exit(3)
e=json.dumps(['state',d['state']],separators=(',',':'),ensure_ascii=True).encode()
a=hashlib.sha512(e).hexdigest(); b=hashlib.sha3_512(e).hexdigest()
assert a+b==d['root'], 'root mismatch'
print('height',d['height'],'sha512 half',a[:16]+'..','sha3-512 half',b[:16]+'..','both match')
"; then fact upgrade dual_root_check '"ok"'; break; fi
done
rm -rf "$W/carol-old" "$W/should-not-exist"
log "upgrade OK"
