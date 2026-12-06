#!/usr/bin/env bash
# make upgrade: single -> dual policy rotation, obsolete policy rejected,
# encrypted backup/restore, offline signing, dual-hash commitment check.
source "$(dirname "$0")/common.sh"
ensure_built; ensure_devnet
rm -f "$EVID/upgrade.json"
mkdir -p "$W"
pqn keygen --out "$W/carol" --suites 1 >/dev/null; CAROL=$(idof "$W/carol")
pqn --wallet "$W/carol" register --wait >/dev/null
pqn --wallet "$DEVNET/v2/key" send --to "$CAROL" --amount 0.5PQN --wait >/dev/null
cp "$W/carol/secret.key" "$W/carol-old.secret.key"; chmod 600 "$W/carol-old.secret.key"
log "rotate carol: suite 1 -> suites 1,2 (adds SLH-DSA-SHAKE-256s; consent signed by new policy)"
R=$(pqn --wallet "$W/carol" rotate --to 1,2 --wait); echo "$R"; fact upgrade rotate "$R"
curl -sf "$(api 1)/v1/account/$CAROL" | python3 -I -c "import json,sys;d=json.load(sys.stdin);a=d['account'];print('policy_version',a[4],'suites',[x[0] for x in a[5]])"
log "old single-key policy must be rejected"
mkdir -p "$W/carol-old"; cp "$W/carol-old.secret.key" "$W/carol-old/secret.key"; cp "$W/carol/identity.pub" "$W/carol-old/identity.pub" 2>/dev/null || true
expect_reject obsolete-policy pqn --wallet "$W/carol-old" send --to "$(idof "$DEVNET/v0/key")" --amount 1
log "dual policy works"
pqn --wallet "$W/carol" send --to "$(idof "$DEVNET/v0/key")" --amount 1000 --wait
log "encrypted backup (Argon2id + AES-256-GCM) and restore"
export PQN_RECOVERY_SECRET=$(openssl rand -hex 32)
pqn --wallet "$W/carol" backup --out "$W/carol.backup"
rm -rf "$W/carol-restored"; pqn restore --in "$W/carol.backup" --out "$W/carol-restored"
cmp -s "$W/carol/secret.key" "$W/carol-restored/secret.key" && echo "restored secret identical"
PQN_RECOVERY_SECRET=wrong-secret-wrong-secret-wrong-secret expect_reject wrong-recovery-secret "$PQN" restore --in "$W/carol.backup" --out "$W/should-not-exist"
log "offline signing: online builds unsigned tx, offline (restored) wallet checks chain/fields and signs"
CHAIN=$(status_of 0 | jget "['chain']")
pqn tx build-pay --from "$CAROL" --to "$(idof "$DEVNET/v0/key")" --amount 2000 --out "$W/unsigned.tvk"
expect_reject wrong-chain-offline "$PQN" --wallet "$W/carol-restored" tx sign --in "$W/unsigned.tvk" --out "$W/signed.tvk" --chain "test-wrong" --yes
"$PQN" --wallet "$W/carol-restored" tx sign --in "$W/unsigned.tvk" --out "$W/signed.tvk" --chain "$CHAIN" --yes
R=$(pqn tx submit "$W/signed.tvk" --wait); echo "$R"; fact upgrade offline_signed_payment "$R"
log "dual commitment check: recompute both SHA-512 and SHA3-512 halves of a finalized state root"
H=$(status_of 0 | jget "['height']")
curl -sf "$(api 2)/v1/state/$H" | python3 -I -c "
import json,sys,hashlib
d=json.load(sys.stdin)
e=json.dumps(['state',d['state']],separators=(',',':'),ensure_ascii=True).encode()
a=hashlib.sha512(e).hexdigest(); b=hashlib.sha3_512(e).hexdigest()
assert a+b==d['root'], 'root mismatch'
print('height',d['height'],'sha512 half',a[:16]+'..','sha3-512 half',b[:16]+'..','both match')
"
fact upgrade dual_root_check '"ok"'
rm -rf "$W/carol-old" "$W/carol-old.secret.key" "$W/should-not-exist"
log "upgrade OK"
