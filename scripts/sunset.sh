#!/usr/bin/env bash
# make sunset (TVK/2, own 4-validator network): what happens when a signature
# family is declared broken.
#  1. Sunset of ML-DSA-44 (suite 3) needs a quorum of validator ANCHOR (SLH-DSA) keys;
#     two signers are not enough.
#  2. After the sunset: everyday suite-3 spends are rejected; an account with a
#     recovery commitment moves to new keys with its offline SLH-DSA recovery key;
#     an account without one stays frozen; a hybrid (SLH-DSA AND ML-DSA-65) account
#     keeps working; new suite-3 registrations are refused.
#  3. Sunset of ML-DSA-87 (suite 5, the vote keys): consensus keeps finalizing with
#     validators signing votes with their SLH-DSA anchor keys (slower, still safe).
#  4. Both hash-based suites can never be sunset.
export DEVNET="${PQN_DATA:-$HOME/.pureqoin-data}/devnet-sunset"
export P2P_BASE=34600 HTTP_BASE=35600 HEARTBEAT_MS=3000
source "$(dirname "$0")/common.sh"
ensure_built
EVID="${EVID:-$ROOT/evidence/latest}"; mkdir -p "$EVID"; rm -f "$EVID/sunset.json"
"$ROOT/scripts/bootstrap.sh" >/dev/null
"$ROOT/scripts/devnet.sh" start >/dev/null
trap '"$ROOT/scripts/devnet.sh" stop >/dev/null 2>&1 || true' EXIT
wait_height 0 2 120
mkdir -p "$W"
V=("$DEVNET"/v{0,1,2,3}/key)
mk() { pqn keygen --out "$W/$1" "${@:2}" >/dev/null; pqn --wallet "$W/$1" register --wait >/dev/null; pqn --wallet "${V[0]}" send --to "$(idof "$W/$1")" --amount 1PQN --wait >/dev/null; }
log "accounts: erin (ML-DSA-44 + recovery), gina (ML-DSA-44, no recovery), frank (hybrid SLH-DSA-SHAKE-256s AND ML-DSA-65)"
mk erin --suites 3 --recovery-out "$W/erin-recovery"
mk gina --suites 3
mk frank --suites 2,4
TO=$(idof "${V[1]}")

log "sunset of suite 3 with only 2 of 4 anchor-key signatures must be rejected"
expect_reject sunset-below-quorum pqn --wallet "${V[3]}" sunset --suite 3 --signer "${V[0]}" --signer "${V[1]}"
log "sunset of suite 3 (ML-DSA-44) signed by 3 of 4 validators' SLH-DSA anchor keys"
R=$(pqn --wallet "${V[3]}" sunset --suite 3 --signer "${V[0]}" --signer "${V[1]}" --signer "${V[2]}" --wait); echo "$R"; fact sunset sunset_suite3 "$R"
curl -sf "$(api 0)/v1/status" | python3 -I -c "import json,sys;print('sunset suites:',json.load(sys.stdin)['sunset'])"

expect_reject erin-everyday-key-after-sunset pqn --wallet "$W/erin" send --to "$TO" --amount 1000
expect_reject gina-frozen-no-recovery pqn --wallet "$W/gina" send --to "$TO" --amount 1000
pqn --wallet "$W/frank" send --to "$TO" --amount 1000 --wait >/dev/null && echo "frank (hybrid) still spends: the SLH-DSA half carries the security"
rm -rf "$W/newbie"; pqn keygen --out "$W/newbie" --suites 3 >/dev/null
expect_reject register-sunset-suite pqn --wallet "$W/newbie" register
log "erin recovers with her offline SLH-DSA key to a hybrid policy (SLH-DSA-SHAKE-256s AND ML-DSA-65)"
mv "$W/erin" "$W/erin-old"; mkdir -p "$W/erin"
R=$(pqn --wallet "$W/erin" recover --recovery "$W/erin-recovery" --to 2,4 --wait | tail -1); echo "$R"; fact sunset erin_recovered "$R"
pqn --wallet "$W/erin" send --to "$TO" --amount 1000 --wait >/dev/null && echo "erin spends again"
for n in erin gina frank; do
  curl -sf "$(api 2)/v1/account/$(idof "$W/$n")" | python3 -I -c "import json,sys;d=json.load(sys.stdin);print('$n', d['suites'], 'live' if d['policy_live'] else 'FROZEN', d['liquid'])"
done

log "sunset of suite 5 (ML-DSA-87 vote keys): validators fall back to SLH-DSA anchor keys"
H0=$(status_of 0 | jget "['height']")
R=$(pqn --wallet "${V[3]}" sunset --suite 5 --signer "${V[0]}" --signer "${V[1]}" --signer "${V[2]}" --wait); echo "$R"; fact sunset sunset_suite5 "$R"
H1=$(status_of 0 | jget "['height']")
wait_height 0 $((H1 + 4)) 180
pqn --wallet "$W/frank" send --to "$TO" --amount 1000 --wait >/dev/null && echo "payments still finalize"
H2=$(status_of 0 | jget "['height']")
curl -sf "$(api 1)/v1/block/$H2" | python3 -I -c "
import json,sys
d=json.load(sys.stdin); suites=sorted({w[0] for v in d['qc'] for w in v[5]})
print('block',d['height'],'QC signed with suites',suites,'(1,2 = SLH-DSA)')
assert suites==['1','2'], 'expected hash-based vote signatures after the sunset'"
fact sunset consensus_after_vote_sunset "\"block $H2 QC signed with SLH-DSA suites 1,2\""

log "the last hash-based suite can never be sunset"
pqn --wallet "${V[3]}" sunset --suite 2 --signer "${V[0]}" --signer "${V[1]}" --signer "${V[2]}" --wait >/dev/null
expect_reject sunset-both-hash-suites pqn --wallet "${V[3]}" sunset --suite 1 --signer "${V[0]}" --signer "${V[1]}" --signer "${V[2]}"
curl -sf "$(api 0)/v1/status" | python3 -I -c "import json,sys;d=json.load(sys.stdin);print('final: height',d['height'],'sunset',d['sunset'],'anchored',d['anchored_height'])"
log "export this chain (vote-suite sunset, SLH-DSA QCs) and verify it"
# Exported to the evidence folder; the committed fixture fixtures/chain-sample-tvk2-sunset
# is a frozen earlier export (regenerate deliberately with SUNSET_FIXTURE=1).
OUTX="$EVID/chain-sunset"; [ "${SUNSET_FIXTURE:-0}" = 1 ] && OUTX="$ROOT/fixtures/chain-sample-tvk2-sunset"
rm -rf "$OUTX"
pqn export --out "$OUTX" --genesis "$DEVNET/genesis.json" >/dev/null
R=$("$PQN" verify "$OUTX"); echo "$R" | cut -c1-200; fact sunset chain_verify "$R"
"$ROOT/scripts/devnet.sh" stop >/dev/null
safe_rm_devnet
log "sunset OK"
