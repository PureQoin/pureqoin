#!/usr/bin/env bash
# make mining: register a zero-balance worker, sponsor stipend, open a real
# sum-v1 job over public NOAA CO2 rows (bootstrap pool match), worker computes
# and independently verifies, claim pays reward+match; wrong / duplicate /
# substituted-worker claims are rejected.
source "$(dirname "$0")/common.sh"
ensure_built; ensure_devnet
rm -f "$EVID/mining.json"
ROWS="$ROOT/fixtures/jobs/co2-mlo-2015-2024.rows.json"
SPONSOR="$DEVNET/v1/key"
wait_height 0 2 120
mkdir -p "$W"
pqn keygen --out "$W/worker" --suites 1 >/dev/null; WORKER=$(idof "$W/worker")
[ -d "$W/mallory" ] || pqn keygen --out "$W/mallory" --suites 1 >/dev/null; MAL=$(idof "$W/mallory")
log "register worker (zero funds) and mallory"
pqn --wallet "$W/worker" register --wait >/dev/null
pqn --wallet "$W/mallory" register --wait >/dev/null || true
log "sponsor sends fee stipends (E-06 procedure)"
pqn --wallet "$SPONSOR" send --to "$WORKER" --amount 5000 --wait >/dev/null
pqn --wallet "$SPONSOR" send --to "$MAL" --amount 5000 --wait >/dev/null
POOL0=$(status_of 0 | jget "['pool']")
log "open job: 120 monthly CO2 means, reward 0.4 PQN + 0.1 PQN pool match"
J=$(pqn --wallet "$SPONSOR" job open --worker "$WORKER" --rows "$ROWS" --reward 0.4PQN --matching 0.1PQN --deadline-blocks 300 --wait)
echo "$J"; JOB=$(echo "$J" | jget "['txid']"); fact mining job_open "$J"
log "substituted worker (mallory) claim must be rejected"
expect_reject substituted-worker pqn --wallet "$W/mallory" job work --job "$JOB"
log "wrong result must be rejected"
expect_reject wrong-result pqn --wallet "$W/worker" job work --job "$JOB" --force-result 120,1,2,3
log "worker computes (allowlisted sum-v1), self-verifies, claims"
"$BIN/pqn-worker" --node "$(api 0)" --wallet "$W/worker" --once --metrics "$EVID/worker-metrics.jsonl" | tee "$EVID/worker-run.json"
WB=$(bal "$WORKER" 3)
echo "worker finalized balance: $WB atoms (stipend 5000 - fee 1000 + 50000000)"
[ "$WB" = 50004000 ] || { echo FAIL; exit 1; }
fact mining worker_balance "\"$WB\""
fact mining expected_result "$(python3 -I -c "import json;print(json.dumps(json.load(open('$ROOT/fixtures/jobs/co2-mlo-2015-2024.provenance.json'))['expected_sum_v1']))")"
log "duplicate claim must be rejected"
EXP=$(python3 -I -c "import json;print(','.join(json.load(open('$ROOT/fixtures/jobs/co2-mlo-2015-2024.provenance.json'))['expected_sum_v1']))")
expect_reject duplicate-claim pqn --wallet "$W/worker" job work --job "$JOB" --force-result "$EXP"
fact mining rejections '["substituted-worker","wrong-result","duplicate-claim"]'
log "mining OK"
