#!/usr/bin/env bash
# make mining (TVK/2): useful work with a purpose, no hashing race.
#  1. sum-v1  — real NOAA Mauna Loa CO2 aggregation; wrong / substituted / duplicate claims rejected.
#  2. sat-v1  — hard-to-find, cheap-to-check search (planted 4-SAT); the chain checks the
#               assignment itself; a wrong assignment is rejected.
#  3. infer-v1 — real open-weight model inference (SmolLM2-135M-Instruct, Apache-2.0) with a
#               collateral and a spot-checking verifier: honest worker paid, cheating worker
#               caught by a teacher-forced check and loses its collateral; an unsampled job
#               pays without verification (shows the sampling economics).
source "$(dirname "$0")/common.sh"
ensure_built; ensure_devnet
rm -f "$EVID/mining.json" "$EVID/worker-metrics.jsonl"
MODEL="${PQN_MODEL:-${PQN_DATA:-$HOME/.pureqoin-data}/models/smollm2-135m-instruct}"
ROWS="$ROOT/fixtures/jobs/co2-mlo-2015-2024.rows.json"
SPONSOR="$DEVNET/v1/key"
WK="$BIN/pqn-worker"
wait_height 0 2 120
mkdir -p "$W"
for n in worker mallory verifier cheater; do rm -rf "$W/$n"; pqn keygen --out "$W/$n" --suites 3 >/dev/null; done
WORKER=$(idof "$W/worker"); MAL=$(idof "$W/mallory"); VER=$(idof "$W/verifier"); CHEAT=$(idof "$W/cheater")
log "register worker, mallory, verifier, cheater (ML-DSA-44 everyday keys)"
for n in worker mallory verifier cheater; do pqn --wallet "$W/$n" register --wait >/dev/null; done
log "sponsor funds fee stipends and inference collateral"
pqn --wallet "$SPONSOR" send --to "$WORKER" --amount 0.2PQN --wait >/dev/null
pqn --wallet "$SPONSOR" send --to "$MAL" --amount 5000 --wait >/dev/null
pqn --wallet "$SPONSOR" send --to "$VER" --amount 5000 --wait >/dev/null
pqn --wallet "$SPONSOR" send --to "$CHEAT" --amount 0.2PQN --wait >/dev/null

log "1/3 sum-v1: 120 monthly CO2 means, reward 0.4 PQN + 0.1 PQN bootstrap pool match"
J=$(pqn --wallet "$SPONSOR" job open --worker "$WORKER" --rows "$ROWS" --reward 0.4PQN --matching 0.1PQN --deadline-s 600 --wait)
JOB=$(echo "$J" | jget "['txid']"); fact mining sum_job_open "$J"
expect_reject substituted-worker pqn --wallet "$W/mallory" job work --job "$JOB"
expect_reject wrong-result pqn --wallet "$W/worker" job work --job "$JOB" --force-result 120,1,2,3
"$WK" --node "$(api 0)" --wallet "$W/worker" --metrics "$EVID/worker-metrics.jsonl" run --once | tee "$EVID/worker-sum.json"
EXP=$(python3 -I -c "import json;print(','.join(json.load(open('$ROOT/fixtures/jobs/co2-mlo-2015-2024.provenance.json'))['expected_sum_v1']))")
expect_reject duplicate-claim pqn --wallet "$W/worker" job work --job "$JOB" --force-result "$EXP"

log "2/3 sat-v1: planted 4-SAT, 1500 variables, 12000 clauses (search: seconds; on-chain check: one linear scan)"
CNF="$DEVNET/job-4sat.cnf"
"$WK" sat-gen --k 4 --n 1500 --ratio 800 --seed 11 --out "$CNF" | tee "$EVID/sat-instance.json"
J=$(pqn --wallet "$SPONSOR" job open-sat --worker "$WORKER" --cnf "$CNF" --reward 0.3PQN --deadline-s 600 --wait)
SJOB=$(echo "$J" | jget "['txid']"); fact mining sat_job_open "$J"
ZERO=$(python3 -I -c "print('00'*((1500+7)//8))")
expect_reject wrong-assignment pqn --wallet "$W/worker" job work --job "$SJOB" --force-result "$ZERO"
"$WK" --node "$(api 0)" --wallet "$W/worker" --metrics "$EVID/worker-metrics.jsonl" run --once | tee "$EVID/worker-sat.json"

log "3/3 infer-v1: open-weight model inference with collateral and spot checks"
[ -f "$MODEL/model.safetensors" ] || { echo "model bundle missing at $MODEL (see docs/USEFUL-WORK.md)"; exit 1; }
MID=$("$WK" --model "$MODEL" model-id)
P=$("$WK" --model "$MODEL" tokenize "Explain in two sentences why renewable energy matters.")
echo "model bundle $MID"; fact mining model_bundle "\"$MID\""
"$WK" --node "$(api 0)" --wallet "$W/verifier" --model "$MODEL" --metrics "$EVID/worker-metrics.jsonl" verify >"$DEVNET/verifier.log" 2>&1 &
VPID=$!
trap 'kill $VPID 2>/dev/null || true' EXIT
open_infer() { # worker check_ppm
  pqn --wallet "$SPONSOR" job open-infer --worker "$1" --verifier "$VER" --model "$MID" --prompt "$P" --max-tokens 48 \
    --check-ppm "$2" --reward 0.5PQN --collateral 0.1PQN --verify-fee 0.05PQN --deadline-s 900 --wait | jget "['txid']"
}
job_gone() { # job: wait until settled (deleted from state)
  for _ in $(seq 1 120); do curl -sf "$(api 0)/v1/jobs" | grep -q "$1" || return 0; sleep 1; done; echo "job $1 not settled"; exit 1
}
b0=$(bal "$WORKER"); s0=$(bal "$(idof "$SPONSOR")")
IJ1=$(open_infer "$WORKER" 1000000); echo "honest job (always checked): $IJ1"
"$WK" --node "$(api 0)" --wallet "$W/worker" --model "$MODEL" --metrics "$EVID/worker-metrics.jsonl" run --once | tee "$EVID/worker-infer-honest.json"
job_gone "$IJ1"
b1=$(bal "$WORKER")
echo "honest worker: $b0 -> $b1 atoms (expected +0.5 PQN reward - 2 fees; collateral returned)"
[ "$((b1 - b0))" = $((50000000 - 2000)) ] || { echo "FAIL honest payout"; exit 1; }
c0=$(bal "$CHEAT")
IJ2=$(open_infer "$CHEAT" 1000000); echo "cheating job (always checked): $IJ2"
"$WK" --node "$(api 0)" --wallet "$W/cheater" --model "$MODEL" --metrics "$EVID/worker-metrics.jsonl" run --once --cheat | tee "$EVID/worker-infer-cheat.json"
job_gone "$IJ2"
c1=$(bal "$CHEAT")
echo "cheating worker: $c0 -> $c1 atoms (expected: collateral 0.1 PQN lost, no reward, 2 fees)"
[ "$((c0 - c1))" = $((10000000 + 2000)) ] || { echo "FAIL cheat penalty"; exit 1; }
IJ3=$(open_infer "$WORKER" 0); echo "unsampled job (check_ppm 0): $IJ3"
"$WK" --node "$(api 0)" --wallet "$W/worker" --model "$MODEL" --metrics "$EVID/worker-metrics.jsonl" run --once | tee "$EVID/worker-infer-unsampled.json"
job_gone "$IJ3"
kill $VPID 2>/dev/null || true
grep '"role":"verifier"' "$EVID/worker-metrics.jsonl" | tee "$EVID/verifier-verdicts.jsonl"
python3 -I - "$EVID/worker-metrics.jsonl" "$EVID/mining.json" <<'PY'
import json,sys
rows=[json.loads(l) for l in open(sys.argv[1]) if l.strip()]
d=json.load(open(sys.argv[2]))
d["executors"]=[{k:r.get(k) for k in ("role","executor","exec_ms","exec_cpu_ms","verdict","reason","verify_ms","verify_cpu_ms","finalized_height","detail")} for r in rows]
d["rejections"]=["substituted-worker","wrong-result","duplicate-claim","wrong-assignment"]
d["inference"]={"honest":"paid after passing the teacher-forced check","cheater":"failed the check, collateral to sponsor","unsampled":"paid without a check (check_ppm 0)",
 "note":"spot checks are probabilistic and economically enforced, not a cryptographic proof of computation"}
json.dump(d,open(sys.argv[2],"w"),indent=1)
PY
log "mining OK"
