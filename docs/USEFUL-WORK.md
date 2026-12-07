# Useful work in PureQoin TVK/2

Earning PQN without a hashing race: a sponsor escrows a reward for one reserved worker; the
work is checked; the reward is released once. Work never grants voting power. Normative
rules: `docs/PROTOCOL-TVK2.md` T8.

## Three job classes

| Task | What it is | How it is checked | Cost of checking |
|---|---|---|---|
| `sum-v1` | Aggregate labelled public data (demo: 120 monthly NOAA Mauna Loa CO₂ means) | The chain recomputes it | Trivial |
| `sat-v1` | Find an assignment for a SAT formula (scheduling, verification, combinatorial search) | The chain checks every clause | One linear scan (~1 ms) vs seconds to minutes of search |
| `infer-v1` | Run a pinned open-weight model on a public prompt (greedy decoding) | A bonded verifier re-scores a sampled fraction of jobs in one teacher-forced pass; failing work loses its collateral | ≈ 0.9× of one generation on one CPU core; ×check rate on average |

Measured on Apple M4 Max (one machine; see `RESULTS.md`):

* **SAT**: planted 4-SAT, 1500 variables — ratio 8.0 solved by WalkSAT in ~1–4 s, ratio 8.5
  in ~57 s; the on-chain check is a single pass over ≤ 262144 literals.
* **Inference** (SmolLM2-135M-Instruct, 90 output tokens): generation 1.9 s (8 threads),
  teacher-forced check 0.42 s wall; on one core the check costs 0.92× of generation compute.
  With `check_ppm` = 100000 (10 %) the average verification overhead is ≈ 9 %.
* An honest output re-scores with a logit gap of exactly 0 (the runtime is deterministic);
  one tampered token trails the best logit by ~28 and fails.

## What "verified" means for inference

It is **probabilistic, economically enforced** verification, not a cryptographic proof that a
model ran. A worker that cheats is caught with probability `check_ppm / 10^6` per job and
then loses its collateral. Cheating is unprofitable on average when
`check_ppm/10^6 × collateral > expected gain from cheating`. A dishonest verifier can still
lie: verifiers are designated per job (distinct from worker and sponsor) and are themselves
a trust assumption in TVK/2. Prompts and outputs are public: no confidential workloads.

## Green, measured

* No duplicated work except the sampled checks; no competition between workers.
* Runs on existing hardware (the demo model runs on a laptop CPU).
* Energy is **not** measured by the protocol. `pqn-worker` emits per-job CPU time and wall
  time; whole-machine energy must be measured with a wall meter (see `RESULTS.md` for what
  has and has not been measured).

## Model bundle

The demo uses SmolLM2-135M-Instruct (Apache-2.0) in safetensors format. It is not stored
in this repository.

```sh
mkdir -p ~/.pureqoin-data/models/smollm2-135m-instruct && cd ~/.pureqoin-data/models/smollm2-135m-instruct
for f in config.json tokenizer.json model.safetensors; do
  curl -sSLO https://huggingface.co/HuggingFaceTB/SmolLM2-135M-Instruct/resolve/main/$f
done
cd -; target/release/pqn-worker --model ~/.pureqoin-data/models/smollm2-135m-instruct model-id
```

The bundle ID is `H(["model", sha512(model.safetensors), sha512(tokenizer.json),
"pqn-llama-f32-greedy-v1"])`. Files used in our runs (SHA-256):
`model.safetensors` `5af571cbf074e6d21a03528d2330792e532ca608f24ac70a143f6b369968ab8c`,
`tokenizer.json` `9ca9acddb6525a194ec8ac7a87f24fbba7232a9a15ffa1af0c1224fcd888e47c`,
`config.json` `8eb740e8bbe4cff95ea7b4588d17a2432deb16e8075bc5828ff7ba9be94d982a`.
Override the location with `PQN_MODEL=/path make mining`.

## Running a worker or verifier

```sh
pqn-worker --node http://127.0.0.1:27600 --wallet W --model M run      # accept, compute, claim
pqn-worker --node http://127.0.0.1:27600 --wallet V --model M verify   # check sampled jobs, submit verdicts
pqn-worker --model M bench-infer "Explain why the sky is blue." --max-tokens 64
```
