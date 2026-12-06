# Benchmarks

`make benchmark` (= `scripts/benchmark.sh`) runs the TVK/1 §11 performance
profile and is **resumable** (completed runs are skipped). Overrides:
`VALS`, `WANS` (`rtt/loss` pairs), `RATES`, `DUR`, `SENDERS`, `L2`, `RUN_ID`.

| Dimension | Values |
|---|---|
| Validators | 4, 8, 16, 32 — >4 reached via the protocol's own **stake transition** (extra validators register, are funded, bond 1 PQN each; equal weights; active from the next epoch). No benchmark-only manifest. |
| WAN | localhost; 20 / 80 / 150 ms RTT × 0 / 1 % loss — **application-layer emulation** in `pqn-node` (`--emulate-rtt-ms`, `--emulate-loss-pct`): per-frame one-way delay rtt/2 in TCP order; "loss" = retransmission stall of max(200 ms, 2·RTT). Not kernel netem (Docker unavailable on the host during the run). |
| Offered L1 load | 1, 10, 25, 50, 100 TPS × 600 s each, 1-atom payments between 800 single-suite (SLH-DSA-SHA2-256f) sender accounts, submitted round-robin to the 4 genesis validators' APIs |
| L2 | 1, 8, 32, 128 independent channels × 200 updates, every update = 2 signatures + 2 verifications, over local TCP between party threads |

Per run (`results/<run>/<config>/rate<R>/`): `txs.csv` (every offered tx:
offer time, HTTP code, finalized height/time, latency), `timeseries.csv`
(per-second mempool backlog, height, CPU %, RSS), `blocks.csv` (commit time,
txs, bytes), `summary.json` (counts, offered/admitted/finalized TPS,
p50/p95/p99, block interval, backlog slope over the last 5 minutes, network
bytes, storage growth, CPU, the stable-load criterion verdict, hardware,
versions, seed, methodology). `REPORT.md` and `l1_summary.csv` aggregate.

**Latency methodology**: offer→final = commit wall-clock of the block containing
the tx (recorded by the first node at commit) minus the scheduled offer time.
**Finality** = inclusion in a block with a verified QC. Nothing bypasses
verification; block caps and signature requirements are unchanged.

**Stable-load criterion** (§11): mempool backlog slope ≤ 0.05 tx/s over the
last 5 minutes, ≥ 99 % of offered finalized, p95 < 5 s.

**Hardware / power boundary**: one Apple M4 Max (14 cores, 36 GB) runs every
validator, the load generator and the samplers. Validators are *virtual*
nodes, not independent operators. Energy is **UNMEASURED** (no wall meter;
`powermetrics` needs root): `energy_model.py` models it from measured CPU use
and states every assumption.
