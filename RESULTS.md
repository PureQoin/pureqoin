# Results — PureQoin TVK/2

Protocol: TVK/2 2.0.0-rc1 (`docs/PROTOCOL-TVK2.md`, on top of the frozen TVK/1 text
`docs/PROTOCOL.md`). Host: Apple M4 Max (14 cores, 36 GB), macOS (Darwin 25.5), OpenSSL
3.6.4, Rust 1.100.1, Go 1.26.1, Python 3.14.3. **All network nodes ran on this one machine**
(separate processes, keys, ports and data directories; **not** independent operators). WAN
profiles are application-layer emulation. Evidence: [`evidence/2026-12-08/`](evidence/2026-12-08/)
(SHA-256 manifest inside, logs of every run in `logs/`). TVK/1 results:
[`docs/RESULTS-TVK1.md`](docs/RESULTS-TVK1.md), [`evidence/2026-12-07/`](evidence/2026-12-07/), git tag `tvk1-final`.

**Scores are self-assessed and PROVISIONAL**: no independent human or third-party review has
been performed. Gold is not claimed: the two-client technical gate passes again for TVK/2, but
gold also needs independent reviews.

## The three goals: verdict

| Goal | Verdict on one machine | Key evidence | What one machine cannot show |
|---|---|---|---|
| **1. Cryptocurrency evolves with cryptography** | **Met (demonstrated end to end)** | Two NIST families with separate roles; hybrid rotation; lost-key recovery with an offline SLH-DSA key; sunset of ML-DSA-44 by an anchor-key quorum (2-of-4 refused); frozen vs. recovered vs. hybrid accounts behave as designed; vote-suite sunset with consensus continuing on SLH-DSA QCs; the last hash suite cannot be sunset (`make upgrade`, `make sunset`) | Governance of who may trigger a sunset; real cryptanalytic events |
| **2. Mining is green and has a purpose** | **Met for purpose; green is modeled, not metered** | No hashing race; real work paid: NOAA CO₂ aggregation, planted 4-SAT search checked on chain, real open-weight model inference (SmolLM2-135M) with collateral and teacher-forced spot checks: honest worker paid, cheating worker caught and slashed (`make mining`); verification overhead ≈ 9 % at a 10 % check rate; modeled ≈ 11–17 W for the whole 4-validator network | Wall-meter energy; real customer demand; verifier honesty is a trust assumption |
| **3. Payments on par with instant banking** | **Met at 1,000 TPS on localhost (60 s smoke runs); WAN and larger sets: full matrix running** | 988 TPS finalized at 1,000 offered, all 60,000 admitted, p95 finality 1.46 s; 99 TPS with p95 0.94 s; channels 9,000–13,000 conditional updates/s; routed payments 372/s per thread | Real internet latency and loss; independent hardware; sustained multi-hour load at full rate |

Decentralization: TVK/2 lowers the cost of running a validator by one to two orders of
magnitude compared with TVK/1 (14 KB instead of 479 KB per quorum certificate, ≈ 3.5 KB per
payment per node, ≈ 0.1 GB/day idle instead of ≈ 23 GB/day). The protocol supports up to 32
stake-weighted validators with a one-third cap. Actual decentralization requires independent
operators and fair distribution, which this project has not tested.

## Headline evidence (TVK/2)

| Requirement | Result | Evidence |
|---|---|---|
| Zero supply, time-based issuance | supply 0 at genesis; each block adds exactly min(Δt, 60 s) × 1 PQN/s; two nodes agree at every height | `demo.json` |
| Everyday ML-DSA payment, two finality levels | ML-DSA-44 account with an SLH-DSA recovery commitment registered; 1.5 PQN payment **final** in its block (3 ML-DSA-87 precommits), then **anchored** by an SLH-DSA certificate | `demo.json` |
| Genuine signatures, independent KATs | NIST ACVP: ML-DSA-44/65/87 (keyGen 12, sigGen 36, sigVer 12 pass + 18 reject) and SLH-DSA (108 vectors) through OpenSSL; Go client: all 345 ML-DSA ACVP cases + 108 SLH-DSA through CIRCL | `core/tests/kat.rs`, `fixtures/kat/`, Go repo |
| Key evolution and recovery | ML-DSA-44 → hybrid SLH-DSA-SHAKE-256s AND ML-DSA-65 rotation; old key refused; lost everyday key replaced via the offline recovery key; recovery commitment rotated only with the old recovery key | `upgrade.json` |
| Sunset drill (own network) | 2-of-4 sunset refused; ML-DSA-44 sunset by 3-of-4 anchor keys; suite-3 spends and registrations refused; recovered account spends; account without recovery frozen; hybrid unaffected; ML-DSA-87 sunset → QCs signed with SLH-DSA suites 1,2; sunset of both hash suites refused | `sunset.json`, `fixtures/chain-sample-tvk2-sunset/` |
| Useful work | sum-v1 over 120 NOAA CO₂ means (wrong, substituted, duplicate claims rejected); sat-v1 planted 4-SAT, 1,500 vars × 12,000 clauses solved in ≈ 1 s by WalkSAT, wrong assignment rejected by the chain; infer-v1 with SmolLM2-135M-Instruct: honest claim passes a teacher-forced check (gap 0) and is paid; tampered output fails (gap ≈ 28) and loses 0.1 PQN collateral; unsampled job paid without check | `mining.json`, `worker-metrics.jsonl`, `verifier-verdicts.jsonl` |
| Inference verification cost | 90-token generation 1.9 s (8 threads) vs. check 0.42 s; on one core the check costs 0.92 × the generation compute | `logs/inference-bench.log` |
| Channels and routing | 8 channels × 200 updates (ML-DSA-44): ≈ 9,000 updates/s, ack p50 0.8 ms; stale close challenged, early settle and stale re-challenge refused; 499 routed payments A→hub→B, last one settled on chain by a preimage reveal; totals exact | `scale.json`, `hops.json` |
| Fault suite (own network) | 3/4 finalize; 2/4 halt; restart + sync; 2/2 partition halts then heals to one block id; SIGKILL mid-height restore, 0 equivocations; late join replays to the same root; forged/insufficient/duplicate-signer QC, tampered block, future block refused; malformed/oversize/zero/wrong-chain/pre-hello frames disconnect; overflow, unknown-suite, short ML-DSA signature, TVK/1-version and two-lattice-policy transactions refused; equivocation detected → evidence recorded | `faults.json` |
| Independent verification | Python verifier (stdlib + ctypes libcrypto; written from documents only) and Rust replay agree on root, supply and anchored height for the live devnet and all three fixtures | `verify.json`, `verifier/` |
| **Second full client (gold gate, TVK/2)** | 2 Rust + 2 Go validators on one genesis (byte-identical from both CLIs); blocks 1–8 identical on all nodes, every QC signed by both clients, 4 Go-led and 4 Rust-led rounds; anchor certificates signed by validators of both clients; transactions cross-submitted finalize; killing a Go or a Rust validator leaves 3/4 finalizing; exports from **each** client verified identically by the Rust, Go and Python verifiers | `interop.json`, `interop-blocks.json`, `interop-anchors.json` |
| Crypto audit | no TLS/ECC/RSA crates; only the five registry algorithm names reach OpenSSL | `logs/crypto-audit.log` |

## Tests

| Suite | Count | Result |
|---|---|---|
| Rust unit (codec, crypto incl. sunset liveness, state, SAT) | 14 | pass |
| NIST ACVP KATs + timing | 3 tests (SLH-DSA 108 vectors; ML-DSA 78 vectors) | pass |
| Ledger conformance (real signatures) | 9 (issuance by time, halving, ML-DSA payments and policy rules, rotate/recover, sunset + vote fallback, anchors, sum/sat/infer jobs, hash-locked channels, stake transition + slashing) | pass |
| Consensus model (bounded, randomized) | 5 (+1 debug ignored) | pass; 0 agreement violations |
| Fuzz / state machine | 2 (codec mutations; 40-block random streams + replay) | pass |
| Python verifier (independent) | 71 (synthetic chain covering all 20 tx kinds, targeted rejections, three fixtures, tamper tests) | pass |
| Go client (independent) | 31 test functions incl. a 4-process devnet, a live suite-5 sunset network, fixture replays | pass (reported by that team) |
| Fault suite (`make faults`) | 10 scenarios | pass |
| Interop (`make interop`) | 16 checks | pass |
| Sunset drill (`make sunset`) | 12 checks | pass |

## Performance

### L1, 4 validators, localhost, 60 s smoke runs (`benchmarks/results/tvk2-smoke/`)

| offered TPS | finalized TPS | admitted/offered | p50 / p95 / p99 ms | block interval p50 | node data after run |
|---:|---:|---:|---|---:|---:|
| 100 | 99.03 | 6,000 / 6,000 | 607 / 941 / 975 | 741 ms | 66 MB |
| 500 | 497.04 | 30,000 / 30,000 | 728 / 1,104 / 1,140 | 840 ms | 155 MB |
| 1,000 | 988.15 | 60,000 / 60,000 | 989 / 1,461 / 1,517 | 1,045 ms | 258 MB |

Node data includes the ≈ 47 MB setup chain (3,000 funded senders); growth is ≈ 3.5 KB per
payment per node. The §11 "stable" label needs ≥ 5-minute runs; these 60 s runs are not labeled
stable. The full matrix (4/8/16/32 validators × WAN profiles × 100/500/1,000 TPS, 10-minute runs,
disk-safe) runs into `benchmarks/results/tvk2-20261208/`; this section is updated when it completes.

Comparison with TVK/1 (same machine): TVK/1 finalized ≈ 10 TPS stable at 20 ms RTT and ≈ 50 TPS
with p95 6.5 s on localhost; blocks took ≥ 3.1 s; a quorum certificate was 479 KB; idle storage
was ≈ 23 GB per node per day.

### L2 (conditional, not L1 finality)

| channels | updates | aggregate updates/s | ack p50 / p95 ms |
|---:|---:|---:|---|
| 1 | 200 | 1,348 | 0.7 / 1.2 |
| 8 | 1,600 | 9,082 | 0.8 / 1.5 |
| 32 | 6,400 | 12,435 | 2.3 / 3.2 |
| 128 | 25,600 | 13,459 | 2.6 / 7.7 |
| multi-hop A→hub→B | 2,000 | 372 payments/s (one thread; 4 joint states each) | 2.6 / 3.6 |

### Signature costs (OpenSSL 3.6.4, one core, incl. key load)

| suite | sign | verify | signature | public key |
|---|---:|---:|---:|---:|
| ML-DSA-44 | 0.26 ms | 0.05 ms | 2,420 B | 1,312 B |
| ML-DSA-65 | 0.40 ms | 0.08 ms | 3,309 B | 1,952 B |
| ML-DSA-87 | 0.46 ms | 0.12 ms | 4,627 B | 2,592 B |
| SLH-DSA-SHA2-256f | 28.6 ms | 0.63 ms | 49,856 B | 64 B |
| SLH-DSA-SHAKE-256s | 526 ms | 0.79 ms | 29,792 B | 64 B |

## Energy (UNMEASURED — modeled)

No wall meter was available. `benchmarks/energy_model.py` models whole-host power from measured
CPU utilization (7 W idle + 4.5 W per busy core): the whole 4-validator network on one host drew
a modeled ≈ 10.8 W at 100 TPS and ≈ 16.5 W at 1,000 TPS, i.e. ≈ 0.000005 Wh per finalized
payment on this host, or ≈ 0.00003 Wh per payment for four separate 30 W mini-PCs. Reference
allocations (whitepaper method, historical volumes): Ethereum ≈ 3.35 Wh/tx, Bitcoin ≈ 733 kWh/tx.
These are accounting scenarios at tiny scale, not evidence of equivalent security,
decentralization or service. A green claim requires metering: a wall meter (≈ €20) on the host
during `make benchmark` and `make mining` would replace this model.

## Self-assessed scorecard (PROVISIONAL)

| Criterion | Max | TVK/1 | TVK/2 | Notes |
|---|---:|---:|---:|---|
| Encoding / independent crypto verification | 15 | 14 | 14 | three decoders; ACVP KATs for both families in two libraries; fuzz |
| Distributed consensus / zero-supply issuance | 20 | 18 | 18 | 4 processes, partition/restart/crash, anchors; bounded model only |
| Useful work / first earned coins | 15 | 13 | 14 | real data, SAT and real model inference with economic verification; energy unmeasured |
| Cryptographic evolution / offline custody | 15 | 13 | 15 | two families, recovery keys, sunset drill incl. consensus fallback |
| Scaling / channels / performance | 15 | 9 | 13 | ≈ 1,000 TPS localhost smoke, p95 < 1.5 s; routed channels; WAN matrix pending |
| Interoperability / reproducibility | 10 | 10 | 10 | independent verifier + second full client, TVK/2 gold gate |
| Energy and economics | 5 | 2 | 2 | modeled only, labeled unmeasured |
| UX / documentation / security disclosure | 5 | 4 | 4 | CLI, explorer, docs, threat model, errata |
| **Total** | 100 | **83** | **90 (provisional)** | |

**Critical gates** — none observed: no counterfeit issuance (supply invariant checked every block
by three code paths), no supply mismatch, no invalid authorization accepted, no conflicting
finalized blocks (fault, interop and sunset suites), no ignored failing tests, no fabricated
benchmarks (raw CSVs), no hidden crypto fallback (audit), no leaked private keys (gitignore,
manifest refusal check, chain data kept outside the repository).

## Known limitations and deviations

* Single physical host; WAN conditions are application-layer emulation; no independent operators.
* Energy modeled, not metered.
* Inference verification trusts the designated verifier; check seeds can be biased by the claim
  block's proposer; prompts are public; the runtime supports one model architecture.
* Planted SAT instances demonstrate the find/check asymmetry, not the value of a real workload.
* Weak-subjectivity checkpoints, snapshot import and witness pruning below anchors are not implemented.
* Go client: no automatic evidence submission; its CLI covers register, pay, bond, unbond and validator keys.
* Found and fixed during TVK/2 work: sunset certificates exceeded the transaction size limit (E-21);
  settle could race a hash-lock reveal (E-28); a sponsor could be its own verifier (E-29); a
  vote-suite sunset froze the validator set (E-30) and blocked new validator keys (E-33). The last
  four were found by the independent Python verifier team. A node performance bug (the full state
  was re-hashed on every incoming transaction) throttled admission to ≈ 8 tx/s until fixed.
* This Mac's `~/Documents` is synced by iCloud Drive. Generated chain data and models now live in
  `~/.pureqoin-data` by default (`PQN_DATA`), outside the repository.

## 60 Dev Minutes tracking (TVK/2 phase)

| Item | Value |
|---|---|
| Decision | 2026-12-08: owner approved TVK/2 ("if the goals are met and it is still decentralized and post-quantum safe, update the whole shebang") |
| Milestones (NZDT, from file timestamps) | 08:54 design proposal · 09:05 TVK/2 spec draft · 09:18 model bundle downloaded · 09:32 first TVK/2 devnet + demo + first fixture; independent agents launched · 09:44 ML-DSA ACVP KATs · 09:47 sunset drill passes · 09:56 full fixture (all 20 tx kinds) · 09:59 fault suite 10/10 · **10:15 TVK/2 gold gate (2 Rust + 2 Go)** · 10:22 1,000 TPS smoke run |
| Human interventions | approval of the TVK/2 direction |
| Agents | main session + independent Python verifier agent (≈ 285k tokens) + independent Go client agent (≈ 395k tokens) |
| LOC (non-blank) | Rust 9,289 src (+1,698 tests/examples); Python verifier 2,858; shell 849; Go 7,170 (+2,595 tests) |
