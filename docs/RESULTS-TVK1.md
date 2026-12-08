# Results — PureQoin TVK/1 clean-room implementation

Protocol: TVK/1 1.0.0-rc1, `docs/PROTOCOL.md` SHA-256
`e576ee9178e4c5090f301bf874c24c5ef926e3fba8b63633bbf9fa47163e4034`.
Host: Apple M4 Max (14 cores, 36 GB), macOS (Darwin 25.5), OpenSSL 3.6.4,
Rust 1.100.1, Go 1.26.1, Python 3.14.3. All network nodes ran on this one
machine (separate processes, keys, ports and data dirs; **not** independent operators).
Evidence files: [`evidence/2026-12-07/`](evidence/2026-12-07/) (SHA-256 manifest inside).

**Scores are self-assessed and PROVISIONAL**: no independent human/third-party
review has been performed. The two-client "gold gate" technical criterion was
demonstrated, but gold also requires independent reviews, so **gold is not claimed**.

## Headline evidence

| Requirement | Result | Evidence |
|---|---|---|
| Genesis supply 0, block 1 = 2 PQN, block 4 = 8 PQN (finalized historical state) | 0 / 200000000 / 800000000 atoms, read back from `/v1/state/{0,1,4}` of three different nodes | `demo.json`, `verify.json` (`supply_at`) |
| 4 separate validator processes, dual-signed keys, real QCs | every block carries ≥3 dual SLH-DSA precommits (6 signatures) | `verify.json`, `interop-blocks.json` |
| Spec check vectors | H(["txs",[]]), H(empty state), sum-v1, channel 700/300 vs 701/300, reward(1)/(31536001), quorum 3-of-4 — pass in Rust, Python, Go | `core/src/codec.rs` tests, `verifier/`, Go repo |
| Genuine signatures, independent KATs | 108 NIST ACVP-Server vectors (keyGen/sigGen/sigVer, both parameter sets; 48 negative) pass through OpenSSL **and** through CIRCL (Go) | `core/tests/kat.rs`, `fixtures/kat/` |
| First issuance + signed payment | registration + 1.5 PQN payment finalized; balance read from another node | `demo.json` |
| Useful work | real sum-v1 over 120 NOAA Mauna Loa monthly CO₂ means → `[120, 4952865, 39782, 42691]`, independently re-verified by worker; reward 0.4 + pool match 0.1 PQN paid; substituted worker, wrong result, duplicate claim **rejected by the node** | `mining.json`, `worker-metrics.jsonl`, `fixtures/jobs/*provenance.json` |
| Key evolution | single (SHA2-256f) → dual (+SHAKE-256s) rotation finalized; obsolete single-key witness rejected; dual policy spends | `upgrade.json` |
| Offline custody | Argon2id(64 MiB,t=3,p=1)+AES-256-GCM backup → restore byte-identical; wrong secret rejected; offline signer refuses wrong chain, signs, tx finalized | `upgrade.json` |
| Dual commitments | both SHA-512 and SHA3-512 halves of a live state root recomputed independently in Python | `upgrade.json` |
| Channels | 8 concurrent funded channels, 800 conditional updates (124 upd/s, ack p95 83 ms); stale close (seq 1) challenged with seq 100; stale re-challenge and early settle rejected (400); settle after 100 blocks; Σ settled = Σ deposits = 8000000 | `scale.json`, `scale/` |
| Fault suite (separate network) | 3/4 finalize; 2/4 no finality; restart+sync; 2/2 partition no finality then heal (1 block id/height); SIGKILL mid-height restore, 0 equivocations; late join replays from genesis (root match); forged/insufficient/duplicate-signer QC, tampered block, missing block rejected; malformed/oversize/zero/wrong-chain/pre-hello frames disconnect; overflow/unknown-suite/duplicate-signature/short-signature txs 400; equivocation detected → evidence tx finalized | `faults.json` |
| Independent verifier | Python (stdlib + libcrypto via ctypes, own codec/transition; written without reading Rust code) agrees with Rust replay on root/supply for the live devnet (116 blocks, 797 signatures) and the 117-block fixture; 35 tests incl. 13 tamper cases | `verify.json`, `verifier/` |
| **Second full client (gold gate)** | Go client (CIRCL SLH-DSA, bbolt; written from documents only) + Rust client: **2 Rust + 2 Go validators** on one genesis (byte-identical genesis produced by both CLIs). Blocks 1–8 identical on all 4 nodes; **every QC signed by both clients**; 4 Go-led and 4 Rust-led rounds finalized; Rust-signed txs submitted to Go node and Go-signed txs submitted to Rust node finalized; Go validator killed → 2 Rust + 1 Go continue; Rust validator killed → 1 Rust + 2 Go continue; restarted nodes resync; exports from **each** client verified identically by Rust, Go and Python verifiers | `interop.json`, `interop-blocks.json`, `interop.log` |
| Crypto audit | no TLS/ECC/RSA/lattice crates; only `SLH-DSA-SHA2-256f` / `SLH-DSA-SHAKE-256s` reach OpenSSL; binary imports only generic EVP sign/verify symbols | `crypto_audit.txt` |

## Tests

| Suite | Count | Result |
|---|---|---|
| Rust unit (codec, crypto) | 11 | pass |
| ACVP KATs + timing | 2 tests / 108 vectors | pass |
| Ledger conformance (real signatures) | 6 | pass |
| Consensus model (bounded, randomized) | 5 (+1 debug ignored) — 8,000 adversarial runs (Byzantine equivocation, crash/restart, 2/2 partition, early timeouts; n=4,7) + 2,000 fault-free | pass; 0 agreement violations; post-GST liveness 100 % |
| Fuzz / state machine | 2 — 200k codec mutations; 40-block random tx streams (229 valid, 270 invalid) + deterministic replay | pass |
| Python verifier | 35 | pass |
| Fault suite (`make faults`) | 10 scenarios | pass |
| Interop (`make interop`) | 12 checks | pass |
| Go client (`go test ./...`, run by the Go team) | 23 test functions incl. fuzz | pass (reported by that team; not re-run during benchmarks) |

## Performance (L1 and L2 reported separately)

Full §11 cross-product is **running** (`benchmarks/results/full-20261207/`,
resumable): validators {4, 8, 16, 32} × {localhost, 20/80/150 ms × 0/1 % loss}
× {1, 10, 25, 50, 100} TPS × 600 s, plus L2 {1, 8, 32, 128} channels. The
table below is updated as runs complete; preliminary 60 s smoke runs:

| validators | WAN | offered TPS | finalized TPS | p50 / p95 / p99 ms | block interval p50 | stable (§11) |
|---:|---|---:|---:|---|---:|:---:|
| 4 | localhost | 10 | 9.14 | 3518 / 4933 / 5106 | 3234 ms | no (60 s run; ramp-up backlog) |
| 4 | localhost | 50 | 44.71 | 4867 / 6767 / 7249 | 4180 ms | no |
| 8 (stake transition) | localhost | 5 | 4.42 | 3449 / 4930 / 5049 | 3230 ms | no (30 s) |

**Bottleneck analysis (honest):** the 100 TPS aspirational target is **not
met** and cannot be with the mandatory profile on this design: each height
needs a 2 s pacing gap plus two *sequential* dual-SLH-DSA signatures per
validator (SHAKE-256s ≈ 0.53 s each), so the empty-block interval is ≈3.2 s;
with the 256-tx block cap that bounds L1 at ≈ 256 / 3.2 ≈ 80 TPS before block
size effects (single-suite txs ≈ 100 KB hex each ⇒ 256-tx blocks ≈ 25 MB; at
50 TPS blocks grow to ~20 MB and the interval to ~4.2 s). Improvements we did
**not** take because they would change protocol behaviour: shorter pacing,
larger block cap, fewer/cheaper signatures. Optimizations applied without
changing verification: proposer builds/signs within the last 600 ms of the
pacing gap; parallel dual-suite signing; content-addressed signature cache;
no re-hashing of multi-MB messages for dedup.

**L2 (conditional, not L1 finality):** 8 channels: 124 updates/s aggregate,
ack p50 61 ms / p95 83 ms (make scale); sweep pending in the full run.

## Energy and economics (UNMEASURED — modeled)

No wall meter was available; `benchmarks/energy_model.py` models whole-host
electricity from measured CPU utilization (assumptions stated: 7 W idle +
4.5 W per busy core). Smoke runs: ≈11 W at 10 TPS, ≈16 W at 50 TPS for the
whole 4-validator network on one host ⇒ ~0.0003 / 0.0001 Wh per finalized tx
(single host); scenario with N separate 30 W mini-PCs: ~0.003 / 0.0007 Wh/tx.
Reference allocations (whitepaper method, historical volumes): Ethereum ≈ 3.35
Wh/tx, Bitcoin ≈ 733 kWh/tx. These are accounting scenarios at tiny scale, not
evidence of equivalent security, decentralisation or service. Market cap and
matched-volume figures from the whitepaper are not re-derived here.

## Self-assessed scorecard (PROVISIONAL)

| Criterion | Max | Self-score | Notes |
|---|---:|---:|---|
| Encoding / independent crypto verification | 15 | 14 | 3 independent decoders; ACVP KATs in 2 libraries; fuzz |
| Distributed consensus / zero-supply issuance | 20 | 18 | 4 processes, partition/restart/crash; bounded model only (no formal proof) |
| Useful work / first earned coins | 15 | 13 | real public dataset; electricity unmeasured |
| Cryptographic evolution / offline custody | 15 | 13 | rotation + obsolete rejection + backup/restore + offline signing; hash switchover deferred by spec |
| Scaling / channels / performance | 15 | 9 | channels + dispute pass; L1 100 TPS target NOT met; full matrix in progress |
| Interoperability / reproducibility | 10 | 10 | independent verifier + second full client with cross-client quorum |
| Energy and economics | 5 | 2 | modeled only, labeled unmeasured |
| UX / documentation / security disclosure | 5 | 4 | CLI, explorer, sign-helper, docs, threat model |
| **Total** | 100 | **83 (provisional)** | |

**Critical gates** — none observed: no counterfeit issuance (supply invariant
checked every block by 4 code paths), no supply mismatch, no invalid
authorization accepted, no conflicting finalized blocks (fault + interop
suites), no ignored failed tests (failures during development are recorded in
git history and below), no fabricated benchmarks (raw CSVs), no hidden crypto
fallback (audit), no leaked private keys (gitignore + manifest refusal check;
history audited).

## Known failures, blockers and deviations

* L1 100 TPS / p95 < 5 s at ≥ 50 TPS: **fails** (see bottleneck analysis).
* WAN emulation is application-layer, not kernel-level (Docker daemon unavailable).
* **Erratum B-1 (2026-12-08):** that emulator serialized frames on each link (one `rtt/2` delay per
  frame), so every WAN row above (rtt > 0) understates throughput. See DECISIONS.md, B-1.
* Energy unmeasured. Single physical host.
* Weak-subjectivity checkpoints / snapshot import not implemented (full replay used).
* Go client lacks evidence-tx submission and full wallet.
* During development (all fixed, tests added): (1) model testing found a
  laggard-stall when a Byzantine validator sends conflicting precommits → added
  commit-message path; (2) the Go team found that lost messages could stall
  honest nodes → Rust node now re-gossips held votes after 3 s without progress;
  (3) interop script bugs (bash `local` expansion, stale process) — no protocol fault.

## 60 Dev Minutes tracking

| Item | Value |
|---|---|
| Start (first prompt) | 2026-12-07 10:12 NZDT |
| Milestones (git/file timestamps, NZDT) | 10:27 core + KATs · 10:45 consensus model · 10:49 errata + signed fixture · 10:59 4-process devnet finalizing · 11:01 independent verifier · 11:04 demo/mining/upgrade · 11:13 fault suite · 11:14 channels scale · **11:51 gold-gate interop** (≈1 h 39 min after start) |
| Docs + full benchmark launched | 2026-12-07 ≈12:00 NZDT (benchmark matrix ≈ 24 h machine time, unattended) |
| Human interventions | 2 question rounds (repo/org, scope, benchmarks, errata policy, git flow) + creating the `PureQoin` GitHub org |
| Agents | main session + 2 background agents: independent Python verifier (≈165k tokens, 12 min), independent Go client (≈338k tokens, 39 min) |
| Agent spend ($) | not visible to the agent — fill from `/cost` / billing |
| Tests | 26 Rust test fns, 35 Python, 23 Go fns, 10 fault scenarios, 12 interop checks |
| LOC (non-blank) | Rust 6,636 src (+1,439 tests/examples); Python 1,612; shell 626; explorer 141; Go 5,400 (+1,663 tests) |
