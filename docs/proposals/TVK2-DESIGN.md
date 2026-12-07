# TVK/2 design proposal: all three goals, run green

**Status:** proposal, not implemented, not reviewed. TVK/1 (`docs/PROTOCOL.md`) stays
frozen; TVK/2 would be a new protocol version with its own network identity, as the
whitepaper requires for anything outside the TVK/1 profile. Test networks only.

## The three goals

1. **Cryptocurrency evolves with cryptography.** Accounts survive the break of a
   signature family; new algorithms can be added without moving funds.
2. **Mining is green and has a purpose.** Earning PQN means doing work someone
   actually wants (including real AI inference and hard search problems), with no
   hashing race and no work done twice except to verify it.
3. **Payments are on par with instant bank payments.** Final in about 1 to 2 seconds,
   peak capacity of 1,000 TPS on the base chain, more through channels.

## Why TVK/1 cannot reach goal 3 (measured, 2026-12-07)

| Measured on TVK/1 | Value |
|---|---|
| Smallest transaction (one SLH-DSA-SHA2-256f signature, stored as hex) | ~100 KB |
| Quorum certificate per block (3 dual-signed validators) | ~479 KB |
| Storage per node while idle | ~0.87 MB per block, ~23 GB per day |
| Block interval floor (2 s pacing plus two sequential SHAKE-256s signatures) | ~3.1 s |
| Stable throughput, 4 validators, 20 ms RTT | ~10 TPS |

The cause is a single rule: only hash-based signatures (SLH-DSA) are allowed. They are
the most conservative post-quantum choice, but 10 to 20 times larger than lattice
signatures, and about 1,000 times slower to sign. Measured on this machine (OpenSSL 3.6.4,
Apple M4 Max, one core):

| Suite | Signature bytes | Sign / s | Verify / s |
|---|---:|---:|---:|
| ML-DSA-44 (FIPS 204) | 2,420 | 4,307 | 22,002 |
| ML-DSA-87 (FIPS 204) | 4,627 | 2,204 | 9,061 |
| SLH-DSA-SHA2-256f (FIPS 205) | 49,856 | 45 | 1,732 |
| SLH-DSA-SHAKE-256s (FIPS 205) | 29,792 | 2 | 1,451 |

## The idea in one paragraph

Use **two different mathematical families for two different jobs.** Fast, small lattice
signatures (ML-DSA) carry everyday payments and per-block votes. Slow, large hash-based
signatures (SLH-DSA) are used rarely: as a pre-committed recovery key on every account,
and as a periodic **anchor** that re-certifies the chain every few minutes. If lattice
cryptography breaks, funds and history are protected by the hash-based layer; if hash
functions weaken, the lattice layer still stands. That is stronger diversification than
TVK/1, whose two suites are both SLH-DSA, and it is what makes goal 3 affordable.

## Goal 1: evolve with cryptography

**Suite registry** (all in OpenSSL 3.5+ and Cloudflare CIRCL, so both clients can implement):

| id | Suite | Used for |
|---:|---|---|
| 1 | SLH-DSA-SHA2-256f | anchors, recovery, high-assurance accounts |
| 2 | SLH-DSA-SHAKE-256s | anchors, recovery, high-assurance accounts |
| 3 | ML-DSA-44 | everyday payments, channel updates |
| 4 | ML-DSA-65 | high-assurance accounts (paired with SLH-DSA) |
| 5 | ML-DSA-87 | validator votes |

**Account policies**

* **Everyday:** spend with ML-DSA-44. At registration the account also commits to the
  hash `H(pk)` of an SLH-DSA **recovery key** that is kept offline and never used. This
  costs 128 bytes once, not per transaction.
* **High-assurance:** ML-DSA-65 AND SLH-DSA-SHAKE-256s on every spend (as TVK/1 dual policy).
* **Validator:** ML-DSA-87 for votes, plus SLH-DSA-SHA2-256f + SHAKE-256s for anchors.

**Sunset procedure (a family breaks)**

1. A `sunset(suite)` rule activates at a pre-announced height. It comes through a protocol
   release, or through an emergency anchor signed by a supermajority of validators.
2. From then on, spends authorized only by the sunset suite are rejected.
3. Owners reveal their recovery public key, prove it matches the commitment made before
   the break, and move funds with an SLH-DSA signature. An attacker who broke ML-DSA
   cannot do this, because the recovery key is hash-based and its commitment predates them.
4. If SLH-DSA weakens instead, everyday accounts are unaffected and anchors move to a
   successor suite that a future version defines.

The whitepaper's objection, that "a compromised single-key account cannot prove a
migration request came from its owner", is answered by the recovery commitment: the
owner proves possession of a key fixed before the compromise.

**Adding a future algorithm:** register a new suite id in a protocol release with an
activation height. Accounts migrate with a `rotate` signed by the current policy and the
new key (TVK/1 already implements this flow). No runtime algorithm loading.

**Hash commitments:** unchanged dual SHA-512 ‖ SHA3-512. They are cheap.

## Goal 3: on par with instant bank payments

| Change | Effect |
|---|---|
| Everyday transactions signed with ML-DSA-44, stored as raw bytes (not hex) | ~2.7 KB per transaction instead of ~100 KB |
| Votes signed with ML-DSA-87 (0.45 ms) | QC with 3 signers ≈ 14 KB instead of 479 KB; signing no longer sets the block time |
| Byte-based block cap (8 MB) replaces the 256-transaction cap | Up to ~3,000 transactions per block |
| **Adaptive pacing:** a block as soon as transactions wait (minimum 0.5 s apart), otherwise a heartbeat block every 30 s | Low latency under load, almost no data when idle |
| Compact block relay: proposals carry transaction ids, and peers already hold the bodies | Halves bandwidth under load |
| **Anchors** every 5 minutes: validators dual-sign the chain head with SLH-DSA | "Anchored" finality that does not depend on lattices |
| Witness pruning: after an anchor, non-archive nodes drop old signatures and QCs (the chain still commits to their hashes) | Ordinary nodes stay small; archive nodes keep everything |
| Multi-hop channel payments with hash locks (SHA-512 preimages, which are post-quantum safe) | Pay anyone through a hub, ~100 ms, not only your direct channel partner |

**Two finality levels, stated on every receipt**

* **Final:** ≥ 2/3 ML-DSA votes. Target p95 ≤ 2 s on a WAN (three message delays plus
  ≤ 0.5 s batching). Comparable to SEPA Instant (≤ 10 s) and card authorization (1 to 3 s),
  and unlike a card payment it cannot be charged back.
* **Anchored:** included in an SLH-DSA anchor, ≤ 5 minutes. Recommended for large amounts.
  This bounds the damage of a sudden lattice break to the window since the last anchor.

**Capacity arithmetic (to be confirmed by benchmark)**

* 1,000 TPS × 2.7 KB ≈ 2.7 MB/s per node (~22 Mbit/s in, ~65 Mbit/s out on a 4-validator
  mesh before compact relay).
* Verification at 1,000 TPS: 1,000 × 45 µs ≈ 5 % of one core.
* Card networks average thousands of TPS. The base chain targets 1,000 TPS peaks; beyond
  that, capacity comes from channels and hubs, which scale with the number of endpoints.

**Storage**

| Scenario | TVK/1 | TVK/2 (estimate) |
|---|---:|---:|
| Idle, 4 validators | ~23 GB/day | ~115 MB/day (2,880 heartbeats × 15 KB + 288 anchors × 239 KB) |
| 10 TPS average, archive node | ~500 GB/day | ~2.4 GB/day |
| 10 TPS average, pruned node | (no pruning) | ~0.3 GB/day, plus account state |

**Issuance with adaptive pacing:** rewards follow elapsed **BFT time** (the weighted median
of precommit timestamps, which fewer than 1/3 Byzantine validators cannot move outside
the honest range), not block count. The rate is 1 PQN per second, the same as TVK/1's
nominal 2 PQN per 2-second block, and each block's reward is capped at 60 s worth. Halving
happens every 365 days of BFT time. The monetary schedule stays the same; only its clock changes.

## Goal 2: green mining with a purpose

**What "mining" means here:** earning PQN by doing verified work that a sponsor pays for.
New-coin issuance keeps paying validators for security. Work never grants voting power,
so compute demand can rise or fall without affecting consensus.

**Three job classes, by how they are verified**

| Class | Examples | How it is verified | Verification overhead |
|---|---|---|---|
| **E, exact** | data aggregation (today's `sum-v1`), deterministic WASM programs pinned by hash | the chain re-runs small ones; a verifier committee re-runs large ones | 1 re-run (small jobs only) |
| **C, certificate** (hard to find, cheap to check) | formal proofs checked by the Lean kernel, SAT/SMT solutions with certificates, optimization with a pinned scorer and threshold, STARK proof generation (hash-based) | a committee runs the pinned checker | typically ≪ 1 % of the work |
| **I, inference** | open-weight language and vision models, pinned by weight hash and runtime hash | **spot checks by teacher-forced scoring** (below) plus a worker bond | target ≤ 10 % |

**Inference verification (class I)**

1. A job pins the model weights (hash), the runtime and greedy decoding.
2. The worker returns the output and a commitment to it.
3. With probability *p* (set by the sponsor, e.g. 10 %), a randomly chosen bonded verifier
   re-scores the claimed output in a single parallel forward pass. This is much cheaper
   than generating it token by token.
4. Each claimed token must be the model's top choice within a small tolerance ε (to allow
   for floating-point differences between machines).
5. On failure, the worker's bond is slashed and the job is re-assigned. Bond size is set
   so cheating loses money on average (*p* × bond ≫ reward).

This is **probabilistic, economic verification, not a cryptographic proof** that the model
ran. Receipts say so.

**No races:** each job is assigned to one bonded worker with the right capability. The
assignment is derived from the finalized block hash and the job id; a proposer can bias
it slightly, so assignment is limited to workers who registered before the job opened.
Nobody computes the same thing in competition, so no energy is spent on losing attempts.

**Funding:** sponsors pay the reward and a verification fee, and the fee pays verifiers.
Issuance does **not** subsidize work by default, because subsidies pay people to
manufacture work no one needs, which is the waste this design exists to avoid. An optional
capped public-good pool (allowlisted research sponsors) can be enabled per network.

**Confidentiality:** workers see the inputs. v2 accepts only non-confidential inputs
(public data, open prompts), as the whitepaper requires.

## Running it green

| Rule | Mechanism | How it is checked |
|---|---|---|
| No wasted consensus work | BFT voting; ML-DSA votes cost ~0.5 ms of CPU | wall meter on validators |
| No data churn while idle | heartbeat every 30 s, pruning, raw bytes | storage per day in benchmarks |
| No duplicate work | single assignment; re-execution only for sampled verification | verification overhead reported per job |
| No new hardware required | runs on existing laptops, mini-PCs, gaming GPUs; no ASICs | — |
| Carbon-aware jobs | jobs carry a deadline window; workers declare their grid region; the scheduler prefers low-carbon hours | self-reported (stated as such) |
| Measured, not modeled | publish Wh per finalized transaction and Wh per job from metered machines | evidence package |

**Green targets:** a validator averages ≤ 15 W on a mini-PC-class machine at 10 TPS;
verification overhead stays ≤ 10 % of work energy. These numbers are to be measured,
not claimed.

## Honest limits

* Between anchors, "final" rests on ML-DSA. A sudden lattice break could allow
  conflicting blocks inside one anchor window (≤ 5 min). Large payments should wait for anchors.
* Everyday accounts rely on ML-DSA until a sunset; funds spent by an attacker *before*
  the sunset activates are not recoverable.
* Who may trigger an emergency sunset is a governance question, and the whitepaper
  requires independent review of it.
* Inference verification is statistical and economic. Determinism across hardware needs a
  tolerance, which a cheater could try to exploit within ε.
* 1,000 TPS is a peak design target; it needs ~100 Mbit/s validators. Home connections
  should expect less.
* Nothing here is audited. Test networks only; PQN has no value.

## How to prove it cheaply (under $50)

| Step | Cost | Proves |
|---|---|---|
| 1. TVK/2 spec text + errata log, frozen with SHA-256 like TVK/1 | free | it is precise enough for a second team |
| 2. Rust implementation: suites 3 to 5, recovery commitment, sunset, anchors, adaptive pacing, BFT-time issuance, raw storage, pruning | free | goals 1 and 3 |
| 3. Sunset drill on a devnet: declare ML-DSA broken; every everyday account recovers via SLH-DSA; non-recovered spends rejected | free | goal 1 end to end |
| 4. Benchmark at 4 and 8 validators, 0 to 150 ms emulated RTT, up to 1,000 offered TPS; multi-hop channels at 1 to 128 channels | free | goal 3 numbers |
| 5. Inference worker using a small open-weight model on this Mac (CPU or Metal) plus a verifier that re-scores; plus one class C job (e.g. SAT certificate) | free | goal 2 with real work |
| 6. Wall power meter on the machines during steps 4 and 5 | ~€20 | green, measured |
| 7. 72 hours on real WAN: 4 small hourly-billed servers in 4 regions, or volunteers' machines | $0 to 30 | real-network behaviour |
| 8. Port the changes to the Go client and rerun interop | free | two-client gold gate for TVK/2 |

## Decisions needed before implementation

1. Admit lattice signatures (ML-DSA) as a second family. This reverses the whitepaper's
   "no lattice" rule, so it becomes TVK/2 with a new network identity.
2. Switch issuance from block count to BFT time.
3. Download a small open-weight model (about 1 GB) and an inference runtime for the
   class I demo, after checking licences.
4. Keep the work subsidy pool off by default.
