# Design decisions and proposed errata

Normative text: `docs/PROTOCOL.md`, TVK/1 1.0.0-rc1, SHA-256
`e576ee9178e4c5090f301bf874c24c5ef926e3fba8b63633bbf9fa47163e4034` (byte-identical
to the text embedded in `docs/MASTER-PROMPT.md`).

Policy agreed with the project owner (2026-12-07): when the protocol is ambiguous
on a consensus rule, record a **proposed erratum**, implement the most
conservative reading, keep building, and flag it in `RESULTS.md`. Every client in
this project (Rust node, Python verifier, Go client) implements the *same*
interpretation below so that they agree byte-for-byte; the interpretations are
not claimed to be the protocol author's intent until ruled on.

## Proposed errata (consensus-affecting interpretations)

| ID | Spec text | Ambiguity | Interpretation implemented |
|---|---|---|---|
| E-01 | §4 "pay from liquid before action, revert full tx on failure" vs "Block with ANY invalid tx invalid" | Is a failing tx reverted inside a valid block, or does it invalidate the block? | A tx that fails any check makes the **whole block invalid**. "Revert" applies only to proposer-side selection (a proposer skips failing candidates; handlers never partially mutate). |
| E-02 | §4 evidence: "recording H(["offence",id,h_old,round,phase])" | `id` = vote-pair ID or offender ID? Only the offender ID gives "once per offender/height/round/phase". | `id` = **offender validator account ID**. `h_old`, `round` as integer strings, `phase` = `prevote`/`precommit`. |
| E-03 | §8 "global pool budget bounded" | No numeric global budget given. | Bootstrap mode: `match <= 10000000`, `match <= reward`, `match <= pool`. The pool balance itself is the only global bound. Stake mode: `match` must be `0`. |
| E-04 | §4 rotate: "single can add second, or replace one suite with other" | Allowed transitions not enumerated; dual→dual unspecified. | single(s,pk) → dual **containing the identical (s,pk) entry**; single(s,pk) → single(s',pk') with **s' ≠ s**; dual → single rejected; **dual → dual rejected**. Plus the stated prohibitions (active validator, bond>0, exit pending, any open channel as A or B). |
| E-05 | §4 rotate: "extra=new-policy witness over U tag consent" | Is `extra` the witness or `[witness]`? | `extra` **is** the witness array `[[suite,sig],...]` under the new policy over `D("consent",chain,U)`. |
| E-06 | §8 "before job creation sponsor must transfer >=1000 atoms (fee stipend) to worker" | Consensus rule or procedure? | **Procedure, not a validity rule** (not checked in `job_open`). The wallet/scheduler always sends the stipend first; the worker cannot claim without fee funds anyway. |
| E-07 | §6 propose timeout 1000 ms at round 0 vs "delay fresh round-0 proposal until 2s since previous commit" | If peers enter round 0 at commit time, their 1 s propose timer always expires before the 2 s-delayed proposal arrives, so every height would need round 1. | Pacing (local, non-consensus) **delays entry into round 0 of the next height** (including the start of the propose timer) until 2 s after the local commit. |
| E-08 | §3 "test label begins `test-`" | Must non-`test-` labels be rejected? | Genesis parsing **rejects** labels not starting with `test-` (TVK/1 authorizes test networks only). |
| E-09 | §4 evidence "valid under historical active policy" | Which set? | The set that voted at `h_old`: `validators` of the finalized state at height `h_old-1`. Evidence requires `h_old >= 1` and `h_old < h <= h_old+2000`. |
| E-10 | §5 commit "from any round with valid QC" | QC contents are not part of `block_id`. | Any sorted (by validator ID), unique set of precommits for (h, r, block_id) meeting Q is a valid QC; different nodes may store different valid QCs for the same block. |
| E-11 | §4 "One transaction per sender per block" | Does `register` count? | Yes: the registering ID is that tx's sender. |
| E-12 | §8 `job_claim` args `[jobid,result]` | Encoding of `result`. | `result` is the 4-element array `[count,sum,min,max]` of canonical integer strings; must equal `sum-v1(rows)` exactly. |
| E-13 | §7 weights | When do slashing or new bonds change weight? | Only at the next epoch boundary (weights are re-read from bonds when the set is recomputed). If the inequality fails, the prior set **and its prior weights** are kept. |
| E-14 | §5 order of end-of-block steps | Fees vs. membership. | txs (sorted by txid) → fees to header proposer → if `h % 20 == 0`: membership update, then release mature exits (not in the *new* set) → mint `R` (80 % proposer, rest pool) → height. |

| E-15 | §6 "Quorum Q(S) iff 3*sum(unique valid voting weights)>2*sum(active weights)" | May a QC contain extra invalid/unknown-signer votes as long as the valid ones reach Q? | **No.** A QC containing any malformed, unsigned, non-member, duplicate or mismatched vote is rejected as a whole (node, Rust verify, Python verifier). |
| E-16 | §5 "Block bytes <= 33554432" | Block alone or block + QC? | `E(B)` only; the commit/frame cap (64 MiB) bounds `[B,QC]`. |
| E-17 | §4 evidence | Order of the two votes; may a target be `nil`? | Either order; targets may be `nil` or any 256-hex ID as long as they differ. |
| E-18 | §3/§4 key uniqueness | Only genesis requires unique keys. | `register`/`rotate` may reuse another account's public key (not rejected). |
| E-19 | §1 "this file and its embedded test vectors control" | PROTOCOL.md contains no vectors; they are in MASTER-PROMPT.md after the protocol markers (outside the hashed text). | All implementations test against the MASTER-PROMPT vectors; flagged for the next protocol version. |

Observations reported by the independent verifier (spec behaviour, not errata): when the
stake inequality fails at a boundary the prior set and weights persist, so a slashed
validator keeps its full weight and an exiting validator in that set cannot be released
until enough new validators bond. Recommend a governance review.

## Implementation decisions (non-consensus)

* **Language**: Rust 1.100.1 (pinned in `rust-toolchain.toml`), dependencies pinned
  by `Cargo.lock`.
* **Cryptography**: system OpenSSL ≥ 3.5 (tested 3.6.4) via a ~150-line FFI binding
  in `core/src/crypto.rs`. Only the two algorithm names `SLH-DSA-SHA2-256f` and
  `SLH-DSA-SHAKE-256s` are ever passed to OpenSSL; no other public-key algorithm is
  reachable. SHA-512/SHA3-512 commitments use RustCrypto `sha2`/`sha3` and are
  checked against the protocol's embedded vectors. Wallet backup uses RustCrypto
  `argon2` + `aes-gcm` (outside consensus). No lattice, RSA or ECC code is linked
  into any consensus path; transport has no TLS.
* **Known-answer tests**: NIST ACVP-Server SLH-DSA keyGen/sigGen/sigVer vectors for
  exactly our two parameter sets (`fixtures/kat/`, provenance + SHA-256 inside),
  including RFC 9909 raw-key layout (PK.seed‖PK.root).
* **Consensus engine**: sans-IO state machine (`core/src/consensus.rs`) implementing
  Algorithm 1 line by line; the node persists `Persisted` (height, round, step,
  locks, valid value + proof, signed-vote log) with `fsync` **before** signing, and
  refuses to sign a different target for an already-signed (h, r, phase).
* **Signing latency**: SHAKE-256s signing ≈ 0.53 s on Apple M4 Max; the two suite
  signatures of a dual witness are produced in parallel threads.
* **Storage**: SQLite (WAL, `synchronous=FULL`), one transaction per finalized block
  (block, QC, state, tx index) committed before any commit notification.
* **Pacing / timers**: as E-07; timers from §6.
* **Commit gossip**: on decision a node broadcasts `commit [B,QC]`; laggards accept
  it from any round (found necessary by model testing: a Byzantine validator that
  sends conflicting precommits to different peers can otherwise strand one honest
  node without a quorum view).

## TVK/2 (2.0.0-rc1): design decisions and errata

TVK/2 (`docs/PROTOCOL-TVK2.md`) was proposed on 2026-12-08 after measuring TVK/1
(`docs/proposals/TVK2-DESIGN.md`) and approved by the project owner on condition that the
three project goals are met while staying post-quantum and decentralizable. TVK/1 remains
frozen (git tag `tvk1-final`). The rows below were found while implementing and while two
independent teams (Python verifier, Go client) implemented the text without reading the Rust
code; every client implements the same reading.

| ID | Spec text | Question / problem found | Reading implemented |
|---|---|---|---|
| E-20 | T2 "two lattice suites" | Why forbid ML-DSA-44 AND ML-DSA-87? | Two lattice suites add size without diversity; hybrids must pair a hash suite with a lattice suite. |
| E-21 | T4 `sunset` size | A certificate of dual SLH-DSA signatures (~160 KB hex per signer) does not fit the 524288-byte transaction limit (found in `make sunset`). | `sunset` transactions may be up to 8388608 bytes; all others keep 524288 (now normative in T4/T5). |
| E-22 | T6 signing policy | Which sunset list selects a QC vote's signing policy? | The list of the **state before the block** (the set that votes). Confirmed by the sunset fixture. |
| E-23 | T4 `rotate` | Do TVK/1's rotation restrictions (E-04 table, active/bonded bans) still apply? | No: TVK/2 `rotate` requires only a live new policy with consent and no open (including closing) channel. Validator keys are separate (`validator_keys`). |
| E-24 | T4 `evidence` after a sunset | Votes signed by a since-sunset suite could be forged by whoever broke it. | Evidence is verified with the sunset list at evidence execution: votes whose signing suite is sunset are not evidence (a real pre-sunset offence becomes unpunishable; safety over punishment). |
| E-25 | T4 `sunset` ordering | Does a sunset affect later transactions in the same block? | Yes (transactions execute in txid order on one state). |
| E-26 | T3 recovery commitment | The hash-only rule cannot be checked when only H(rpolicy) is stored. | Checked when revealed (`recover`, `set_recovery`). |
| E-27 | T8 sat-v1, check value | Bit order of assignments; base of the check value. | LSB-first within each byte; check value = first 16 hex chars as base-16 u64 mod 1000000. |
| E-28 | T9 settle vs reveal | Settle right after the dispute deadline could pay an unrevealed lock back to its sender before the receiver's lock expiry (found by the Python verifier team). | **Fixed in T9:** settle also requires time > expiry of every unrevealed lock. |
| E-29 | T8 verifier = sponsor | A sponsor that is its own verifier could fail honest work and keep the collateral. | **Fixed in T8:** the verifier must differ from worker and sponsor. Sybil collusion between sponsor and verifier remains possible and is a stated limitation. |
| E-30 | T7 after a vote-suite sunset | No new validator could qualify once suite 5 is sunset (found by the Python verifier team). | **Fixed in T7:** eligibility requires a live account policy and a live anchor policy; validators with a sunset vote key sign with anchor keys (T6). |
| E-33 | T4 `validator_keys` after a vote-suite sunset | The ML-DSA-87 vote consent can no longer verify, so nobody could declare validator keys (found by the Python verifier team). | **Fixed in T4:** the vote consent is checked only while the vote policy is live, and must then be `[]` (no malleable unchecked bytes, A-13); such validators sign with anchor keys. A successor vote suite needs a new protocol version. |
| E-31 | T8 job escrow | Is `verify_fee` part of escrow from `job_open`? | Yes: debited from the sponsor at `job_open`; collateral joins escrow at `job_accept`. |
| E-32 | T5 time voting rule | "Fresh proposal" for the 2000 ms future-time rule. | A proposal with `valid_round = none`; re-proposals of an earlier valid block keep their original time and are not subject to the rule. |

### TVK/2 implementation decisions (non-consensus)

* **Storage economy**: blocks and QCs are stored deflate-compressed; full states only as
  periodic snapshots (every 64 heights, two retained) with replay on restart; a per-height
  `meta` row (root, supply, time, anchored height); the signed-vote log keeps four heights.
  Measured TVK/1 cost was ~0.87 MB per block per node (~23 GB/day idle).
* **Pacing**: adaptive (INTEROP §2): ≥ 500 ms after commit when a transaction waits, join on
  a peer's proposal/vote, heartbeat (default 30 s; devnet 5 s).
* **Inference runtime** (`worker/src/infer.rs`): pure-Rust f32 Llama-architecture runtime with
  fixed-order dot products, so honest outputs re-score with gap 0 on any IEEE-754 machine
  running the same code. Model used in demos: SmolLM2-135M-Instruct (Apache-2.0), not
  committed (downloaded to `../models/`, ~270 MB).
* **Benchmarks**: every run starts from a copy of the funded setup chain and its data is
  deleted afterwards; runs refuse to start below `MIN_FREE_GB` free disk.

### Public testnet (non-consensus; owner's decision 2026-12-08)

The project owner extended the scope from local-only networks to a **public test
network** (test PQN only, no value, resettable), at the lowest possible cost. Runbook:
`deploy/testnet/README.md`; guide for participants: `docs/TESTNET.md`.

* **Hosting**: free tiers first (Oracle Always Free ARM VMs, Cloudflare Tunnel, Pages,
  free WAF rate-limit rule, free uptime monitor); Hetzner ARM as the paid fallback.
* **Packaging**: one Docker image on Debian 13, whose system OpenSSL is 3.5 (no vendored
  crypto, same rule as on macOS). The image is built on each server from a git ref.
* **P2P hardening** (`node/src/p2p.rs`): at most 4 inbound connections per IP; the first frame
  must be a `hello` of at most 4 KiB within 10 s; an inbound address that breaks framing,
  canonical encoding, the hello rule or the chain ID is banned for 10 minutes. Loopback is
  exempt, so local devnets, fault tests and benchmarks behave as before.
* **API**: `/v1/health` (503 if halted or no commit for 120 s) for uptime monitors; responses
  carry `Access-Control-Allow-Origin: *` (public read data, no credentials); handlers return
  503 instead of panicking while the node starts. The API still binds localhost; the tunnel
  publishes it.
* **Faucet** (`pqn faucet`): 0.5 PQN per claim, once per 24 h per account and per client IP
  (salted hash, never the raw IP), rolling 500 PQN/day cap, recipient must be registered.
  0.5 PQN is below `MIN_BOND`, so faucet coins alone cannot make a validator.
* **Stake safety at launch**: T7 switches to stake mode as soon as four accounts bond ≥ 1 PQN.
  Founders therefore bond their rewards (hourly `auto-bond.sh`) before the faucet opens; the
  faucet's daily cap is below one founder's hourly rewards.
* **Fix (2026-12-08): validator keys declared after node start.** A node loads its key file at
  start. When `pqn validator-keys` added vote/anchor keys later and the account then entered the
  active set, the node had no signing keys in memory and its signing task panicked; with all
  four new validators affected the chain halted (found by the 8-validator benchmark: the four
  new accounts' bonds landed first, so they alone formed the stake set at the epoch). Now the
  node re-reads its key file whenever it is in the set without matching keys, signs only with
  keys equal to those declared on chain, and never panics (without keys it logs a warning and
  stays a non-signing full node).
* **Open issue O-2 (operational): bootstrap → stake hand-over.** The first epoch with four bonded
  candidates replaces the genesis set with the top bonded accounts, even if no founder has
  bonded. Mitigation: founders bond before anyone else can (runbook step 5).
* **Open issue O-1 (candidate for TVK/2.1)**: there is no penalty or rotation-skip for an
  *offline* validator. At its scheduled heights round 0 times out before the next validator
  proposes, and the block reward still goes to the scheduled (offline) proposer, because the
  header's reward recipient is `scheduled_proposer(prior, h)` regardless of round (T5/T7).
  Equivocation is the only slashable fault. The testnet will measure how much this costs.

### Benchmark harness erratum B-1 (2026-12-08)

The application-layer WAN emulator (`--emulate-rtt-ms`) delayed each outbound frame by
`rtt/2` measured from when the link's writer *dequeued* it, so frames on one link were released
one delay apart: a link carried at most `1000 / (rtt/2)` frames per second (about 13/s at
150 ms). Under load, votes queued behind transaction frames or were dropped, and consensus
stalled: the 2026-12-08 TVK/2 matrix showed ~0 TPS at 80 and 150 ms. Real TCP pipelines frames,
so this was a harness artifact, not protocol behaviour. **Fix:** frames carry their queue time
and are released at `queue time + rtt/2` (still in order), as on a real link. After the fix, at
150 ms RTT with 4 validators: 100 TPS offered → 4500/4500 finalized (p50 1.05 s); 1000 TPS
offered → 45000/45000 finalized (p95 2.56 s). All WAN (rtt > 0) numbers measured before the fix,
including the TVK/1 20 ms runs in `docs/RESULTS-TVK1.md`, understate throughput and are
superseded; the invalid TVK/2 run is kept outside the repository for reference.

## Repository / organization

* Code: GitHub organization `pureqoin` — `pureqoin/pureqoin` (Rust node, wallet,
  worker, explorer, Python verifier, tests, benchmarks) and `pureqoin/pureqoin-go`
  (independent second full client).
* Episode showcase: `60-Dev-Minutes/ep003-pureqoin` (docs, functional examples,
  evidence, time tracking; code via submodules).
