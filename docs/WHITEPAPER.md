# PureQoin
## Evolutionary post-quantum money and useful computation

**Research whitepaper v0.7 | 8 December 2026**  
**Companion protocol: TVK/2, candidate 2.0.0-rc1** (TVK/1 1.0.0-rc1 remains frozen)

**Status:** open engineering proposal with a working reference implementation, an independent second client and an independent verifier; no mainnet, market value, independent audit or production security claim. The normative protocol is `PROTOCOL-TVK2.md` (defined as replacements to `PROTOCOL.md`), not this explanatory paper. This version supersedes v0.6: it keeps the three design commitments and changes the cryptographic architecture after measuring what the hash-only TVK/1 profile costs. Published for reproducibility and critical review, not as an investment solicitation.

**Brand and compatibility:** PureQoin (PQN) is the public name and display ticker; one PQN is 100,000,000 atoms. TVK/2 uses the wire/domain tag `TVK2` and keeps the `tvkt:` address prefix; a chain's identity is its genesis hash, so TVK/1 and TVK/2 objects are never valid on each other's networks. Names and tickers are display metadata, never consensus inputs.

## Abstract

PureQoin is a payment-oriented, post-quantum cryptocurrency built around three requirements: cryptographic advances should strengthen ownership rather than destroy it; earning cryptocurrency should create useful outcomes without competitive resource expenditure; and payments should be final as quickly as instant bank payments while capacity grows. v0.6 met the first and parts of the second requirement with hash-based signatures alone and measured the price: transactions of about 100 KB, a 479 KB quorum certificate per block, a 3.1-second block floor, about ten stable transactions per second over realistic latency, and 23 GB of storage per node per day while idle. TVK/2 therefore uses **two independent families of NIST post-quantum signatures for different jobs**: fast lattice-based ML-DSA (FIPS 204) for everyday payments and per-block votes, and conservative hash-based SLH-DSA (FIPS 205) for offline recovery keys and for periodic anchors that re-certify the chain. If either family breaks, a quorum-signed sunset retires it; owners move funds with recovery keys committed before the break; consensus continues on the surviving family. Stake-weighted Byzantine finality replaces competitive hashing. Coins are minted by consensus time from zero supply. A sponsor-funded useful-work layer pays for verified data aggregation, hard search problems checked on chain, and real open-weight model inference checked by sampled teacher-forced verification with collateral. Hash-locked bilateral channels route payments through hubs. The design is implemented and measured on one machine; the measurements, limits and open questions are stated alongside every claim.

# 1. Motivation and prior work

Cryptographic breakthroughs should strengthen cryptocurrency, not weaken it. Existing public-key security is conditional on mathematical assumptions. Advances in cryptanalysis, implementation attacks or quantum computing can render an algorithm unsuitable well before a currency's intended lifetime. Rather than assert that a primitive is permanently quantum-safe, design explicit mechanisms for key and commitment replacement, authenticated continuity and failure containment. NIST's cryptographic agility guidance [1] frames this as a system property. A sufficiently powerful fault-tolerant quantum computer can threaten common elliptic curve signatures; estimated resources are not an observed successful attack.

The second requirement is environmental and economic. Bitcoin's proof of work has a legitimate security purpose: costly block production and Sybil resistance. It also creates an incentive to expand resource consumption as rewards justify it. Cambridge's 2025 survey estimates 138 TWh/year and 39.8 MtCO2e [2]. Ethereum's transition to proof of stake illustrates that a different security model can consume much less electricity; its published estimate is 2.601 GWh/year [3]. Neither figure measures equivalent security or service. PureQoin seeks a lower-resource consensus and separately useful, budget-constrained work. Useful work is not necessarily environmentally beneficial: the alternative execution method, additional demand, verification, electricity mix and hardware lifecycle matter.

The third requirement is usability on par with instant bank payments. A retail customer should confirm a payment once. SEPA Instant settles within ten seconds; card networks authorize in one to three seconds but settle days later and remain reversible for months. A merchant needs an authenticated finality proof or an explicitly conditional channel receipt. No finite network can guarantee unchanged latency under arbitrary load or a partition: a responsible protocol states its service envelope, tests overload, and does not lower verification standards to improve a TPS number.

## 1.1 Existing movement and differentiation

| Prior art | Relevant design | Difference / lesson |
|---|---|---|
| Gridcoin [4] | Proof of stake with BOINC scientific rewards | Precedent for separating consensus and productive work. |
| QMS [5] | Post-quantum finality and useful-work consensus based on optimization | Work influences consensus; PureQoin decouples them. |
| QRL [6] | Hash-based signatures and post-quantum ledger | Existing PQ monetary project; learn from wallet and migration design. |
| Qubic [7] | AI-directed useful work | Useful AI compute is not a novel concept. |
| Qanum [8] | Post-quantum monetary base, vaults, channels and compute roadmap | Close modular architecture; differs in its documented PoW base. |
| Tendermint [9] | Byzantine consensus and locking under partial synchrony | Adapted algorithm; post-quantum signatures change resource assumptions. |
| Petals [10] | Distributed inference across internet-connected devices | Reuse model-execution research, do not invent an inference ecosystem. |
| Lightning-style HTLCs [19] | Hash-time-locked conditional payments across channels | Hash locks are already post-quantum; reuse the routing idea. |

The project does not claim that any component, or this combination, is unprecedented. The contribution is a precise, independently implementable candidate with falsifiable security, sustainability and scalability requirements, plus the measurements that motivated each change.

## 1.2 What v0.6 measured, and what changed

TVK/1 was implemented clean-room, run as four separate validator processes, verified by an independent Python verifier and interoperated with an independently written Go client. Its benchmarks (one Apple M4 Max machine, application-layer WAN emulation) showed where the hash-only design hits limits:

| Measured on TVK/1 | Value | Consequence |
|---|---|---|
| Smallest transaction (one SLH-DSA-SHA2-256f signature, hex-encoded) | ~100 KB | ~10 MB/s per node at 100 TPS |
| Quorum certificate (3 validators × dual SLH-DSA) | ~479 KB per block | storage and bandwidth dominated by votes |
| Block interval floor (2 s pacing + two sequential SHAKE-256s signatures) | ~3.1 s | finality cannot be much faster |
| Stable throughput, 4 validators, 20 ms RTT | ~10 TPS | 2–3 orders below card networks |
| Storage per node while idle | ~23 GB/day | 700 GB per node per month with no payments |

The root cause is a single rule: only hash-based signatures. Signing speed and size of the NIST families (OpenSSL 3.6.4, one core):

| Suite | Signature bytes | Sign / s | Verify / s |
|---|---:|---:|---:|
| ML-DSA-44 (FIPS 204) | 2,420 | 4,307 | 22,002 |
| ML-DSA-87 (FIPS 204) | 4,627 | 2,204 | 9,061 |
| SLH-DSA-SHA2-256f (FIPS 205) | 49,856 | 45 | 1,732 |
| SLH-DSA-SHAKE-256s (FIPS 205) | 29,792 | 2 | 1,451 |

v0.7 keeps the hash-based family for the jobs where size does not matter (keys kept offline, certificates every few minutes) and adds the lattice family for the hot path. This reverses v0.6's "no lattice" rule deliberately: two different mathematical families are better diversification than two variants of the same construction, and they are what makes the third requirement reachable.

# 2. Design architecture

PureQoin consists of three separable planes. The **settlement plane** verifies all state transitions and finalizes blocks. The **payment-channel plane** processes independently funded bilateral payments off-chain, routed through hubs with hash locks, using the base ledger to resolve disputes. The **useful-work plane** schedules bounded work and pays contributors in the same currency. It cannot increase voting power, issue coins outside consensus or interfere with payments when no jobs are available.

Every receipt states one of three levels: **conditional** (a channel state, valid while the channel is funded and monitored), **final** (a quorum certificate of ML-DSA votes, normally within a second or two) and **anchored** (covered by an SLH-DSA anchor certificate, within the anchor window, five minutes by default). Large payments should wait for anchored.

Each role is implementable independently: validators maintain consensus; full nodes verify and serve history without voting power; workers use ordinary hardware for permitted tasks; verifiers spot-check inference; wallets sign locally; merchants verify settlement rather than trusting a UI label. One person may operate multiple roles; trust and resource costs are counted separately.

# 3. Evolutionary cryptographic security

## 3.1 Two families, separate roles

| Role | TVK/2 choice | Purpose |
|---|---|---|
| Account identity | Random opaque 256-bit identifier | Permanent reference; not derived from any key |
| Everyday authorization | ML-DSA-44 (suite 3) | Small (2.4 KB), fast signatures for payments and channel updates |
| High-assurance accounts | ML-DSA-65 AND SLH-DSA-SHAKE-256s | Requires both families; a break of either alone is not enough |
| Recovery | Hash-based key, committed as H(["recovery",policy]) at registration, kept offline | Regain control after key loss or a lattice break |
| Validator votes | ML-DSA-87 (suite 5) | Sub-millisecond signing per vote; 4.6 KB |
| Validator anchors and sunsets | SLH-DSA-SHA2-256f AND SLH-DSA-SHAKE-256s | Periodic hash-based re-certification of the chain; authority to retire a suite |
| Ledger commitment | SHA-512 AND SHA3-512 | Bind canonical bytes and state |
| Backup | Argon2id and AES-256-GCM | Local encrypted recovery material |

A policy may contain at most one lattice suite; a two-entry policy pairs families. All signatures in a policy are required.

## 3.2 When a family breaks: sunset and recovery

1. A **sunset** transaction carries signatures from validators holding more than two-thirds of the voting weight, made with their hash-based anchor keys. It permanently adds a suite to the state's sunset list. Both hash-based suites can never be sunset together.
2. A policy whose suites are all sunset is no longer live: its signatures are refused. A policy with one surviving suite stays spendable (for a hybrid, the surviving family carries its security).
3. An account whose everyday key family was sunset proves possession of the hash-based recovery key committed before the break and moves to a new live policy (`recover`). The same mechanism restores an account after an ordinary key loss. An account that never committed a recovery key stays frozen; the protocol cannot tell its owner from a thief.
4. If the vote suite is sunset, validators sign votes and proposals with their anchor keys. Consensus continues, more slowly, on hash-based signatures alone.

These are implemented and demonstrated end to end (`make sunset`): ML-DSA-44 retired by a 3-of-4 anchor-key quorum (a 2-of-4 attempt refused); everyday spends refused; a recovered account spending again under a hybrid policy; a hybrid account unaffected; the vote suite retired and subsequent quorum certificates signed with SLH-DSA; the last hash suite protected.

## 3.3 What can be proven

Let a policy accept a message only if both independent signature checks accept. Any adversary producing a new valid message under the combined policy also produces a valid signature for either constituent scheme. Under an appropriate unforgeability model with independent keys, correct domain separation, no weaker recovery path and at least one secure scheme, a successful forgery implies a forgery against the surviving scheme. This is a conditional reduction, not additive security bits.

TVK/2 adds two honest caveats. First, between anchors, *final* rests on ML-DSA alone: an adversary who suddenly breaks lattice signatures and controls the network could forge votes for conflicting blocks above the last anchor. The anchor window bounds this exposure, and large payments should wait for *anchored*. Second, funds spent by an attacker before a sunset activates are not recoverable; recovery restores control, not history. A compromised single-key account without a recovery commitment cannot prove a migration came from its owner, exactly as in v0.6.

## 3.4 Hash migration, offline custody, assurance

Both ledger commitment halves must match. A future hash change must re-commit the same authenticated snapshot under old and new rules while old authentication remains trustworthy; TVK/2 does not yet define such a switchover. Offline signers construct and check transactions locally (the online device builds an unsigned request); offline signing is not offline settlement. New cryptographic families still require a deliberate versioned protocol adoption after a public assurance process (standards, independent cryptanalysis, KATs, independent implementations, side-channel review, downgrade tests, common-mode analysis); there is no runtime algorithm loading and no token vote. Both families are tested here against NIST ACVP vectors through two different libraries (OpenSSL in the reference client, Cloudflare CIRCL in the Go client).

# 4. Financial consensus and issuance

The mandatory profile adapts Tendermint [9]: proposals, prevotes and precommits; a block is final when distinct active weight above two-thirds precommits it; locks and higher-round proofs prevent arbitrary vote switching; nodes persist their voting state before signing. Under loss of quorum the network halts instead of accepting weaker confirmations. TVK/2 changes three things.

**Votes are ML-DSA-87.** Signing a vote takes about half a millisecond instead of half a second, so signing no longer sets the block time, and a three-signer certificate shrinks from about 479 KB to about 14 KB.

**Blocks are paced by demand.** A node enters a new height as soon as a transaction waits and at least 500 ms have passed since its last commit, or at a heartbeat (30 s by default) when idle. Under load this gives about two blocks per second; idle it gives a small heartbeat block. Pacing is a local rule; validity never depends on a clock.

**Anchors.** When consensus time crosses an anchor window boundary (five minutes by default), the last block of the previous window becomes the anchor target. Validators sign it with their SLH-DSA anchor keys in the background and gossip the signatures; a proposer includes the certificate once it holds more than two-thirds of the weight. A certified target is *anchored*. Anchors are not needed for liveness.

**Issuance follows consensus time, not block count.** Each block header carries a time, strictly increasing; honest validators refuse fresh proposals from more than two seconds in the future. The reward is 1 PQN per second of consensus time since the previous block, at most 60 seconds' worth per block, halving every 365 days of consensus time, with a tail of 0.05 PQN per second. This is the same monetary schedule as v0.6's nominal 2 PQN per 2-second block, but adaptive pacing can no longer inflate or deflate it. 80 % goes to the scheduled proposer (round-robin over the active set), 20 % to the contribution pool. Genesis supply is zero: there is no premine, founder reserve or sale.

| Monetary parameter | TVK/2 candidate |
|---|---|
| Genesis circulating supply | 0 |
| Issuance | 1 PQN per second of consensus time (≤ 60 s per block) |
| Validator / pool split | 80 % / 20 % |
| Halving | Every 365 days of consensus time |
| Tail | 0.05 PQN per second |
| Fee | 1,000 atoms (registration free; rate limits) |
| First year (nominal) | 31.536 M PQN; tail 1.5768 M PQN/year |

**Stake transition.** The test profile starts with four genesis validators of equal weight. After an epoch, accounts that declared validator keys (an ML-DSA-87 vote key and SLH-DSA anchor keys) and bonded at least 1 PQN form a stake-weighted set of up to 32, with no member reaching one-third of the weight. Unbonding has a 2,000-height delay and evidence window; equivocation is slashed by half the bond. This is a laboratory transition rule, not fair public distribution: one owner can split stake, and operator independence cannot be proven on one machine.

**Decentralization.** TVK/2 lowers the cost of running a node by one to two orders of magnitude compared with v0.6 (smaller certificates, compressed storage, idle heartbeats), which lowers the barrier for independent operators. It does not by itself make the network decentralized. That requires independent people running validators on separate hardware and networks, a fair distribution of stake, and governance review of who may trigger a sunset. None of these can be demonstrated on one machine.

# 5. Useful contribution mining

Instead of competing to calculate hashes, contributors complete reserved tasks with finite rewards. A sponsor escrows payment and names a worker and a deadline; the work is checked; the reward is released once; failed or duplicated claims are rejected; the sponsor can refund after the deadline. Work never grants voting power, so compute demand can rise or fall without affecting consensus. Issuance pays validators for security; useful work is paid by sponsors who want it done. The bootstrap pool match remains capped and disabled in stake mode, because subsidies would pay people to manufacture work nobody needs.

| Task | Example | Verification |
|---|---|---|
| `sum-v1` | Aggregate public measurements (NOAA Mauna Loa CO₂, 120 months) | The chain recomputes it |
| `sat-v1` | Find a satisfying assignment (scheduling, verification and combinatorial search problems) | The chain checks every clause: one linear scan |
| `infer-v1` | Run a pinned open-weight model on a public prompt (greedy decoding) | Sampled teacher-forced re-scoring by a designated verifier; collateral |

**Hard to find, cheap to check.** For a planted 4-SAT instance with 1,500 variables (12,000 clauses at ratio 8.0) a WalkSAT worker needs one to four seconds; at ratio 8.5 about 57 seconds; the on-chain check is a single pass over at most 262,144 literals. Real sponsors would bring structured problems; the planted instances demonstrate the asymmetry, not the value of any particular search.

**Inference, verified economically.** A job pins a model bundle (weights, tokenizer and decoding rules, identified by a dual hash). The worker posts collateral, runs greedy decoding and claims with its output tokens. A deterministic seed from the claim block selects a fraction of jobs (`check_ppm`) for verification. The designated verifier, distinct from worker and sponsor, recomputes the logits of every output position in one teacher-forced pass; a token that trails the best logit by more than 0.01 fails the job and the collateral goes to the sponsor. An unchecked or unanswered job pays the worker. The reference runtime computes every dot product in a fixed order, so an honest output re-scores with a gap of exactly zero on any IEEE-754 machine running the same code. Measured with SmolLM2-135M-Instruct [20] (90 output tokens, Apple M4 Max): generation 1.9 s with eight threads; the check 0.42 s wall clock; on one core the check costs 0.92 of the generation compute. At a 10 % sampling rate the average verification overhead is therefore about 9 %. A tampered token trailed the best logit by about 28 and was caught; in the live demo the honest worker was paid and the cheating worker lost its collateral.

This is probabilistic, economically enforced verification, not a cryptographic proof that a model ran. It is sound only when the expected penalty exceeds the gain from cheating, and it trusts the designated verifier; Sybil collusion between a sponsor and a verifier remains possible. Prompts and outputs are public; confidential workloads are excluded until a reviewed confidentiality mechanism exists. Sandboxing, licensing and worker consent remain prerequisites.

**Green.** No work is done twice except the sampled checks; nobody races; ordinary hardware suffices (the demo model runs on a laptop CPU). Whether a job is environmentally better than the alternative depends on what it replaces and on the electricity used; the protocol reports CPU time per job and requires metered energy for any green claim.

# 6. Scaling without compromising settlement

The base layer stays fully verified: every node checks every signature and recomputes every state root. TVK/2 makes that affordable:

| Item | TVK/1 | TVK/2 |
|---|---:|---:|
| Everyday transaction (raw / hex on the wire) | ~50 / ~100 KB | ~2.7 / ~5.5 KB |
| Quorum certificate, 3 signers | ~479 KB | ~14 KB (hex ~28 KB) |
| Block cap | 256 transactions | 4,096 transactions, 32 MiB |
| Minimum block interval | ~3.1 s | 0.5 s (adaptive) |
| Signature verification for 1,000 TPS | — | ~5 % of one core |

**Storage.** Blocks and certificates are stored compressed, full states only as periodic snapshots with replay on restart, and the anti-double-sign log only for the last few heights. Idle storage falls from about 23 GB per node per day to about 0.1 GB (heartbeat blocks plus anchors). Under load each payment costs roughly 3 KB per node; archive nodes keep all history, ordinary nodes may prune witnesses below the last anchor in a later version.

**Channels.** Two parties lock a deposit on chain and exchange signed balances off-chain with increasing sequence numbers. Channel states may carry hash locks: a payment from A to B through a hub is two locks on the same hash with decreasing expiries, released when B reveals the preimage. Hash locks are post-quantum. A party can close with the latest joint state; a stale close is challenged within a time-based dispute window; an unresolved lock is settled on chain by revealing its preimage before its expiry, and settlement waits for every unrevealed lock to expire. Channel receipts are conditional until settlement. Measured on one machine: eight bilateral channels processed about 9,000 conditional updates per second (ack p50 under 1 ms), and multi-hop routing about 370 payments per second on one thread (four joint states per payment); a disputed routed payment was settled on chain by a preimage reveal with correct totals.

**Service envelope.** The base chain targets final p95 latency of about one to two seconds at moderate load and 1,000 transactions per second as a peak design target, which needs validators with roughly 100 Mbit/s. Measured results on one machine, including where the chain saturates, are reported in `RESULTS.md`, never extrapolated here. Card networks average thousands of payments per second; beyond the base chain's capacity, growth comes from channels and hubs, which scale with the number of endpoints.

# 7. Environmental and economic assessment

v0.6's comparison of matched-volume and acquisition scenarios remains a useful framing and is unchanged here; it is an accounting scenario, not a measurement. What changed is the cost of running the network: with ML-DSA votes, adaptive pacing and compressed storage, an idle validator mostly sleeps, and the work that does happen (verifying payments and sampled inference) is useful work someone asked for. No wall-meter measurement has been made yet; modeled figures in `RESULTS.md` are labeled as models. A meaningful green claim requires metered machines, including idle draw, networking and verification, compared against the alternative way of doing the same work.

| Role | Prototype equipment | Caveats |
|---|---|---|
| Wallet | Phone or existing computer; offline recovery key on separate media | Recovery key used rarely; 30–50 KB signatures acceptable there |
| Worker / verifier | Existing laptop or desktop (the demo model runs on CPU) | Larger models need more memory; measure joules per job |
| Validator | 4–8 cores, 16 GB RAM, SSD, wired network | ~100 Mbit/s for 1,000 TPS peaks; idle load is low |
| Archive node | Storage scaled to the actual data rate | ~3 KB per payment per node, plus heartbeats and anchors |

# 8. Threat model and validation

| Threat | Mitigation / residual risk |
|---|---|
| Lattice (ML-DSA) break | Hash-based anchors bound the exposure to one anchor window; sunset by anchor-key quorum; recovery keys; funds moved before the sunset are lost |
| Hash-based (SLH-DSA) weakness | Everyday accounts unaffected; one of the two hash suites may be sunset, never both; a successor needs a new protocol version |
| Sunset governance | An anchor-key supermajority of validators decides; this is a governance assumption that needs independent review |
| Replay, malformed input, overflow | Canonical encoding, signed domain, chain, nonce, expiry, strict validation, fuzzing |
| Network partition / Byzantine votes | Locked consensus, strict >2/3 distinct weight, halt without quorum, equivocation evidence |
| Clock manipulation | Times strictly increase; honest validators refuse proposals >2 s in the future; issuance capped at 60 s per block |
| Validator cartel / Sybil / stake capture | Bonded weight, 32-member cap, one-third cap; owner splitting not prevented; bootstrap trust remains |
| Long-range attacks | Recent trusted checkpoint, evidence and exit delay; weak subjectivity |
| Useful-work fraud | Reserved worker; chain checks for sum and SAT; sampled checks and collateral for inference; verifier and check-seed bias are trust assumptions |
| Channel disputes | Joint sequence, time-based dispute window, hash-lock expiries; offline beyond deadlines can lose funds |
| Wallet theft or loss | Local secrets, encrypted backups, offline recovery key; without a recovery key loss is irreversible |

Validation performed: deterministic ledger and consensus model tests, fuzzing, NIST ACVP known-answer tests for both families through two libraries, a fault suite (crashes, partitions, forged certificates, malformed frames, equivocation), a sunset drill, and three independently written code paths that must agree byte for byte. Before any public monetary deployment: independent security audits, economic analysis, formal verification of the consensus adaptation, metered energy measurements, operator diversity and legal and governance review.

# 9. Evidence and reproducibility

The reference client, the Go client and the Python verifier were written by separate teams; the second and third read only the documents. All three reproduce the same state roots, supply and anchored height for three public chain fixtures: a small devnet export, a generated chain that exercises all twenty transaction kinds, and a live network that sunsets three suites and finishes on hash-based quorum certificates. Ambiguities found while implementing are recorded as errata (E-20 to E-33), several of them design fixes found by the independent teams. Every demonstration is a script (`make demo`, `mining`, `upgrade`, `sunset`, `scale`, `faults`, `verify`, `interop`, `benchmark`) that runs real processes with real signatures, and every number in this paper points to a measurement file. Anyone can generate a fresh genesis; no fixture is a spendable network.

# 10. Conclusion

PureQoin pursues three commitments: evolve cryptography without abandoning ownership, reward useful work rather than competitive resource expenditure, and offer payment finality comparable to instant bank transfers while capacity grows. v0.6 showed that a hash-only design keeps the first commitment but cannot afford the third. v0.7 keeps hash-based signatures where their cost does not matter and uses lattice signatures where speed and size do, so that each family protects against the other's failure. On one machine this reaches sub-second finality at moderate load, useful work that includes real model inference with economic verification, and an end-to-end drill in which a signature family is retired while owners recover and consensus continues. What it cannot show on one machine is the part that makes money trustworthy in the world: independent operators, fair distribution, audited code and reviewed governance. The experiment succeeds to the extent that independent implementations agree, measurements expose the trade-offs, and the remaining claims are tested by people who did not build it.

# References

[1] NIST, CSWP 39-upd1, Considerations for Achieving Crypto Agility (2026). https://doi.org/10.6028/NIST.CSWP.39-upd1

[2] Cambridge Judge Business School, 2025 Digital Mining Industry Report summary. https://www.jbs.cam.ac.uk/2025/cambridge-study-sustainable-energy-rising-in-bitcoin-mining/

[3] Ethereum, energy consumption (CCRI estimate). https://ethereum.org/energy-consumption/

[4] Gridcoin, FAQ. https://gridcoin.us/wiki/faq.html

[5] Quantum Monetary System, protocol and testnet documentation. https://docs.qms.finance/overview/how-qms-works-at-a-glance/

[6] Quantum Resistant Ledger, source repository. https://github.com/theQRL/QRL

[7] Qubic project. https://qubic.org/

[8] Qanum, Architecture and Design Whitepaper. https://qanum.org/whitepaper/

[9] Buchman, Kwon, Milosevic, The latest gossip on BFT consensus (2018). https://arxiv.org/abs/1807.04938

[10] Borzunov et al., Distributed inference and fine-tuning of large language models over the Internet (2023). https://github.com/bigscience-workshop/petals

[11] NIST, FIPS 205, Stateless Hash-Based Digital Signature Standard. https://csrc.nist.gov/pubs/fips/205/final

[12] RFC 9909, SLH-DSA identifiers and parameter sizes. https://www.rfc-editor.org/info/rfc9909/

[13] CoinMarketCap, historical snapshot 1 December 2026. https://coinmarketcap.com/historical/20261201/

[14] RFC 9106, Argon2. https://www.rfc-editor.org/rfc/rfc9106.html

[15] Historical transaction-volume reference series (v0.4 inputs): https://ycharts.com/indicators/bitcoin_transactions_per_day and https://ycharts.com/indicators/ethereum_transactions_per_day

[16] Ethereum solo staking. https://ethereum.org/staking/solo/

[17] NIST hash functions. https://csrc.nist.gov/projects/hash-functions

[18] NIST, FIPS 204, Module-Lattice-Based Digital Signature Standard. https://csrc.nist.gov/pubs/fips/204/final

[19] Poon, Dryja, The Bitcoin Lightning Network: Scalable Off-Chain Instant Payments (2016). https://lightning.network/lightning-network-paper.pdf

[20] Hugging Face, SmolLM2-135M-Instruct (Apache-2.0). https://huggingface.co/HuggingFaceTB/SmolLM2-135M-Instruct

[21] Selman, Kautz, Cohen, Noise strategies for improving local search (WalkSAT), AAAI 1994.

[22] European Payments Council, SEPA Instant Credit Transfer (10-second maximum execution time). https://www.europeanpaymentscouncil.eu/what-we-do/sepa-instant-credit-transfer
