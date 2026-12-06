# PureQoin
## Evolutionary post-quantum money and useful computation

**Research whitepaper v0.6 | 7 December 2026**  
**Companion protocol: TVK/1, candidate 1.0.0-rc1**

**Status:** open engineering proposal and local test fixture; no mainnet, market value, independent audit or production security claim. Previously QSC and Tervikora. This edition introduces the public PureQoin brand and PQN display ticker; it preserves the TVK/1 wire protocol and the original signed fixture. The normative protocol is `PROTOCOL.md`, not this explanatory paper. This version supersedes the v0.4 architectural proposal; new wire formats are intentionally incompatible with historical QSC experiments. Published for reproducibility and critical review, not as an investment solicitation.

**Brand and compatibility:** PureQoin (PQN) is the public name and display ticker. TVK/1 is the retained protocol identifier; the literal wire/domain tag `TVK1` and address prefix `tvkt:` MUST remain unchanged. The name and ticker are display metadata only, never consensus inputs. One PQN equals 100,000,000 atoms, previously displayed as TVKR. This branding revision changes no wire bytes, signature preimages, issuance, state transitions or genesis rules.

## Abstract

PureQoin proposes a payment-oriented, post-quantum cryptocurrency designed around three requirements: cryptographic advances should enable stronger security rather than destroy ownership; earning cryptocurrency should create useful outcomes without competitive resource expenditure; and payment latency should remain bounded as capacity expands. A stable account identity, separately upgradeable cryptographic policies and dual ledger commitments separate the monetary system from any one cryptographic primitive. Stake-weighted Byzantine finality replaces competitive hashing; a temporary, explicit bootstrap federation makes zero-supply issuance possible. A sponsor-funded useful-work layer rewards bounded verifiable jobs independently of consensus. Horizontally scalable bilateral payment channels avoid global replication of every intermediate payment. A hash-based cryptographic baseline avoids lattice reliance at the cost of larger signatures. This trade-off requires explicit bandwidth, capacity and environmental measurement. A normative candidate, public signed conformance fixture and single self-contained implementation prompt enable independent clean-room development. They are not evidence of a production-ready decentralised system.

# 1. Motivation and prior work

Cryptographic breakthroughs should strengthen cryptocurrency, not weaken it. Existing public-key security is conditional on mathematical assumptions. Advances in cryptanalysis, implementation attacks or quantum computing can render an algorithm unsuitable well before a currency's intended lifetime. Rather than assert that a primitive is permanently quantum-safe, design explicit mechanisms for key and commitment replacement, authenticated continuity and failure containment. NIST's cryptographic agility guidance [1] frames this as a system property. A sufficiently powerful fault-tolerant quantum computer can threaten common elliptic curve signatures; estimated resources are not an observed successful attack. Hash-based post-quantum signatures offer a conservative baseline, not mathematical invulnerability.

The second requirement is environmental and economic. Bitcoin's proof of work has a legitimate security purpose: costly block production and Sybil resistance. It also creates an incentive to expand resource consumption as rewards justify it. Cambridge's 2025 survey estimates 138 TWh/year and 39.8 MtCO2e [2]. Ethereum's transition to proof of stake illustrates that a different security model can consume much less electricity; its published estimate is 2.601 GWh/year [3]. Neither figure measures equivalent security or service. PureQoin seeks a lower-resource consensus and separately useful, budget-constrained work. Useful work is not necessarily environmentally beneficial: the alternative execution method, additional demand, verification, electricity mix and hardware lifecycle matter.

The third requirement is usability. A retail customer should confirm a payment once, not manually manage repeated block confirmations. A merchant needs an authenticated finality proof or an explicitly conditional channel receipt. As demand grows, capacity must grow too. No finite network can guarantee unchanged latency under arbitrary load or a partition. A responsible protocol states its service envelope, tests overload, and does not lower verification standards to improve a TPS number.

## 1.1 Existing movement and differentiation

| Prior art | Relevant design | Difference / lesson |
|---|---|---|
| Gridcoin [4] | Proof of stake with BOINC scientific rewards | Establishes precedent for separating consensus and productive work. |
| QMS [5] | Post-quantum finality and useful-work consensus based on optimization | Work influences consensus; PureQoin decouples them. |
| QRL [6] | Hash-based signatures and post-quantum ledger | Existing PQ monetary project; learn from wallet and migration design. |
| Qubic [7] | AI-directed useful work | Useful AI compute is not a novel concept. |
| Qanum [8] | Post-quantum monetary base, vaults, channels and compute roadmap | Close modular architecture; differs in its documented PoW base. |
| Tendermint [9] | Byzantine consensus and locking under partial synchrony | Adapt reviewed algorithm; PQ signatures change resource assumptions. |
| Petals [10] | Distributed inference across internet-connected devices | Reuse model execution research, do not invent an inference engine. |

The project does not claim that any individual component, or even this general combination, is unprecedented. The contribution is a precise, independently implementable candidate with falsifiable security, sustainability and scalability requirements. If an existing network satisfies them better, reuse should be considered. Related-project claims reflect public documentation, not independent audits.

# 2. Design architecture

PureQoin consists of three separable planes. The financial settlement plane verifies all state transitions and finalizes blocks. The payment-channel plane processes independently funded bilateral payments off-chain, using the base ledger to resolve disputes. The useful-work plane schedules bounded work and pays contributors in the same currency. It cannot increase voting power directly, issue coins outside consensus or interfere with payments when no jobs are available.

![Figure 1. Settlement, useful contributions and parallel payment channels.](architecture.png)

Each role is implementable independently. A validator maintains consensus and verifies full blocks. A full node verifies and serves history but has no voting power without admission. A worker uses ordinary hardware for permitted tasks. A wallet signs locally, while an explorer exposes public state. A merchant verifies settlement rather than trusting a UI success label. One person may operate multiple roles, but their trust and resource costs must be counted separately.

## 2.1 Normative versus experimental

TVK/1 fixes all consensus-critical encoding, signature suites, transaction types, block roots, issuance, membership rules, channel dispute semantics and P2P messages. It is a candidate for conformance testing, not yet a formally validated protocol. The implementation language, storage engine, parallel verification, scheduling optimizations and UI may vary. General cross-shard transactions, permissionless public bootstrap, multi-hop channels, smart contracts, private balances, confidential P2P and unrestricted useful-work subsidies are not supported in the mandatory profile. Implementations may experiment outside the profile only with distinct network identities and explicit feature labels. This distinction prevents separate AI agents from silently inventing incompatible protocol variants.

# 3. Evolutionary cryptographic security

## 3.1 Independent cryptographic roles

| Role | Candidate baseline | Purpose |
|---|---|---|
| Account identity | Random opaque 256-bit identifier | Permanent reference; not a hash of the active key |
| Retail authorization | FIPS 205 SHA2-256f or SHAKE-256s | Category 5 signature, explicit policy |
| High-assurance accounts | Both suites, independent keys | Require both authorizations |
| Validator authorization | Both suites from genesis | No single-signature consensus fallback |
| Ledger commitment | SHA-512 AND SHA3-512 | Bind canonical bytes and state |
| Backup | Argon2id and AES-256-GCM | Local encrypted recovery material |
| Transport | Public, application-signed objects | Authentication, no confidentiality guarantee |

The two signature suites are hash-based and both use the SLH-DSA construction [11]. They diversify underlying hash functions, not the entire mathematical construction; a common-mode algorithmic attack could affect both. No lattice-based primitive is required or permitted in the baseline. This is a risk-diversification choice, not an assertion that other standardized primitives are broken. Future cryptographic families must pass a transparent admission process.

Stable IDs are registered with proof of key possession and collision checks. They are not derived from the current signing keys, so rotation does not change the balance or address. Registration must finalize before public address sharing; otherwise an adversary may attempt to register the same ID. A transaction signs its chain, operation, nonce, expiry, policy version and exact fields, preventing replay and substitution across different chains. The ledger commits to the authorization witnesses as well as the transaction envelope. Old policy versions become invalid for new transactions after rotation.

![Figure 2. Account ownership, signature policy, commitments and backup evolve separately.](evolution.png)

## 3.2 What can be proven

Let a policy accept a message only if both independent signature checks accept. Any adversary producing a new valid message under the combined policy also produces a valid signature for either constituent scheme. Under an appropriate unforgeability model with independent keys, correct domain separation, no weaker recovery path and at least one secure scheme, a successful forgery therefore implies a forgery against the surviving scheme. This is a conditional reduction, not additive security bits or a universal security theorem. Common-mode implementation bugs, compromised devices, hash weaknesses and governance compromise remain possible.

The monotonicity argument applies when adding a requirement to an unchanged policy: the set of accepted witnesses is restricted, not enlarged. Replacing A AND B with B AND C has no unconditional ordering of strength; B serves as a bridge only if B remains secure, C has passed independent review and the old policy authenticates the transition. A compromised single-key account cannot prove that a migration request came from its legitimate owner. If every authorized mechanism is broken, a network cannot cryptographically distinguish a thief from the owner. A freeze may limit damage but cannot reconstruct authenticity. There is no automatic recovery promise.

TVK/1 implements account-policy rotation between known suites and adding a second suite. It does not admit arbitrary cryptographic code at runtime. True new-suite adoption requires a new version, transition rules and audit. This is intentional: a benchmark alone cannot prove a new algorithm safe, and an automatic upgrade mechanism can become an attack surface.

## 3.3 Hash migration and offline custody

The ledger fingerprint and the ownership signature have different functions. The former commits to canonical bytes; the latter authenticates a transaction or checkpoint. Hashes are not secret and do not provide ownership by themselves. Both ledger commitment halves must match. If a future version changes a hash, it must re-commit the same authenticated snapshot under both old and new rules while old authentication remains trustworthy, then require independently verified old/new authorization. Rehashing compromised history does not restore trust. TVK/1 stores both roots and can export an authenticated checkpoint, but a true new-hash switchover is deferred until a specific successor version defines it.

An offline signer stores private keys disconnected from the internet. The online device constructs an unsigned transaction; the offline signer independently checks chain, recipient, fee, expiry, policy and amount against trusted local information, then returns the signature. A backup encrypts key material using a versioned KDF and AEAD; hashing the key would not allow restoration. QR transfer may require animated QR or files because signature sizes are tens of kilobytes. Offline signing does not guarantee offline payment finality: the merchant needs network state or a funded monitored channel. Lost keys without a valid recovery mechanism mean lost access. TVK/1 does not implement unilateral social recovery or a recovery bypass.

![Figure 3. Offline signing keeps secrets local; network settlement remains online.](offline.png)

## 3.4 Cryptographic assurance benchmark

The admission process starts with pass/fail gates: publicly specified primitive; independent cryptanalysis; credible classical and quantum estimates; standardization and implementation maturity; KAT interoperability; independent implementations; constant-time/side-channel review; canonical serialization; no downgrade; key migration and recovery analysis; common-mode failure analysis; adversarial tests. No performance score can offset a failed security gate. Reviewers must publish assumptions and disagreements. Only then measure median/p95 key generation, signing, verification, bytes, memory, joules and hardware portability on pinned versions and multiple systems. Include negative inputs, resource exhaustion and realistic batching. A candidate must pass a testnet migration with old/new clients, concurrent transactions and node restarts, with rollback limited to pre-activation, not rewriting finalized history. Protocol upgrade authority and notice periods require governance design and independent review. No automatic algorithm selection based on speed, popularity or a token vote.

# 4. Financial consensus and issuance

The mandatory candidate uses a Tendermint-style consensus adaptation [9]. At a height validators exchange proposals, prevotes and precommits. A block finalizes only when distinct active weight exceeds two-thirds for the same block and round, full data are available, and deterministic execution matches the header. Locks and higher-round proof prevent arbitrary vote switching; nodes persist their voting state across crashes. If two quorums each have weight greater than 2W/3, their intersection has weight greater than W/3. If Byzantine weight is strictly less than W/3, the intersection contains honest weight. This alone does not prove cross-round safety: correct locking, membership transitions and durable signing are also necessary. Liveness assumes eventual synchrony. Under loss of quorum the network halts instead of accepting weaker confirmations. Independent formal modeling and cross-client testing are required.

A zero-supply network cannot start with pure token-weighted consensus: nobody has a bond. Therefore the test profile begins with four public genesis validator identities, equal weights and zero allocations. A valid certificate of three out of four validators is required. Each finalized block mints a predictable amount; at block one, two coins exist, at block four eight coins exist. No founder reserve or token sale. The initial federation is explicitly trusted and permissioned. Anyone may create a separate test network with their own genesis, but joining the same network requires the identical genesis and a trusted checkpoint. Identical protocol does not mean identical genesis or chain history.

After the first 20-block epoch, candidates with at least 1 PQN bond and dual policy may join a stake-weighted set. Membership is selected deterministically, capped at 32 active accounts, with at least four and no individual voting weight reaching one-third. This is a laboratory transition rule, not fair public distribution or proof of independent operators. A single owner can split accounts; stake acquisition, collusion, censorship and long-range attacks remain material. Unbonding has a 2,000-height delay and evidence window. Fresh clients on long-running stake networks must obtain a recent trusted checkpoint. Decentralized access to nodes and channels is not synonymous with decentralized control. A public network requires separate economic and operator-independence tests, no implicit mainnet activation.

| Monetary parameter | TVK/1 candidate |
|---|---|
| Genesis circulating supply | 0 |
| Initial block reward | 2 PQN |
| Scheduled reward recipient | Round-robin active identity, regardless of actual round leader |
| Validator/pool split | 80% / 20% |
| Halving | Every 31,536,000 finalized blocks |
| Tail | 0.1 PQN per finalized block |
| Fee | 1,000 atoms (registration free; rate limits) |
| Nominal 2-second blocks | 31.536M coins in year one, 1.5768M annual tail |

All accounting uses integer atoms. Fees are transfers, not issuance. Total liquid + bonded + contribution pool + job escrows + channel deposits equals minted supply. Actual issuance depends on finalization rate; target pacing is not a wall-clock consensus constraint. The candidate parameters are experimental and may be economically unsustainable. A fixed fee in PQN cannot promise a stable fiat price. Fee markets, validator compensation, inflation and distribution must be reviewed before any monetary use. The protocol's zero-value test coins are not investments.

# 5. Useful contribution mining

Instead of competing to calculate hashes, contributors complete reserved tasks with finite rewards. A sponsor commits payment, identifies a worker and sets a deadline; the network escrows funds. The worker computes a result, and a deterministic verifier checks it. Successful work releases exactly one reward; failed or duplicated claims are rejected. The sponsor can refund after expiry. This separates monetary security from workload fluctuations. Even if every compute customer disappears, payment consensus can continue. If compute demand grows a hundredfold, work does not directly multiply consensus voting power.

The first interoperable job is a bounded integer aggregation over labelled public data: count, sum, minimum and maximum. It can process a real public environmental measurement sample, but it is deliberately simple to verify. This demonstrates job lifecycle, not evidence of valuable external work or energy efficiency. A sponsor must pay the worker's fee stipend. During a controlled bootstrap demo a limited pool match can augment payment. Such subsidies are susceptible to colluding sponsor/worker identities; TVK/1 disables matching after stake transition. The unallocated pool remains locked until a future audited governance protocol. Commercial rewards are sponsor-funded. No automatic subsidy for arbitrary work. No race, repeated claims or hardware proof. Work provenance and demand are external evidence, not consequences of a valid arithmetic result.

### Consumer computing and AI

Start with deterministic public-data analysis and open-source test workloads. A later compute gateway can route independent requests to workers running complete local models; pipeline-parallel inference across heterogeneous nodes is experimental and bandwidth-sensitive. Tensor-parallel inference over home internet requires frequent synchronization and is generally less practical. A signed response does not prove that a requested model ran. Use independent verification, reproducibility checks, sampling and explicitly stated trust; never treat a digest as proof of inference. Commercial tasks with confidential prompts are excluded until a reviewed confidentiality mechanism protects data from both network observers and workers. Task sandboxing, model/data licenses, bounded retries, worker consent and customer funding are prerequisites. Energy-aware scheduling should consider marginal and total power, carbon intensity, throughput, model quality, verification and network overhead. Existing consumer hardware can be greener when avoiding new manufacture and using low-carbon power, but modern datacenter GPUs may deliver more tokens per joule.

# 6. Scaling without compromising settlement

The base layer is deliberately bounded. Signature verification may be parallelized across CPU cores without changing deterministic transaction ordering. Independent full nodes validate and relay; adding validators increases resilience potential but can increase consensus communication rather than throughput. Each node must see full block data in TVK/1. Do not count simulated or merely admitted transactions as finalized.

The mandatory horizontal mechanism is a prefunded bilateral channel. One party deposits coins into the ledger; both parties sign a cumulative allocation with a strictly increasing sequence. Independent channels process unrelated payments in parallel without broadcasting all intermediate states to every validator. Either party can publish a jointly signed state for settlement; a newer jointly signed state can challenge a stale close during a 100-finalized-block window. Funds cannot exceed the original deposit. Parties need external fee reserves and monitoring (or a delegated watchtower that relays signed challenges). If a party misses the dispute window, stale state can cause loss. Channel receipts are conditional; they are not equivalent to globally finalized L1 transactions. Channels pin policies and must close before a future cryptographic sunset. Routing, atomic multi-hop transfers and cross-shard consensus are future research; v1 does not silently claim to implement them.

![Figure 4. Raw transaction data grows linearly with global replication; channels are the initial alternative.](bandwidth.png)

A SHA2-256f signature is 49,856 bytes; SHAKE-256s is 29,792 bytes [12]. At roughly 50 KB raw per retail transaction, 100 TPS requires about 5 MB/s and 432 GB/day before replication; hex wire encoding in TVK/1 approximately doubles signature bytes. 10,000 TPS requires about 500 MB/s and 43.2 TB/day raw, beyond ordinary nodes. A dual-signature certificate from 3 validators has 238,944 raw signature bytes alone; 22 validators would contribute 1,752,256 bytes before hex and metadata. These costs are why the first goal is measured 100 finalized TPS, not an unqualified 10,000 L1 TPS. The 256-transaction block cap and 2-second nominal pace imply about 128 TPS before overhead. Higher L1 capacity would require a protocol change; horizontally scaled channel capacity is a separate target, conditional on funding and endpoint capacity. Throughput claims must state payment type and settlement semantics.

### Service envelope

Under healthy network conditions, target p95 acknowledgement below one second and p95 L1 finality below five seconds. Measure at 1, 10, 25, 50 and 100 offered TPS for ten minutes each, with four, eight, sixteen and thirty-two active validators across WAN emulation. Compare 1, 8, 32 and 128 independent channels and target 1,000 then 10,000 aggregate conditional updates/s only if measured capacity expands. Record dropped, rejected, admitted, finalized and conditional counts, backlog slope, p50/p95/p99, bytes and CPU. Require 99% acceptance/finality within stated SLA and no sustained backlog increase for stable-load certification. Under overload reject or queue transparently. Under partition prioritize safety. Compare actual hardware and geographic RTT; virtual nodes are not independent operators.

# 7. Environmental and economic assessment

## 7.1 Equal workload and economic scale

Use the Cambridge annual estimate for Bitcoin and the published Ethereum CCRI estimate, and historical reference L1 transaction volumes of 515,720 and 2,129,000 per day retained from v0.4 (rounded historical scenarios, not a current observation). Market capitalization is a separate denominator: CoinMarketCap's 1 December 2026 snapshot reports roughly US$1.200T BTC and US$203.168B ETH [13]. Market cap is not funds at risk or cost of corrupting consensus. Use a 25% infrastructure allowance in hypothetical PureQoin scenarios; useful jobs and endpoint/channel activity must be added separately. The estimates do not establish equivalent security or capacity.

| Scenario | Physical nodes | Mean W | Annual electricity incl. 25% |
|---|---:|---:|---:|
| Compact model | 1,000 | 30 | 0.3285 GWh |
| Larger model | 10,000 | 60 | 6.57 GWh |
| Stress model | 100,000 | 100 | 109.5 GWh |

These are full-node ecosystem sizes, not active validator counts (TVK/1 max 32). Power per node is hypothetical. At Bitcoin volume the compact and larger models allocate about 1.75 and 34.90 Wh per L1 transaction versus about 733 kWh for Bitcoin. At Ethereum volume the same models allocate about 0.42 and 8.45 Wh versus 3.35 Wh for Ethereum. The larger model is worse than Ethereum on this metric. This is an allocation of annual electricity, not marginal per-transaction energy; proof-of-work energy does not scale linearly with transaction count. L2 execution must be included when comparing total economic activity.

![Figure 5. Matched-volume comparisons; published historical energy estimates versus hypothetical models.](energy-comparison.png)

For economic normalization, divide annual kWh by market cap in billions of dollars. At BTC-scale value, compact/larger cases allocate roughly 274/5,477 kWh per billion dollars per year, versus Bitcoin's 115 million. At ETH scale they allocate roughly 1,617/32,338 kWh versus Ethereum's 12,802. This is an accounting scenario, not proof that a small stake network could secure a trillion dollars. Test cost-to-corrupt, operator concentration, liquid stake, slashing enforceability, adversary resources and finality first. For actual comparisons, measure both transaction count and value transferred, balances secured, settled payment types, node count, bandwidth, SLA and security assumptions over matched windows. Include carbon factors by region/time and embodied emissions from additional devices, not merely operational electricity.

## 7.2 Acquisition comparison

Use energy per US$100 gross rewards, not per coin (unit prices differ). BTC example: S21 Pro 234 TH/s, 3,510 W, prior difficulty scenario expected 0.0370 BTC/year before pool fees and fee revenue; ETH example 32 ETH at a modeled 2.49% annual consensus yield, 60 W; PQN illustration uses 30 W and a hypothetical US$0.10 coin price, 2-second uninterrupted production, equal scheduled validator share. All exclude labor, hardware depreciation, tax, idle work and other costs unless stated. No real PQN price exists. The model is sensitive to token price, number of eligible validators, halving and downtime. TVK/1 max 32 active: 1,000-validator case is a hypothetical future variant, not a conforming network. Minimum 1 PQN bond does not guarantee admission or economic security. The unusually large projected 32-validator rewards expose concentration/issuance risk, not an income opportunity.

![Figure 6. Energy per US$100 gross rewards; illustrative and highly price-sensitive.](acquisition-comparison.png)

| Route | Energy per $100 | Electricity at $0.15/kWh | Hardware / capital assumptions |
|---|---:|---:|---|
| BTC ASIC | ~1,394 kWh | ~$209 | $3,000 illustrative ASIC, 3.51 kW |
| ETH solo | ~39.7 kWh | ~$5.95 | $1,000 server budget, 32 ETH (~$53,173) |
| PQN 32 active | ~0.33 kWh | ~$0.05 | $400 mini-PC target; hypothetical token value and admission |
| PQN future 1,000 active | ~10.42 kWh | ~$1.56 | hypothetical non-v1 configuration |
| PQN task | ~15.42 kWh | ~$2.31 | 0.4 PQN reward per 15-minute job, 6.17 Wh incl. verification/retry allowance |

A 0.4 PQN task would pay only $0.04 at the hypothetical price; not viable manual labor. Sponsor pricing must reflect real customer value and verified work. No fixed rewards or task availability are promised. For a meaningful green claim, compare energy per unit of useful output against alternate execution (same accuracy, data and SLA); do not call wasteful computation green merely because it earns tokens. Meter actual machines, including idle draw, network and verifying work. Report the uncertainty and sensitivity. The scripts and CSV files reproduce the scenario arithmetic.

## 7.3 Hardware and measurement plan

| Role | Prototype equipment | Caveats |
|---|---|---|
| Wallet | Phone or existing computer; offline signer optional | File or animated QR for large signatures |
| Worker | Existing 4-core CPU / 8 GB RAM | For simple tasks; AI memory/GPU workload-specific |
| Compact validator | 4-8 cores, 16 GB RAM, 512 GB SSD, wired network | Low-load 30 W target, not a 100 TPS guarantee |
| Benchmark validator | 8-16+ cores, 32-64 GB RAM, NVMe, 1-10 GbE | Measure actual block and QC verification |
| Archive node | Storage scaled to actual data rate | At 100 TPS raw signatures alone ~432 GB/day |
| Inference worker | Existing gaming GPU or unified memory system | Match model quality, context, latency and joules/token |

Record device model, CPU/GPU/OS, wall meter, calibration, load, baseline and active energy, node topology, retries, verifier and infrastructure cost. Distinguish physical devices from virtual processes. Compare dedicated hardware manufacture to reuse only when actual lifecycle data exist. The minimum viable environment is one ordinary development machine running four distinct processes (not four independent operators). A stronger test uses separate devices and network paths; report power separately rather than assigning a fictional wattage to virtual validators.

# 8. Threat model and validation

| Threat | Mitigation / residual risk |
|---|---|
| Signature forgery / quantum cryptanalysis | Dual policies and migration; conditional on surviving mechanism; single retail policy more exposed |
| Shared construction or device compromise | Independent keys and devices, review; SLH common-mode failure remains |
| Replay, malformed input, integer overflow | Canonical encoding, signed domain, chain, nonce, expiry, strict validation |
| Network partition / Byzantine votes | Locked consensus, strict >2/3 distinct weight, halt without quorum |
| Validator cartel / Sybil / stake capture | Bonded weight and published distribution; owner splitting not prevented, bootstrap trust remains |
| Long-range attacks | Recent trusted checkpoint, evidence and exit delay; weak subjectivity |
| Data withholding / DoS | Full data before vote, bounded frames, queues, rates, no finality without data |
| Useful-work fraud | Reserved worker and deterministic verifier; sponsor collusion prevents unrestricted subsidy |
| Stale channel close | Joint sequence, dispute window, monitoring; offline beyond deadline can lose funds |
| Upgrade capture | Versioned protocol, independent review, no unilateral admin; migration governance open |
| Wallet theft/loss | Local secrets, encrypted backups, no weaker recovery fallback; loss may be irreversible |

Build a deterministic state-machine model, property tests and fuzzing for conservation, double spending, replay and channel allocation. Model consensus with partitions, equivocation, crashes, delayed votes and epoch transitions; bounded tests are not a proof of unbounded safety. Verify signatures and canonical bytes with independent libraries; do not stub real cryptography except in clearly separated simulation. Run two independently produced node clients exchanging signed messages against the same genesis. Capture every failure, pin dependencies and publish raw results. Before public monetary deployment require independent security audits, economic analysis, formal verification of the consensus adaptation, reproducible performance and lifecycle measurements, and legal/governance review.

# 9. Evidence and reproducibility

The earlier QSC v0.4 archive documented a local eight-coin demonstration and policy migration. Those experiments use a different format; they are historical evidence, not TVK/1 interoperability. A new TVK/1 conformance fixture was created with four fresh dual-signature keypairs (eight keys), a zero-supply genesis, an empty block 1 and a three-validator precommit certificate containing six genuine FIPS 205 signatures. Private keys were discarded. Public replay verified canonical roots, the 2 PQN issuance calculation, supply conservation, all six signatures, quorum arithmetic, rejection of a wrong chain and altered target. This is a synthetic signed block fixture, not actual distributed voting, useful mining or a live chain; it is a reproducible conformance starting point. `python conformance.py` verifies it using OpenSSL 3.5+. The fixture does not prove cross-round consensus safety. Anyone can generate fresh network keys; the fixed public fixture is intentionally not a spendable network.

The single-prompt implementation challenge contains the complete normative specification inline and compact deterministic checks. No repository, previous chat or source code from the author is required. It instructs agents to build actual separate processes, perform first issuance and useful task payout, verify policy upgrade and channels, measure performance and export a complete handoff. Different clients must share the same genesis and protocol digest. If the prompt cannot be completed, publish the incomplete milestone and exact blocker; no fabricated evidence. The included signed fixture is optional for a single-prompt build but mandatory for package-based external conformance testing. The next objective is interoperability, not a token listing.

# 10. Conclusion

PureQoin pursues three design commitments: evolve cryptography without abandoning ownership, reward useful work rather than competitive resource expenditure, and expand payment capacity without relaxing security. They are research hypotheses, not guarantees. The strongest initial path is a small, verifiable base chain with explicitly trusted zero-supply bootstrap, a bounded contribution mechanism, and independently scalable payment channels. A single prompt can encode a reproducible engineering contract; it cannot substitute for independent review, real-world operator diversity or proofs of security. The experiment succeeds to the extent that independent implementations can verify and interoperate with each other, real useful work receives an actual test payout, and measurements expose the trade-offs rather than hide them.

# References

[1] NIST, CSWP 39-upd1, Considerations for Achieving Crypto Agility (2026). https://doi.org/10.6028/NIST.CSWP.39-upd1

[2] Cambridge Judge Business School, 2025 Digital Mining Industry Report summary. https://www.jbs.cam.ac.uk/2025/cambridge-study-sustainable-energy-rising-in-bitcoin-mining/

[3] Ethereum, energy consumption (CCRI estimate). https://ethereum.org/energy-consumption/

[4] Gridcoin, FAQ. https://gridcoin.us/wiki/faq.html

[5] Quantum Monetary System, protocol and testnet documentation. https://docs.qms.finance/overview/how-qms-works-at-a-glance/

[6] Quantum Resistant Ledger, source repository. https://github.com/theQRL/QRL

[7] Qubic project. https://qubic.org/

[8] Qanum, Architecture and Design Whitepaper. https://qanum.org/whitepaper/

[9] Buchman, Kwon, Milosevic, The latest gossip on BFT consensus (2018). https://arxiv.org/abs/1807.04938 ; CometBFT signing and consensus documentation: https://github.com/cometbft/cometbft/tree/main/spec/consensus

[10] Borzunov et al., Distributed inference and fine-tuning of large language models over the Internet (2023). https://github.com/bigscience-workshop/petals

[11] NIST, FIPS 205, Stateless Hash-Based Digital Signature Standard. https://csrc.nist.gov/pubs/fips/205/final

[12] RFC 9909, SLH-DSA identifiers and parameter sizes. https://www.rfc-editor.org/info/rfc9909/

[13] CoinMarketCap, historical snapshot 1 December 2026. https://coinmarketcap.com/historical/20261201/

[14] RFC 9106, Argon2. https://www.rfc-editor.org/rfc/rfc9106.html

[15] Historical transaction-volume reference series (v0.4 inputs): https://ycharts.com/indicators/bitcoin_transactions_per_day and https://ycharts.com/indicators/ethereum_transactions_per_day

[16] Ethereum solo staking. https://ethereum.org/staking/solo/

[17] NIST hash functions. https://csrc.nist.gov/projects/hash-functions
