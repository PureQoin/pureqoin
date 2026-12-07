# Security policy, threat model and known limitations

**Status: research prototype for TEST NETWORKS ONLY.** Not audited. No real funds, no
mainnet, no token sale, no production deployment. Nothing here is a production-readiness
claim. Zero-value test coins (PQN) have no market value. Protocol: TVK/2 2.0.0-rc1
(`docs/PROTOCOL-TVK2.md`); TVK/1 is frozen at tag `tvk1-final`.

## Reporting

Please open a private security advisory on
<https://github.com/PureQoin/pureqoin/security/advisories> (or an issue marked *security*
without exploit details). Include the protocol digest (SHA-256 of `docs/PROTOCOL-TVK2.md`),
commit, and a minimal reproduction.

## Threat model

| Asset / property | Threat | Mitigation in this implementation | Residual risk |
|---|---|---|---|
| Account ownership | Forgery (incl. quantum cryptanalysis) | Two families: ML-DSA (FIPS 204) for everyday keys and votes, SLH-DSA (FIPS 205) for recovery keys, anchors and sunsets; hybrid AND policies available; witness must match policy exactly | Everyday single-suite ML-DSA accounts rely on lattice assumptions until a sunset |
| Sudden lattice break | Forged everyday spends and forged ML-DSA votes | Sunset by an SLH-DSA anchor-key quorum; recovery keys committed before the break; consensus falls back to anchor keys; anchors re-certify the chain every anchor window | Spends forged before the sunset are final; conflicting blocks above the last anchor are possible for an attacker who also controls the network (bounded by the anchor window); large payments should wait for *anchored* |
| Hash-family weakness | Forged recovery/anchor signatures | Both hash suites required in anchor policies; only one may ever be sunset | A break of the SLH-DSA construction itself affects both suites (common mode) |
| Sunset governance | Captured validator supermajority retires a sound suite | Needs >2/3 of the voting weight with hash-based keys; recovery keeps owners in control | Who may trigger a sunset is a governance question requiring independent review |
| Signature implementation | Library bug / side channel | Reviewed libraries only (OpenSSL 3.6.4; CIRCL in the Go client); NIST ACVP KATs for ML-DSA-44/65/87 and both SLH-DSA sets pass in both libraries; three clients cross-verify all fixtures | Neither library audited by this project; timing side channels not evaluated |
| Hidden fallback | Downgrade to classical crypto | `scripts/crypto_audit.sh`: no TLS/ECC/RSA crates; only the five registry algorithm names reach OpenSSL | OpenSSL contains other algorithms (unreachable from our code paths) |
| Canonical encoding | Malleability, parser differentials | Strict grammar + decode/re-encode equality; fuzzing; three independent decoders; no unchecked fields (E-33) | Bounded fuzzing, not proof |
| Replay | Cross-chain / cross-tag / nonce replay | Chain ID and tag in every signature, exact nonce, expiry window, policy version | — |
| Supply | Counterfeit issuance / overflow | Checked arithmetic; supply invariant after every block in all three clients; issuance from consensus time capped at 60 s per block | — |
| Time | Proposer inflates issuance or shifts deadlines | Times strictly increase; honest validators refuse fresh proposals > 2 s ahead of their clock; 60 s cap | A Byzantine proposer can bias time within the honest validators' tolerance |
| Consensus safety | Conflicting finality | Tendermint Algorithm 1 with locks; vote state + sign intent fsynced before signing; QC needs 3w > 2W distinct valid signers; conflict ⇒ halt + evidence | Assumes < 1/3 Byzantine weight and durable disks; bounded model testing only |
| Liveness | Partition, loss, slow signing | Timeouts; f+1 round skip; commit gossip; re-gossip after 3 s without progress; adaptive pacing joins peers' rounds | Requires eventual synchrony; a 2/2 partition halts (by design) |
| Equivocation | Double voting | Detected on receipt; evidence persisted and auto-submitted; slash floor(bond/2) | Votes signed by a since-sunset suite are not accepted as evidence (E-24) |
| Data availability / DoS | Oversized/malformed frames, floods | Length checks before allocation, strict decode, hello-first, bounded queues, per-peer tx token bucket, mempool caps, HTTP body cap | No peer scoring/banning; single-machine tests only |
| Useful work: sum/SAT | Wrong, duplicate, substituted claims | Reserved worker; chain recomputes sum-v1 and checks every SAT clause | — |
| Useful work: inference | Fake or cheaper outputs | Collateral; sampled teacher-forced verification (check seed from the claim block); verifier distinct from worker and sponsor | Probabilistic and economic, not a proof; a dishonest verifier can lie; the claim block's proposer can bias the check seed; sponsor–verifier Sybil collusion possible; prompts are public |
| Channels | Stale close, lock races, key compromise | Joint states with increasing seq; time-based dispute window; settle waits for unrevealed lock expiries (E-28); policies pinned | Offline beyond deadlines ⇒ stale state or expired locks can win; no watchtower service provided |
| Wallet secrets | Theft / loss | Keys local (0600), never sent to node or browser; offline hash-based recovery key; Argon2id + AES-256-GCM backups; offline signer checks all fields | Wallet files not encrypted at rest (only backups); no hardware wallet support; without a recovery key lost keys ⇒ lost funds |
| Long-range / weak subjectivity | Old-key rewrite | Fresh genesis per network; evidence window 2000; anchors | Checkpoint pinning for long-running stake networks NOT implemented |

## Known limitations (honest list)

* Single-machine testing: all "separate processes" share one host; WAN conditions are
  **application-layer emulation**, not kernel netem; decentralization (independent
  operators, fair stake distribution) cannot be demonstrated on one machine.
* Energy is modeled, not metered (no wall meter was available).
* Weak-subjectivity checkpoints, snapshot import, witness pruning below anchors, peer address
  gossip and public-mode dialing filters are not implemented.
* Inference verification trusts the designated verifier and assumes public prompts; the
  reference runtime supports Llama-architecture safetensors models only.
* No formal verification; consensus checked by bounded randomized model testing.
* Go client: does not auto-submit equivocation evidence; its CLI covers register, pay,
  bond, unbond and validator keys.
