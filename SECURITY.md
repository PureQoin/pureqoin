# Security policy, threat model and known limitations

**Status: research prototype for TEST NETWORKS ONLY.** Not audited. No real
funds, no mainnet, no token sale, no production deployment. Nothing here is a
production-readiness claim. Zero-value test coins (PQN) have no market value.

## Reporting

Please open a private security advisory on
<https://github.com/PureQoin/pureqoin/security/advisories> (or an issue marked
*security* without exploit details). Include the protocol digest
(`e576ee91…4034`), commit, and a minimal reproduction.

## Threat model

| Asset / property | Threat | Mitigation in this implementation | Residual risk |
|---|---|---|---|
| Account ownership | Forgery of SLH-DSA (incl. quantum cryptanalysis) | FIPS 205 SLH-DSA only; dual policies (SHA2-256f AND SHAKE-256s, independent keys) required for validators; witness must match policy exactly | Both suites share the SLH-DSA construction (common-mode); single-suite retail accounts rely on one hash family |
| Signature implementation | Library bug / side channel | Reviewed libraries only (OpenSSL 3.6.4; CIRCL in Go client); 108 NIST ACVP KATs pass in both; cross-library verification of every fixture signature | Neither library audited by this project; timing side channels not evaluated |
| Hidden fallback | Downgrade to classical crypto | `scripts/crypto_audit.sh`: no TLS/ECC/RSA/lattice crates; only two algorithm names reach OpenSSL; `nm -u` lists only generic EVP sign/verify symbols | OpenSSL contains other algorithms (unreachable from our code paths, but present in the library) |
| Canonical encoding | Malleability, parser differentials | Strict grammar + decode/re-encode equality; 200k-mutation fuzz; three independent decoders (Rust, Python, Go) | Bounded fuzzing, not proof |
| Replay | Cross-chain / cross-tag / nonce replay | Chain ID in every signature (`D(tag,chain,obj)`), exact nonce, expiry window, policy version | — |
| Supply | Counterfeit issuance / overflow | Checked u64 arithmetic; supply invariant asserted after every block in node, Rust verify, Python verifier, Go client; issuance from height only | — |
| Consensus safety | Conflicting finality | Tendermint Algorithm 1 with locks; vote state + sign intent fsynced before signing; sign log refuses a second different vote; QC requires 3w > 2W distinct valid signers; any invalid vote rejects the whole QC (E-15); conflicting QC ⇒ halt + evidence | Safety assumes < 1/3 Byzantine weight, durable disks; bounded model testing only, no formal proof |
| Liveness | Partition, message loss, slow signing | Timeouts per spec; f+1 round skip; commit gossip; re-gossip of held votes after 3 s without progress | Requires eventual synchrony; 2/2 partition halts (by design) |
| Equivocation | Double voting | Detected on receipt; evidence persisted; evidence tx auto-submitted after the offending height finalizes; slash floor(bond/2) | Bootstrap validators have zero bond ⇒ zero slash (offence recorded) |
| Data availability / DoS | Oversized/malformed frames, floods | Length checked before allocation (64 MiB), strict decode, hello-first, chain check, bounded queues (drop for slow peers), 32-connection cap, per-peer `tx` token bucket, mempool caps (50k / 128 per sender), HTTP body cap | No peer scoring/banning; single-machine tests only; registration spam is a known testnet weakness |
| Useful-work fraud | Wrong/duplicate/substituted claims | Reserved worker; exact deterministic result; job deleted on claim; match only in bootstrap and ≤ 0.1 PQN | Colluding sponsor/worker can farm the bootstrap match (bounded by pool); no proof that computation ran on particular hardware |
| Channels | Stale close / key compromise | Joint states with strictly increasing seq; 100-block dispute window; challenge cannot extend deadline; policies pinned | Offline beyond the window ⇒ stale state can win; no watchtower service provided |
| Wallet secrets | Theft / loss | Keys local (0600), never sent to node or browser; Argon2id(64 MiB, t=3, p=1) + AES-256-GCM backups with 256-bit recovery secret; offline signer checks chain/recipient/amount/fee/expiry/policy | Wallet files are not encrypted at rest (only backups are); no hardware wallet support; lost keys ⇒ lost funds |
| Light clients | Trusting RPC | Explorer/CLI label finality; `pqn verify` and the Python verifier replay full chain + QCs | Explorer itself trusts its local node |
| Long-range / weak subjectivity | Old-key rewrite | Fresh genesis per network; evidence window 2000 | Checkpoint pinning for long-running stake networks NOT implemented (demo uses full replay from genesis) |

## Known limitations / blockers (honest list)

* Single-machine testing: all "separate processes" share one host; WAN
  conditions are **application-layer emulation**, not kernel netem.
* L1 throughput is bounded by the 256-tx block cap and ~3.2 s block interval
  (two sequential SHAKE-256s signatures per validator per height): the 100 TPS
  aspirational target is **not met** (see RESULTS.md).
* Weak-subjectivity checkpoints, snapshot import, peer gossip of addresses
  (`peers`) and public-mode dialing filters are not implemented.
* Go client: does not auto-submit equivocation evidence; wallet features
  limited to register/pay/bond/unbond.
* No formal verification; consensus checked by bounded randomized model testing.
* Protocol observations (DECISIONS.md): stalled stake set keeps slashed weight;
  exiting validator in a stalled set cannot be released; spec vectors live
  outside the hashed protocol text.
