# Architecture

PureQoin TVK/2 reference implementation. Normative text: `docs/PROTOCOL-TVK2.md` (on top of
the frozen TVK/1 `docs/PROTOCOL.md`). Interpretations: `DECISIONS.md`. Wire/file conventions:
`docs/INTEROP.md`. Object layouts: `docs/SCHEMA.md` (generated). TVK/1: git tag `tvk1-final`.

## Components and trust boundaries

```mermaid
flowchart LR
  subgraph local["User machine (secrets stay here)"]
    W["pqn wallet CLI<br/>keys 0600, Argon2id+AES-GCM backup"]
    OFF["offline signer<br/>(pqn tx sign)"]
    SH["sign-helper<br/>127.0.0.1 only, terminal y/N"]
    WK["pqn-worker<br/>sum-v1, sat-v1 (WalkSAT),<br/>infer-v1 (pure-Rust Llama runtime)"]
    RK["offline recovery key<br/>SLH-DSA, commitment only on chain"]
  end
  subgraph node["pqn-node (each validator / full node)"]
    API["HTTP read API<br/>localhost, no admin"]
    MP["mempool<br/>advisory, bounded"]
    ENG["consensus engine<br/>Tendermint Alg.1 (sans-IO)"]
    LED["ledger<br/>deterministic transition"]
    DB[("SQLite WAL<br/>fsync before announce")]
    P2P["TCP P2P<br/>len-prefixed canonical frames"]
  end
  EXP["explorer (static, read-only)"]
  VER["independent verifiers<br/>Python (stdlib+libcrypto), Go client"]
  W -- "POST /v1/tx (signed T)" --> API
  OFF -. "file / QR (signed T)" .-> W
  SH --> API
  WK -- "job_accept / job_claim / job_verify" --> API
  RK -. "recover (after loss or sunset)" .-> W
  EXP -- "GET" --> API
  EXP -- "sign request" --> SH
  API --> MP --> ENG
  ENG <--> LED
  ENG --> DB
  ENG <--> P2P
  P2P <-->|"hello, proposal, vote, commit, anchor_sig, tx, get_block/block, tip"| OTHER["other nodes<br/>(Rust or Go client)"]
  DB -- "export genesis+blocks+QCs" --> VER
```

* **Crypto boundary**: signatures are FIPS 204 ML-DSA-44/65/87 and FIPS 205 SLH-DSA via system
  OpenSSL (Rust) or Cloudflare CIRCL (Go). Only the five registry algorithm names are ever
  passed to OpenSSL (`scripts/crypto_audit.sh`). Hashing: SHA-512 ‖ SHA3-512 everywhere.
* **Two families, two jobs**: ML-DSA-44 everyday account keys, ML-DSA-87 validator votes
  (sub-millisecond signing); SLH-DSA recovery keys and validator anchor keys (anchors every
  `anchor_ms`, sunset certificates). After a sunset of the vote suite validators sign votes
  with their anchor keys.
* **Consensus engine is pure**: no clock, network or keys inside; the node
  persists engine state + sign intent (fsync) *before* signing, and the SQLite
  sign log refuses a second, different signature for the same (h, r, phase).

## Block life cycle (one height, healthy path)

```mermaid
sequenceDiagram
  participant L as Leader (round r)
  participant V as Validators
  participant DB as Store
  Note over L,V: commit(h-1); round 0 starts >= 500 ms later when a tx waits (or at the heartbeat)
  L->>V: proposal [P=[h,r,vr,B,pol], leader, witness]
  V->>V: verify leader sig, pol, execute B on prior state (apply_block)
  V->>V: persist intent, sign prevote (≈0.5 ms, ML-DSA-87)
  V-->>V: prevotes (Q = 3w > 2W)
  V->>V: lock B, persist, sign precommit (≈0.5 ms)
  V-->>V: precommits → QC
  V->>DB: one fsynced txn: block+QC (compressed), meta row, tx index (+ snapshot every 64)
  V-->>V: commit [B, QC] gossip (laggards finalize from any round)
  V-->>V: if an anchor target is pending: sign it with SLH-DSA in the background, gossip anchor_sig
  L->>V: a later proposal carries the anchor certificate once >2/3 weight signed
```

Measured on Apple M4 Max (4 validators, localhost): proposal to commit in tens of
milliseconds; block interval set by pacing (>= 0.5 s under load, heartbeat when idle).

## State transition order (per block)

1. Header checks: height, time > prior time, parent, old_root, tx_root, set_root, scheduled
   proposer `validators[(h-1) mod N]`, anchor_root and the anchor certificate (if any).
2. Txs strictly sorted by txid, ≤ 4096, ≤ 64 registrations, one per sender; each fully
   validated under the sunset rule (any failure ⇒ block invalid, E-01).
3. Fees → header proposer; if `h % 20 == 0`: membership update, then release mature exits;
   job time rules (inference check selection / verifier timeout); anchor certificate and
   anchor point; mint `R = min(Δt, 60 s) × rate` (80 % proposer, 20 % pool).
4. `new_root = H(["state", state])`; supply invariant asserted.

## Repository layout

| Path | Content |
|---|---|
| `core/` | `tvk` library: codec, crypto adapter (OpenSSL FFI), state, ledger, consensus engine, key files; tests: ACVP KATs, ledger conformance, consensus model, fuzz |
| `node/` | `pqn-node`: P2P, compressed storage with snapshots, mempool, consensus driver, adaptive pacing, anchor signing, HTTP API |
| `wallet/` | `pqn`: keygen (+ recovery keys), genesis, register/send/bond/unbond/rotate/recover/set-recovery/validator-keys/sunset, jobs, channels (+ reveal), offline signing, backup/restore, export/verify, invoice QR, sign-helper |
| `worker/` | `pqn-worker`: sum-v1, sat-v1 and infer-v1 executors, inference verifier, model tools; `infer.rs` deterministic Llama runtime |
| `explorer/` | static read-only dashboard served by the node |
| `verifier/` | independent Python verifier (own codec + transition; stdlib + libcrypto) |
| `benchmarks/` | `pqn-bench` (L1 load, accounts, L2 channels, multi-hop hops), report generator, results |
| `tests/` | wire-level fault injection (`net_faults.py`) |
| `scripts/` | bootstrap, devnet, demo, mining, upgrade, sunset, scale, faults, interop, verify, benchmark, audit |
| `fixtures/` | NIST ACVP KAT subsets (SLH-DSA, ML-DSA), TVK/2 chain fixtures (small, full: all 20 tx kinds, sunset), TVK/1 chain sample, NOAA CO₂ job rows + provenance |
| `evidence/` | run outputs (no secrets) + SHA-256 manifest |

Second client: [`PureQoin/pureqoin-go`](https://github.com/PureQoin/pureqoin-go)
(independently written in Go from the documents only).
