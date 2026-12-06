# Architecture

PureQoin TVK/1 clean-room implementation. Normative text: `docs/PROTOCOL.md`
(SHA-256 `e576ee91…4034`). Interpretations: `DECISIONS.md`. Wire/file
conventions: `docs/INTEROP.md`. Object layouts: `docs/SCHEMA.md` (generated).

## Components and trust boundaries

```mermaid
flowchart LR
  subgraph local["User machine (secrets stay here)"]
    W["pqn wallet CLI<br/>keys 0600, Argon2id+AES-GCM backup"]
    OFF["offline signer<br/>(pqn tx sign)"]
    SH["sign-helper<br/>127.0.0.1 only, terminal y/N"]
    WK["pqn-worker<br/>allowlisted sum-v1"]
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
  WK -- "job_claim" --> API
  EXP -- "GET" --> API
  EXP -- "sign request" --> SH
  API --> MP --> ENG
  ENG <--> LED
  ENG --> DB
  ENG <--> P2P
  P2P <-->|"hello, proposal, vote, commit, tx, get_block/block, tip"| OTHER["other nodes<br/>(Rust or Go client)"]
  DB -- "export genesis+blocks+QCs" --> VER
```

* **Crypto boundary**: all signatures are FIPS 205 SLH-DSA via system OpenSSL
  (Rust) or Cloudflare CIRCL (Go). Only two algorithm names are ever passed to
  OpenSSL (`scripts/crypto_audit.sh`). Hashing: SHA-512 ‖ SHA3-512 everywhere.
* **Consensus engine is pure**: no clock, network or keys inside; the node
  persists engine state + sign intent (fsync) *before* signing, and the SQLite
  sign log refuses a second, different signature for the same (h, r, phase).

## Block life cycle (one height, healthy path)

```mermaid
sequenceDiagram
  participant L as Leader (round r)
  participant V as Validators
  participant DB as Store
  Note over L,V: commit(h-1) + 2 s pacing (E-07). Leader builds & signs during the last 600 ms.
  L->>V: proposal [P=[h,r,vr,B,pol], leader, witness]
  V->>V: verify leader sig, pol, execute B on prior state (apply_block)
  V->>V: persist intent, sign prevote (≈0.55 s, dual SLH-DSA)
  V-->>V: prevotes (Q = 3w > 2W)
  V->>V: lock B, persist, sign precommit (≈0.55 s)
  V-->>V: precommits → QC
  V->>DB: one fsynced txn: block, QC, state, tx index
  V-->>V: commit [B, QC] gossip (laggards finalize from any round)
```

Measured on Apple M4 Max: ~3.2–3.3 s per empty block (2 s pacing + prevote and
precommit signatures + verification); larger blocks add encoding/hashing cost.

## State transition order (per block)

1. Header checks: height, parent, old_root, tx_root, set_root, scheduled
   proposer `validators[(h-1) mod N]`, issuance `R(h)`.
2. Txs strictly sorted by txid, ≤256, ≤16 registrations, one per sender; each
   fully validated (any failure ⇒ block invalid, E-01).
3. Fees → header proposer; if `h % 20 == 0`: membership update, then release
   mature exits not in the new set; mint `R` (80 % proposer, 20 % pool).
4. `new_root = H(["state", state])`; supply invariant asserted.

## Repository layout

| Path | Content |
|---|---|
| `core/` | `tvk` library: codec, crypto adapter (OpenSSL FFI), state, ledger, consensus engine, key files; tests: ACVP KATs, ledger conformance, consensus model, fuzz |
| `node/` | `pqn-node`: P2P, storage, mempool, consensus driver, HTTP API |
| `wallet/` | `pqn`: keygen, genesis, register/send/bond/unbond/rotate, jobs, channels, offline signing, backup/restore, export/verify, invoice QR, sign-helper |
| `worker/` | `pqn-worker`: allowlisted `sum-v1` executor with metrics |
| `explorer/` | static read-only dashboard served by the node |
| `verifier/` | independent Python verifier (own codec + transition; stdlib + libcrypto) |
| `benchmarks/` | `pqn-bench` (L1 load, accounts, L2 channels), report generator, results |
| `tests/` | wire-level fault injection (`net_faults.py`) |
| `scripts/` | bootstrap, devnet, demo, mining, upgrade, scale, faults, interop, verify, benchmark, audit |
| `fixtures/` | NIST ACVP KAT subset, signed 117-block conformance chain, NOAA CO₂ job rows + provenance |
| `evidence/` | run outputs (no secrets) + SHA-256 manifest |

Second client: [`PureQoin/pureqoin-go`](https://github.com/PureQoin/pureqoin-go)
(independently written in Go from the documents only).
