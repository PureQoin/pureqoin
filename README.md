# PureQoin (PQN) — TVK/2 post-quantum payment chain

> **Test networks only.** Research prototype; not audited; no real funds, no
> mainnet, no token sale, no production use. PQN test coins have no value.

PureQoin is a post-quantum payment chain built around three goals:

1. **Cryptocurrency evolves with cryptography.** Two independent families of NIST
   post-quantum signatures: fast **ML-DSA** (FIPS 204, lattice) for everyday payments and
   votes, conservative **SLH-DSA** (FIPS 205, hash-based) for recovery keys and for periodic
   **anchors** that re-certify the chain. If either family breaks, a quorum-signed **sunset**
   retires it and owners move funds with their offline hash-based recovery key.
2. **Mining is green and has a purpose.** No hashing race. Rewards go to verified useful
   work that someone paid for: data aggregation, hard search problems checked on chain
   (SAT), and **real open-weight AI inference** checked by teacher-forced spot checks with
   collateral.
3. **Payments on par with instant bank payments.** Blocks as soon as transactions wait
   (≥ 0.5 s apart), BFT finality in about a second, a 4096-transaction block cap, ~3 KB
   transactions, and hash-locked payment channels that route through hubs.

Protocol text: [`docs/PROTOCOL-TVK2.md`](docs/PROTOCOL-TVK2.md) (TVK/2 2.0.0-rc1), defined as
replacements to the frozen TVK/1 text [`docs/PROTOCOL.md`](docs/PROTOCOL.md). Design rationale:
[`docs/proposals/TVK2-DESIGN.md`](docs/proposals/TVK2-DESIGN.md) and
[`docs/WHITEPAPER.md`](docs/WHITEPAPER.md) (v0.7). Readings of ambiguous rules:
[`DECISIONS.md`](DECISIONS.md) (E-01…E-33). TVK/1 is preserved at git tag `tvk1-final`.

Independent implementations written from the documents only: the Python verifier
([`verifier/`](verifier/)) and the Go client ([PureQoin/pureqoin-go](https://github.com/PureQoin/pureqoin-go)).
Results and the scorecard: [`RESULTS.md`](RESULTS.md). Threat model: [`SECURITY.md`](SECURITY.md).

## Prerequisites

* Rust via `rustup` (toolchain pinned in `rust-toolchain.toml`)
* **OpenSSL ≥ 3.5** (ML-DSA and SLH-DSA): `openssl list -signature-algorithms | grep -E "ML-DSA|SLH"`.
  macOS: `brew install openssl@3` (auto-detected); Linux: set `OPENSSL_DIR`.
* Python ≥ 3.10 (verifier, scripts; stdlib only), `curl`, `make`
* For `make mining`'s inference job: the open-weight model bundle (SmolLM2-135M-Instruct,
  Apache-2.0, ~270 MB), see [`docs/USEFUL-WORK.md`](docs/USEFUL-WORK.md)
* Optional: Go 1.26 + `../pureqoin-go` for `make interop`

## Quick start

```sh
make build        # cargo build --release (pinned toolchain + Cargo.lock)
make bootstrap    # 4 validator identities (ML-DSA-87 vote + SLH-DSA anchor keys) -> zero-supply genesis
make devnet       # 4 separate pqn-node processes (ports 26600-3 / 27600-3)
make demo         # supply from 0 at 1 PQN per second of consensus time; payment FINAL, then ANCHORED
make mining       # useful work: CO2 aggregation, 4-SAT search, model inference (honest paid, cheater slashed)
make upgrade      # hybrid policy rotation, lost-key recovery, recovery rotation, backup, offline signing
make sunset       # own network: retire ML-DSA-44 and the vote suite; recovery; consensus on SLH-DSA
make scale        # 8 channels + multi-hop hash-locked routing with an on-chain preimage reveal
make verify       # export the chain; replay with the Rust verifier AND the independent Python verifier
make test         # unit + NIST ACVP KATs (ML-DSA, SLH-DSA) + ledger + consensus model + fuzz + verifier + faults
make interop      # 2 Rust + 2 Go validators on one TVK/2 chain
make benchmark    # disk-safe, resumable performance matrix -> benchmarks/results/
make devnet-stop
```

Explorer: <http://127.0.0.1:27600/> while the devnet runs (read-only; pending, final and
anchored are labeled separately).

## CLI (`target/release/pqn`)

```
keygen [--suites 3|4|5|1|2|2,4 ...] [--validator] [--recovery-out DIR]   genesis status address register balance send
rotate recover set-recovery validator-keys sunset wait-anchored bond unbond
job {open,open-sat,open-infer,accept,work,claim,verify,refund,list}
channel {open,sign,join,close,challenge,reveal,settle,show}
tx {build-pay,sign,submit,status}   backup restore export verify invoice sign-helper wait-height
```
`pqn-node` (node/validator), `pqn-worker` (useful work and inference verifier: `run`, `verify`,
`model-id`, `tokenize`, `generate`, `bench-infer`, `sat-gen`), `pqn-bench` (benchmarks:
`accounts`, `l1`, `channels`, `hops`).

## Public testnet

Test PQN only (no value; resettable). Joining (wallet, faucet, full node, validator):
[`docs/TESTNET.md`](docs/TESTNET.md). Running it at zero hosting cost (Oracle Always Free
ARM VMs + Cloudflare Tunnel, Docker image on Debian 13 / OpenSSL 3.5):
[`deploy/testnet/README.md`](deploy/testnet/README.md). `pqn faucet` is the rate-limited faucet.

## What is where

[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) (layout and data flow),
[`docs/SCHEMA.md`](docs/SCHEMA.md) (generated object schema),
[`docs/INTEROP.md`](docs/INTEROP.md) (wire/file/API conventions shared by all clients),
[`fixtures/`](fixtures/) (NIST KAT subsets, TVK/2 chain fixtures incl. one covering all 20
transaction kinds), [`THIRD_PARTY.md`](THIRD_PARTY.md), [`evidence/`](evidence/).

## License

Apache-2.0 ([`LICENSE`](LICENSE)). PureQoin/PQN are display names; wire literals are `TVK2` and `tvkt:`.
