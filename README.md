# PureQoin (PQN) — TVK/1 clean-room implementation

> **Test networks only.** Research prototype; not audited; no real funds, no
> mainnet, no token sale, no production use. PQN test coins have no value.

PureQoin is a post-quantum payment chain: hash-based **FIPS 205 SLH-DSA**
signatures (dual SHA2-256f + SHAKE-256s for validators), dual
**SHA-512 ‖ SHA3-512** commitments, **Tendermint BFT** finality, **zero-supply
issuance** (2 PQN per finalized block), **useful-work jobs** paid from sponsor
escrow, and **prefunded bilateral channels** for horizontal scaling.

This repository is an independent implementation of the frozen normative text
[`docs/PROTOCOL.md`](docs/PROTOCOL.md) — TVK/1 1.0.0-rc1, SHA-256
`e576ee9178e4c5090f301bf874c24c5ef926e3fba8b63633bbf9fa47163e4034` — built from
[`docs/MASTER-PROMPT.md`](docs/MASTER-PROMPT.md). Ambiguities are recorded as
proposed errata in [`DECISIONS.md`](DECISIONS.md) (E-01…E-19).

A **second, independently written client** in Go lives at
[PureQoin/pureqoin-go](https://github.com/PureQoin/pureqoin-go); both run one
chain together (`make interop`). Results and the scorecard:
[`RESULTS.md`](RESULTS.md). Threat model: [`SECURITY.md`](SECURITY.md).

## Prerequisites

* Rust via `rustup` (toolchain pinned to 1.100.1 in `rust-toolchain.toml`)
* **OpenSSL ≥ 3.5** with SLH-DSA (`openssl list -signature-algorithms | grep SLH`).
  macOS: `brew install openssl@3` (auto-detected); Linux: set `OPENSSL_DIR`.
* Python ≥ 3.10 (verifier, scripts; stdlib only), `curl`, `make`
* Optional: Go 1.26.1 + `../pureqoin-go` for `make interop`

## Quick start

```sh
make build        # cargo build --release (pinned toolchain + Cargo.lock)
make bootstrap    # 4 independent validator keygens -> fresh zero-supply genesis (devnet/)
make devnet       # 4 separate pqn-node processes (ports 26600-3 / 27600-3)
make demo         # supply 0 -> 2 PQN (block 1) -> 8 PQN (block 4); register + signed payment
make mining       # worker, NOAA CO2 sum-v1 job, payout; wrong/duplicate/substituted claims rejected
make upgrade      # single->dual key rotation, obsolete key rejected, backup/restore, offline signing
make scale        # 8 concurrent funded channels, stale close challenged, settlement, totals
make verify       # export chain; replay with Rust verify AND the independent Python verifier
make test         # unit + ACVP KATs + ledger + consensus model + fuzz + verifier + fault suite
make interop      # GOLD GATE: 2 Rust + 2 Go validators on one chain
make benchmark    # section 11 matrix (long; resumable) -> benchmarks/results/
make devnet-stop
```

Explorer: open <http://127.0.0.1:27600/> while the devnet runs (read-only;
pending vs finalized clearly labeled). Browser signing goes through
`pqn --wallet DIR sign-helper` (localhost only, confirm in terminal).

## CLI (`target/release/pqn`)

```
keygen genesis status address register balance send bond unbond rotate
job {open,work,refund,list}   channel {open,sign,join,close,challenge,settle,show}
tx {build-pay,sign,submit,status}   backup restore export verify invoice sign-helper wait-height
```
`pqn-node` (node/validator), `pqn-worker` (useful work), `pqn-bench` (benchmarks).

## What is where

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) (diagrams, layout),
[`docs/SCHEMA.md`](docs/SCHEMA.md) (generated object schema),
[`docs/INTEROP.md`](docs/INTEROP.md) (wire/file conventions shared with the Go client),
[`THIRD_PARTY.md`](THIRD_PARTY.md) (dependency licenses), [`evidence/`](evidence/) (run outputs + SHA-256 manifest).

## License

Apache-2.0 ([`LICENSE`](LICENSE)). Third-party licenses: [`THIRD_PARTY.md`](THIRD_PARTY.md).
PureQoin/PQN are display names only; wire literals (`TVK1`, `tvkt:`) are unchanged.
