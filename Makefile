# PureQoin (PQN) — TVK/2 reference implementation. Test networks only.
# Prerequisites: Rust (rustup; toolchain pinned in rust-toolchain.toml),
# OpenSSL >= 3.5 (libcrypto with ML-DSA and SLH-DSA), Python 3.10+, curl.
# `make mining` also needs the open-weight model bundle (docs/USEFUL-WORK.md).

SHELL := /bin/bash
export PATH := $(HOME)/.cargo/bin:$(PATH)

.PHONY: interop audit all build bootstrap devnet devnet-stop status demo mining upgrade sunset scale test test-unit test-verifier faults benchmark verify evidence clean

all: build

build:
	cargo build --release --workspace

bootstrap: build          ## fresh zero-supply genesis + 4 validator identities (ML-DSA-87 vote, SLH-DSA anchor keys)
	scripts/bootstrap.sh

devnet: build             ## start 4 separate validator processes
	scripts/devnet.sh start

devnet-stop:
	scripts/devnet.sh stop

status:
	scripts/devnet.sh status

demo: build               ## time-based issuance from 0; ML-DSA payment FINAL, then ANCHORED
	scripts/demo.sh

mining: build             ## useful work: CO2 sum-v1, 4-SAT sat-v1, model inference infer-v1 (honest paid, cheater slashed)
	scripts/mining.sh

upgrade: build            ## hybrid rotation, lost-key recovery, recovery rotation, backup/restore, offline signing
	scripts/upgrade.sh

sunset: build             ## own network: retire ML-DSA-44 and the vote suite; recovery; consensus on SLH-DSA
	scripts/sunset.sh

scale: build              ## 8 channels + multi-hop hash-locked routing with an on-chain preimage reveal
	scripts/scale.sh

test-unit:
	cargo test --release --workspace
test-verifier:
	python3 -I verifier/test_verifier.py
faults: build             ## restart/sync, 3/4 and 2/4, 2/2 partition, late join, forged QC, malformed frames, equivocation
	scripts/faults.sh

test: build test-unit test-verifier faults

interop: build            ## GOLD GATE: 2 Rust + 2 Go (../pureqoin-go) validators on one TVK/2 chain
	scripts/interop.sh

audit:                    ## crypto dependency audit (no TLS/ECC/RSA; only the five registry names reach OpenSSL)
	scripts/crypto_audit.sh

benchmark: build          ## disk-safe, resumable load + channel sweeps (long; see benchmarks/README.md)
	scripts/benchmark.sh

verify: build             ## export running devnet; replay with Rust verify AND independent Python verifier
	scripts/verify.sh

evidence:                 ## SHA-256 manifest of evidence files
	scripts/evidence_manifest.sh

clean: devnet-stop
	rm -rf devnet devnet-faults devnet-sunset devnet-interop target/release/.fingerprint/pqn-*
