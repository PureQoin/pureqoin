# PureQoin (PQN) — TVK/1 clean-room implementation. Test networks only.
# Prerequisites: Rust (rustup; toolchain pinned in rust-toolchain.toml),
# OpenSSL >= 3.5 (libcrypto with SLH-DSA), Python 3.10+, curl.

SHELL := /bin/bash
export PATH := $(HOME)/.cargo/bin:$(PATH)

.PHONY: interop audit all build bootstrap devnet devnet-stop status demo mining upgrade scale test test-unit test-verifier faults benchmark verify evidence clean

all: build

build:
	cargo build --release --workspace

bootstrap: build          ## fresh genesis + 4 independent validator keys
	scripts/bootstrap.sh

devnet: build             ## start 4 separate validator processes
	scripts/devnet.sh start

devnet-stop:
	scripts/devnet.sh stop

status:
	scripts/devnet.sh status

demo: build               ## supply 0 -> 2 (block 1) -> 8 (block 4); register + signed payment
	scripts/demo.sh

mining: build             ## worker registration, real sum-v1 job, payout, bad/duplicate claim rejection
	scripts/mining.sh

upgrade: build            ## single->dual rotation, obsolete policy rejected, backup/restore, offline signing
	scripts/upgrade.sh

scale: build              ## >=8 concurrent funded channels, stale close challenged, settlement, totals
	scripts/scale.sh

test-unit:
	cargo test --release --workspace
test-verifier:
	python3 -I verifier/test_verifier.py
faults: build             ## restart/sync, 3/4 and 2/4, 2/2 partition, late join, forged QC, malformed frames, equivocation
	scripts/faults.sh

test: build test-unit test-verifier faults

interop: build            ## GOLD GATE: 2 Rust + 2 Go (../pureqoin-go) validators on one chain
	scripts/interop.sh

audit:                    ## crypto dependency audit (no TLS/ECC/RSA/lattice; only SLH-DSA names reach OpenSSL)
	scripts/crypto_audit.sh

benchmark: build          ## section 11 load + channel sweeps (long; see benchmarks/README.md)
	scripts/benchmark.sh

verify: build             ## export running devnet; replay with Rust verify AND independent Python verifier
	scripts/verify.sh

evidence:                 ## SHA-256 manifest of evidence files
	scripts/evidence_manifest.sh

clean: devnet-stop
	rm -rf devnet devnet-faults target/release/.fingerprint/pqn-*
