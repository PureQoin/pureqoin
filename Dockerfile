# PureQoin node, wallet/faucet and worker for TEST networks.
#
# Debian 13 (trixie) ships OpenSSL 3.5, which has ML-DSA and SLH-DSA, so the
# system libcrypto is used as on any other Linux host. Build on the machine
# that runs it (an Apple-silicon Mac or an ARM cloud VM gives a linux/arm64
# image; an x86 host gives linux/amd64):
#
#   docker build -t pureqoin .
#
FROM rust:1-trixie AS build
RUN apt-get update && apt-get install -y --no-install-recommends libssl-dev pkg-config && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY rust-toolchain.toml ./
# Install the pinned toolchain in its own layer so code edits do not refetch it.
RUN rustup show active-toolchain || rustup toolchain install
COPY . .
RUN cargo build --release --locked -p pqn-node -p pqn-wallet -p pqn-worker \
 && mkdir -p /out \
 && cp target/release/pqn-node target/release/pqn target/release/pqn-worker /out/ \
 && /out/pqn-node --help >/dev/null

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends libssl3t64 ca-certificates curl && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin pqn \
 && mkdir -p /data && chown pqn /data
COPY --from=build /out/ /usr/local/bin/
COPY explorer /opt/pureqoin/explorer
USER pqn
WORKDIR /data
# 26600 = peer-to-peer (public). The HTTP API (27600) stays on localhost unless
# you publish it yourself; put a tunnel or proxy in front of it.
EXPOSE 26600
HEALTHCHECK --interval=60s --timeout=5s --start-period=120s CMD curl -fsS http://127.0.0.1:27600/v1/health || exit 1
ENTRYPOINT ["pqn-node"]
