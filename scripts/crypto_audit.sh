#!/usr/bin/env bash
# Crypto dependency audit (TVK/2): evidence for "no classical fallback; only the
# five registry algorithms (ML-DSA-44/65/87, SLH-DSA-SHA2-256f/SHAKE-256s) reach OpenSSL".
#  1. Every crate in the build graph whose name suggests cryptography.
#  2. Absence of TLS / ECC / RSA crates and of any second PQ signature implementation.
#  3. The only algorithm names passed to OpenSSL (static FFI strings).
#  4. Dynamic check: libcrypto symbols actually imported by the binaries.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
echo "## crypto-related crates in the dependency graph (all workspace binaries)"
cargo tree --workspace -e normal --prefix none 2>/dev/null | sed 's/ (.*//' | sort -u | grep -iE "sha|keccak|argon|aes|gcm|cipher|digest|crypto|hmac|blake|ring|rustls|tls|ecdsa|ed25519|x25519|curve|p256|k256|rsa|kyber|dilithium|mlkem|mldsa|lattice|openssl|subtle|zeroize|getrandom" || true
echo
echo "## forbidden families present? (expect none)"
if cargo tree --workspace -e normal --prefix none 2>/dev/null | grep -iE "^(ring|rustls|ecdsa|ed25519|x25519|curve25519|p256|p384|k256|rsa|ml-kem|ml-dsa|pqcrypto|kyber|dilithium|openssl-sys|native-tls)( |$)"; then echo "FOUND"; exit 1; else echo "none"; fi
echo
echo "## algorithm names passed to OpenSSL (core/src/crypto.rs)"
grep -oE 'c"(SLH|ML)-DSA[^"]*"' core/src/crypto.rs | sort -u
echo "other EVP fetch/new_from_name call sites use only Suite::alg_name():"
grep -nE "EVP_(SIGNATURE_fetch|PKEY_CTX_new_from_name|PKEY_new_raw_(public|private)_key_ex)\(" core/src/crypto.rs | grep -v "^.*fn " | sed 's/^/  /'
echo
echo "## libcrypto symbols imported by pqn-node (dynamic linkage check)"
nm -u target/release/pqn-node 2>/dev/null | grep -E "_(EVP|OSSL|OpenSSL|ERR|SHA|RSA|EC_|ECDSA|ED25519|X25519|DH_|SSL)" | sed 's/^_//' | sort -u
