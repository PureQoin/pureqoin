#!/usr/bin/env bash
# SHA-256 manifest of evidence files (integrity only; not used by consensus).
# Refuses to include anything that looks like secret key material.
set -euo pipefail
cd "$(dirname "$0")/.."
DIR="${1:-evidence}"
if grep -rlE '"pqn-secret-v[12]"|identity\.secret' "$DIR" 2>/dev/null; then echo "REFUSING: secret material found above"; exit 1; fi
find "$DIR" -type f ! -name MANIFEST.sha256 | LC_ALL=C sort | xargs shasum -a 256 > "$DIR/MANIFEST.sha256"
echo "$(wc -l < "$DIR/MANIFEST.sha256") files -> $DIR/MANIFEST.sha256"
