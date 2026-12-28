#!/usr/bin/env bash
# Package Enterprise WASM Secret Manager WASI 0.3 release artifacts with SHA-256 checksums.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${ROOT_DIR}/dist"

cd "${ROOT_DIR}"

echo "==> Building front/admin production bundle"
(cd front/admin && npm ci && npm run build)

echo "==> Building WASI 0.3 (wasm32-wasip3) components"
cargo build -p sm-api-wasi -p sm-admin-wasi --target wasm32-wasip3 --profile wasi-release

echo "==> Assembling release directory: ${DIST_DIR}"
rm -rf "${DIST_DIR}"
mkdir -p "${DIST_DIR}/components" "${DIST_DIR}/migrations" "${DIST_DIR}/deploy" "${DIST_DIR}/wit"

cp target/wasm32-wasip3/wasi-release/sm_api_wasi.wasm "${DIST_DIR}/components/"
cp target/wasm32-wasip3/wasi-release/sm_admin_wasi.wasm "${DIST_DIR}/components/"
cp -r migrations/postgresql "${DIST_DIR}/migrations/"
cp -r deploy/* "${DIST_DIR}/deploy/"
cp -r wit/* "${DIST_DIR}/wit/"

(
  cd "${DIST_DIR}"
  sha256sum components/sm_api_wasi.wasm components/sm_admin_wasi.wasm > SHA256SUMS.txt
)

echo "==> Release artifacts ready:"
cat "${DIST_DIR}/SHA256SUMS.txt"
