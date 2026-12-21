#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC_DIR="${SRC_DIR:-$(cd "${SCRIPT_DIR}/.." && pwd)}"
PROD_DIR="${PROD_DIR:-/opt/egress-guard}"
GO_BIN="${GO_BIN:-/usr/local/go/bin/go}"

mkdir -p "${PROD_DIR}/bin" "${PROD_DIR}/data"

cd "${SRC_DIR}"
CGO_ENABLED=0 "${GO_BIN}" build -ldflags="-s -w" -o "${SRC_DIR}/bin/egress-guard" ./cmd/egress-guard

cp -f "${SRC_DIR}/bin/egress-guard" "${PROD_DIR}/bin/egress-guard"
chmod +x "${PROD_DIR}/bin/egress-guard"

if [ -f "${SRC_DIR}/bin/mihomo" ]; then
  cp -f "${SRC_DIR}/bin/mihomo" "${PROD_DIR}/bin/mihomo"
  chmod +x "${PROD_DIR}/bin/mihomo"
fi

if [ -f "${PROD_DIR}/config.yaml" ]; then
  echo "Keeping existing ${PROD_DIR}/config.yaml"
elif [ -f "${SRC_DIR}/config.yaml" ]; then
  cp "${SRC_DIR}/config.yaml" "${PROD_DIR}/config.yaml"
else
  echo "Notice: ${SRC_DIR}/config.yaml not found; create ${PROD_DIR}/config.yaml before starting."
fi

echo "Deployed to ${PROD_DIR} successfully."
