#!/usr/bin/env bash
set -euo pipefail

SRC_DIR="/opt/code/ai-node-guard"
PROD_DIR="/opt/prod/ai-node-guard"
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

cp -f "${SRC_DIR}/config.yaml" "${PROD_DIR}/config.yaml"

echo "Deployed to ${PROD_DIR} successfully."
