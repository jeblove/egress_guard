#!/usr/bin/env bash
set -euo pipefail

SRC_DIR="/opt/code/ai-node-guard"
PROD_DIR="/opt/prod/ai-node-guard"

mkdir -p "${PROD_DIR}/bin" "${PROD_DIR}/data" "${PROD_DIR}/src/egress_guard"
cp -f "${SRC_DIR}/bin/mihomo" "${PROD_DIR}/bin/mihomo"
chmod +x "${PROD_DIR}/bin/mihomo"

for f in __init__.py common.py guard.py prober.py state.py sync.py sub_store_operator.js; do
  cp -f "${SRC_DIR}/src/egress_guard/${f}" "${PROD_DIR}/src/egress_guard/${f}"
done

cp -f "${SRC_DIR}/config.yaml" "${PROD_DIR}/config.yaml"

echo "Deployed to ${PROD_DIR} successfully."
