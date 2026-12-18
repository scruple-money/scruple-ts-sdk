#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT_DIR="${SCRIPT_DIR}/../src/wasm/pkg"

cd "${SCRIPT_DIR}"
cargo build --locked --target wasm32-unknown-unknown --release

mkdir -p "${OUT_DIR}"
wasm-bindgen \
  --target web \
  --out-dir "${OUT_DIR}" \
  --out-name scruple_sdk_wasm \
  "${SCRIPT_DIR}/target/wasm32-unknown-unknown/release/scruple_sdk_wasm.wasm"

ls -lh "${OUT_DIR}"
