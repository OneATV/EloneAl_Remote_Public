#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
# The Host-only user chooses and saves an HTTPS Relay in the application's
# Settings. No deployment-specific server URL is needed at build time.
# Receive-only native restrictions and a separate Keychain identity remain.
export VITE_ELONEAL_HOST_ONLY=1
node scripts/prepare-icon.mjs
./node_modules/.bin/tauri build \
  --config src-tauri/tauri.host-only.conf.json \
  --features host-only \
  --target "${1:-aarch64-apple-darwin}" --bundles app
