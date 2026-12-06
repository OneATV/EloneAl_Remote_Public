#!/usr/bin/env bash
# Build the Intel x86_64 application on a supported developer Mac.
# The resulting app is intended for macOS 10.13.6 High Sierra or later.
set -euo pipefail
cd "$(dirname "$0")/.."

edition="${1:-}"
if [[ "${edition}" != operator && "${edition}" != host ]]; then
  echo "Usage: bash scripts/build-legacy.sh operator|host" >&2
  exit 2
fi
if [[ "$(uname -s)" != Darwin ]]; then
  echo "Build on macOS, not on Windows or Linux." >&2
  exit 2
fi
if ! rustup target list --installed | grep -Fxq "x86_64-apple-darwin"; then
  echo "Intel Rust target is missing. Run: rustup target add x86_64-apple-darwin" >&2
  exit 2
fi
# Set the native ABI floor as well as the JS/CSS browser target.
export MACOSX_DEPLOYMENT_TARGET=10.13
export VITE_ELONEAL_LEGACY=1

if [[ "$edition" == host ]]; then
  # The receiving-only Host has a separate bundle ID and Keychain identity.
  bash scripts/build-host-only.sh x86_64-apple-darwin
else
  # Avoid accidentally carrying the Host-only UI flag into an operator build.
  unset VITE_ELONEAL_HOST_ONLY
  node scripts/prepare-icon.mjs
  ./node_modules/.bin/tauri build --target x86_64-apple-darwin --bundles app
fi
