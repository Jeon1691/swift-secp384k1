#!/usr/bin/env bash
# Copyright the SwiftSecp384k1 contributors.
# SPDX-License-Identifier: MIT
# Reproduce upstream verification checks from Roasbeef/secp384k1 (b6cb651) and
# callebtc/secp384k1 (5ec1579) in isolated temporary directories without vendoring
# upstream code into this repository.
#
# Usage:
#   ./scripts/reproduce-upstream-checks.sh           # Run both
#   ./scripts/reproduce-upstream-checks.sh --roasbeef
#   ./scripts/reproduce-upstream-checks.sh --callebtc
set -euo pipefail

MODE="${1:---all}"

ROASBEEF_URL="https://github.com/Roasbeef/secp384k1.git"
ROASBEEF_COMMIT="b6cb6510c1d1a0613d27fbaf805a49e9012e4cb8"

CALLEBTC_URL="https://github.com/callebtc/secp384k1.git"
CALLEBTC_COMMIT="5ec157929d09afa74906572a656eaaa05d9553a0"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

run_roasbeef() {
  echo "=== [Roasbeef/secp384k1] Cloning $ROASBEEF_COMMIT ==="
  git clone --filter=blob:none --no-checkout "$ROASBEEF_URL" "$WORK_DIR/roasbeef"
  git -C "$WORK_DIR/roasbeef" checkout --quiet "$ROASBEEF_COMMIT"
  (
    cd "$WORK_DIR/roasbeef"
    go version
    echo "--- go run ./cmd/k384 verify ---"
    go run ./cmd/k384 verify
    echo "--- go run ./cmd/k384 params -c 225114369 -b 7 ---"
    go run ./cmd/k384 params -c 225114369 -b 7
    echo "--- go test ./... ---"
    go test ./...
    if command -v gp >/dev/null 2>&1; then
      echo "--- gp -fq verify.gp ---"
      gp --version | head -n 3
      gp -fq verify.gp
    else
      echo "--- gp -fq verify.gp ---"
      echo "SKIPPED: PARI/GP ('gp') is not installed (install via 'brew install pari' or 'apt install pari-gp')."
    fi
  )
}

run_callebtc() {
  echo "=== [callebtc/secp384k1] Cloning $CALLEBTC_COMMIT ==="
  git clone --filter=blob:none --no-checkout "$CALLEBTC_URL" "$WORK_DIR/callebtc"
  git -C "$WORK_DIR/callebtc" checkout --quiet "$CALLEBTC_COMMIT"
  (
    cd "$WORK_DIR/callebtc"
    python3 --version
    echo "--- python3 tools/verify_secp384k1_certs.py ---"
    python3 tools/verify_secp384k1_certs.py
    if command -v cmake >/dev/null 2>&1; then
      echo "--- cmake build + ctest (optional C reference check) ---"
      cmake -B build -DSECP384K1_ENABLE_MODULE_SCHNORRSIG=ON -DSECP384K1_ENABLE_MODULE_EXTRAKEYS=ON -DSECP384K1_BUILD_BENCHMARK=OFF
      cmake --build build --parallel
      ctest --test-dir build --output-on-failure --no-tests=error -R "noverify_tests"
    else
      echo "--- cmake build ---"
      echo "SKIPPED: cmake not installed."
    fi
  )
}

case "$MODE" in
  --all)
    run_roasbeef
    run_callebtc
    ;;
  --roasbeef)
    run_roasbeef
    ;;
  --callebtc)
    run_callebtc
    ;;
  *)
    echo "Usage: $0 [--all|--roasbeef|--callebtc]" >&2
    exit 2
    ;;
esac
