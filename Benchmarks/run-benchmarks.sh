#!/usr/bin/env bash
# Copyright the SwiftSecp384k1 contributors.
# SPDX-License-Identifier: MIT
# Run Stage 4 Release micro-benchmarks (WMO) and public API benchmarks.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "=== [A] Internal Stage 4 Micro-Benchmarks (-O -whole-module-optimization) ==="
swiftc -O -whole-module-optimization \
  -strict-concurrency=complete -warnings-as-errors \
  "${ROOT}"/Sources/SwiftSecp384k1/*.swift \
  "${ROOT}/Benchmarks/Microbenchmarks/main.swift" \
  -o "${TMP_DIR}/swift-secp384k1-microbench"
"${TMP_DIR}/swift-secp384k1-microbench"

echo ""
echo "=== [B] Public API Release Benchmarks (SwiftPM -c release) ==="
swift run --package-path "${ROOT}/Benchmarks/SwiftSecp384k1Benchmarks" -c release \
  -Xswiftc -strict-concurrency=complete -Xswiftc -warnings-as-errors
