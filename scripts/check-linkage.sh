#!/usr/bin/env bash
# Copyright the SwiftSecp384k1 contributors.
# SPDX-License-Identifier: MIT
# Verify that SwiftSecp384k1 compiles and links with ZERO Foundation, CryptoKit,
# CommonCrypto, or Security framework/library dependencies (POSIX shell only; no python3 required).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd -P)"
OS_NAME="$(uname -s)"
FORBIDDEN_PATTERN='Foundation|libFoundation|CryptoKit|CommonCrypto|Security\.framework'

if [[ "$OS_NAME" == "Darwin" ]]; then
  WORK_DIR="$(mktemp -d)"
  trap 'rm -rf "$WORK_DIR"' EXIT
  SDK_PATH="$(xcrun --show-sdk-path)"

  # 1. Verify SwiftSecp384k1.o carries zero Foundation/crypto LC_LINKER_OPTION auto-links.
  find "$ROOT_DIR/Sources" -name '*.swift' -print0 | sort -z | xargs -0 \
    swiftc -sdk "$SDK_PATH" -O -whole-module-optimization -parse-as-library \
    -module-name SwiftSecp384k1 \
    -emit-module -emit-module-path "$WORK_DIR/SwiftSecp384k1.swiftmodule" \
    -emit-object -o "$WORK_DIR/SwiftSecp384k1.o"

  if otool -l "$WORK_DIR/SwiftSecp384k1.o" | grep -A4 'LC_LINKER_OPTION' | grep -Eq "$FORBIDDEN_PATTERN"; then
    echo "ERROR: Forbidden auto-link option found in SwiftSecp384k1.o:" >&2
    otool -l "$WORK_DIR/SwiftSecp384k1.o" | grep -A4 'LC_LINKER_OPTION' >&2
    exit 1
  fi

  # 2. Verify direct swiftc consumer executable links zero Foundation/crypto frameworks.
  swiftc -sdk "$SDK_PATH" -O -parse-as-library -I "$WORK_DIR" \
    "$ROOT_DIR/Examples/SwiftSecp384k1Consumer/Sources/SwiftSecp384k1Consumer/main.swift" \
    "$WORK_DIR/SwiftSecp384k1.o" \
    -o "$WORK_DIR/SwiftSecp384k1Consumer"

  LINK_OUT="$(otool -L "$WORK_DIR/SwiftSecp384k1Consumer")"
  echo "$LINK_OUT"
  if printf '%s\n' "$LINK_OUT" | grep -Eq "$FORBIDDEN_PATTERN"; then
    echo "ERROR: Forbidden dynamic library linked in direct swiftc consumer on macOS." >&2
    exit 1
  fi
  "$WORK_DIR/SwiftSecp384k1Consumer"

  # 3. Verify SwiftPM consumer executable built with native SwiftPM backend (when supported).
  #    Note: Xcode 27.2's default SwiftBuild backend unconditionally injects -framework Foundation
  #    into macOS executables even when every .o file is Foundation-free; --build-system native
  #    reflects the package's true linkage requirements.
  if swift build --help 2>&1 | grep -q -- '--build-system'; then
    SPM_SCRATCH="$WORK_DIR/spm-native-build"
    swift build --build-system native -c release \
      --package-path "$ROOT_DIR/Examples/SwiftSecp384k1Consumer" \
      --scratch-path "$SPM_SCRATCH" >/dev/null
    SPM_BIN="$SPM_SCRATCH/release/SwiftSecp384k1Consumer"
    if [[ ! -f "$SPM_BIN" ]]; then
      echo "ERROR: Native SwiftPM consumer binary not found at $SPM_BIN" >&2
      exit 1
    fi
    SPM_LINK_OUT="$(otool -L "$SPM_BIN")"
    echo "$SPM_LINK_OUT"
    if printf '%s\n' "$SPM_LINK_OUT" | grep -Eq "$FORBIDDEN_PATTERN"; then
      echo "ERROR: Forbidden dynamic library linked in native SwiftPM consumer on macOS ($SPM_BIN)." >&2
      exit 1
    fi
    "$SPM_BIN"
    echo "Verified zero Foundation/crypto linkage on macOS (SwiftSecp384k1.o + direct swiftc + SwiftPM --build-system native)."
  else
    echo "Verified zero Foundation/crypto linkage on macOS (SwiftSecp384k1.o + direct swiftc consumer)."
  fi
else
  BIN="${1:-$ROOT_DIR/Examples/SwiftSecp384k1Consumer/.build/release/SwiftSecp384k1Consumer}"
  if [[ "$BIN" == -* ]]; then
    echo "ERROR: Refusing option-like binary path: $BIN" >&2
    exit 1
  fi
  if [[ ! -f "$BIN" ]]; then
    echo "ERROR: Consumer binary not found at $BIN" >&2
    exit 1
  fi
  RESOLVED_BIN="$(cd "$(dirname "$BIN")" && pwd -P)/$(basename "$BIN")"
  LINK_OUT="$(ldd -- "$RESOLVED_BIN")"
  echo "$LINK_OUT"
  if printf '%s\n' "$LINK_OUT" | grep -Eq "$FORBIDDEN_PATTERN"; then
    echo "ERROR: Forbidden dynamic library linked on Linux ($RESOLVED_BIN)." >&2
    exit 1
  fi
  echo "Verified zero Foundation/crypto dynamic library linkage on Linux ($RESOLVED_BIN)."
fi
