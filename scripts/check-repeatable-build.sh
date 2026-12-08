#!/usr/bin/env bash
# Copyright the SwiftSecp384k1 contributors.
# SPDX-License-Identifier: MIT
# Verify bit-for-bit repeatable compilation of all Swift library targets under Sources/
# across two independent fresh source trees with zero shared build caches.
#
# Usage:
#   ./scripts/check-repeatable-build.sh                 # Extracts committed HEAD via git archive
#   ./scripts/check-repeatable-build.sh --working-tree  # Copies working-tree Sources/ for pre-commit checks
set -euo pipefail

MODE="${1:---head}"
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd -P)"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

mkdir -p "$WORK_DIR/build-a" "$WORK_DIR/build-b"

case "$MODE" in
  --head)
    git -c "safe.directory=$ROOT_DIR" -C "$ROOT_DIR" archive HEAD | tar -x -C "$WORK_DIR/build-a"
    git -c "safe.directory=$ROOT_DIR" -C "$ROOT_DIR" archive HEAD | tar -x -C "$WORK_DIR/build-b"
    if [[ ! -d "$WORK_DIR/build-a/Sources" ]]; then
      echo "ERROR: Committed HEAD has no Sources/ directory yet. Commit sources or pass --working-tree." >&2
      exit 1
    fi
    ;;
  --working-tree)
    cp -R "$ROOT_DIR/Sources" "$WORK_DIR/build-a/Sources"
    cp -R "$ROOT_DIR/Sources" "$WORK_DIR/build-b/Sources"
    ;;
  *)
    echo "Usage: $0 [--head|--working-tree]" >&2
    exit 2
    ;;
esac

OS_NAME="$(uname -s)"
SDK_ARGS=()
if [[ "$OS_NAME" == "Darwin" ]]; then
  SDK_ARGS=(-sdk "$(xcrun --show-sdk-path)")
fi

sha256_of() {
  local file_path="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file_path" | awk '{print $1}'
  else
    shasum -a 256 "$file_path" | awk '{print $1}'
  fi
}

build_one() {
  local dir="$1"
  (
    cd "$dir"
    find Sources -name '*.swift' -print0 | sort -z | xargs -0 \
      swiftc -O -whole-module-optimization -parse-as-library \
      "${SDK_ARGS[@]}" \
      -Xfrontend -file-compilation-dir -Xfrontend /src \
      -module-name SwiftSecp384k1 \
      -emit-object -o SwiftSecp384k1.o
    if [[ "$OS_NAME" == "Darwin" ]]; then
      ZERO_AR_DATE=1 ar rcs libSwiftSecp384k1.a SwiftSecp384k1.o
    else
      ar rcsD libSwiftSecp384k1.a SwiftSecp384k1.o
    fi
  )
}

build_one "$WORK_DIR/build-a"
build_one "$WORK_DIR/build-b"

for artifact in SwiftSecp384k1.o libSwiftSecp384k1.a; do
  HASH_A="$(sha256_of "$WORK_DIR/build-a/$artifact")"
  HASH_B="$(sha256_of "$WORK_DIR/build-b/$artifact")"
  echo "$artifact build-a: $HASH_A"
  echo "$artifact build-b: $HASH_B"
  if [[ "$HASH_A" != "$HASH_B" ]]; then
    echo "ERROR: $artifact is NOT bit-for-bit identical across independent builds." >&2
    exit 1
  fi
done

echo "Verified bit-for-bit repeatable SwiftSecp384k1 build ($OS_NAME, $MODE): SwiftSecp384k1.o and libSwiftSecp384k1.a matched identically."
