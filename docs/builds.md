# Builds and Repeatability

## SwiftPM Build Architecture

`SwiftSecp384k1` uses a single root `Package.swift` manifest with zero external
SwiftPM dependencies, zero native C/Rust/binary targets, and zero library
`resources` bundles (guaranteeing zero `Foundation` linkage).

- **Minimum toolchain:** Swift 5.9 (`swift:5.9-jammy` tested in CI alongside
  `swift:6.0-noble` and `macos-latest`).
- **Debug and Release builds:** Both `swift test` (Debug) and
  `swift test -c release` (Release) run with `-strict-concurrency=complete
  -warnings-as-errors`.
- **Swift 6 language mode:** Enforced in `.github/workflows/security.yml` for
  both build and tests (`-swift-version 6 -warnings-as-errors`).
- **Standalone companion packages:** `Examples/SwiftSecp384k1Consumer` and
  `Fuzz/` use directory-name-independent dependency references (`"SwiftSecp384k1"`)
  so they build cleanly regardless of checkout directory name.

## Bit-for-Bit Repeatable Build Verification

`scripts/check-repeatable-build.sh` compiles all Swift library sources under
`Sources/` in two isolated directories with zero shared objects (`swiftc -O
-whole-module-optimization -parse-as-library -Xfrontend -file-compilation-dir
-Xfrontend /src`) and asserts bit-for-bit identical `SwiftSecp384k1.o` and
`libSwiftSecp384k1.a`:

```sh
./scripts/check-repeatable-build.sh                 # Against committed HEAD (CI)
./scripts/check-repeatable-build.sh --working-tree  # Against working tree before commit
```

This checks direct `swiftc` object/archive determinism; SwiftPM end-to-end
compilation and zero-Foundation dynamic linkage are verified separately in
`.github/workflows/ci.yml` and `.github/workflows/security.yml`.
