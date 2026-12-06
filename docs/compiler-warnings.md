# Compiler Warning Policy

`SwiftSecp384k1` enforces zero Swift compiler warnings across **all** targets
(library, tests, consumer, and fuzz target) and language modes.

## Enforced Compiler Flags

- **Strict concurrency + warnings-as-errors (`.github/workflows/ci.yml`, macOS, Linux Swift 5.9, Linux Swift 6.0):**
  ```sh
  swift build --only-use-versions-from-resolved-file -Xswiftc -strict-concurrency=complete -Xswiftc -warnings-as-errors
  swift test -c release -Xswiftc -strict-concurrency=complete -Xswiftc -warnings-as-errors
  swift test -Xswiftc -strict-concurrency=complete -Xswiftc -warnings-as-errors
  ```
- **Swift 6 language mode + warnings-as-errors (`.github/workflows/security.yml`):**
  ```sh
  swift build --only-use-versions-from-resolved-file --target SwiftSecp384k1 -Xswiftc -swift-version -Xswiftc 6 -Xswiftc -warnings-as-errors
  swift test -c release -Xswiftc -swift-version -Xswiftc 6 -Xswiftc -warnings-as-errors
  ```
- **Fuzz target (`.github/workflows/security.yml`):**
  `swiftc -O -parse-as-library -sanitize=fuzzer,address -warnings-as-errors`

## Policy

- Every pull request must compile with `0` Swift compiler warnings and pass
  `swift format lint --strict --configuration .swift-format`.
- Blanket warning suppression flags are prohibited.
