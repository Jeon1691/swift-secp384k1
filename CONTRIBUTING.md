# Contributing to SwiftSecp384k1

Use GitHub issues for bug reports, mathematical/specification questions, and
compatibility discussions. Include the `SwiftSecp384k1` commit, Swift/Xcode
version, OS/architecture, reproduction steps, and synthetic test inputs only.

For vulnerabilities, follow [SECURITY.md](SECURITY.md). Keep real keys,
seeds, recovery phrases, and sensitive payloads out of issues, logs, and test
fixtures.

## Propose a Change

1. Create a focused branch from `main`.
2. Preserve the clean-room boundary in [UPSTREAM.md](UPSTREAM.md) and
   [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md): do **not** copy or port Go
   source from unlicensed `Roasbeef/secp384k1` or vendor C files from
   `callebtc/secp384k1`.
3. Open a pull request against `main` detailing behavior changes, verification
   results, untested platforms, and remaining limitations.
4. Keep commits cryptographically signed when pushing to protected branches.

Contributions are made under the [MIT license](LICENSE). Project roles are
described in [GOVERNANCE.md](GOVERNANCE.md). Follow
[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).

## Build and Check Locally

Requires Swift 5.9 or newer (64-bit macOS or Linux) and Python 3. Optional
tools for cross-verification: Go 1.22+, PARI/GP (`gp`), and CMake.

Install the repository pre-commit hook:

```sh
git config core.hooksPath .githooks
```

Run the full local verification suite from the repository root:

```sh
python3 scripts/check-source-headers.py
python3 scripts/check-no-deps.py
python3 scripts/verify-curve-params.py
python3 scripts/check-vectors.py
find Sources Tests Fuzz/Sources Examples -name '*.swift' -not -path '*/.build/*' -print0 | sort -z | xargs -0 \
  swift format lint --strict --configuration .swift-format
swift build --only-use-versions-from-resolved-file -Xswiftc -strict-concurrency=complete -Xswiftc -warnings-as-errors
swift build --only-use-versions-from-resolved-file --target SwiftSecp384k1 -Xswiftc -swift-version -Xswiftc 6 -Xswiftc -warnings-as-errors
swift test -c release -Xswiftc -strict-concurrency=complete -Xswiftc -warnings-as-errors
swift test -Xswiftc -strict-concurrency=complete -Xswiftc -warnings-as-errors
./scripts/check-repeatable-build.sh --working-tree
(cd Examples/SwiftSecp384k1Consumer && \
  swift build -c release -Xswiftc -strict-concurrency=complete -Xswiftc -warnings-as-errors && \
  swift run -c release)
./scripts/check-linkage.sh
```

On macOS with Xcode installed, verify the iOS target on an available simulator:

```sh
xcodebuild test -scheme SwiftSecp384k1 -destination 'platform=iOS Simulator,name=iPhone 17'
```

## Coding Standards

First-party Swift code follows the
[Swift API Design Guidelines](https://www.swift.org/documentation/api-design-guidelines/)
and [`.swift-format`](.swift-format) (4-space indentation, 120-character line
limit, grouped numeric literals, `NeverUseForceTry`, `DoNotUseSemicolons`,
`AlwaysUseLowerCamelCase`).

## Requirements for Accepted Changes

- Preserve the **zero-dependency, zero-Foundation, Swift-standard-library-only**
  library contract: `Package.swift` library targets must not add dependencies,
  native targets, `resources` bundles, or any non-`Swift` imports, and the
  consumer binary must not dynamically link `Foundation`.
- Keep compile-time profile isolation (`Secp384k1Profile`) strict: never add an
  ambient default `primary` profile that allows cross-curve key/signature reuse.
- Keep copyright and `SPDX-License-Identifier: MIT` notices valid on all
  first-party source/script/workflow files (`scripts/check-source-headers.py`).
- Keep compiler and strict-concurrency warnings at zero across Swift 5.9, 6.0,
  and macOS (`-warnings-as-errors` is enforced in CI; see
  [docs/compiler-warnings.md](docs/compiler-warnings.md)).
- Record any vector additions with `profile`, `source`, and `sha256` in
  `Tests/SwiftSecp384k1Tests/Vectors/manifest.json`.
