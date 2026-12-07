# SwiftSecp384k1

Experimental, **zero-dependency, Swift-standard-library-only** SwiftPM library
implementing custom 384-bit Koblitz-style (`j = 0`) elliptic curve arithmetic
and x-only Schnorr signature verification with **compile-time profile
isolation** across both public `secp384k1` definitions.

> **Warning — Experimental, Non-Standard, and Ecosystem Divergence**
> - Neither `Roasbeef/secp384k1` (`b = 7`, `p = 2^384 − 225,114,369`) nor
>   `callebtc/secp384k1` (`b = 10`, `p = 2^384 − 25,454,517`) is a SEC 2,
>   NIST P-384 (`secp384r1`), or BIP-340 standard — and **the two `secp384k1`
>   definitions are mutually incompatible** (yet raw 48-byte encodings collide,
>   e.g. `x = 4` lifts on both curves).
> - Like every elliptic curve, `secp384k1` is **not post-quantum** (vulnerable
>   to Shor's algorithm).
> - Initial scope covers **x-only public-key parsing and Schnorr verification
>   only** (no private-key generation, signing, ECDSA, ECDH, or wallet/asset
>   integration). Use **synthetic test keys only**.

## Compile-Time Curve Profiles (`Secp384k1Profile`)

There is **no ambient default profile**. Callers select a concrete profile type
at compile time so keys and signatures cannot be mixed across curves:

| Profile Type | Reference | License | Equation & Prime | Generator `G` | Challenge Tag |
| --- | --- | --- | --- | --- | --- |
| `CallebtcSecp384k1` | `callebtc/secp384k1@5ec1579` | MIT | `y² = x³ + 10`, `2^384 − 25,454,517` | NUMS `SHA384(...)`, **even** `Gy` | `BIP0340-384/challenge` |
| `RoasbeefSecp384k1` | `Roasbeef/secp384k1@b6cb651` | None (`null`) | `y² = x³ + 7`, `2^384 − 225,114,369` | `Gx = 1`, **odd** `Gy` | `secp384k1/challenge` |

See [ADR-001](docs/adr/ADR-001-curve-and-encoding-spec.md),
[UPSTREAM.md](UPSTREAM.md), and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
for details.

## Zero-Dependency / Zero-Foundation Guarantee

- Library targets declare **zero** external SwiftPM dependencies, **zero**
  native C/C++/Rust/binary targets, **zero** SwiftPM resource bundles, and
  **zero** non-`Swift` module imports (no `Foundation`, `CryptoKit`,
  `CommonCrypto`, `Security`, `Darwin`, or `Glibc`).
- Enforced automatically by `scripts/check-no-deps.py` and
  `scripts/check-linkage.sh`, verifying zero `Foundation` linkage across
  `SwiftSecp384k1.o`, Linux SwiftPM `Examples/SwiftSecp384k1Consumer` (`ldd`),
  and macOS direct `swiftc` + SwiftPM `--build-system native` (`otool -L`).
  (Note: Xcode 27.2's default SwiftBuild backend links `Foundation.framework`
  into macOS executables regardless of imports; `SwiftSecp384k1.o` itself
  carries zero `Foundation` auto-link options.)

## Platform Support Matrix

| Platform | Configuration | Status |
| --- | --- | --- |
| macOS (arm64, Swift 6.4) | SwiftPM Debug & Release, Swift 6 mode, zero-Foundation (`SwiftSecp384k1.o` + `--build-system native` / direct `swiftc`) | Verified locally (Stages 0–4 + batch verify, 36/36 tests, 97%+ coverage) |
| iOS Simulator (iOS 16+ target, `iphonesimulator27.2`) | `xcodebuild test` (`iPhone 17`, strict concurrency, `-warnings-as-errors`) | Verified locally (Stages 0–4 + batch verify, 36/36 tests) |
| Linux (`swift:5.9-jammy`, Swift 5.9) | SwiftPM Debug & Release, zero-Foundation `ldd` linkage | Verified locally in Docker (Stages 0–4 + batch verify, CI configured) |
| Linux (`swift:6.0-noble`, Swift 6.0) | SwiftPM Debug & Release, Swift 6 mode, ELF hardening, libFuzzer+ASan | Verified locally in Docker (Stages 0–4 + batch verify, CI configured) |

## Quick Verification

```sh
git config core.hooksPath .githooks
python3 scripts/check-source-headers.py
python3 scripts/check-no-deps.py
python3 scripts/verify-curve-params.py
python3 scripts/check-vectors.py
find Sources Tests Fuzz/Sources Examples Benchmarks/SwiftSecp384k1Benchmarks/Sources Benchmarks/Microbenchmarks -name '*.swift' -not -path '*/.build/*' -print0 | sort -z | xargs -0 \
  swift format lint --strict --configuration .swift-format
swift build --only-use-versions-from-resolved-file -Xswiftc -strict-concurrency=complete -Xswiftc -warnings-as-errors
swift test -c release -Xswiftc -strict-concurrency=complete -Xswiftc -warnings-as-errors
swift test -Xswiftc -strict-concurrency=complete -Xswiftc -warnings-as-errors
(cd Examples/SwiftSecp384k1Consumer && swift build -c release -Xswiftc -strict-concurrency=complete -Xswiftc -warnings-as-errors && swift run -c release)
./scripts/check-linkage.sh
```

## Documentation

- [ADR-001: Dual-Profile Curve & Schnorr Spec](docs/adr/ADR-001-curve-and-encoding-spec.md)
- [Architecture](docs/architecture.md)
- [Benchmarks (Stage 4 Optimization & Evaluation)](docs/benchmarks.md)
- [Testing & Cross-Verification](docs/testing.md)
- [Builds & Repeatability](docs/builds.md)
- [Compiler Warning Policy](docs/compiler-warnings.md)
- [Security Model](docs/security.md)
- [Upstream References & Licensing](UPSTREAM.md) · [Third-Party Notices](THIRD_PARTY_NOTICES.md)
- [Contributing](CONTRIBUTING.md) · [Roadmap](ROADMAP.md) · [Security Policy](SECURITY.md)

## License

MIT — see [LICENSE](LICENSE).
