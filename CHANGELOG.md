# Changelog

All notable changes to `SwiftSecp384k1` are documented in this file.

## [Unreleased]

### Added
- Stage 3 pure-Swift FIPS 180-4 SHA-384 and experimental dual-profile Schnorr
  signature verification (hardened after dual peer review by Claude & Codex):
  - Internal profile-agnostic pure-Swift stdlib `SHA384` with stack-allocated
    16-word rolling message schedule, non-mutating snapshot `finalize()`, exact
    128-bit big-endian bit-length encoding (`< 2^125` byte FIPS domain), and
    zero-compression 96-byte tag prefix preload (`SchnorrChallengePrefixCache`)
  - Public compile-time profile-isolated `SchnorrSignature<Profile>` (strict
    96-byte `r || s`, symmetric `init(rCoordinate:sScalar:)`, `r < p`, `s < n`
    with `s == 0` allowed at parse, zero-materialization bounded `O(1)` decoding)
    and `Schnorr<Profile>.verify` (parses signature before lifting raw pubkeys,
    arbitrary-length messages including empty, `e = h mod n` reduction, 1-bit
    Shamir `[s]G + [-e]P`, `R != ∞`, early Jacobian `X == r·Z²` check, and
    affine even-`R.y` requirement)
  - Clean-room Python Stage 3 vector generator
    (`scripts/generate-stage3-vectors.py` with `argparse --check` full-manifest
    replay) producing NIST & 111/112/127/128B SHA-384 vectors, protocol-relative
    47/48/63/64B message boundary vectors, true cross-profile liftable key
    rejection vectors, `d = 1` generator parity, odd-`R.y`, `R = ∞`, and `s = 0`
  - Reproducible `./scripts/reproduce-upstream-checks.sh --schnorr` 3-way
    black-box cross-validation against Go `Roasbeef/secp384k1@b6cb651` and MIT
    C `callebtc/secp384k1@5ec1579`
  - Hardened `scripts/check-linkage.sh` verifying zero `Foundation` linkage on
    `SwiftSecp384k1.o`, direct `swiftc` consumer, and macOS SwiftPM
    `--build-system native` (plus Linux `ldd`), expanded `FuzzTarget.swift`
    tamper-on-accept oracle, and real **iOS Simulator** `xcodebuild test`
    verification (`iPhone 17`, `iphonesimulator27.2`)
- Stage 2 `a = 0` elliptic curve point arithmetic and compile-time isolated
  x-only public-key parsing (hardened after dual peer review by Claude & Codex):
  - Exact metatype-identity profile dispatch (`RoasbeefSecp384k1` /
    `CallebtcSecp384k1`) with non-overridable static metadata and explicit
    `SwiftSecp384k1Error.unsupportedProfile` rejection of custom conformers
  - `O(1)`-memory / `O(1)`-time bounded fixed-width byte decoding
    (`FixedWidthByteReader` using `withContiguousStorageIfAvailable` plus early
    exit at byte `expected + 1` on non-contiguous collections)
  - `AffinePoint<Profile>` enforcing the Biehl–Meyer–Müller invalid-curve
    invariant (`y² = x³ + b mod p`) on every ingress, with even-`y` `liftX`
    normalization (`lift_x(1) == -G` on `RoasbeefSecp384k1` vs `lift_x(Gx) == G`
    on `CallebtcSecp384k1`)
  - `JacobianPoint<Profile>` with unified `isInfinity == z.isZero` state,
    inversion-free projective equality, `a = 0` doubling (`dbl-2009-l`),
    mixed & full addition (`add-1998-cmo-2`), early `hasAffineX` pre-check,
    verified `toAffine() -> AffinePoint?`, and reference public scalar
    multiplication
  - Public `XOnlyPublicKey<Profile>` (`rawRepresentation`, `xCoordinate`,
    `Equatable`, `Hashable`, `Sendable`) rejecting unsupported profiles, wrong
    lengths (including oversized lazy collections), `>= p` out-of-range inputs,
    and off-curve x-coordinates
  - Clean-room Python Stage 2 vector generator
    (`scripts/generate-stage2-vectors.py` with `--check` replay verification)
    plus exhaustive 441-pair small-multiples group-law tests, pure-Swift
    `[n]G = ∞` / `[n]P₄ = ∞` order checks, odd-`y` & `-Z` parity tests, BMM
    invalid-curve tests, updated Consumer smoke app, and `libFuzzer + ASan`
    coverage for untruncated `XOnlyPublicKey<Profile>` inputs
- Stage 1 canonical field & scalar arithmetic hardened after dual peer review
  (Claude & Codex):
  - Pure Swift stdlib 6-limb arithmetic (`LimbArithmetic`, `UInt768Limbs`) with
    overflow-reporting `adc`/`sbb`/`mac`, `multiplyByWord`, and `multiplyFull`
  - `FieldElement<Profile>` (`mod p`) with single-word `c` fold reduction,
    optional Fermat `inverse() -> Self?`, `p ≡ 3 (mod 4)` `squareRoot()`, and
    clean-room MSB-to-LSB `pow2Minus1` addition chain
  - `Scalar<Profile>` (`mod n`) with strict parsing (`>= n` rejected), dedicated
    digest-reduction initializer (`init(reducingBigEndianBytes:)`), 193-bit
    complement `D = 2^384 - n` straight-line 4-round wide reduction, and
    `bit(at:)`
  - Split POD `CurveArithmeticParameters` (zero `String` ARC overhead on hot
    arithmetic paths) and safe materialized `Collection` length validation in
    `UInt384Limbs`
  - Portable SHA-256-seeded clean-room Python Stage 1 vector generator
    (`scripts/generate-stage1-vectors.py`) covering targeted `Scalar.reduceWide`
    Round-3 carry / Round-4 and Callebtc `b6 == 3` boundary vectors, complete
    384-bit one-hot scalar bit tests, direct 768-bit `multiplyFull` tests, and
    seeded algebraic property tests
- Stage 0 repository and engineering environment modeled on `swift-pqc` and
  hardened after dual peer review (Claude & Codex):
  - `Package.swift` (SwiftPM 5.9+, zero dependencies, zero library `resources`,
    true zero-`Foundation` Swift-standard-library-only artifact)
  - Compile-time profile-isolated `Secp384k1Profile` (`CallebtcSecp384k1` and
    `RoasbeefSecp384k1`), `CanonicalFieldBytes<Profile>`,
    `CanonicalScalarBytes<Profile>`, `SwiftSecp384k1Error`, and `internal`
    6-limb storage (`UInt384Limbs`) verified on Swift 5.9, 6.0, and 6.4
  - [ADR-001](docs/adr/ADR-001-curve-and-encoding-spec.md) and
    [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) documenting the
    dual-profile specification, clean-room licensing boundary, and verification
    logs
  - Hardened gates (`check-source-headers.py`, `check-no-deps.py` with
    evaluated manifest + comment-aware import scanner + `otool -L`/`ldd`
    linkage check, `verify-curve-params.py` with 40-round Miller-Rabin & Hasse
    uniqueness & full `CurveSpec.swift` field parity, `check-vectors.py` with
    schema + orphan detection, `check-repeatable-build.sh`,
    `llvm-cov-to-sonar.py`, `reproduce-upstream-checks.sh`)
  - GitHub Actions CI (`macos`, `ios-simulator`, `linux` Swift 5.9 & 6.0),
    security (`-swift-version 6`, `libFuzzer + ASan`, repeatable build,
    `readelf -lW` PIE/RELRO/NX-stack, zero-`Foundation` linkage), CodeQL,
    Scorecard, and unconditional >= 80% coverage gating in SonarQube workflow
  - Standalone directory-name-independent `Examples/SwiftSecp384k1Consumer` and
    `Fuzz` packages with synthetic dual-profile seeds
