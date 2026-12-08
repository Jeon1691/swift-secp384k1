# Changelog

All notable changes to `SwiftSecp384k1` are documented in this file.

## [Unreleased]

## [0.3.0] - 2026-12-08

### Added
- Stage 6 cryptographic protocol extensions ([ADR-003](docs/adr/ADR-003-ecdh-and-musig2.md)),
  preserving zero external SwiftPM dependencies, zero library `resources`, and
  zero `Foundation` linkage:
  - **Full SEC 1 `PublicKey<Profile>` (`PublicKey.swift`)**: 49-byte compressed
    (`0x02`/`0x03 || x48`) and 97-byte uncompressed (`0x04 || x48 || y48`)
    encoding preserving exact `y`-parity, enforcing canonical `[0, p - 1]` bounds
    and the Biehl–Meyer–Müller invalid-curve equation on every ingress, plus
    `SecretKey<Profile>.compressedPublicKey`, `PublicKey<Profile>.xOnly`, and
    `XOnlyPublicKey<Profile>.compressedPublicKey` (`~6.0–6.1 µs` compressed parse)
  - **Constant-Time Variable-Base `[d]P` & `ECDH<Profile>` (`CTPoint.swift`, `ECDH.swift`)**:
    concrete `@inline(never)` `CTVariableBaseCore.scalarMultiplyPoint*CT` using a
    stack-allocated 16-entry projective table wiped via `CTZeroizer`, paired with
    `ECDH<Profile>.sharedSecret(secretKey:publicKey:)` (`SHA384(parityByte || S.x_be48)`,
    `~196–197 µs`, 100% bit-for-bit parity with MIT `callebtc/secp384k1@5ec1579`
    `secp384k1_ecdh`), custom KDF closure overload, and heap-wiped/redacted/CT-`Equatable`
    `SharedSecret<Profile>`
  - **384-Bit `MuSig2<Profile>` (`MuSig2.swift`, BIP-327-384)**: `KeyAggContext`
    with plain EC and x-only tweaking, single-use unconditionally-consumed/wiped
    `SecretNonce` (with empty `CustomReflectable` mirror and `nonceAlreadyUsed`
    guard), `PublicNonce` (98B), extended `AggregatedNonce` (98B with `0x00^49`
    infinity encoding and `R = G` fallback), single-pass snapshotted `Session`,
    zero-branch concrete CT `partialSign` (`0/0` branches on `arm64` & `x86_64`),
    GLV-Strauss `verifyPartialSignature`, and `aggregatePartialSignatures` →
    `SchnorrSignature<Profile>`, matching MIT `callebtc/secp384k1@5ec1579`
    `secp384k1_musig_*` 100% bit-for-bit across untweaked, tweaked, duplicate-key,
    and all-same scenarios
- **Multi-Architecture Linux `x86_64` CT Disassembly CI Gate**: extended
  `scripts/check-ct-disassembly.sh` with `--emit-disasm` / `--audit-disasm` and
  wired `audit-ct-disassembly-linux` into `.github/workflows/security.yml` to
  enforce 0 unspecialized generic CT kernels, 0/0 branches on Stage 5–6 CT
  arithmetic/point/signing/MuSig2 kernels, and verified `CTZeroizer.zeroize`
  relocation targets on both macOS `arm64` and Linux `x86_64`.
- **Stage 6 Verification & Audits**: hardened after dual read-only peer review by
  Claude & Codex (in-place caller `sessionRandomness` zeroing, `Session`↔`KeyAggContext`
  binding, `!Sendable` single-threaded `SecretNonce`, `zeroizePOD` intermediate wipes,
  non-vacuous x86_64 zero-store & direct-call relocation disassembly audit);
  `Stage6ProtocolsTests.swift` (`50/50` tests, `97.59%` line coverage), extended
  `Benchmarks/CTTimingAudit` (`16/16` `dudect` Welch `t`-test checks pass with
  `|t_p95| <= 2.12`), extended Stage 6 benchmarks, Consumer smoke test,
  `libFuzzer + ASan` Stage 6 oracle + 4 synthetic seeds, and
  `reproduce-upstream-checks.sh --schnorr` MIT C ECDH + MuSig2 parity checks.
- **Open-Source Package Polish**: zero-dependency DocC documentation catalog
  (`Sources/SwiftSecp384k1/SwiftSecp384k1.docc/SwiftSecp384k1.md`),
  `.github/workflows/docs.yml` static GitHub Pages deployment via native
  `xcodebuild docbuild` + `xcrun docc`, `.spi.yml` (Swift Package Index), and
  `README.md` CI/Security/Docs/CodeQL/Scorecard/SonarCloud badges.

## [0.2.0] - 2026-12-08

### Added
- Stage 5 dedicated constant-time (CT) experimental BIP-340-style 384-bit
  Schnorr signing layer ([ADR-002](docs/adr/ADR-002-constant-time-signing-layer.md),
  hardened after dual read-only peer review by Claude & Codex):
  - Strictly isolated CT primitives (`CTArithmetic.swift` & `LimbArithmetic.swift`):
    `@_optimize(none) @inline(never)` `CTMask.barrier` and raw-`storeBytes`
    `CTZeroizer` (with `_isPOD` check), zero-cost `LimbCarryKernel`
    (`FastLimbCarryKernel` for Stage 4 public verification + pure bitwise
    `CTLimbCarryKernel` with `0/0` LLVM carry/borrow branches for Stage 5 CT),
    branch-free `CTFieldElement<Profile>` with CT Fermat inversion, and
    branch-free `CTScalar<Profile>` with `CTSigningCore.finalizeScalar{Roasbeef,Callebtc}`
  - Exception-free complete projective curve arithmetic (`CTPoint.swift`):
    Renes–Costello–Batina (2015) `Algorithm 7` (complete addition) and
    `Algorithm 9` (complete doubling) for `a = 0`, plus 4×16 strided comb
    `scalarMultiplyGeneratorCT` using full 16-entry linear table scans
  - Compile-time profile-isolated `SecretKey<Profile>` (`SecretKey.swift`):
    CSPRNG key generation (`1 <= d < n`), CT `[d]G` & even-`y` `d'` derivation
    via concrete `CTSigningCore`, pre-deferred `readExactInto` secret ingress,
    reference-counted heap `Storage` wiped via raw-`storeBytes` `CTZeroizer` in
    `deinit`, `withExtendedLifetime`-guarded CT `==` and `withUnsafeBytes`,
    redacted `description`/`debugDescription`, empty `CustomReflectable` mirror,
    and non-`Hashable`
  - `Schnorr<Profile>.sign`, `signDeterministic`, and
    `sign(_:with:auxiliaryRandomness:)` (`SchnorrSign.swift`) with single-pass
    message snapshotting, `SHA384.finalizeAndWipe()` working-state erasure, and
    wire-reparse post-sign fault-injection verification (`~169 µs` deterministic,
    `~170–172 µs` hedged, `~92 µs` `SecretKey.init`, and `~71–72 µs` single
    `Schnorr.verify` in SwiftPM Release via zero-cost `LimbCarryKernel`)
  - Automated Release WMO disassembly + relocation gate
    (`scripts/check-ct-disassembly.sh`, wired into `.github/workflows/security.yml`),
    Release `dudect` Welch's `t`-test (`Benchmarks/CTTimingAudit/main.swift`,
    `10/10` pass with `|t_raw|, |t_p99|, |t_p95| < 1.6`), 3-way Go/MIT-C/Swift
    bit-for-bit signing + verification parity (`scripts/reproduce-upstream-checks.sh --schnorr`),
    expanded `FuzzTarget.swift` signing oracle + synthetic seeds, Consumer
    signing smoke test, and `Stage5CTSigningTests.swift` (`41/41` tests,
    `97.63%` line coverage)

### Changed
- Remediated SonarCloud vulnerabilities, code smells, and duplication to achieve
  a **Green Quality Gate** (`A/A/A` ratings, `0` bugs, `0` vulnerabilities, `0`
  security hotspots, `1.7%` new-code duplication, `43 → 2` code smells): pinned
  `--only-use-versions-from-resolved-file` on Consumer SwiftPM commands,
  hardened `check-no-deps.py` & `check-linkage.sh` binary path resolution and
  `ldd --` option-injection guard, deduplicated 6-limb arithmetic via
  `LimbCarryKernel`, reduced cognitive complexity `<= 15` across all Python
  tooling, refactored `accumulateRow` and `evaluateGLVStraussLoop`, removed
  unused test parameters, modernized shell `[[ ... ]]` and `local` bindings,
  and added `.sonarcloud.properties` alongside `sonar-project.properties`.

## [0.1.0] - 2026-12-07

### Added
- Randomized dual-profile Schnorr batch verification (`Schnorr<Profile>.verifyBatch`,
  `SchnorrBatchItem<Profile>`, `BatchVerify.swift`, hardened after dual peer review
  by Claude & Codex):
  - Pure Swift stdlib `SystemRandomNumberGenerator` (48-byte CSPRNG) +
    transcript-bound `SHA384` seed with exact rejection-sampled uniform non-zero
    192-bit randomizers (`<= 1 / (2^192 - 1)` forgery soundness error)
  - Public-key `x.limbs` deduplication, GLV 192-bit scalar splitting,
    signed-digit Pippenger bucket MSM (`c = 3...8`, zero inversions), and
    `n <= 4` delegation to single-signature GLV-Strauss verification
  - Distinct-key and deduplicated Release benchmarks (`docs/benchmarks.md`:
    `80.1–80.5 µs/sig` on 12 unique keys, `32.2–33.0 µs/sig` on `n = 64` mixed
    keys, `23.6–23.7 µs/sig` / `>42,000 sigs/s` on `n = 64` same-key dedup)
  - Batch adversarial/boundary unit tests (`Stage4BatchVerificationTests.swift`),
    expanded 5-item batch differential fuzz oracle (`FuzzTarget.swift`), consumer
    batch smoke test, and PARI/GP `2.19.1` `verify.gp` (8/8 `ok`) upstream
    mathematical check (`UPSTREAM.md`)
- Stage 4 performance optimization and security review (hardened after dual
  peer review by Claude & Codex):
  - First-principles GLV endomorphism (`glvBeta`, `glvLambda`), short lattice
    basis (`glvMinusB1`, `glvB2`), word-aligned 576-bit Babai rounding
    constants (`glvG1Low`, `glvG2`), and `fieldModInv2Pow60` (`p^-1 mod 2^60`)
    for both `RoasbeefSecp384k1` and `CallebtcSecp384k1`, independently verified
    (including `< 2^192` Babai headroom and Wuille's 885/900 `divsteps2` bound)
    by `scripts/verify-curve-params.py`
  - Dedicated 21-mul squaring (`LimbArithmetic.squareFull`), bit-shift
    `FieldElement.doubled()`, single-shift `multipliedBy8()`, strict-canonical
    fast-path `subtracting()` / `reduceCanonicalLessThan2P()`, and true
    `EFD dbl-2009-l` (`2M + 5S`) Jacobian doubling
  - Pure Swift 5.9 `7 x 60`-bit Bernstein–Yang `safegcd` (`SafeGCD.swift`,
    using custom `Int128Acc` with zero Swift-6-only `Int128` dependency):
    fixed-iteration `inverseSafeGCDFixed()` (`15 x 60 = 900 >= 885` divsteps)
    and explicit public-input `inversePublicVarTime()` / `inverseSafeGCDVar()`
    (`trailingZeroBitCount` jumps + early exit on `g == 0`, **4.7×–5.7×** over
    Fermat)
  - 4-way GLV + `w`-NAF Strauss multi-scalar multiplication (`GLV.swift`:
    `wG = 6` lazy thread-safe `GLVGeneratorTables`, `wP = 5` Montgomery
    batch-affine on-the-fly tables via `withUnsafeTemporaryAllocation`,
    explicitly typed `RawAffinePoint.affine(as:)`)
  - Checked concrete profile specialization in `XOnlyPublicKey` (with cached
    canonical `xBytes`) and `Schnorr.verify`, eliminating cross-module generic
    witness dispatch (**2.95×–3.10×** true Stage 3 `92f14bb` → Stage 4 Release
    speedup on `Schnorr.verify` to **`96.5–98.1 µs`**, **2.30×–2.36×** on
    `XOnlyPublicKey.init` to **`6.0–6.1 µs`**)
  - Standalone `Benchmarks/SwiftSecp384k1Benchmarks` package, WMO
    `Benchmarks/Microbenchmarks/main.swift` (including verified `NonCanonical64`
    and combined `7 x 56` lazy-normalization probes), `Benchmarks/run-benchmarks.sh`,
    and `docs/benchmarks.md`
  - Comprehensive differential and independent Python-oracle tests in
    `Tests/SwiftSecp384k1Tests/Stage4OptimizationTests.swift` (covering `wP = 2...8`,
    `±127` NAF boundaries, `2^382 - 1` carry-out, `(65, 64, -G)` cancellation
    recovery, Babai boundary scalars, Fibonacci worst-case GCDs, and
    `Set<XOnlyPublicKey>` hashing consistency)
  - Explicit Stage 4 per-primitive timing classification in `docs/security.md`
    and algorithmic provenance citations in `THIRD_PARTY_NOTICES.md`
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
