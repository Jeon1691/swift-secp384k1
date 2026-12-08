# Architecture

`SwiftSecp384k1` is a zero-dependency, **zero-Foundation**, Swift-standard-library-only
Swift Package Manager library (`Package.swift` product `SwiftSecp384k1`) for
64-bit Apple platforms and Linux (Swift 5.9+).

```mermaid
flowchart LR
  Caller["Consumer Application / SwiftPM Package"] --> API["Compile-Time Profile API\n(Secp384k1Profile, CallebtcSecp384k1, RoasbeefSecp384k1,\nCanonicalFieldBytes<P>, CanonicalScalarBytes<P>,\nXOnlyPublicKey<P>, SecretKey<P>, Schnorr<P>)"]
  API --> Schnorr["Stage 3-4: Schnorr<Profile> Verify & Batch\n(Variable-Time Public Fast Paths)"]
  API --> Sign["Stage 5: SecretKey<P> & Schnorr<P>.sign\n(Isolated Constant-Time Signing Layer)"]
  Schnorr --> SHA384["Stage 3 & 5: Internal Pure-Swift SHA-384\n(Optional Secret Working-State Wipe)"]
  Sign --> SHA384
  Sign --> CTPoint["Stage 5: CTProjectivePoint\n(RCB Complete Formulas + 4x16 Comb Scan)"]
  CTPoint --> CTArith["Stage 5: CTMask, CTZeroizer, LimbArithmetic,\nCTFieldElement (CT Fermat), CTScalar"]
  Sign --> CTArith
  Schnorr --> GLV["Stage 4: 4-Way GLV + w-NAF Strauss & Pippenger MSM"]
  GLV --> Point["Stage 2 & 4: a=0 Jacobian/Affine Ops (EFD dbl-2009-l)"]
  Point --> Field["Stage 1 & 4: FieldElement<Profile> (6xUInt64 + squareFull)"]
  Point --> SafeGCD["Stage 4: Pure Swift 5.9 7x60-bit SafeGCD"]
  GLV --> Scalar["Stage 1: Scalar<Profile> (mod n, 6xUInt64)"]
  Schnorr --> Scalar
  Field --> Spec["Stage 0 & 4: Internal UInt384Limbs & CurveArithmeticParameters"]
  CTArith --> Spec
  SafeGCD --> Spec
  Scalar --> Spec
```

## Module Layout and Trust Boundaries

| Path | Visibility / Role | Trust Boundary & Invariants |
| --- | --- | --- |
| `Sources/SwiftSecp384k1/CurveSpec.swift` | `public` profiles + `internal` limbs | Compile-time `Secp384k1Profile` (`CallebtcSecp384k1`, `RoasbeefSecp384k1`) dispatched strictly by exact metatype identity, bounded `O(1)` `FixedWidthByteReader`, profile-bound `CanonicalFieldBytes<P>` / `CanonicalScalarBytes<P>`, POD `CurveArithmeticParameters`, `internal` `UInt384Limbs`. Zero module imports. |
| `Sources/SwiftSecp384k1/SwiftSecp384k1Error.swift` | `public` error type | Typed `Sendable` / `Equatable` errors for length, range, curve-membership, and unsupported-profile validation. |
| `Sources/SwiftSecp384k1/LimbArithmetic.swift` | `internal` limb math | 6×64-bit `adc`/`sbb`/`mac`, `multiplyByWord`, `multiplyFull`, and 21-mul `squareFull` (`UInt768Limbs`). |
| `Sources/SwiftSecp384k1/FieldElement.swift`, `SafeGCD.swift` & `Scalar.swift` | `internal` modular math | Canonical `[0, p - 1]` (`c` fold, `squareFull`, `inversePublicVarTime()` via Swift 5.9 `7x60`-bit `SafeGCD`, `inverseSafeGCDFixed()`, `inverseFermat()`, `squareRoot()`) and `[0, n - 1]` (193-bit `D` fold, strict vs explicit digest reduction). |
| `Sources/SwiftSecp384k1/Point.swift`, `GLV.swift` & `XOnlyPublicKey.swift` | `internal` curve/GLV ops + `public` key | `a = 0` Jacobian/Affine arithmetic (`EFD dbl-2009-l`, `add-1998-cmo-2`, 4-way GLV + `w`-NAF Strauss MSM with `wG = 6` static & `wP = 5` batch-affine tables), BMM invalid-curve enforcement, and checked concrete-specialized `XOnlyPublicKey<Profile>`. |
| `Sources/SwiftSecp384k1/SHA384.swift`, `Schnorr.swift` & `BatchVerify.swift` | `internal` SHA-384 / Pippenger + `public` verifiers | Pure-Swift FIPS 180-4 SHA-384 (128-bit length, 96B tag prefix preload, optional `wipeWorkingState` + `finalizeAndWipe()`), `SchnorrSignature<Profile>`, `SchnorrBatchItem<Profile>`, checked concrete-specialized `Schnorr<Profile>.verify`, and randomized GLV + signed-digit Pippenger `Schnorr<Profile>.verifyBatch`. |
| `Sources/SwiftSecp384k1/CTArithmetic.swift` & `CTPoint.swift` | `internal` Stage 5–6 CT layer | Strictly isolated constant-time layer: `@_optimize(none) @inline(never)` `CTMask.barrier`, `CTZeroizer`, `CTRandom`, branch-free `CTLimbCarryKernel`, `CTFieldElement` (CT Fermat inverse), `CTScalar`, and Renes–Costello–Batina (2015) complete projective `a = 0` formulas with 4×16 fixed-base comb scan and 16-entry variable-base stack scan (`CTVariableBaseCore`). |
| `Sources/SwiftSecp384k1/SecretKey.swift` & `SchnorrSign.swift` | `public` Stage 5 CT signing API | Compile-time profile-isolated `SecretKey<Profile>` (CT `[d]G` deriving both `XOnlyPublicKey` and `PublicKey`, automatic `CTZeroizer` `Storage.deinit` wiping, CT `==`, redacted descriptions, empty `CustomReflectable` mirror, non-`Hashable`) and `Schnorr<Profile>.sign*` with post-sign fault-injection verification. |
| `Sources/SwiftSecp384k1/PublicKey.swift`, `ECDH.swift` & `MuSig2.swift` | `public` Stage 6 protocols | Full SEC 1 `PublicKey<Profile>` (49B compressed / 97B uncompressed), CT `ECDH<Profile>` / `SharedSecret<Profile>` (automatic zeroization, redacted, CT `==`), and 384-bit `MuSig2<Profile>` (BIP-327-384 key aggregation, plain/x-only tweaks, single-use consumed `SecretNonce`, zero-branch CT `partialSign`, GLV-Strauss `verifyPartialSignature`). |
| `Sources/SwiftSecp384k1/SwiftSecp384k1.docc/` | DocC catalog (zero deps) | Native Swift-DocC documentation catalog built with `xcodebuild docbuild` (zero SwiftPM `resources`, zero `Foundation` linkage) for GitHub Pages and Swift Package Index (`.spi.yml`). |
| `Tests/SwiftSecp384k1Tests/` | Test target only | Stage 0–6 dual-profile tests (`50/50`), NIST SHA-384 vectors, clean-room Python `--check` replayable fixtures, Stage 4 differential & Python-oracle tests, Stage 5 CT signing tests, and Stage 6 `PublicKey`/`ECDH`/`MuSig2` protocol & security tests. |
| `Benchmarks/` | Standalone benchmarks & timing audit | Directory-name-independent `SwiftSecp384k1Benchmarks` (SwiftPM `-c release`), WMO `Microbenchmarks` (`docs/benchmarks.md`), and Release `CTTimingAudit` (14-case `dudect` Welch `t`-test). |
| `Fuzz/` | Standalone fuzz package | Independent SwiftPM manifest + `FuzzTarget.swift` (`LLVMFuzzerTestOneInput`, `-sanitize=fuzzer,address`) covering canonical parsing, `XOnlyPublicKey`, `PublicKey`, `SchnorrSignature`, `Schnorr.verify`/`verifyBatch`, `SecretKey`, `Schnorr.sign`, `ECDH`, and `MuSig2`. |
| `Examples/SwiftSecp384k1Consumer/` | Standalone consumer smoke package | Verifies clean SwiftPM product import, directory-name-independent resolution, end-to-end `PublicKey`, `Schnorr.verify`/`verifyBatch`/`sign`, `ECDH`, `MuSig2`, and zero `Foundation` linkage (`otool -L` / `ldd`). |

## Out-of-Scope Boundaries

- Zero `Foundation` linkage, zero SwiftPM `resources` in library targets, zero
  network/file/Keychain I/O.
- No ECDSA, key recovery, ElligatorSwift, Silent Payments, or DER / ASN.1 encoding.
- No vendored upstream Go or C code (see [UPSTREAM.md](../UPSTREAM.md) and
  [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md)).
