# Architecture

`SwiftSecp384k1` is a zero-dependency, **zero-Foundation**, Swift-standard-library-only
Swift Package Manager library (`Package.swift` product `SwiftSecp384k1`) for
64-bit Apple platforms and Linux (Swift 5.9+).

```mermaid
flowchart LR
  Caller["Consumer Application / SwiftPM Package"] --> API["Compile-Time Profile API\n(Secp384k1Profile, CallebtcSecp384k1, RoasbeefSecp384k1,\nCanonicalFieldBytes<P>, CanonicalScalarBytes<P>, Stage 2-3 XOnlyPublicKey<P> & Schnorr<P>)"]
  API --> Schnorr["Stage 3: Schnorr<Profile> Verifier"]
  Schnorr --> SHA384["Stage 3: Internal Pure-Swift SHA-384"]
  Schnorr --> Point["Stage 2: a=0 Jacobian/Affine Point Ops & lift_x"]
  Point --> Field["Stage 1: FieldElement<Profile> (mod p, 6xUInt64)"]
  Schnorr --> Scalar["Stage 1: Scalar<Profile> (mod n, 6xUInt64)"]
  Field --> Spec["Stage 0: Internal UInt384Limbs & CurveParameters"]
  Scalar --> Spec
```

## Module Layout and Trust Boundaries

| Path | Visibility / Role | Trust Boundary & Invariants |
| --- | --- | --- |
| `Sources/SwiftSecp384k1/CurveSpec.swift` | `public` profiles + `internal` limbs | Compile-time `Secp384k1Profile` (`CallebtcSecp384k1`, `RoasbeefSecp384k1`) dispatched strictly by exact metatype identity, bounded `O(1)` `FixedWidthByteReader`, profile-bound `CanonicalFieldBytes<P>` / `CanonicalScalarBytes<P>`, POD `CurveArithmeticParameters`, `internal` `UInt384Limbs`. Zero module imports. |
| `Sources/SwiftSecp384k1/SwiftSecp384k1Error.swift` | `public` error type | Typed `Sendable` / `Equatable` errors for length, range, curve-membership, and unsupported-profile validation. |
| `Sources/SwiftSecp384k1/LimbArithmetic.swift` | `internal` limb math | 6×64-bit `adc`/`sbb`/`mac`, `multiplyByWord`, `multiplyFull` (`UInt768Limbs`), public-input `conditionalSelect`. |
| `Sources/SwiftSecp384k1/FieldElement.swift` & `Scalar.swift` | `internal` modular math | Canonical `[0, p - 1]` (`c` fold, optional `inverse() -> Self?`, `squareRoot()`) and `[0, n - 1]` (193-bit `D` fold, strict vs explicit digest reduction). |
| `Sources/SwiftSecp384k1/Point.swift` & `XOnlyPublicKey.swift` | `internal` curve ops + `public` key | `a = 0` Jacobian/Affine arithmetic (`dbl-2009-l`, `add-1998-cmo-2`, Shamir `[s]G + [u]P`), BMM invalid-curve enforcement, and `XOnlyPublicKey<Profile>` with even-`y` `lift_x`. |
| `Sources/SwiftSecp384k1/SHA384.swift` & `Schnorr.swift` | `internal` SHA-384 + `public` verifier | Pure-Swift FIPS 180-4 SHA-384 (128-bit length, 96B tag prefix preload), `SchnorrSignature<Profile>`, and `Schnorr<Profile>.verify`. |
| `Tests/SwiftSecp384k1Tests/` | Test target only | Stage 0–3 dual-profile tests, NIST SHA-384 vectors, clean-room Python `--check` replayable fixtures, and boundary/adversarial tests. |
| `Fuzz/` | Standalone fuzz package | Independent SwiftPM manifest + `FuzzTarget.swift` (`LLVMFuzzerTestOneInput`, `-sanitize=fuzzer,address`) covering canonical parsing, `XOnlyPublicKey`, `SchnorrSignature`, and `Schnorr.verify`. |
| `Examples/SwiftSecp384k1Consumer/` | Standalone consumer smoke package | Verifies clean SwiftPM product import, directory-name-independent resolution, end-to-end `XOnlyPublicKey` + `Schnorr.verify`, and zero `Foundation` linkage (`otool -L` / `ldd`). |

## Out-of-Scope Boundaries

- Zero `Foundation` linkage, zero SwiftPM `resources` in library targets, zero
  network/file/Keychain I/O.
- No private-key generation, signing, ECDSA, ECDH, or SEC 1 / DER encoding in
  the initial release.
- No vendored upstream Go or C code (see [UPSTREAM.md](../UPSTREAM.md) and
  [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md)).
