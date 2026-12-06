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
| `Sources/SwiftSecp384k1/CurveSpec.swift` | `public` profile types + `internal` limbs | Compile-time `Secp384k1Profile` (`CallebtcSecp384k1`, `RoasbeefSecp384k1`), byte-only public constants, profile-bound `CanonicalFieldBytes<P>` / `CanonicalScalarBytes<P>`, `internal` `UInt384Limbs` & `CurveParameters`. Zero module imports. |
| `Sources/SwiftSecp384k1/SwiftSecp384k1Error.swift` | `public` error type | Typed `Sendable` / `Equatable` errors for length, range, and curve-membership validation. |
| `Sources/SwiftSecp384k1/` (Stages 1–3) | `internal` math + `public` verifier API | Profile-parameterized `FieldElement`, `Scalar`, `Point`, internal `SHA384`, `XOnlyPublicKey<P>`, and `Schnorr<P>`. Rejects untrusted inputs `>= p` / `>= n` without silent reduction. |
| `Tests/SwiftSecp384k1Tests/` | Test target only | Stage 0 dual-profile tests plus Stages 1–3 math, NIST SHA-384, clean-room Python / MIT C cross-validation vectors, and boundary tests. |
| `Fuzz/` | Standalone fuzz package | Independent SwiftPM manifest + `FuzzTarget.swift` (`LLVMFuzzerTestOneInput`, `-sanitize=fuzzer,address`); adds zero targets or dependencies to root `Package.swift`. |
| `Examples/SwiftSecp384k1Consumer/` | Standalone consumer smoke package | Verifies clean SwiftPM product import, directory-name-independent resolution, execution, and zero `Foundation` linkage (`otool -L` / `ldd`). |

## Out-of-Scope Boundaries

- Zero `Foundation` linkage, zero SwiftPM `resources` in library targets, zero
  network/file/Keychain I/O.
- No private-key generation, signing, ECDSA, ECDH, or SEC 1 / DER encoding in
  the initial release.
- No vendored upstream Go or C code (see [UPSTREAM.md](../UPSTREAM.md) and
  [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md)).
