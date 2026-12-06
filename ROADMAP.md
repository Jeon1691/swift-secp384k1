# Roadmap

This roadmap tracks the staged pure-Swift implementation of the compile-time
dual-profile `secp384k1` curve and Schnorr verifier pinned in
[ADR-001](docs/adr/ADR-001-curve-and-encoding-spec.md).

## Stage 0 — Environment & Specification Lock (Completed)

- Lock compile-time profile types (`Secp384k1Profile`, `CallebtcSecp384k1`,
  `RoasbeefSecp384k1`) with zero ambient default profile and internal-only
  6-limb storage (`UInt384Limbs`).
- Enforce zero external dependencies, zero SwiftPM library `resources`,
  Swift-stdlib-only imports, and zero `Foundation` dynamic linkage (`otool -L` /
  `ldd`).
- Verify Stage 0 across macOS Swift 6.4, Linux Swift 5.9 (`swift:5.9-jammy`),
  and Linux Swift 6.0 (`swift:6.0-noble`), plus 40-round Miller-Rabin, Hasse
  uniqueness, MOV lower-bound, ECPP certificate, and upstream Go checks.

## Stage 1 — Field & Scalar Arithmetic (Completed)

- Implement canonical 6-limb `FieldElement<Profile>` (`mod p`) and
  `Scalar<Profile>` (`mod n`) using `multipliedFullWidth` and overflow-reporting
  arithmetic with distinct single-word `c` fold and 193-bit `2^384 − n` paths.
- Implement Fermat reference inversion (`a^(p−2)`) and square root
  (`a^((p+1)/4)`) sharing each profile's leading-ones addition chain
  (`2^356 − 1` for `RoasbeefSecp384k1`, `2^359 − 1` for `CallebtcSecp384k1`).
- Reject external inputs `>= p` / `>= n` without silent reduction; provide an
  internal `mod n` reduction helper for SHA-384 challenge digests.

## Stage 2 — Point Arithmetic & X-Only Public-Key Parsing (Completed)

- Implement `a = 0` Jacobian point doubling, mixed/full addition, affine
  conversion, and reference public scalar multiplication parameterized by
  `Profile: Secp384k1Profile`.
- Enforce the Biehl–Meyer–Müller invalid-curve invariant: `XOnlyPublicKey<Profile>`
  validates `0 <= x < p` and `y² = x³ + b (mod p)` (selecting even `y`) and
  forbids uninitialized/zero keys.
- Verify `G` on curve, `[n]G = ∞`, `lift_x(1) == -G` (`RoasbeefSecp384k1`) vs
  `lift_x(Gx) == G` (`CallebtcSecp384k1`), `x = 4` cross-curve type isolation,
  and small prime-order subgroup exhaustive checks.

## Stage 3 — Internal Pure-Swift SHA-384 & Experimental Schnorr Verification (Completed)

- Implement FIPS 180-4 SHA-384 with 96-byte tag prefix preload (`buf[0..<96]`,
  `byteCount = 96`) and verify NIST SHA-384 vectors (including 111/112/127/128B
  padding boundaries and 128-bit bit-length encoding).
- Implement `Schnorr<Profile>.verify` for arbitrary-length messages (including
  empty), 96-byte `R.x || s`, `r < p`, `s < n` (allowing `s == 0`), `e = h mod n`,
  and `R` finite / `R.Z != 0` / `R.x == r` / even `R.y`.
- Cross-validate `CallebtcSecp384k1` against MIT C `libsecp384k1` and
  independent Python vectors, and `RoasbeefSecp384k1` against an in-repo
  clean-room Python reference signer + external local Go black-box checks.
- Extend `FuzzTarget.swift` (`-sanitize=fuzzer,address`) and verify iOS
  Simulator tests via `xcodebuild test` before marking iOS supported.

## Stage 4 — Separate Optimization & Security Review

- Evaluate GLV endomorphism split (576-bit Babai shift), Strauss multi-scalar
  multiplication, `safegcd` inversion (885/900 divsteps), and deferred field
  normalization individually against the canonical reference path with Swift
  Release benchmarks.

## Explicitly Out of Scope (Initial Release)

- Private-key generation, signing, and nonce derivation
- ECDSA, ECDH, Recovery, MuSig2, ElligatorSwift, Silent Payments, SEC 1 / DER
- Production key management, wallet integration, or post-quantum claims
