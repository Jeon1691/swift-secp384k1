# ADR-002: Dedicated Constant-Time Signing Layer (Stage 5)

- **Status:** Accepted
- **Date:** 2026-12-07
- **Extends:** [ADR-001: Dual-Profile Curve & Schnorr Specification](ADR-001-curve-and-encoding-spec.md)

## Context

`SwiftSecp384k1` `v0.1.0` shipped as a strictly verification-only library whose
Stage 4 fast paths (`FieldElement`, `SafeGCD`, `GLV`, `BatchVerify`)
intentionally exploit variable-time carry/borrow shortcuts, `trailingZeroBitCount`
early exits, `w`-NAF digit skipping, and bucket-indexed memory lookups on public
verification inputs (`r`, `s`, `P`, `message`).

Adding experimental BIP-340-style 384-bit Schnorr signing (`SecretKey<Profile>`
and `Schnorr<Profile>.sign`) **must never reuse Stage 4's variable-time
verification primitives on secret keys or secret nonces**.

## Decision

Introduce a **strictly isolated constant-time (CT) arithmetic and signing
layer** under `Sources/SwiftSecp384k1/` (`CTArithmetic.swift`, `CTPoint.swift`,
`SecretKey.swift`, `SchnorrSign.swift`) while keeping the public verification
fast paths completely untouched and preserving the zero-dependency,
zero-`Foundation`, Swift 5.9+ standard-library-only guarantee.

### 1. Compiler-Barrier & Zeroization Primitives (`CTMask`, `CTZeroizer`)

- **`CTMask.barrier(_:)`** is marked `@_optimize(none) @inline(never)` so LLVM
  under `-O -whole-module-optimization` cannot run interprocedural range
  propagation (IPSCCP) across a mask value or convert bitwise selects into
  secret-dependent conditional branches (`cbz`/`cbnz`/`b.eq`/`b.ne`).
- All CT predicates (`fromBit`, `fromNonZero`, `fromZero`, `fromEqual`,
  `limbsIsZeroMask`, `limbsEqualMask`, `limbsLessThanMask`) operate exclusively
  on `UInt64` all-`0` / all-`1` masks (`0x0000...` or `0xffff...`) rather than
  `Bool`.
- **`CTZeroizer.zeroize`** is marked `@_optimize(none) @inline(never)` and
  writes `0` byte-by-byte through `UnsafeMutableRawPointer.storeBytes(of:toByteOffset:as:)`
  (conforming to Swift's raw memory model without violating typed memory binding)
  with a `_isPOD(T.self)` precondition on `zeroize<T>`, preventing LLVM
  dead-store elimination (DSE) without importing C `memset_s` / `explicit_bzero`
  or `Foundation`.

### 2. Constant-Time Field & Scalar Arithmetic (`CTFieldElement`, `CTScalar`)

- **`CTFieldElement<Profile>`** maintains canonical `[0, p - 1]` with **zero**
  data-dependent fast-path branches:
  - `reduceCanonicalCT` unconditionally computes `limbs + c` and selects via
    `CTMask.fromNonZero(carry | overflow)`.
  - `subtracting` unconditionally computes `diff = a - b` and `diff - c` and
    selects via `CTMask.fromBit(borrow)`.
  - `inverseCT()` computes `self^(p - 2) mod p` via Fermat's Little Theorem
    using each profile's compile-time constant addition chain over
    `CTFieldElement.squared()` and `CTFieldElement.multiplied(by:)`. Loop bounds
    and exponent bits depend solely on the public curve profile; `0` naturally
    maps to `0` with no zero-check branch.
- **`CTScalar<Profile>`** uses straight-line 4-round `D = 2^384 - n` complement
  reduction and `CTMask`-based conditional selection/negation; `CTPoint` extracts
  the four 96-bit scalar chunks as `(top32, low64)` word pairs with zero
  `switch` dispatch and wipes the local chunk variables via `CTZeroizer`.

### 3. Exception-Free Complete Point Arithmetic & Fixed-Table `[k]G` (`CTPoint`)

- **`CTProjectivePoint<Profile>`** implements **Renes–Costello–Batina (2015,
  ePrint 2015/1060) Algorithm 7 (complete addition)** and **Algorithm 9
  (complete doubling)** for homogeneous projective coordinates `(X : Y : Z)` on
  short Weierstrass curves with `a = 0` (`b3 = 3b`).
- Because both `RoasbeefSecp384k1` (`b = 7`) and `CallebtcSecp384k1` (`b = 10`)
  have prime group order `n` (cofactor `h = 1`, no points of order 2), `x^3 + b`
  has no roots in `F_p`, so RCB Algorithm 7 & Algorithm 9 are mathematically
  **100% complete with zero exceptional cases** across all `(P, Q)` including
  `O + O`, `O + P`, `P + O`, `P + P`, and `P + (-P) = O` (`O = (0 : 1 : 0)`).
- **`scalarMultiplyGeneratorCT(_:)`** splits the 384-bit secret scalar into
  four 96-bit limbs (`24` steps × `4`-bit nibbles) over four precomputed
  16-entry projective stride tables (`[j · 2^(96*m)]G` for `m in 0..<4`,
  `j in 0..<16`). Every lookup executes a **full linear scan over all 16 table
  entries** via `CTMask.fromEqual` + `CTProjectivePoint.conditionalSelect`,
  eliminating secret-indexed memory accesses and reducing total point work to
  `92` complete doublings + `96` complete additions + `1` CT Fermat inversion.

### 4. Secret Key Lifecycle & BIP-340-384 Signing (`SecretKey`, `Schnorr.sign`)

- **`SecretKey<Profile>`** is a compile-time profile-isolated, `Sendable`,
  `Equatable` (constant-time byte compare under `withExtendedLifetime`),
  **non-`Hashable`** value wrapping a reference-counted heap `Storage` that
  stores raw 48-byte `d` (`1 <= d < n`), precomputed CT even-`y` scalar `d'`,
  and validated `XOnlyPublicKey<Profile>`. `Storage.deinit` unconditionally
  wipes raw bytes and `d'` via `CTZeroizer`. `CustomStringConvertible`,
  `CustomDebugStringConvertible`, and `CustomReflectable` emit redacted text /
  empty mirrors so `String(describing:)`, `Mirror`, and `dump()` never expose
  secret scalars or storage pointers. Secret ingress uses
  `FixedWidthByteReader.readExactInto` into pre-deferred zeroized storage so
  even error paths wipe partial prefixes.
- **`Schnorr<Profile>.sign`** implements the BIP-340-style 384-bit signing
  algorithm shared by both pinned upstreams (`Roasbeef/secp384k1@b6cb651` and
  `callebtc/secp384k1@5ec1579`, verified bit-for-bit):
  1. Snapshot `message` ONCE (`let messageBytes = Array(message)`) before any
     hashing so stateful, lazy, or concurrently mutated `Collection`s cannot
     bind distinct bytes to nonce vs challenge (preventing nonce-reuse key
     recovery).
  2. `aux48` = 48-byte CSPRNG (`SystemRandomNumberGenerator`, default hedged
     mode), caller-supplied 48-byte `auxiliaryRandomness` (read into
     pre-deferred zeroized scratch), or `0x00^48` (`signDeterministic`, matching
     `Sign(msg, nil)` / `sign_custom(..., NULL)`).
  3. `t = d' XOR TaggedHash384(Profile.auxTag, aux48)` (with SHA-384 working
     state & 16-word stack message schedule wiped immediately via `finalizeAndWipe()`).
  4. `k0 = int_be(TaggedHash384(Profile.nonceTag, t || P.x || messageBytes)) mod n`;
     reject if `k0 == 0` (`SwiftSecp384k1Error.signingFailed`).
  5. `R = [k0]G` via concrete specialized `CTProjectivePoint.scalarMultiplyGeneratorCT`;
     convert via concrete specialized `toAffineCT()` -> `inverseCT()`;
     `k = k0.conditionalNegate(mask: R.y.isOddMask())`.
  6. `e = int_be(TaggedHash384(Profile.challengeTag, R.x || P.x || messageBytes)) mod n`.
  7. `s = (k + e * d') mod n` in concrete `CTSigningCore.finalizeScalar{Roasbeef,Callebtc}`.
  8. Explicitly zeroize owned heap/stack secret buffers (`aux`, `maskedKey`,
     `dPrimeBytes`, `nonceDigest`, `k0`, `k`, `rProj`, `rxCT`, `ryCT`, scalar
     chunks, and SHA-384 state/schedule).
  9. **Fault-injection countermeasure:** re-parse the 96-byte wire encoding and
     verify `Schnorr.verify(wireSig, for: messageBytes, publicKey: secretKey.publicKey)`
     before returning; throw `signingFailed` on mismatch so a glitched signature
     cannot leak `d'`.

### 5. Honest Caveats & Mandatory Verification

Pure Swift / LLVM provides no formal language-level constant-time or complete
erasure guarantee across future compiler versions or target backends:
- **Release-only CT scope:** Constant-time disassembly and `dudect` audits
  cover **Release (`-O -whole-module-optimization`)** builds only; unoptimized
  Debug builds execute `assert` checks and retain unoptimized stack frames.
- **Register / stack-spill erasure limits:** `CTZeroizer` wipes owned heap and
  stack buffers, but pure Swift cannot formally prove that CPU registers or
  compiler-inserted stack spills are cleared on every call frame.
- **Post-sign verification under active fault attackers:** Under normal
  execution, the post-sign `verify` runs solely on the public signature tuple
  `(R.x, s, P, message)`. Under an active physical fault attacker who can both
  inject faults and measure timing of rejected faulted outputs, dedicated
  hardware/CT-verify countermeasures remain necessary.

Stage 5 pairs clean CT construction with two automated empirical audits:

1. **Release disassembly + relocation gate (`scripts/check-ct-disassembly.sh`)**:
   compiles `SwiftSecp384k1` with `-O -whole-module-optimization`, verifies
   **0 unspecialized generic CT kernels**, **0 secret-dependent branches /
   indirect jump tables** across specialized `CTMask.barrier`,
   `CTLimbArithmetic`, `CTFieldElement.{multiplied,squared,inverseCT}`,
   `CTProjectivePoint.{doubledCT,addingCT,toAffineCT,scanTable16CT}`,
   `CTGeneratorTableCache.scalarMultiplyFromTable`, and
   `CTSigningCore.finalizeScalar{Roasbeef,Callebtc}`, and verifies exact
   `CTZeroizer.zeroize` relocation call targets in `SecretKey.Storage.deinit`,
   `SHA384.wipe`, and `SHA384.compressBlock`.
2. **Release `dudect`-style statistical timing audit (`Benchmarks/CTTimingAudit`)**:
   runs Welch's two-sample `t`-test across `3,000–4,000` interleaved samples
   per case (`34,000` total across 10 cases on both profiles) comparing fixed
   adversarial vs uniform random secret inputs on `CTFieldElement.inverseCT`,
   `CTPoint.scalarMultiplyGeneratorCT`, `signRawCT`, `SecretKey.init`, and full
   `Schnorr.sign`, gating standard `dudect` 95%- and 99%-cropped `|t| < 4.5`
   (and printing uncropped `t_raw` for diagnostic visibility).

Even with these checks, `SwiftSecp384k1` remains **experimental, non-standard,
and not post-quantum** — do not use it to secure real funds or production
cryptographic infrastructure without independent hardware/binary auditing.
