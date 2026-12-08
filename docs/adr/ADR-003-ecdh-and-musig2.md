# ADR-003: Compressed Public Keys, Constant-Time ECDH, and 384-Bit MuSig2 (Stage 6)

- **Status:** Accepted
- **Date:** 2026-12-08
- **Extends:** [ADR-001](ADR-001-curve-and-encoding-spec.md), [ADR-002](ADR-002-constant-time-signing-layer.md)

## Context

`SwiftSecp384k1 v0.2.0` established compile-time isolated dual-profile curve
arithmetic, x-only Schnorr verification (`Schnorr.verify`), randomized batch
verification (`Schnorr.verifyBatch`), and an isolated Stage 5 constant-time
signing layer (`SecretKey<Profile>` and `Schnorr<Profile>.sign`).

Stage 6 extends the library with three interoperable cryptographic protocols
while preserving **zero external SwiftPM dependencies, zero `Foundation`
linkage, Swift 5.9+ stdlib-only compatibility, and strict compile-time profile
isolation**:

1. **Full SEC 1 Public Keys (`PublicKey<Profile>`)**: 49-byte compressed
   (`0x02`/`0x03 || x48`) and 97-byte uncompressed (`0x04 || x48 || y48`)
   encodings preserving exact `y`-parity (required by ECDH and BIP-327 MuSig2).
2. **Constant-Time ECDH (`ECDH<Profile>`)**: arbitrary-point constant-time
   scalar multiplication `[d]P` and 48-byte SHA-384 shared-secret derivation
   (`SharedSecret<Profile>`), bit-for-bit interoperable with MIT
   `callebtc/secp384k1@5ec1579` (`secp384k1_ecdh`).
3. **384-Bit MuSig2 (`MuSig2<Profile>`)**: complete BIP-327-384 two-round
   multi-signature protocol (key aggregation, plain EC and x-only tweaking,
   single-use consumed `SecretNonce`, nonce aggregation, session creation,
   constant-time partial signing, partial signature verification, and final
   96-byte Schnorr signature aggregation), bit-for-bit interoperable with MIT
   `callebtc/secp384k1@5ec1579` (`secp384k1_musig_*`) and producing standard
   signatures verifiable by `Schnorr<Profile>.verify`.

## Decision

### 1. Full Curve Public Keys (`PublicKey<Profile>`)

- **`PublicKey<Profile>`** wraps a validated `AffinePoint<Profile>` (never
  infinity, strictly enforcing `0 <= x < p`, `0 <= y < p`, and the
  Biehl–Meyer–Müller invalid-curve invariant `y^2 == x^3 + b (mod p)` on every
  ingress).
- **Wire formats** (added to `CurveSpec`):
  - `compressedPublicKeyByteCount = 49`: `0x02` (even `y`) or `0x03` (odd `y`)
    followed by 48-byte big-endian `x`.
  - `uncompressedPublicKeyByteCount = 97`: `0x04` followed by 48-byte big-endian
    `x` and 48-byte big-endian `y`.
- **`SecretKey<Profile>.compressedPublicKey`**: derived in constant time from
  the raw secret scalar `d` (`P = [d]G`, preserving exact `y` parity without
  forcing even `y`), stored alongside the even-`y` `publicKey: XOnlyPublicKey<Profile>`.
- **`PublicKey<Profile>.xOnly`**: returns `(publicKey: XOnlyPublicKey<Profile>, parityIsOdd: Bool)`.

### 2. Constant-Time Variable-Base Scalar Multiplication & ECDH (`ECDH<Profile>`)

- **Variable-base `[k]P` (`CTProjectivePoint.scalarMultiplyPointCT`)**:
  - Executes through concrete `@inline(never)` `RoasbeefSecp384k1` /
    `CallebtcSecp384k1` specializations (zero unspecialized generic CT kernels).
  - Precomputes a stack-allocated 16-entry projective table `[0]P ... [15]P`
    using Renes–Costello–Batina complete `addingCT` (`[0]P = O = (0 : 1 : 0)`),
    then processes all 96 4-bit nibbles from MSB to LSB via fixed-count
    complete `doubledCT` (`380` doublings) + full 16-entry linear table scan
    (`scanTable16CT`) + complete `addingCT` (`96` additions), zeroizing the
    stack table and scalar chunks via `CTZeroizer` in `defer`.
- **`ECDH<Profile>.sharedSecret(secretKey:publicKey:)`**:
  - Uses the secret key's **raw** scalar `d` (not even-`y` `d'`), computing
    `S = [d]P` in constant time, converting to affine via `toAffineCT()`
    (`CTFieldElement.inverseCT()`), and hashing
    `SHA384(((S.y.isOdd ? 0x03 : 0x02)) || S.x_be48)` using
    `SHA384(wipeWorkingState: true).finalizeAndWipe()`.
  - Returns **`SharedSecret<Profile>`**, a heap-backed, `Sendable`,
    CT-`Equatable`, non-`Hashable`, redacted (`description`/`debugDescription` +
    empty `CustomReflectable` mirror) value whose `Storage.deinit` wipes all 48
    shared-secret bytes via `CTZeroizer`.
  - Also exposes `sharedSecret(secretKey:publicKey:hash:)` so callers can apply
    custom KDFs directly to scoped `(xBytes, yBytes)` buffers that are wiped
    immediately upon return.

### 3. 384-Bit MuSig2 (`MuSig2<Profile>`, BIP-327-384)

All tagged hashes use 96-byte preloaded SHA-384 tag prefixes (`SHA384(tag) || SHA384(tag)`), matching MIT `callebtc/secp384k1@5ec1579`:

| Purpose | Tag String | Input Layout |
| --- | --- | --- |
| Key list hash `L` | `"KeyAgg-384 list"` | `pk_0_49 \|\| ... \|\| pk_{n-1}_49` (49-byte compressed keys) |
| KeyAgg coefficient `a_i` | `"KeyAgg-384 coefficient"` | `1` if `pk_i == secondUniqueKey`, else `L \|\| pk_i_49` mod `n` |
| Nonce aux mask | `"MuSig-384/aux"` | `sessionRandomness48` (XORed with `seckey48` if provided) |
| Nonce generation | `"MuSig-384/nonce"` | `rand48 \|\| len1(pk49) \|\| len1(aggPk48?) \|\| msgPresent1 \|\| [len8(msg)] \|\| len4(extra?) \|\| i` (`i in {0, 1}`) |
| Nonce coefficient `b` | `"MuSig-384/noncecoef"` | `R1_ext49 \|\| R2_ext49 \|\| Q.x_48 \|\| msg` |
| Challenge `e` | `Profile.challengeTag` | `R.x_48 \|\| Q.x_48 \|\| msg` (`"BIP0340-384/challenge"` or `"secp384k1/challenge"`) |

Key safety invariants:
1. **Single-use, single-threaded (`!Sendable`) `SecretNonce`**: `SecretNonce`
   holds `(k1, k2, signerPublicKey)` in heap `Storage` wiped in `deinit` via
   `CTZeroizer`, omits `Equatable`, `Hashable`, and `Sendable` (explicitly
   marked unavailable for `Sendable`), redacts `description`/`debugDescription`,
   and provides an empty `CustomReflectable` mirror. `partialSign`
   **unconditionally consumes and zeroizes `SecretNonce` before performing
   signing math** (even if validation subsequently throws). Callers must keep
   each `SecretNonce` confined to a single thread/task.
2. **Entropy hygiene in `generateNonce`**: The default overload draws fresh
   48-byte CSPRNG randomness via `SystemRandomNumberGenerator`. The explicit
   `generateNonce(sessionRandomness: inout [UInt8], ...)` overload (matching
   MIT `callebtc/secp384k1` `secp384k1_musig_nonce_gen`) **immediately zeroes
   the caller's 48-byte buffer in place** via `CTZeroizer` and rejects all-zero
   inputs in constant time; callers using it remain responsible for never
   re-supplying identical entropy across sessions.
3. **Session-to-KeyAgg binding & tweaking (`applyingPlainTweak` / `applyingXOnlyTweak`)**:
   `KeyAggContext` tracks `parityAcc` and accumulated `tweak` scalar exactly per
   BIP-327, rejecting non-canonical tweaks (`>= n`) and point-at-infinity
   tweaked keys. `Session` stores its exact `KeyAggContext`, and both
   `partialSign` and `verifyPartialSignature` reject mismatched contexts.
4. **Extended 49-byte `AggregatedNonce` wire format**: encodes point at infinity
   as `0x00^49` (98 bytes total for `(R1, R2)`), and substitutes `R = G` when
   `R1 + [b]R2 == O` per BIP-327.
5. **Constant-time `partialSign`**: executes `(k1, k2, d)` conditional parity
   negations and `s = (k1 + b*k2 + e*a_i*d) mod n` inside concrete `@inline(never)`
   `CTSigningCore.muSig2PartialSign{Roasbeef,Callebtc}` kernels audited to **0/0
   conditional branches** by `scripts/check-ct-disassembly.sh`, wiping all
   intermediate secret scalars via `CTZeroizer.zeroizePOD`.
6. **Single-pass message snapshotting & MIT C interop boundary**:
   `MuSig2.Session.init` snapshots `Array(message)` once so stateful/mutating
   `Collection`s cannot diverge between `noncecoef` (`b`) and `challenge` (`e`).
   Bit-for-bit interoperability with MIT `callebtc/secp384k1@5ec1579` applies to
   the C library's 48-byte message / optional 48-byte `extraInput` domain while
   also supporting arbitrary-length messages per BIP-327.

### 4. Multi-Architecture CT Verification & Open-Source Packaging

- **Multi-architecture CT disassembly gate**: `scripts/check-ct-disassembly.sh`
  supports `--emit-disasm` / `--audit-disasm` so `.github/workflows/security.yml`
  audits **both** macOS `arm64` and Linux `x86_64` Release WMO codegen, covering
  all Stage 5 & Stage 6 CT kernels and `Storage.deinit` zeroizers.
- **Release `dudect` timing audit**: `Benchmarks/CTTimingAudit` extends Welch's
  two-sample `t`-test to Stage 6 `ECDH.sharedSecret` and `MuSig2.partialSign`.
- **Zero-dependency DocC & SPI**: DocC catalog lives under
  `Sources/SwiftSecp384k1/SwiftSecp384k1.docc/` without adding any SwiftPM
  dependency or `resources` bundle, paired with `.spi.yml` and GitHub Pages
  deployment in `.github/workflows/docs.yml`.

## Consequences

- `SwiftSecp384k1` gains full compressed/uncompressed public keys, CT ECDH, and
  BIP-327-384 MuSig2 while maintaining 100% stdlib-only zero-`Foundation`
  linkage and 100% bit-for-bit interoperability with MIT `callebtc/secp384k1@5ec1579`.
- All Stage 5 caveats (experimental, non-standard, non-PQC, Release-only CT
  scope, unprovable CPU register/spill erasure in pure Swift) apply equally to
  Stage 6.
