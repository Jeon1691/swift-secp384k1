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

## Stage 4 — Separate Optimization & Security Review (Completed)

- Derived and independently verified (`scripts/verify-curve-params.py`) GLV
  endomorphism (`beta`, `lambda`), short lattice bases, 576-bit word-aligned
  Babai rounding constants (`|k1|, |k2| < 2^192`), and `p^-1 mod 2^60` for both
  `RoasbeefSecp384k1` and `CallebtcSecp384k1`.
- Implemented and individually benchmarked (`Benchmarks/`, `docs/benchmarks.md`):
  - Dedicated 21-mul squaring (`LimbArithmetic.squareFull`, **1.45×–1.47×**)
  - Pure Swift 5.9 `7 x 60`-bit Bernstein–Yang `safegcd` (`SafeGCD.swift`:
    fixed `15 x 60 = 900 >= 885` and public-input `inversePublicVarTime()`
    **4.71×–5.70×** faster than squareFull-accelerated Fermat)
  - `EFD dbl-2009-l` (`2M + 5S`), fast-path canonical `FieldElement` reductions,
    and checked concrete profile specialization (`XOnlyPublicKey`, `Schnorr`)
  - 4-way GLV + `w`-NAF Strauss MSM (`GLV.swift`, `wG = 6`, `wP = 5`,
    **2.02×–2.18×** over 1-bit Shamir, **3.39×–3.58×** over 2× `scalarMultiply`)
  - Evaluated deferred field normalization (`NonCanonical64` 1.07×–1.08×,
    combined `7 x 56` lazy-limb probe 1.46×–1.50×) and retained strict canonical
    `6 x UInt64` for zero magnitude-overflow surface; documented full timing
    classification in `docs/security.md`.
- Achieved **2.95×–3.10×** true end-to-end SwiftPM Release speedup on
  `Schnorr.verify` (`~290–299 µs` → **`96.5–98.1 µs`**, `>10,000 sigs/s`) and
  **2.30×–2.36×** on `XOnlyPublicKey.init` (`~14 µs` → **`6.0–6.1 µs`**),
  plus randomized GLV + signed-digit Pippenger batch verification
  (`Schnorr<Profile>.verifyBatch`: `80.1–80.5 µs/sig` on 12 unique keys,
  `32.2–33.0 µs/sig` on `n = 64` mixed keys, `23.6–23.7 µs/sig` on `n = 64`
  same-key deduplicated batches, `>42,000 sigs/s`), verified across macOS
  Swift 6.4, iOS Simulator, Linux Swift 5.9/6.0, PARI/GP `verify.gp` (8/8 ok),
  3-way Go/MIT-C/Swift cross-validation, and dual Claude & Codex security
  reviews.

## Stage 5 — Dedicated Constant-Time Signing Layer (Completed in `v0.2.0`)

- Designed and documented [ADR-002](docs/adr/ADR-002-constant-time-signing-layer.md)
  introducing a strictly isolated constant-time (CT) arithmetic and signing
  layer (`CTArithmetic.swift`, `CTPoint.swift`, `SecretKey.swift`,
  `SchnorrSign.swift`) without touching Stage 4 public verification fast paths.
- Implemented `@_optimize(none) @inline(never)` `CTMask.barrier` and
  `CTZeroizer`, zero-cost `LimbCarryKernel` (`CTLimbCarryKernel` with zero
  `Bool` carry/borrow branches), branch-free `CTFieldElement` (CT Fermat
  inversion) and `CTScalar` (zero-branch `CTSigningCore.finalizeScalar*`),
  Renes–Costello–Batina (2015) complete projective `a = 0` formulas
  (`Algorithm 7` / `Algorithm 9`), 4×16 strided comb full-table linear scans
  (`92` doublings + `96` additions), `SHA384.finalizeAndWipe()`,
  `SecretKey<Profile>` (automatic `CTZeroizer` `Storage.deinit` wiping, CT `==`,
  redacted descriptions, empty `CustomReflectable` mirror, non-`Hashable`), and
  `Schnorr<Profile>.sign` / `signDeterministic` / `sign(_:with:auxiliaryRandomness:)`
  with single-pass message snapshotting and wire-reparse fault-injection verification.
- Verified with:
  - **Release WMO ARM64 disassembly + relocation gate (`scripts/check-ct-disassembly.sh`)**:
    `0` unspecialized generic CT kernels, `0/0` conditional branches & `0`
    indirect jump tables across all specialized CT arithmetic, RCB point, and
    scalar finalization kernels + verified `CTZeroizer.zeroize` relocation
    targets in `SecretKey.Storage.deinit`, `SHA384.wipe`, and `SHA384.compressBlock`
  - **Release `dudect` Welch's `t`-test (`Benchmarks/CTTimingAudit`)**: `10/10`
    checks pass (`|t_raw|, |t_p99|, |t_p95| < 1.6`, threshold `4.5`) across both profiles
  - **3-way bit-for-bit upstream sign + verify parity**: `5/5` tuples against
    Go `Roasbeef@b6cb651` and `5/5` tuples against MIT C `callebtc@5ec1579`
  - **`41/41` tests & `97.63%` line coverage** across macOS Swift 6.4, iOS
    Simulator, Linux Swift 5.9, Linux Swift 6.0, repeatable builds, ELF
    hardening, `libFuzzer + ASan`, 5/5 GitHub Actions workflows, and SonarCloud
    Quality Gate Green (`A/A/A`, `0` vulnerabilities, `1.7%` new-code duplication)

## Stage 6 — Full SEC 1 Public Keys, CT ECDH, 384-Bit MuSig2 & OSS Packaging (Completed in `v0.3.0`)

- Designed and documented [ADR-003](docs/adr/ADR-003-ecdh-and-musig2.md) extending
  `SwiftSecp384k1` with full curve public keys, constant-time ECDH, and complete
  384-bit MuSig2 while maintaining zero external SwiftPM dependencies, zero
  library `resources`, and zero `Foundation` linkage.
- Implemented `PublicKey<Profile>` (`PublicKey.swift`: 49-byte compressed
  `0x02`/`0x03 || x48` + 97-byte uncompressed `0x04 || x48 || y48`, BMM
  invalid-curve enforcement, `SecretKey.compressedPublicKey`, `PublicKey.xOnly`,
  `XOnlyPublicKey.compressedPublicKey`).
- Implemented constant-time variable-base `[d]P` (`CTVariableBaseCore.scalarMultiplyPoint*CT`
  with stack-allocated 16-entry full-table linear scan and `CTZeroizer` cleanup)
  and `ECDH<Profile>` / `SharedSecret<Profile>` (`ECDH.swift`, matching MIT C
  `callebtc/secp384k1@5ec1579` `secp384k1_ecdh` bit-for-bit).
- Implemented complete 384-bit `MuSig2<Profile>` (`MuSig2.swift`, BIP-327-384:
  `KeyAggContext` with plain EC & x-only tweaking, single-use unconditionally
  consumed/wiped `SecretNonce`, `PublicNonce` 98B, extended `AggregatedNonce`
  98B with `0x00^49` infinity encoding & `R = G` fallback, single-pass `Session`,
  zero-branch CT `partialSign`, GLV-Strauss `verifyPartialSignature`, and
  `aggregatePartialSignatures`, matching MIT C `callebtc/secp384k1@5ec1579`
  `secp384k1_musig_*` 100% bit-for-bit).
- Expanded CT security & OSS packaging:
  - Multi-architecture Release WMO CT disassembly gate on **both** macOS `arm64`
    and Linux `x86_64` (`scripts/check-ct-disassembly.sh --emit-disasm` /
    `--audit-disasm` wired into `.github/workflows/security.yml`)
  - Extended `dudect` Welch `t`-test to 14/14 checks (`ECDH` + `MuSig2.partialSign`),
    expanded `FuzzTarget.swift` + synthetic Stage 6 seeds, and updated Consumer
    & Benchmarks
  - Zero-dependency DocC documentation catalog (`SwiftSecp384k1.docc`),
    `.github/workflows/docs.yml` GitHub Pages static site deployment, `.spi.yml`
    (Swift Package Index), and `README.md` status badges

## Explicitly Out of Scope

- ECDSA, key recovery, ElligatorSwift, Silent Payments, DER / ASN.1 encoding
- Production key management, wallet integration, or post-quantum claims
- Alternate curve widths (`secp512k1`) and post-quantum migration tracks (separate initiatives)
