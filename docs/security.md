# Security Model and Limitations

## Non-Standard, Experimental, Non-PQC Notice

- **Non-standard & diverging ecosystem definitions:** Neither
  `Roasbeef/secp384k1` (`b = 7`, `p = 2^384 − 225,114,369`, tag
  `"secp384k1/challenge"`) nor `callebtc/secp384k1` (`b = 10`,
  `p = 2^384 − 25,454,517`, tag `"BIP0340-384/challenge"`) is a SEC 2, NIST
  P-384 (`secp384r1`), or BIP-340 standard. Keys and signatures are **not
  interchangeable** across the two definitions.
- **Not post-quantum:** Like all elliptic-curve schemes, discrete logarithms on
  these curves fall to Shor's algorithm.
- **Experimental scope:** Covers compile-time isolated dual-profile x-only
  public-key parsing, Schnorr verification, randomized batch verification
  (`v0.1.0`), and an experimental dedicated constant-time signing layer
  (`SecretKey<Profile>` and `Schnorr<Profile>.sign`, Stage 5; see
  [ADR-002](adr/ADR-002-constant-time-signing-layer.md)). ECDSA, ECDH, key
  recovery, MuSig2, and wallet/asset integration remain explicitly out of scope.
  Only synthetic test keys are permitted in fixtures and tests; do **not** use
  this library to secure real funds without independent binary/hardware audits.

## Trust Boundaries

- **Untrusted public inputs:** All public-key bytes, signature bytes, and message
  bytes are attacker-controlled. Decoders MUST reject invalid lengths (in `O(1)`
  time and `O(1)` memory without materializing lazy collections), non-canonical
  values (`x >= p`, `r >= p`, `s >= n`), non-curve x-coordinates, points at
  infinity, and odd-`y` nonce points without crashing or trapping.
- **Exact metatype-identity profile isolation:** `Secp384k1Profile` dispatches
  exclusively by exact metatype identity (`Self.self == RoasbeefSecp384k1.self`
  or `CallebtcSecp384k1.self`), guarded with checked type casts at concrete
  specialization boundaries (`XOnlyPublicKey`, `Schnorr`). External conformers
  are rejected with `SwiftSecp384k1Error.unsupportedProfile` (or `false` from
  `Schnorr.verify`).
- **Biehl–Meyer–Müller $a = 0$ invalid-curve invariant:** Because short
  Weierstrass $a = 0$ Jacobian doubling and addition formulas do not reference
  $b$, an unvalidated off-curve point $(x, y)$ silently computes on a different
  curve $y^2 = x^3 + (y^2 - x^3)$ that may have smooth order. Every public-key
  and point constructor MUST validate $y^2 \equiv x^3 + b \pmod p$ and forbid
  zero-value / uninitialized public keys.
- **Fuzzing:** `Fuzz/` exercises untrusted decoder and verification paths (with
  a tamper-on-accept oracle) under Linux `libFuzzer + ASan` in CI
  (`.github/workflows/security.yml`).

## Timing & Side-Channel Boundary (Stages 4 & 5)

`SwiftSecp384k1` strictly separates **Stage 4 public-input verification fast
paths** (variable-time; never call on secret data) from **Stage 5 dedicated
constant-time signing primitives** (`CTArithmetic.swift`, `CTPoint.swift`,
`SecretKey.swift`, `SchnorrSign.swift`; see
[ADR-002](adr/ADR-002-constant-time-signing-layer.md)):

- **Public verification primitives (Stage 4) are NOT constant-time:** Do not
  pass secret scalars, secret nonces, or private keys to `FieldElement`,
  `SafeGCD`, `GLV`, `JacobianPoint`, or `PippengerMSM`.
- **Stage 5 constant-time signing layer:** Uses `@_optimize(none) @inline(never)`
  `CTMask.barrier`, pure bitwise `CTLimbArithmetic` (zero `Bool` carry/borrow
  branches), branch-free `CTFieldElement` / `CTScalar`, Renes–Costello–Batina
  (2015) exception-free complete projective formulas (`Algorithm 7` / `9`),
  4×16 strided comb full-table linear scans, CT Fermat inversion, explicit
  `CTZeroizer` secret wiping (including `SecretKey.Storage.deinit` and
  `SHA384.finalizeAndWipe`), and a post-sign fault-injection `verify` check
  (which runs solely on the already-public `(R.x, s, P, message)` tuple).
- **Honest pure-Swift / LLVM caveat:** Pure Swift does not provide a formal
  language-level constant-time or complete register/stack-spill erasure
  guarantee across future LLVM versions or target microarchitectures. CT
  auditing applies specifically to **Release (`-O -whole-module-optimization`)**
  builds (not Debug builds), and under an active physical fault attacker who
  can measure timing of rejected faulted outputs, dedicated hardware
  countermeasures remain required beyond the public-output fault-injection
  `verify` check. Stage 5 pairs CT construction with:
  1. **Automated Release disassembly + relocation gate
     (`scripts/check-ct-disassembly.sh`, wired into `.github/workflows/security.yml`)**
     verifying **0 unspecialized generic CT kernels**, **0/0 conditional
     branches & 0 indirect jump tables** on specialized `CTMask.barrier`,
     `CTLimbArithmetic.{add,subtract,multiplyByWord}`,
     `CTFieldElement.{multiplied,squared}`, `CTProjectivePoint.{doubledCT,addingCT,toAffineCT}`,
     and `CTSigningCore.finalizeScalar{Roasbeef,Callebtc}` (with `multiplyFull`
     and `squareFull` inlined into and transitively audited via `multiplied`,
     `squared`, and `finalizeScalar`), bounded public-loop branches on
     `CTFieldElement.inverseCT` / `scanTable16CT` / `scalarMultiplyFromTable`,
     and exact `CTZeroizer.zeroize` relocation call targets in
     `SecretKey.Storage.deinit`, `SHA384.wipe`, and `SHA384.compressBlock`.
  2. **Release `dudect` statistical timing audit (`Benchmarks/CTTimingAudit`)**
     verifying 95%- and 99%-cropped `|t| < 4.5` across all 10 adversarial-vs-random
     test cases (`34,000` interleaved samples) on both profiles
     (`docs/benchmarks.md` §4.2).

### Per-Primitive Timing Classification

| Primitive | Timing Behavior | Safe for Secret Inputs? |
| --- | --- | --- |
| `CTMask` / `CTZeroizer` | `@_optimize(none) @inline(never)` barrier (`0/0` branches) and raw `storeBytes` byte-loop zeroizer (exact relocation targets verified in Release WMO disassembly). | **Yes (Release CT-audited)** |
| `CTLimbArithmetic` (`add`, `subtract`, `multiplyByWord`; `multiplyFull`/`squareFull` transitively via callers) | Pure bitwise carry/borrow arithmetic (`0/0` conditional branches in Release WMO disassembly). | **Yes (Release CT-audited)** |
| `CTFieldElement` (`adding`, `subtracting`, `multiplied`, `squared`, `inverseCT`) | Branch-free canonical `[0, p - 1]` ops (`0/0` branches) + public-exponent Fermat inversion (`|t| < 1.9` in `dudect`). | **Yes (CT-audited)** |
| `CTScalar` (`adding`, `negated`, `subtracting`, `multiplied`, `CTSigningCore.finalizeScalar*`) | Straight-line 4-round `D = 2^384 - n` reduction with `CTMask.barrier` (`0/0` branches in `finalizeScalar*`). | **Yes (CT-audited)** |
| `CTProjectivePoint` (`doubledCT`, `addingCT`, `toAffineCT`, `scalarMultiplyGeneratorCT`) | Complete RCB formulas (`0/0` branches) + 4×16 full-table linear scan (`scanTable16CT` 1 loop branch; `|t| < 1.4` in `dudect`). | **Yes (CT-audited)** |
| `SecretKey` / `Schnorr.sign*` (`sign`, `signDeterministic`, `signRawCT`) | Isolated Stage 5 CT core + `CTZeroizer` heap/stack/SHA-384 wiping + post-sign public-output fault-injection `verify` (`|t| < 2.0` across all 10 `dudect` checks). | **Yes (experimental, CT-audited)** |
| `FieldElement.inversePublicVarTime()` / `inverseSafeGCDVar()` | **Variable-time:** early exit when `g == 0`, `trailingZeroBitCount` jumps, final sign branch `f.l6 < 0`. Public verification coordinates only. | **No** |
| `FieldElement.inverseSafeGCDFixed()` | Fixed `15 × 60 = 900` `divsteps2` iterations with source-level branch-free inner step & `normalizedModulo`; entry/exit checks branch and LLVM assembly is not CT-audited. | **No** |
| `FieldElement.inverseFermat()` | Fixed addition chain; underlying `FieldElement` reductions branch on carry. | **No** |
| `FieldElement.adding` / `subtracting` / `doubled` / `multipliedBy8` / `multiplied` / `squared` | Fixed 6-limb arithmetic with **data-dependent carry/borrow fast-path branches** (`Stage 4`). | **No** |
| `Scalar.adding` / `subtracting` / `negated` / `reduceOnce` | Source-level bitwise `conditionalSelect` (not LLVM-audited for constant-time codegen; use `CTScalar` for secrets). | **No** |
| `GLV.split` / `encodeWNAF` | **Variable-time:** sign branches on `k1`/`k2`, variable-length `w`-NAF loop and digit branches. | **No** |
| `JacobianPoint.linearCombinationGLVStrauss` | **Variable-time:** digit-dependent point additions, secret-indexed affine table loads (`wG = 6`, `wP = 5`), skip-on-infinity. Public verification only. | **No** |
| `PippengerMSM.sum` / `Schnorr.verifyBatch` | **Variable-time:** bucket-indexed mixed additions, zero-digit skipping, early off-curve `R.x` rejection; rejection-sampled uniform non-zero 192-bit CSPRNG + transcript-bound randomizers (`<= 1 / (2^192 - 1)` forgery soundness error). Callers processing untrusted batches should bound batch size (`~0.5–1 KiB` temporary memory per item). Public verification only. | **No** |
| `JacobianPoint.doubled` / `adding` | **Variable-time:** special-case branches for infinity (`Z == 0`) and doubling/cancellation (`H == 0`). | **No** |
| `AffinePoint.liftX` / `FieldElement.squareRoot` | Fixed exponent chain over branchy field reductions plus parity branch. | **No** |
| `SHA384` | Fixed-structure FIPS 180-4 compression; Stage 5 signing enables `wipeWorkingState: true` + `finalizeAndWipe()` to zeroize the 16-word stack schedule, block buffer, and state registers immediately after secret `aux`/`nonce` hashing. | **Yes when `wipeWorkingState: true`** (message length remains public) |

## Verification and Proof Limits

- Upstream Lean 4 / Goose proofs (`Roasbeef/secp384k1`) and Sage / ECPP /
  Valgrind checks (`callebtc/secp384k1`) apply to mathematical curve properties
  and their respective Go / C implementations. They do **not** prove Swift
  implementation correctness, constant-time execution, or production suitability.
- Clean-room Python scripts (`scripts/verify-curve-params.py`,
  `scripts/generate-stage{1,2,3}-vectors.py`), 3-way Go/MIT-C/Swift black-box
  cross-validation (`scripts/reproduce-upstream-checks.sh --schnorr`), and
  differential tests (`Stage4OptimizationTests`) validate functional equivalence
  against the canonical Stage 1–3 reference paths and upstream implementations.
