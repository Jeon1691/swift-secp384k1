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
- **Verification-only initial scope:** The initial release intentionally excludes
  private-key generation, signing, nonce derivation, ECDSA, ECDH, and wallet/
  asset integration. Only synthetic test keys are permitted in fixtures and tests.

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

## Timing & Side-Channel Boundary (Stage 4 Review)

**`SwiftSecp384k1` is a public-input verification library only and is NOT
constant-time for secret data.** Pure Swift does not guarantee constant-time
compilation across LLVM optimizer versions, and Stage 4 intentionally uses
variable-time optimizations for public verification inputs (`r`, `s`, `P`,
message). **Do not pass secret scalars, secret nonces, or private keys to any
primitive in this library.**

### Per-Primitive Timing Classification

| Primitive | Timing Behavior | Safe for Secret Inputs? |
| --- | --- | --- |
| `FieldElement.inversePublicVarTime()` / `inverseSafeGCDVar()` | **Variable-time:** early exit when `g == 0`, `trailingZeroBitCount` jumps, final sign branch `f.l6 < 0`. Public verification coordinates only. | **No** |
| `FieldElement.inverseSafeGCDFixed()` | Fixed `15 × 60 = 900` `divsteps2` iterations with source-level branch-free inner step & `normalizedModulo`; entry/exit checks branch and LLVM assembly is not CT-audited. | **No** |
| `FieldElement.inverseFermat()` | Fixed addition chain; underlying field reductions branch on carry. | **No** |
| `FieldElement.adding` / `subtracting` / `doubled` / `multipliedBy8` / `multiplied` / `squared` | Fixed 6-limb arithmetic with **data-dependent carry/borrow fast-path branches** (`Stage 4`). | **No** |
| `Scalar.adding` / `subtracting` / `negated` / `reduceOnce` | Source-level bitwise `conditionalSelect` (not LLVM-audited for constant-time codegen). | **No** |
| `GLV.split` / `encodeWNAF` | **Variable-time:** sign branches on `k1`/`k2`, variable-length `w`-NAF loop and digit branches. | **No** |
| `JacobianPoint.linearCombinationGLVStrauss` | **Variable-time:** digit-dependent point additions, secret-indexed affine table loads (`wG = 6`, `wP = 5`), skip-on-infinity. Public verification only. | **No** |
| `PippengerMSM.sum` / `Schnorr.verifyBatch` | **Variable-time:** bucket-indexed mixed additions, zero-digit skipping, early off-curve `R.x` rejection; rejection-sampled uniform non-zero 192-bit CSPRNG + transcript-bound randomizers (`<= 1 / (2^192 - 1)` forgery soundness error). Callers processing untrusted batches should bound batch size (`~0.5–1 KiB` temporary memory per item). Public verification only. | **No** |
| `JacobianPoint.doubled` / `adding` | **Variable-time:** special-case branches for infinity (`Z == 0`) and doubling/cancellation (`H == 0`). | **No** |
| `AffinePoint.liftX` / `FieldElement.squareRoot` | Fixed exponent chain over branchy field reductions plus parity branch. | **No** |
| `SHA384` | Fixed-structure FIPS 180-4 compression over public challenge inputs (`r \|\| P.x \|\| message`); message length is public. | **No** (not audited for secret preimages) |

If private-key signing, nonce derivation, or ECDH is ever proposed in a future
milestone, it **must** introduce a dedicated constant-time arithmetic layer
(branch-free field ops, constant-time fixed-window / comb scalar multiplication
with full table scans, CT-verified `safegcd` or masked inversion, secret
zeroization, and binary-level `dudect` / Valgrind CT / disassembly verification)
rather than reusing Stage 4's public-verification fast paths.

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
