# Benchmarks (Stage 4 Optimization & Evaluation)

This document records the Swift Release (`-O -whole-module-optimization`)
benchmarks for Stage 4 optimizations in `SwiftSecp384k1`, evaluated
individually against canonical Stage 3 reference paths and end-to-end against
the committed Stage 3 baseline (`92f14bb`).

## Methodology & Reproducibility

- **Hardware / Toolchain:** Apple Silicon (`arm64`), macOS, Apple Swift `6.4.2`
  (Xcode `27.2`).
- **Workload:** 4 distinct Stage 3 valid Schnorr vectors (`deterministic-0`
  through `deterministic-3`) rotated per iteration, with every iteration's
  output folded into a `UInt64` sink to prevent loop-invariant code motion or
  dead-code elimination.
- **Statistics:** CPU warmup followed by **5 repeated rounds**; tables report
  the **median** (with `min`–`max` spread).
- **Reproduce locally:**

```sh
./Benchmarks/run-benchmarks.sh
```

## 1. End-to-End Public API: True Stage 3 (`92f14bb`) vs Stage 4 (SwiftPM `-c release`)

Measured across the SwiftPM package boundary using the standalone
`Benchmarks/SwiftSecp384k1Benchmarks` executable (4 rotated vectors, 5 rounds):

| Profile | Operation | Stage 3 (`92f14bb`) Median | Stage 4 Median (min–max) | Throughput | Speedup |
| --- | --- | --- | --- | --- | --- |
| `RoasbeefSecp384k1` | `XOnlyPublicKey.init` (`liftX` + sqrt) | `13.8 µs` (`72,419 ops/s`) | **`6.0 µs`** (`6.0–6.6 µs`) | `165,989 ops/s` | **2.30×** |
| `RoasbeefSecp384k1` | `SchnorrSignature.init` (parse 96B) | `0.1 µs` (`9.60M ops/s`) | **`0.1 µs`** (`0.1–0.1 µs`) | `9.75M ops/s` | 1.02× |
| `RoasbeefSecp384k1` | `Schnorr.verify` (parsed valid) | `289.3 µs` (`3,457 ops/s`) | **`98.1 µs`** (`96.3–113.5 µs`) | `10,197 ops/s` | **2.95×** |
| `RoasbeefSecp384k1` | `Schnorr.verify` (parsed invalid / early reject) | `301.7 µs` (`3,315 ops/s`) | **`100.0 µs`** (`96.0–116.8 µs`) | `9,995 ops/s` | **3.02×** |
| `RoasbeefSecp384k1` | `Schnorr.verify` (one-shot raw/raw valid) | `314.8 µs` (`3,176 ops/s`) | **`103.0 µs`** (`102.3–105.6 µs`) | `9,705 ops/s` | **3.06×** |
| `CallebtcSecp384k1` | `XOnlyPublicKey.init` (`liftX` + sqrt) | `14.4 µs` (`69,622 ops/s`) | **`6.1 µs`** (`6.1–6.3 µs`) | `162,958 ops/s` | **2.36×** |
| `CallebtcSecp384k1` | `SchnorrSignature.init` (parse 96B) | `0.1 µs` (`9.60M ops/s`) | **`0.1 µs`** (`0.1–0.1 µs`) | `9.79M ops/s` | 1.02× |
| `CallebtcSecp384k1` | `Schnorr.verify` (parsed valid) | `299.1 µs` (`3,344 ops/s`) | **`96.5 µs`** (`94.7–96.9 µs`) | `10,366 ops/s` | **3.10×** |
| `CallebtcSecp384k1` | `Schnorr.verify` (parsed invalid / early reject) | `270.9 µs` (`3,691 ops/s`) | **`95.5 µs`** (`94.8–98.6 µs`) | `10,468 ops/s` | **2.84×** |
| `CallebtcSecp384k1` | `Schnorr.verify` (one-shot raw/raw valid) | `310.7 µs` (`3,219 ops/s`) | **`102.4 µs`** (`102.2–116.1 µs`) | `9,763 ops/s` | **3.03×** |

## 2. Individual Optimization Micro-Benchmarks (`swiftc -O -whole-module-optimization`)

### 2.1 Dedicated 21-Mul Field Squaring (`LimbArithmetic.squareFull`)

| Profile | `FieldElement.multiplied(by: self)` (36 muls) | `FieldElement.squared()` (`squareFull`, 21 muls) | Speedup | Adopted |
| --- | --- | --- | --- | --- |
| `RoasbeefSecp384k1` | `23.5 ns` (`21.8–27.5 ns`) | **`16.0 ns`** (`15.8–19.3 ns`) | **1.47×** | Yes |
| `CallebtcSecp384k1` | `24.0 ns` (`22.5–25.5 ns`) | **`16.5 ns`** (`16.1–18.4 ns`) | **1.45×** | Yes |

### 2.2 Bernstein–Yang `safegcd` Modular Inversion (8 Rotated Public Inputs)

Pure Swift 5.9 `7 x 60`-bit signed limbs (`Int128Acc` two's-complement 128-bit
accumulator, zero `Int128` dependency) using `delta = 1/2` (`divsteps2`) with
Wuille's proven tight 384-bit bound `floor((45907 * 384 + 26313) / 19929) = 885 <= 15 * 60 = 900`:

| Profile | `inverseFermat()` (Stage 4 `squareFull`) | `inverseSafeGCDFixed()` (15×60=900) | `inverseSafeGCDVar()` (`ctz` + early exit) | `Var` vs Fermat | Adopted |
| --- | --- | --- | --- | --- | --- |
| `RoasbeefSecp384k1` | `6.4 µs` | `2.0 µs` (`3.13×`) | **`1.1 µs`** (`0.99–1.6 µs`) | **5.70×** | `inversePublicVarTime()` |
| `CallebtcSecp384k1` | `6.9 µs` | `2.6 µs` (`2.63×`) | **`1.5 µs`** (`1.1–1.8 µs`) | **4.71×** | `inversePublicVarTime()` |

*(Compared against Stage 3's multiply-based `inverseFermat` at `~13.5 µs`,
`inverseSafeGCDVar()` is **~9×–12×** faster.)*

### 2.3 4-Way GLV Endomorphism + `w`-NAF Strauss Multi-Scalar Multiplication

Evaluated across 4 rotated real Schnorr `(s, -e mod n, P)` tuples using 576-bit
word-aligned Babai rounding (`|k1|, |k2| < 2^192` proven analytically for both
profiles), precomputed affine `wG = 6` tables (`16` points each for `G` and
`phi(G)`), and on-the-fly Montgomery batch-affine `P` / `phi(P)` tables:

| Method | `RoasbeefSecp384k1` Median | `CallebtcSecp384k1` Median | vs 1-bit Shamir (Stage 4 field) | vs 2× `scalarMultiply` |
| --- | --- | --- | --- | --- |
| 2× `scalarMultiply` (separate) | `272.2 µs` | `258.6 µs` | `0.60×` | `1.00×` |
| 1-bit Shamir (on Stage 4 field) | `162.1 µs` | `157.1 µs` | `1.00×` | `1.66×` |
| 4-way GLV-Strauss (`wG=6, wP=3`) | `82.2 µs` | `79.5 µs` | `1.97×` | `3.28×` |
| 4-way GLV-Strauss (`wG=6, wP=4`) | `88.8 µs` | `73.3 µs` | `1.83×–2.14×` | `3.07×–3.53×` |
| **4-way GLV-Strauss (`wG=6, wP=5`, default)** | **`80.3 µs`** | **`72.1 µs`** | **2.02×–2.18×** | **3.39×–3.58×** |
| 4-way GLV-Strauss (`wG=6, wP=6`) | `101.2 µs` | `73.8 µs` | `1.60×–2.13×` | `2.69×–3.50×` |

In-tree WMO end-to-end `Schnorr.verify` (isolating GLV + SafeGCD on top of the
Stage 4 field layer):
- `RoasbeefSecp384k1`: `173.4 µs` → **`93.7 µs`** (**1.85×** algorithmic speedup on top of the field/specialization speedup)
- `CallebtcSecp384k1`: `160.9 µs` → **`73.7 µs`** (**2.18×** algorithmic speedup on top of the field/specialization speedup)

### 2.4 Deferred Field Normalization & Redundant Limb Representation Evaluation

Both deferred-normalization strategies were verified bit-for-bit against
canonical `JacobianPoint.doubled()` (`EFD dbl-2009-l`, `2M + 5S`) over 50,000
chained doublings:

| Strategy | `RoasbeefSecp384k1` `dbl-2009-l` | `CallebtcSecp384k1` `dbl-2009-l` | vs Canonical `6x64` | Adopted? |
| --- | --- | --- | --- | --- |
| **Canonical `FieldElement` (`6 x UInt64`, fast-path `< p`)** | `269.1 ns` | `256.3 ns` | `1.00×` | **Yes (default)** |
| `NonCanonical64` (`6 x UInt64` in `[0, 2^384 - 1]`, deferred `< p`) | `248.8 ns` | `240.1 ns` | `1.07×–1.08×` | **No** |
| Combined `7 x 56`-bit limb representation + lazy normalization (`49-mul` Comba) | `179.8 ns` | `175.9 ns` | `1.46×–1.50×` | **Deferred** |

**Decision rationale:**
1. **`NonCanonical64` (`[0, 2^384 - 1]`)** yields only `1.07×–1.08×` over
   strict-canonical `FieldElement` (whose `carry == 0 && l5 != .max` fast path
   already skips the second 6-limb reduction with probability `1 - 2^-64`), not
   justifying weakening the `[0, p - 1]` canonical invariant or risking
   `0 ≡ p` aliasing bugs.
2. **Combined `7 x 56`-bit redundant limbs + lazy normalization** (which also
   changes multiplication structure to 128-bit single-carry Comba accumulation)
   gives a verified **`1.46×–1.50×`** doubling speedup, but requires manually
   proven subtraction `biasMultiple` values and magnitude-bound invariants on
   every operation (comparable to `libsecp256k1`'s `VERIFY_CHECK(magnitude)`
   framework). Because `SwiftSecp384k1` already achieves `>10,000` single-threaded
   384-bit Schnorr verifications/sec in strict-canonical pure Swift with zero
   magnitude-overflow surface, `7 x 56` lazy limbs are intentionally deferred
   unless future batch verification or signing workloads justify the added
   invariant complexity.

### 2.5 Concrete Profile Specialization Across SwiftPM Module Boundaries

Dispatching public entry points (`XOnlyPublicKey.init`, `Schnorr.verify`,
`Schnorr.verifyBatch`) via `Profile.verifiedKind` into concrete
`RoasbeefSecp384k1` / `CallebtcSecp384k1` specializations (guarded by checked
runtime type casts) eliminated cross-module generic witness-table overhead,
reducing external-consumer `Schnorr.verify` latency from `~185 µs` to
**`96.5–98.1 µs`** and `XOnlyPublicKey.init` from `~14.4 µs` to
**`6.0–6.1 µs`**.

## 3. Randomized Batch Verification (`Schnorr<Profile>.verifyBatch`)

Using rejection-sampled uniform non-zero 192-bit CSPRNG + transcript-bound
randomizers (forgery soundness error `<= 1 / (2^192 - 1)`), public-key
deduplication, GLV 192-bit splitting, and signed-digit Pippenger bucket MSM
(`c = 3...8`; batches of size `1...4` delegate directly to single-signature
GLV-Strauss verification so small batches suffer zero Pippenger regression):

Measured using all 12 unique-key Stage 3 vectors per profile (testing zero
deduplication at `n = 4, 5, 8, 12`, mixed `12`-key workload at `n = 64`, and
same-key deduplication at `n = 64`):

| Profile | Batch Workload | Batch Median | Per-Signature Cost | Throughput | Speedup vs Single Verify |
| --- | --- | --- | --- | --- | --- |
| `RoasbeefSecp384k1` | `n = 4` (4 unique keys, single-verify path) | `467.2 µs` | `116.8 µs/sig` | `8,562 sigs/s` | `0.93×` (baseline) |
| `RoasbeefSecp384k1` | `n = 5` (5 unique keys, Pippenger crossover) | `548.1 µs` | `109.6 µs/sig` | `9,123 sigs/s` | `0.99×` (breakeven) |
| `RoasbeefSecp384k1` | `n = 8` (8 unique keys, zero dedup) | `785.6 µs` | **`98.2 µs/sig`** | `10,183 sigs/s` | **1.11×** |
| `RoasbeefSecp384k1` | `n = 12` (12 unique keys, zero dedup) | `966.0 µs` | **`80.5 µs/sig`** | `12,423 sigs/s` | **1.35×** |
| `RoasbeefSecp384k1` | `n = 64` (12 unique keys, mixed) | `2,062.2 µs` | **`32.2 µs/sig`** | `31,035 sigs/s` | **3.38×** |
| `RoasbeefSecp384k1` | `n = 64` (1 unique key, same-key dedup) | `1,514.1 µs` | **`23.7 µs/sig`** | **`42,268 sigs/s`** | **4.60×** |
| `CallebtcSecp384k1` | `n = 4` (4 unique keys, single-verify path) | `458.1 µs` | `114.5 µs/sig` | `8,731 sigs/s` | `0.86×` (baseline) |
| `CallebtcSecp384k1` | `n = 5` (5 unique keys, Pippenger crossover) | `555.0 µs` | `111.0 µs/sig` | `9,009 sigs/s` | `0.88×` (crossover) |
| `CallebtcSecp384k1` | `n = 8` (8 unique keys, zero dedup) | `727.0 µs` | **`90.9 µs/sig`** | `11,004 sigs/s` | **1.08×** |
| `CallebtcSecp384k1` | `n = 12` (12 unique keys, zero dedup) | `960.9 µs` | **`80.1 µs/sig`** | `12,488 sigs/s` | **1.22×** |
| `CallebtcSecp384k1` | `n = 64` (12 unique keys, mixed) | `2,111.7 µs` | **`33.0 µs/sig`** | `30,307 sigs/s` | **2.97×** |
| `CallebtcSecp384k1` | `n = 64` (1 unique key, same-key dedup) | `1,511.2 µs` | **`23.6 µs/sig`** | **`42,350 sigs/s`** | **4.15×** |

## 4. Stage 5 Constant-Time Signing & `dudect` Timing Audit

Stage 5 introduces a strictly isolated constant-time (CT) arithmetic and signing
layer (`CTArithmetic.swift`, `CTPoint.swift`, `SecretKey.swift`,
`SchnorrSign.swift`) using pure bitwise `LimbArithmetic`, Renes–Costello–Batina
(2015) complete `a = 0` projective formulas (`Algorithm 7` / `Algorithm 9`),
4×16 strided comb full-table linear scans (`92` complete doublings + `96`
complete additions), CT Fermat inversion, explicit `CTZeroizer` secret erasure,
and post-sign fault-injection self-verification.

### 4.1 Stage 5 Public API Release Benchmarks (SwiftPM `-c release`, 5 rounds)

With the zero-cost `LimbCarryKernel` (`FastLimbCarryKernel` for Stage 4 public
verification + `CTLimbCarryKernel` for Stage 5 CT signing) and `@inline(__always)`
6-limb operations, Stage 4 single verification also improves to **`70.9–71.7 µs`**
(`13,955–14,111 ops/s`, **4.03×–4.22×** over Stage 3 `92f14bb`):

| Profile | Operation | Release Median (min–max) | Throughput |
| --- | --- | --- | --- |
| `RoasbeefSecp384k1` | `SecretKey.init` (CT `[d]G` + pubkey) | **`91.9 µs`** (`91.5–93.5 µs`) | `10,886 ops/s` |
| `RoasbeefSecp384k1` | `Schnorr.signDeterministic` (CT + self-verify) | **`169.2 µs`** (`168.0–170.8 µs`) | `5,910 ops/s` |
| `RoasbeefSecp384k1` | `Schnorr.sign` (CT hedged CSPRNG + self-verify) | **`170.1 µs`** (`169.6–170.3 µs`) | `5,880 ops/s` |
| `CallebtcSecp384k1` | `SecretKey.init` (CT `[d]G` + pubkey) | **`92.4 µs`** (`91.7–92.8 µs`) | `10,823 ops/s` |
| `CallebtcSecp384k1` | `Schnorr.signDeterministic` (CT + self-verify) | **`169.1 µs`** (`168.6–170.7 µs`) | `5,913 ops/s` |
| `CallebtcSecp384k1` | `Schnorr.sign` (CT hedged CSPRNG + self-verify) | **`171.6 µs`** (`170.5–172.2 µs`) | `5,829 ops/s` |

*(Raw CT signing core `Schnorr.signRawCT` prior to the public-output fault-injection
`verify` takes `~94.5 µs`; `CTProjectivePoint.scalarMultiplyGeneratorCT` takes
`~77.6–78.1 µs`.)*

### 4.2 Stage 5 Release `dudect` Welch's Two-Sample `t`-Test (`Benchmarks/CTTimingAudit`)

Interleaved fixed-adversarial vs uniform-random timing audit using matched
256-slot pools and identical measured kernels under
`swiftc -O -whole-module-optimization` (Apple Silicon `arm64`, `34,000` total
interleaved samples, threshold `|t_p95|, |t_p99| < 4.5`):

| Profile | Primitive (Class 0 vs Class 1) | Samples | Mean Class 0 / Class 1 | `t_raw` | `t_p99` | `t_p95` | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `RoasbeefSecp384k1` | `CTFieldElement.inverseCT` (`0`/`1` vs random, ×10) | `2 × 1,500` | `128.42 µs` / `128.39 µs` | `-0.70` | `-0.26` | `+0.37` | **PASS** |
| `RoasbeefSecp384k1` | `CTPoint.scalarMultiplyGeneratorCT` (`1`/`n-1` vs random) | `2 × 2,000` | `77.65 µs` / `77.66 µs` | `-1.13` | `-0.82` | `-0.32` | **PASS** |
| `RoasbeefSecp384k1` | `Schnorr.signRawCT` (fixed `sk=1` vs random `sk`) | `2 × 2,000` | `94.59 µs` / `94.50 µs` | `+0.21` | `-0.51` | `+1.47` | **PASS** |
| `RoasbeefSecp384k1` | `SecretKey.init` (`d=1..128, n-256..n-129` vs random) | `2 × 1,500` | `91.89 µs` / `91.86 µs` | `-0.53` | `-0.16` | `+0.40` | **PASS** |
| `RoasbeefSecp384k1` | `Schnorr.sign` full (adversarial vs random `sk`, varying `aux`) | `2 × 1,500` | `160.05 µs` / `159.90 µs` | `-0.94` | `+0.19` | `+1.37` | **PASS** |
| `CallebtcSecp384k1` | `CTFieldElement.inverseCT` (`0`/`1` vs random, ×10) | `2 × 1,500` | `128.68 µs` / `128.75 µs` | `-0.15` | `+0.08` | `-0.70` | **PASS** |
| `CallebtcSecp384k1` | `CTPoint.scalarMultiplyGeneratorCT` (`1`/`n-1` vs random) | `2 × 2,000` | `78.14 µs` / `78.18 µs` | `-1.57` | `-0.82` | `-0.76` | **PASS** |
| `CallebtcSecp384k1` | `Schnorr.signRawCT` (fixed `sk=1` vs random `sk`) | `2 × 2,000` | `94.52 µs` / `94.46 µs` | `+1.33` | `+1.42` | `+0.76` | **PASS** |
| `CallebtcSecp384k1` | `SecretKey.init` (`d=1..128, n-256..n-129` vs random) | `2 × 1,500` | `91.88 µs` / `91.86 µs` | `+0.91` | `+0.18` | `+0.22` | **PASS** |
| `CallebtcSecp384k1` | `Schnorr.sign` full (adversarial vs random `sk`, varying `aux`) | `2 × 1,500` | `160.39 µs` / `160.46 µs` | `+0.29` | `+0.64` | `-0.57` | **PASS** |

## 5. Stage 6 Protocols (`PublicKey`, CT `ECDH`, 384-Bit `MuSig2`)

### 5.1 Stage 6 Public API Release Benchmarks (SwiftPM `-c release`, 5 rounds)

| Profile | Operation | Release Median (min–max) | Throughput |
| --- | --- | --- | --- |
| `RoasbeefSecp384k1` | `PublicKey.init` (compressed 49B + sqrt) | **`6.0 µs`** (`6.0–6.1 µs`) | `165,686 ops/s` |
| `RoasbeefSecp384k1` | `ECDH.sharedSecret` (CT `[d]P` + SHA-384) | **`196.4 µs`** (`194.8–198.7 µs`) | `5,093 ops/s` |
| `RoasbeefSecp384k1` | `MuSig2.generateNonce` (CT `2×[k]G`) | **`191.2 µs`** (`188.6–191.7 µs`) | `5,230 ops/s` |
| `RoasbeefSecp384k1` | `MuSig2.verifyPartialSignature` (GLV-Strauss) | **`177.4 µs`** (`175.7–183.9 µs`) | `5,637 ops/s` |
| `CallebtcSecp384k1` | `PublicKey.init` (compressed 49B + sqrt) | **`6.1 µs`** (`6.1–6.4 µs`) | `162,712 ops/s` |
| `CallebtcSecp384k1` | `ECDH.sharedSecret` (CT `[d]P` + SHA-384) | **`197.3 µs`** (`194.6–199.5 µs`) | `5,069 ops/s` |
| `CallebtcSecp384k1` | `MuSig2.generateNonce` (CT `2×[k]G`) | **`188.0 µs`** (`187.9–188.3 µs`) | `5,318 ops/s` |
| `CallebtcSecp384k1` | `MuSig2.verifyPartialSignature` (GLV-Strauss) | **`181.7 µs`** (`180.6–183.0 µs`) | `5,504 ops/s` |

### 5.2 Stage 6 Release `dudect` Welch's Two-Sample `t`-Test (`Benchmarks/CTTimingAudit`)

Measured alongside all 10 Stage 5 checks (`16/16` pass, `54,000` total
interleaved samples across both profiles, threshold `|t_p95|, |t_p99| < 4.5`):

| Profile | Primitive (Class 0 vs Class 1) | Samples | Mean Class 0 / Class 1 | `t_raw` | `t_p99` | `t_p95` | Result |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `RoasbeefSecp384k1` | `ECDH.sharedSecret` (adversarial vs random `sk`) | `2 × 1,000` | `187.38 µs` / `186.84 µs` | `-0.70` | `+0.16` | `+2.12` | **PASS** |
| `RoasbeefSecp384k1` | `CTSigningCore.muSig2PartialSign` (`d,k1,k2=1/n-1` vs random, ×10) | `2 × 2,000` | `4.99 µs` / `4.98 µs` | `-0.36` | `+2.01` | `+0.87` | **PASS** |
| `RoasbeefSecp384k1` | `MuSig2.partialSign` (shared key/session, adversarial vs random nonces) | `2 × 2,000` | `1.50 µs` / `1.50 µs` | `+1.48` | `-0.26` | `-0.49` | **PASS** |
| `CallebtcSecp384k1` | `ECDH.sharedSecret` (adversarial vs random `sk`) | `2 × 1,000` | `188.53 µs` / `188.70 µs` | `-1.42` | `-1.06` | `-0.28` | **PASS** |
| `CallebtcSecp384k1` | `CTSigningCore.muSig2PartialSign` (`d,k1,k2=1/n-1` vs random, ×10) | `2 × 2,000` | `4.86 µs` / `4.86 µs` | `+1.06` | `+1.67` | `+1.04` | **PASS** |
| `CallebtcSecp384k1` | `MuSig2.partialSign` (shared key/session, adversarial vs random nonces) | `2 × 2,000` | `1.50 µs` / `1.50 µs` | `+0.80` | `-0.26` | `-0.91` | **PASS** |
