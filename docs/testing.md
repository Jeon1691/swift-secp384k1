# Testing and Cross-Verification

## 1. Automated Policy, Linkage & Parameter Gates

```sh
python3 scripts/check-source-headers.py
python3 scripts/check-no-deps.py
python3 scripts/verify-curve-params.py
python3 scripts/check-vectors.py
```

- `check-source-headers.py`: Verifies `Copyright` and `SPDX-License-Identifier:`
  on all first-party Swift, Python, shell, YAML, and hook files.
- `check-no-deps.py`: Evaluates `swift package dump-package` and
  `swift package describe --type json` across all non-test targets to guarantee
  zero SwiftPM dependencies, zero C/C++/Rust/binary/plugin targets, zero
  library `resources` bundles, zero `unsafeFlags`/`linkerSettings`, and **zero
  non-`Swift` imports** (comment- and multiline-aware). With `--check-binary`,
  verifies `otool -L` / `ldd` reports zero `Foundation` linkage.
- `verify-curve-params.py`: Independently checks **both** `RoasbeefSecp384k1`
  and `CallebtcSecp384k1` without `assert` (safe under `python3 -O`): 40-round
  Miller-Rabin primality on `p`, `n`, `q_twist`; Hasse interval uniqueness
  (`h = 1`, `h' = 3`); `[n]G = ∞` and `[n−1]G = −G`; provable MOV lower bound
  `> 100,000` on `n` and `q_twist`; `x = 4` cross-curve lift check; NUMS
  generator hash; exponent chain tails; and full field-by-field parity with
  `Sources/SwiftSecp384k1/CurveSpec.swift`.
- `check-vectors.py`: Cross-checks pinned upstream commits directly against
  `CurveSpec.swift`, validates vector schema (`profile`, `source`, `sha256`),
  verifies SHA-256 digests, and fails on orphan files inside `Vectors/`.

## 2. Reproducing Upstream Reference Checks & Stage 5 CT Audits

```sh
./scripts/reproduce-upstream-checks.sh           # Both Roasbeef & callebtc
./scripts/reproduce-upstream-checks.sh --roasbeef
./scripts/reproduce-upstream-checks.sh --callebtc
./scripts/reproduce-upstream-checks.sh --schnorr # 3-way Go/MIT-C/Swift sign+verify parity
./scripts/check-ct-disassembly.sh                # Release WMO CT disassembly gate
```

- `reproduce-upstream-checks.sh --schnorr`: Clones pinned `Roasbeef@b6cb651`
  (Go) and `callebtc@5ec1579` (MIT C) into a temporary directory and asserts
  3-way black-box verification parity (38/38 vectors each) plus 100% bit-for-bit
  deterministic/hedged signing + verification parity across both profiles.
- `check-ct-disassembly.sh`: Compiles `SwiftSecp384k1` with
  `-O -whole-module-optimization` and verifies **0/0 conditional branches** in
  specialized Stage 5 CT arithmetic/point/signing kernels and preserved
  `CTZeroizer` zeroization in `SecretKey.Storage.deinit`.
- `Benchmarks/CTTimingAudit/main.swift`: Runs a Release `dudect` Welch's
  two-sample `t`-test across 10 adversarial-vs-random cases (`|t| < 4.5`).

## 3. Running Swift Tests Locally & in Docker

### macOS (Debug + Release + Zero-Foundation Linkage)

```sh
swift build --only-use-versions-from-resolved-file -Xswiftc -strict-concurrency=complete -Xswiftc -warnings-as-errors
swift test -c release -Xswiftc -strict-concurrency=complete -Xswiftc -warnings-as-errors
swift test -Xswiftc -strict-concurrency=complete -Xswiftc -warnings-as-errors
(cd Examples/SwiftSecp384k1Consumer && \
  swift build -c release -Xswiftc -strict-concurrency=complete -Xswiftc -warnings-as-errors && \
  swift run -c release)
./scripts/check-linkage.sh
```

### Linux Toolchains (Swift 5.9 & Swift 6.0)

CI runs both `swift:5.9-jammy` (minimum declared toolchain) and `swift:6.0-noble`
with strict concurrency, `-warnings-as-errors`, Debug + Release tests,
zero-`Foundation` `ldd` linkage checks, ELF hardening (`readelf -lW`),
unconditional `>= 80%` line-coverage gating, and `libFuzzer + ASan`.

### iOS Simulator (`xcodebuild`)

```sh
xcodebuild test \
  -scheme SwiftSecp384k1 \
  -destination 'platform=iOS Simulator,name=iPhone 17'
```
