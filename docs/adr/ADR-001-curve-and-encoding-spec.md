# ADR-001: Dual-Profile Curve Parameters, Compile-Time Isolation, and Experimental Schnorr Spec

- **Status:** Accepted (Stage 0 Lock)
- **Date:** 2026-12-06
- **Pinned References:**
  - `CallebtcSecp384k1`: `callebtc/secp384k1@5ec157929d09afa74906572a656eaaa05d9553a0` (MIT)
  - `RoasbeefSecp384k1`: `Roasbeef/secp384k1@b6cb6510c1d1a0613d27fbaf805a49e9012e4cb8` (no upstream license)

## 1. Decision Summary

`SwiftSecp384k1` implements a **parameterized pure-Swift verification engine**
supporting **both** public `secp384k1` definitions through **compile-time
profile types** (`Secp384k1Profile`), with **zero ambient default (`primary`)
profile**:

1. **`CallebtcSecp384k1`** (`y² = x³ + 10`, `p = 2^384 − 25,454,517`, NUMS
   even-`y` generator, `"BIP0340-384/*"` tags): MIT-licensed upstream with
   self-verifiable ECPP primality certificates and a C `libsecp256k1` port —
   used as the primary MIT-cleared differential test and vendored-vector profile.
2. **`RoasbeefSecp384k1`** (`y² = x³ + 7`, `p = 2^384 − 225,114,369`, `Gx = 1`
   with odd `Gy`, `"secp384k1/*"` tags): clean-room Swift implementation tested
   via an independent in-repo Python reference signer and external black-box Go
   checks (no Go code or upstream-generated vectors redistributed while upstream
   lacks an explicit license).

### Why Compile-Time Profile Isolation Is Mandatory

Raw 48-byte x-only public keys cannot distinguish the two curves: for example,
`x = 4` lifts to a valid point on **both** `y² = x³ + 7 (mod p_roasbeef)` and
`y² = x³ + 10 (mod p_callebtc)`. Exposing a single ambient default or runtime-only
profile would allow silent cross-curve misuse.

Therefore:
- `CurveSpec` exposes **only** curve-independent wire widths (`48`, `96` bytes).
- Every profile-dependent public type (`CanonicalFieldBytes<Profile>`,
  `CanonicalScalarBytes<Profile>`, and Stage 2–3 `XOnlyPublicKey<Profile>`,
  `Schnorr<Profile>`) is statically parameterized by `Profile: Secp384k1Profile`.
- Mixing a `RoasbeefSecp384k1` key with a `CallebtcSecp384k1` verification call
  is a **compile-time error**.
- Internal 6-limb types (`UInt384Limbs`, `CurveParameters`) remain `internal` so
  the public ABI stays byte-oriented and minimal.

## 2. Profile Comparison and Pinned Parameters

| Property | `RoasbeefSecp384k1` | `CallebtcSecp384k1` |
| --- | --- | --- |
| Upstream Commit | `Roasbeef/secp384k1@b6cb651` | `callebtc/secp384k1@5ec1579` |
| Upstream License | None (`license: null`) | MIT (`COPYING`) |
| Internal Curve ID | `urn:swift-secp384k1:curve:roasbeef-secp384k1-b6cb651` | `urn:swift-secp384k1:curve:callebtc-secp384k1-5ec1579` |
| Encoding Profile | `roasbeef-secp384k1-schnorr-sha384-xonly-v0` | `callebtc-secp384k1-bip0340-384-xonly-v0` |
| Curve Equation | `y² = x³ + 7` (`a = 0, b = 7, h = 1`) | `y² = x³ + 10` (`a = 0, b = 10, h = 1`) |
| Field Prime `p` | `2^384 − 225,114,369` (`c = 0xd6af901`, 28b) | `2^384 − 25,454,517` (`c = 0x18467b5`, 25b) |
| Group Order `n` | `0xfff...fffe267ad6b9071c17330362ea374cbd1d5136432c91592e0c71` | `0xfff...fffe86e734718d057d608e6711619496b4993b7dddc71b3d1467` |
| Complement `2^384 − n` | `0x1d9852946f8e3e8ccfc9d15c8b342e2aec9bcd36ea6d1f38f` (193b) | `0x17918cb8e72fa829f7198ee9e6b694b66c4822238e4c2eb99` (193b) |
| Twist Order `n'` | `3 × P383` (`h' = 3`) | `3 × P383` (`h' = 3`) |
| Generator `Gx` | `0x00...0001` | `SHA384("secp384k1 generator:2")` = `0xa7b1e206...5c21b3b7` |
| Generator `Gy` | `0x74ca6fba...6eef0065` (**ODD**) | `0xb0e85182...a35e1abc` (**EVEN**) |
| `(p + 1) / 4` | `(2^356 − 1) * 2^26 + 0xa541c0` | `(2^359 − 1) * 2^23 + 0x1ee613` |
| `p − 2` | `(2^356 − 1) * 2^28 + 0x29506fd` | `(2^359 − 1) * 2^25 + 0x07b9849` |
| Aux / Nonce / Challenge Tags | `secp384k1/aux`, `secp384k1/nonce`, `secp384k1/challenge` | `BIP0340-384/aux`, `BIP0340-384/nonce`, `BIP0340-384/challenge` |

- **Non-standard identifiers:** Neither profile reuses NIST P-384 (`secp384r1`,
  OID `1.3.132.0.34`) or 256-bit `BIP0340/*` tags.
- **Roasbeef `Gy` parity caveat:** `RoasbeefSecp384k1.generatorY` is **odd**
  (`min(sqrt(8), p − sqrt(8))`), so lifting x-only `x = 1` with even `y` yields
  `-G = (1, p − Gy)`, whereas `CallebtcSecp384k1.generatorY` is **even**
  (`lift_x(Gx) == G`). Verification `R = s·G − e·P` must always use the profile's
  pinned `G` while lifting `P` with even `y`.

## 3. Experimental Schnorr Verification Specification

Both profiles share the exact same verification rules (matching `schnorr.go@b6cb651`
and `src/modules/schnorrsig/main_impl.h@5ec1579`):

1. **Message domain:** Arbitrary byte sequence of any length (`0` bytes / empty
   messages allowed; no length prefix and no 32/48-byte length restriction).
2. **Public key parsing (`48` bytes BE):**
   - Reject if `bytes.count != 48` or integer `x >= p` (no silent reduction).
   - Lift `y = sqrt(x³ + b) mod p` and select the **even** `y` (`(y & 1) == 0`).
   - Reject if `x³ + b` is a non-residue mod `p`.
   - **Biehl–Meyer–Müller `a = 0` invariant:** Every point/key constructor must
     enforce `y² ≡ x³ + b (mod p)` and disallow uninitialized `(0, 0)` keys.
3. **Signature parsing (`96` bytes = `r_bytes[0..<48] || s_bytes[48..<96]`):**
   - Reject (`false`) if `sig.count != 96`, `int_be(r_bytes) >= p`, or
     `int_be(s_bytes) >= n` (`0 <= r < p` and `0 <= s < n` are permitted at
     parse, including `s == 0`, matching both references and BIP-340).
4. **Challenge hash (`TaggedHash384`):**
   - `prefix96 = SHA384(Profile.challengeTag) || SHA384(Profile.challengeTag)`
     (96 bytes; fits within SHA-384's 128-byte block and may be preloaded into
     the initial block buffer with `byteCount = 96`).
   - `h = SHA384(prefix96 || r_bytes || P_x_bytes || msg)`.
   - `e = int_be(h) mod n` — **reduced modulo `n`** (never rejected if `h >= n`).
5. **Group equation & acceptance:**
   - Compute `R = [s]G + [−e mod n]P`.
   - Reject (`false`) if `R` is infinity or Jacobian `R.Z == 0`.
   - Accept (`true`) **iff** `R` is finite, affine `R.x == r` (pre-checkable in
     Jacobian space via `R.X == r · R.Z² mod p`), and affine `R.y` is **even**.

> **Out of Scope (Initial Release):** Private-key generation, signing, ECDSA,
> ECDH, Recovery, MuSig2, ElligatorSwift, Silent Payments, SEC 1 / DER, wallet/
> asset integration, and post-quantum claims. (`auxTag` and `nonceTag` are
> recorded above strictly for independent test-vector signers.)

## 4. Packaging & Zero-Dependency Contract

- **True Swift-standard-library-only library target:** `Package.swift` declares
  **zero** dependencies and **zero** `resources` on library targets.
  (`PrivacyInfo.xcprivacy` is intentionally omitted because SwiftPM's resource
  bundle accessor injects `import Foundation`, causing `Foundation.framework` /
  `libFoundation.so` linkage, and a pure-math library invokes zero Apple
  Required Reason APIs.)
- **Automated enforcement:** `scripts/check-no-deps.py` inspects
  `swift package dump-package` + `swift package describe --type json` and strips
  Swift comments/strings before checking for non-`Swift` imports across all
  non-test targets; `scripts/check-linkage.sh` (POSIX shell, no `python3`
  required) verifies zero `Foundation`/crypto linkage via `otool -l`/`otool -L`
  on macOS and `ldd` on Linux.

## 5. Stage 0 Verification Log (2026-12-06)

| Check | Environment | Result | Notes |
| --- | --- | --- | --- |
| `Roasbeef@b6cb651`: `go run ./cmd/k384 verify`, `params`, `go test ./...` | `go1.26.5 darwin/arm64` | **PASS** | 27/27 `ok`; `gp -fq verify.gp` pending local PARI/GP install |
| `callebtc@5ec1579`: `python3 tools/verify_secp384k1_certs.py` | `Python 3.14.6` | **PASS** | 20-step ECPP proofs for `p`, `n`, `q_twist`; NUMS, MOV `> 10^6`, GLV Babai |
| `python3 scripts/verify-curve-params.py` | `Python 3.14.6` | **PASS** | 40-round Miller-Rabin, Hasse uniqueness (`h=1`, `h'=3`), `[n]G = ∞`, MOV `> 10^5`, `x = 4` cross-curve check, full `CurveSpec.swift` field parity |
| Swift 5.9 (`swift:5.9-jammy`), Swift 6.0 (`swift:6.0-noble`), macOS Swift 6.4.2 | Local + Docker | **Verified in Stage 0 gate run** | Debug+Release tests, strict concurrency, zero `Foundation` linkage, ELF hardening, libFuzzer+ASan |

## 6. Stage 1–3 Verification Log (2026-12-07)

| Check | Environment / Command | Result | Notes |
| --- | --- | --- | --- |
| Reproducible 3-way Schnorr cross-validation (`Roasbeef@b6cb651` Go + `callebtc@5ec1579` MIT C + `SwiftSecp384k1`) | `./scripts/reproduce-upstream-checks.sh --schnorr` | **PASS (100%)** | Verifies all committed `stage3-{roasbeef,callebtc}.json` vectors plus 5/5 fresh Go & 5/5 fresh MIT C signatures (+ tamper checks) in `/tmp` |
| macOS + iOS Simulator + Linux Docker (`swift:5.9-jammy`, `swift:6.0-noble`) | Local Swift 6.4.2, Xcode `iphonesimulator27.2`, Docker | **PASS** | Strict concurrency, Swift 6 mode, `>= 99%` line coverage, zero-`Foundation` (`SwiftSecp384k1.o`, `--build-system native`, Linux `ldd`), repeatable builds, ELF hardening, `libFuzzer + ASan` |
