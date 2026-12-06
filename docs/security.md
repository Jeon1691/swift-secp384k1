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
  bytes are attacker-controlled. Decoders MUST reject invalid lengths,
  non-canonical values (`x >= p`, `r >= p`, `s >= n`), non-curve x-coordinates,
  points at infinity, and odd-`y` nonce points without crashing or trapping.
- **Biehl–Meyer–Müller $a = 0$ invalid-curve invariant:** Because short
  Weierstrass $a = 0$ Jacobian doubling and addition formulas do not reference
  $b$, an unvalidated off-curve point $(x, y)$ silently computes on a different
  curve $y^2 = x^3 + (y^2 - x^3)$ that may have smooth order. Every public-key
  and point constructor MUST validate $y^2 \equiv x^3 + b \pmod p$ and forbid
  zero-value / uninitialized public keys.
- **Fuzzing:** `Fuzz/` exercises untrusted decoder paths under Linux `libFuzzer`
  in CI (`.github/workflows/security.yml`).

## Verification and Proof Limits

- Upstream Lean 4 / Goose proofs (`Roasbeef/secp384k1`) and Sage / ECPP /
  Valgrind checks (`callebtc/secp384k1`) apply to mathematical curve properties
  and their respective Go / C implementations. They do **not** prove Swift
  implementation correctness, constant-time execution, or production suitability.
- Pure Swift does not guarantee constant-time compilation across LLVM optimizer
  versions. Side-channel and performance optimization review are deferred to
  Stage 4 and are out of scope for the verification-only PoC.
