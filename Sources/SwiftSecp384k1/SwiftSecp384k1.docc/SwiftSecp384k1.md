# ``SwiftSecp384k1``

Experimental, zero-dependency, Swift-standard-library-only 384-bit Koblitz-style (`j = 0`) elliptic curve cryptography with compile-time dual-profile isolation.

## Overview

`SwiftSecp384k1` implements canonical 6-limb 384-bit modular arithmetic, `a = 0` elliptic curve operations, x-only Schnorr verification and randomized batch verification, a dedicated constant-time signing layer, constant-time ECDH, and 384-bit MuSig2 (BIP-327-384) without any external SwiftPM dependencies or `Foundation` linkage.

### Compile-Time Curve Isolation

There is **no ambient default curve profile**. Every public type is parameterized by ``Secp384k1Profile`` so keys, nonces, shared secrets, and signatures from incompatible `secp384k1` definitions can never be mixed:

- ``CallebtcSecp384k1``: `y² = x³ + 10 (mod 2^384 − 25,454,517)`, NUMS even-`y` generator `G`, `"BIP0340-384/*"` tags (MIT `callebtc/secp384k1@5ec1579`).
- ``RoasbeefSecp384k1``: `y² = x³ + 7 (mod 2^384 − 225,114,369)`, `Gx = 1` odd-`y` generator `G`, `"secp384k1/*"` tags (`Roasbeef/secp384k1@b6cb651`).

> Warning: Neither `secp384k1` definition is a SEC 2, NIST P-384 (`secp384r1`), or BIP-340 standard, and elliptic-curve cryptography is **not post-quantum** (vulnerable to Shor's algorithm). Do not secure real funds without independent binary and hardware audits.

### Quick Example

```swift
import SwiftSecp384k1

let alice = try SecretKey<CallebtcSecp384k1>()
let bob = try SecretKey<CallebtcSecp384k1>()

// 1. Constant-time Schnorr signing & GLV-Strauss verification
let message = Array("hello secp384k1".utf8)
let signature = try Schnorr<CallebtcSecp384k1>.sign(message, with: alice)
assert(Schnorr<CallebtcSecp384k1>.verify(signature, for: message, publicKey: alice.publicKey))

// 2. Constant-time ECDH key agreement
let sharedA = try ECDH<CallebtcSecp384k1>.sharedSecret(
    secretKey: alice,
    publicKey: bob.compressedPublicKey
)
let sharedB = try ECDH<CallebtcSecp384k1>.sharedSecret(
    secretKey: bob,
    publicKey: alice.compressedPublicKey
)
assert(sharedA == sharedB)
```

## Topics

### Curve Profiles & Specifications

- ``Secp384k1Profile``
- ``CallebtcSecp384k1``
- ``RoasbeefSecp384k1``
- ``CurveSpec``
- ``CanonicalFieldBytes``
- ``CanonicalScalarBytes``
- ``SwiftSecp384k1Error``

### Keys

- ``SecretKey``
- ``PublicKey``
- ``XOnlyPublicKey``

### Schnorr Signatures & Batch Verification

- ``Schnorr``
- ``SchnorrSignature``
- ``SchnorrBatchItem``

### Constant-Time ECDH

- ``ECDH``
- ``SharedSecret``

### 384-Bit MuSig2 (BIP-327-384)

- ``MuSig2``
