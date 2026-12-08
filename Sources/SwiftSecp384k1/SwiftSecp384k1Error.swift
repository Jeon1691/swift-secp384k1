// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

/// Errors thrown by `SwiftSecp384k1` parsing and validation APIs.
public enum SwiftSecp384k1Error: Error, Equatable, Sendable {
    /// Fixed-width byte input does not match the expected length (for example, 48 or 96 bytes).
    ///
    /// `actual` is exact whenever known in `O(1)` (contiguous storage or short inputs) and `nil`
    /// when reading stopped early on an oversized non-contiguous collection to bound CPU/memory work.
    case invalidByteLength(expected: Int, actual: Int?)
    /// Field coordinate is outside the canonical range `[0, p - 1]` for the selected curve profile.
    case fieldElementOutOfRange
    /// Scalar value is outside the valid canonical range (`[0, n - 1]` for signature scalars,
    /// `[1, n - 1]` for secret keys) for the selected curve profile.
    case scalarOutOfRange
    /// X-coordinate does not correspond to a point on `y^2 = x^3 + b (mod p)` for the selected curve profile.
    case publicKeyNotOnCurve
    /// Caller supplied a custom ``Secp384k1Profile`` type other than the library-verified built-ins
    /// (``RoasbeefSecp384k1`` or ``CallebtcSecp384k1``).
    case unsupportedProfile
    /// Experimental Stage 5 signing or key generation aborted (CSPRNG retry exhaustion, degenerate
    /// nonce `k == 0`, or failed post-sign fault-injection self-verification).
    case signingFailed
}
