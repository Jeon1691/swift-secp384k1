// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

/// Errors thrown by `SwiftSecp384k1` parsing and validation APIs.
public enum SwiftSecp384k1Error: Error, Equatable, Sendable {
    /// Fixed-width byte input does not match the expected length (for example, 48 or 96 bytes).
    case invalidByteLength(expected: Int, actual: Int)
    /// Field coordinate is outside the canonical range `[0, p - 1]` for the selected curve profile.
    case fieldElementOutOfRange
    /// Scalar value is outside the canonical range `[0, n - 1]` for the selected curve profile.
    case scalarOutOfRange
    /// X-coordinate does not correspond to a point on `y^2 = x^3 + b (mod p)` for the selected curve profile.
    case publicKeyNotOnCurve
}
