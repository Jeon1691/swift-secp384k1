// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

/// Validated 48-byte x-only public key bound at compile time to a specific ``Secp384k1Profile``.
///
/// Every instance is guaranteed to represent a finite point `(x, y)` on `y^2 = x^3 + b (mod p)`
/// for `Profile` with `0 <= x < p` and an **even** canonical `y`-coordinate (`(y & 1) == 0`).
/// Uninitialized, zero/infinity, off-curve, or cross-profile keys cannot be constructed.
///
/// - Important: `XOnlyPublicKey<RoasbeefSecp384k1>` and `XOnlyPublicKey<CallebtcSecp384k1>` are
///   distinct compile-time types. Even when the same 48-byte x-coordinate lifts on both curves
///   (such as `x = 4`), keys from one profile cannot be passed to APIs expecting the other.
public struct XOnlyPublicKey<Profile: Secp384k1Profile>: Equatable, Hashable, Sendable {
    let point: AffinePoint<Profile>

    /// Parses and validates a 48-byte big-endian x-only public key for `Profile`.
    ///
    /// - Throws:
    ///   - ``SwiftSecp384k1Error/unsupportedProfile`` if `Profile` is not a library-verified built-in profile.
    ///   - ``SwiftSecp384k1Error/invalidByteLength(expected:actual:)`` if `bytes` does not yield 48 bytes.
    ///   - ``SwiftSecp384k1Error/fieldElementOutOfRange`` if `int_be(bytes) >= p`.
    ///   - ``SwiftSecp384k1Error/publicKeyNotOnCurve`` if `x^3 + b` has no square root modulo `p`.
    public init<Bytes: Collection>(rawRepresentation bytes: Bytes) throws where Bytes.Element == UInt8 {
        guard Profile.verifiedKind != nil else {
            throw SwiftSecp384k1Error.unsupportedProfile
        }
        let x = try FieldElement<Profile>(bigEndianBytes: bytes)
        guard let lifted = AffinePoint<Profile>.liftX(x) else {
            throw SwiftSecp384k1Error.publicKeyNotOnCurve
        }
        self.point = lifted
    }

    /// Validates that a canonical field element `xCoordinate` lifts to a point on `Profile`'s curve.
    ///
    /// - Throws:
    ///   - ``SwiftSecp384k1Error/unsupportedProfile`` if `Profile` is not a library-verified built-in profile.
    ///   - ``SwiftSecp384k1Error/publicKeyNotOnCurve`` if `x^3 + b` has no square root modulo `p`.
    public init(xCoordinate: CanonicalFieldBytes<Profile>) throws {
        guard Profile.verifiedKind != nil else {
            throw SwiftSecp384k1Error.unsupportedProfile
        }
        let x = FieldElement<Profile>(xCoordinate)
        guard let lifted = AffinePoint<Profile>.liftX(x) else {
            throw SwiftSecp384k1Error.publicKeyNotOnCurve
        }
        self.point = lifted
    }

    /// Canonical 48-byte big-endian x-only public key encoding.
    public var rawRepresentation: [UInt8] {
        point.x.bigEndianBytes
    }

    /// Profile-bound canonical x-coordinate bytes of this validated public key.
    public var xCoordinate: CanonicalFieldBytes<Profile> {
        CanonicalFieldBytes(uncheckedCanonicalBytes: point.x.bigEndianBytes)
    }
}
