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
    let xBytes: [UInt8]

    /// Parses and validates a 48-byte big-endian x-only public key for `Profile`.
    ///
    /// - Throws:
    ///   - ``SwiftSecp384k1Error/unsupportedProfile`` if `Profile` is not a library-verified built-in profile.
    ///   - ``SwiftSecp384k1Error/invalidByteLength(expected:actual:)`` if `bytes` does not yield 48 bytes.
    ///   - ``SwiftSecp384k1Error/fieldElementOutOfRange`` if `int_be(bytes) >= p`.
    ///   - ``SwiftSecp384k1Error/publicKeyNotOnCurve`` if `x^3 + b` has no square root modulo `p`.
    public init<Bytes: Collection>(rawRepresentation bytes: Bytes) throws where Bytes.Element == UInt8 {
        guard let kind = Profile.verifiedKind else {
            throw SwiftSecp384k1Error.unsupportedProfile
        }
        let x = try FieldElement<Profile>(bigEndianBytes: bytes)
        guard let lifted = Self.liftXSpecialized(x.limbs, kind: kind) else {
            throw SwiftSecp384k1Error.publicKeyNotOnCurve
        }
        self.point = lifted
        self.xBytes = x.bigEndianBytes
        assert(self.xBytes == self.point.x.bigEndianBytes)
    }

    /// Validates that a canonical field element `xCoordinate` lifts to a point on `Profile`'s curve.
    ///
    /// - Throws:
    ///   - ``SwiftSecp384k1Error/unsupportedProfile`` if `Profile` is not a library-verified built-in profile.
    ///   - ``SwiftSecp384k1Error/publicKeyNotOnCurve`` if `x^3 + b` has no square root modulo `p`.
    public init(xCoordinate: CanonicalFieldBytes<Profile>) throws {
        guard let kind = Profile.verifiedKind else {
            throw SwiftSecp384k1Error.unsupportedProfile
        }
        let x = FieldElement<Profile>(xCoordinate)
        guard let lifted = Self.liftXSpecialized(x.limbs, kind: kind) else {
            throw SwiftSecp384k1Error.publicKeyNotOnCurve
        }
        self.point = lifted
        self.xBytes = xCoordinate.bytes
        assert(self.xBytes == self.point.x.bigEndianBytes)
    }

    /// Internal constructor from an already-validated even-`y` affine point (used by `SecretKey`).
    ///
    /// Re-verifies the curve equation and even-`y` parity as defense-in-depth against invalid-curve
    /// or hardware-fault states.
    init?(validatedEvenYPoint point: AffinePoint<Profile>) {
        guard Profile.verifiedKind != nil, point.hasEvenY else {
            return nil
        }
        guard (try? AffinePoint<Profile>(x: point.x, y: point.y)) != nil else {
            return nil
        }
        self.point = point
        self.xBytes = point.x.bigEndianBytes
    }

    /// Canonical 48-byte big-endian x-only public key encoding.
    public var rawRepresentation: [UInt8] {
        xBytes
    }

    /// Profile-bound canonical x-coordinate bytes of this validated public key.
    public var xCoordinate: CanonicalFieldBytes<Profile> {
        CanonicalFieldBytes(uncheckedCanonicalBytes: xBytes)
    }

    public static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.point == rhs.point
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(point.x.limbs)
    }

    /// Dispatches `liftX` to compile-time specialized concrete profile code inside `SwiftSecp384k1`
    /// so external SwiftPM modules avoid unspecialized generic witness-table dispatch, using checked
    /// type casts so a profile-dispatch mismatch can never silently re-tag coordinates in Release.
    private static func liftXSpecialized(
        _ xLimbs: UInt384Limbs,
        kind: CurveProfileKind
    ) -> AffinePoint<Profile>? {
        switch kind {
        case .roasbeef:
            guard let lifted = AffinePoint<RoasbeefSecp384k1>.liftX(FieldElement(canonical: xLimbs)) else {
                return nil
            }
            guard let typed = lifted as? AffinePoint<Profile> else {
                preconditionFailure("Profile specialization mismatch for RoasbeefSecp384k1")
            }
            return typed
        case .callebtc:
            guard let lifted = AffinePoint<CallebtcSecp384k1>.liftX(FieldElement(canonical: xLimbs)) else {
                return nil
            }
            guard let typed = lifted as? AffinePoint<Profile> else {
                preconditionFailure("Profile specialization mismatch for CallebtcSecp384k1")
            }
            return typed
        }
    }
}
