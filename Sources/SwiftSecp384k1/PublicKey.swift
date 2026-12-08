// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

/// Validated SEC 1 curve public key bound at compile time to a specific ``Secp384k1Profile`` (Stage 6).
///
/// Every instance represents a finite point `(x, y)` on `y^2 = x^3 + b (mod p)` preserving its exact
/// canonical `y`-coordinate parity (required by ``ECDH`` and ``MuSig2``). Supports both:
/// - **Compressed SEC 1 (49 bytes):** `0x02` (even `y`) or `0x03` (odd `y`) followed by 48-byte big-endian `x`.
/// - **Uncompressed SEC 1 (97 bytes):** `0x04` followed by 48-byte big-endian `x` and 48-byte big-endian `y`.
///
/// Enforces strict canonical bounds (`0 <= x < p`, `0 <= y < p`) and the Biehl-Meyer-Muller invalid-curve
/// equation `y^2 == x^3 + b (mod p)` on every construction path; point at infinity, off-curve points,
/// invalid prefixes, and cross-profile keys cannot be constructed.
public struct PublicKey<Profile: Secp384k1Profile>: Equatable, Hashable, Sendable {
    let point: AffinePoint<Profile>
    let compressedBytes: [UInt8]

    /// Parses and validates a 49-byte SEC 1 compressed public key (`0x02`/`0x03 || x48`) for `Profile`.
    ///
    /// - Throws:
    ///   - ``SwiftSecp384k1Error/unsupportedProfile`` if `Profile` is not a built-in profile.
    ///   - ``SwiftSecp384k1Error/invalidByteLength(expected:actual:)`` if `bytes` does not yield 49 bytes.
    ///   - ``SwiftSecp384k1Error/invalidPublicKeyEncoding`` if the prefix byte is not `0x02` or `0x03`.
    ///   - ``SwiftSecp384k1Error/fieldElementOutOfRange`` if `int_be(bytes[1..<49]) >= p`.
    ///   - ``SwiftSecp384k1Error/publicKeyNotOnCurve`` if `x^3 + b` has no square root modulo `p`.
    public init<Bytes: Collection>(rawRepresentation bytes: Bytes) throws where Bytes.Element == UInt8 {
        guard let kind = Profile.verifiedKind else {
            throw SwiftSecp384k1Error.unsupportedProfile
        }
        let raw = try FixedWidthByteReader.readExact(
            bytes,
            expected: CurveSpec.compressedPublicKeyByteCount
        )
        let prefix = raw[0]
        guard prefix == 0x02 || prefix == 0x03 else {
            throw SwiftSecp384k1Error.invalidPublicKeyEncoding
        }
        let x = try FieldElement<Profile>(bigEndianBytes: raw[1..<CurveSpec.compressedPublicKeyByteCount])
        guard let lifted = AffinePoint<Profile>.liftXSpecialized(x.limbs, hasOddY: prefix == 0x03, kind: kind) else {
            throw SwiftSecp384k1Error.publicKeyNotOnCurve
        }
        self.point = lifted
        self.compressedBytes = raw
        assert(Self.encodeCompressed(lifted) == raw)
    }

    /// Parses and validates a 97-byte SEC 1 uncompressed public key (`0x04 || x48 || y48`) for `Profile`.
    ///
    /// - Throws:
    ///   - ``SwiftSecp384k1Error/unsupportedProfile`` if `Profile` is not a built-in profile.
    ///   - ``SwiftSecp384k1Error/invalidByteLength(expected:actual:)`` if `bytes` does not yield 97 bytes.
    ///   - ``SwiftSecp384k1Error/invalidPublicKeyEncoding`` if the prefix byte is not `0x04`.
    ///   - ``SwiftSecp384k1Error/fieldElementOutOfRange`` if `x >= p` or `y >= p`.
    ///   - ``SwiftSecp384k1Error/publicKeyNotOnCurve`` if `y^2 != x^3 + b (mod p)`.
    public init<Bytes: Collection>(uncompressedRepresentation bytes: Bytes) throws where Bytes.Element == UInt8 {
        guard Profile.verifiedKind != nil else {
            throw SwiftSecp384k1Error.unsupportedProfile
        }
        let raw = try FixedWidthByteReader.readExact(
            bytes,
            expected: CurveSpec.uncompressedPublicKeyByteCount
        )
        guard raw[0] == 0x04 else {
            throw SwiftSecp384k1Error.invalidPublicKeyEncoding
        }
        let xEnd = 1 + CurveSpec.fieldByteCount
        let x = try FieldElement<Profile>(bigEndianBytes: raw[1..<xEnd])
        let y = try FieldElement<Profile>(bigEndianBytes: raw[xEnd..<CurveSpec.uncompressedPublicKeyByteCount])
        let validated = try AffinePoint<Profile>(x: x, y: y)
        self.point = validated
        self.compressedBytes = Self.encodeCompressed(validated)
    }

    /// Internal constructor from a validated finite affine point (re-verifies curve equation as defense-in-depth).
    init?(validatedPoint point: AffinePoint<Profile>) {
        guard Profile.verifiedKind != nil else {
            return nil
        }
        guard (try? AffinePoint<Profile>(x: point.x, y: point.y)) != nil else {
            return nil
        }
        self.point = point
        self.compressedBytes = Self.encodeCompressed(point)
    }

    /// Canonical 49-byte SEC 1 compressed public key (`0x02`/`0x03 || x48`).
    public var rawRepresentation: [UInt8] {
        compressedBytes
    }

    /// Canonical 97-byte SEC 1 uncompressed public key (`0x04 || x48 || y48`).
    public var uncompressedRepresentation: [UInt8] {
        var out = [UInt8]()
        out.reserveCapacity(CurveSpec.uncompressedPublicKeyByteCount)
        out.append(0x04)
        out.append(contentsOf: point.x.bigEndianBytes)
        out.append(contentsOf: point.y.bigEndianBytes)
        return out
    }

    /// Returns `true` iff this point's canonical `y`-coordinate is odd (`0x03` compressed prefix).
    public var hasOddY: Bool {
        point.y.isOdd
    }

    /// Converts this full public key to its even-`y` ``XOnlyPublicKey`` along with its original `y` parity.
    public var xOnly: (publicKey: XOnlyPublicKey<Profile>, parityIsOdd: Bool) {
        let odd = point.y.isOdd
        let evenPoint = odd ? point.negated() : point
        guard let xOnlyKey = XOnlyPublicKey<Profile>(validatedEvenYPoint: evenPoint) else {
            preconditionFailure("Validated PublicKey failed XOnlyPublicKey conversion")
        }
        return (xOnlyKey, odd)
    }

    public static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.point == rhs.point
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(point.x.limbs)
        hasher.combine(point.y.isOdd)
    }

    static func encodeCompressed(_ point: AffinePoint<Profile>) -> [UInt8] {
        var out = [UInt8]()
        out.reserveCapacity(CurveSpec.compressedPublicKeyByteCount)
        out.append(point.y.isOdd ? 0x03 : 0x02)
        out.append(contentsOf: point.x.bigEndianBytes)
        return out
    }
}

extension XOnlyPublicKey {
    /// Returns the 49-byte compressed ``PublicKey`` with even `y` (`0x02 || x48`) corresponding to this x-only key.
    public var compressedPublicKey: PublicKey<Profile> {
        guard let full = PublicKey<Profile>(validatedPoint: point) else {
            preconditionFailure("Validated XOnlyPublicKey failed PublicKey conversion")
        }
        return full
    }
}
