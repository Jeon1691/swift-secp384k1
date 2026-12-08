// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

/// Experimental 48-byte ECDH shared secret bound at compile time to a ``Secp384k1Profile`` (Stage 6).
///
/// Design invariants matching ``SecretKey``:
/// - **Automatic zeroization:** raw 48-byte secret material resides in a reference-counted heap buffer
///   that is wiped via `CTZeroizer` when the last reference is deallocated.
/// - **Constant-time equality:** `==` uses `CTMask.bytesEqualCT(_:_:)` without early exit.
/// - **Leakage resistance:** omits `Hashable`, redacts `description` / `debugDescription`, and provides
///   an empty `CustomReflectable` mirror so `Mirror` and `dump()` cannot inspect secret bytes.
public struct SharedSecret<Profile: Secp384k1Profile>: Equatable, Sendable, CustomStringConvertible,
    CustomDebugStringConvertible, CustomReflectable
{
    private final class Storage: @unchecked Sendable, CustomReflectable {
        let rawBytes: UnsafeMutableBufferPointer<UInt8>

        init(copyingFrom source: [UInt8]) {
            precondition(source.count == CurveSpec.sharedSecretByteCount)
            let buf = UnsafeMutableBufferPointer<UInt8>.allocate(capacity: CurveSpec.sharedSecretByteCount)
            for idx in 0..<CurveSpec.sharedSecretByteCount {
                buf[idx] = source[idx]
            }
            self.rawBytes = buf
        }

        var customMirror: Mirror {
            Mirror(self, children: EmptyCollection(), displayStyle: .class)
        }

        deinit {
            if let base = rawBytes.baseAddress {
                CTZeroizer.zeroize(UnsafeMutableRawPointer(base), count: rawBytes.count)
            }
            rawBytes.deallocate()
        }
    }

    private let storage: Storage

    init(copyingFrom bytes: [UInt8]) {
        precondition(Profile.verifiedKind != nil)
        self.storage = Storage(copyingFrom: bytes)
    }

    /// Provides scoped, zero-copy read access to the 48-byte shared secret.
    public func withUnsafeBytes<R>(_ body: (UnsafeBufferPointer<UInt8>) throws -> R) rethrows -> R {
        try withExtendedLifetime(storage) {
            try body(UnsafeBufferPointer(storage.rawBytes))
        }
    }

    /// Constant-time equality comparison of shared secret bytes.
    public static func == (lhs: Self, rhs: Self) -> Bool {
        withExtendedLifetime((lhs.storage, rhs.storage)) {
            CTMask.bytesEqualCT(
                UnsafeBufferPointer(lhs.storage.rawBytes),
                UnsafeBufferPointer(rhs.storage.rawBytes)
            )
        }
    }

    /// Redacted textual description (never exposes shared secret bytes).
    public var description: String {
        "SharedSecret<\(Profile.self)>(redacted)"
    }

    /// Redacted debug description (never exposes shared secret bytes).
    public var debugDescription: String {
        "SharedSecret<\(Profile.self)>(redacted)"
    }

    /// Empty reflection mirror so `Mirror(reflecting:)` and `dump()` never expose shared secret storage.
    public var customMirror: Mirror {
        Mirror(self, children: EmptyCollection(), displayStyle: .struct)
    }
}

/// Non-generic concrete CT ECDH coordinate kernels so Release WMO emits zero unspecialized generic CT code.
enum CTECDHCore {
    @inline(never)
    static func computeSharedCoordinatesRoasbeef(
        secretLimbs: UInt384Limbs,
        peerX: UInt384Limbs,
        peerY: UInt384Limbs
    ) throws -> (xLimbs: UInt384Limbs, yLimbs: UInt384Limbs) {
        var prod = CTVariableBaseCore.scalarMultiplyPointRoasbeefCT(secretLimbs, x: peerX, y: peerY)
        return try finalizeSharedPoint(&prod)
    }

    @inline(never)
    static func computeSharedCoordinatesCallebtc(
        secretLimbs: UInt384Limbs,
        peerX: UInt384Limbs,
        peerY: UInt384Limbs
    ) throws -> (xLimbs: UInt384Limbs, yLimbs: UInt384Limbs) {
        var prod = CTVariableBaseCore.scalarMultiplyPointCallebtcCT(secretLimbs, x: peerX, y: peerY)
        return try finalizeSharedPoint(&prod)
    }

    @inline(__always)
    private static func finalizeSharedPoint<ConcreteProfile: Secp384k1Profile>(
        _ prod: inout CTProjectivePoint<ConcreteProfile>
    ) throws -> (xLimbs: UInt384Limbs, yLimbs: UInt384Limbs) {
        var (ax, ay, isInfMask) = prod.toAffineCT()
        defer {
            CTZeroizer.zeroize(&prod)
            CTZeroizer.zeroize(&ax)
            CTZeroizer.zeroize(&ay)
        }
        guard isInfMask == 0 else {
            throw SwiftSecp384k1Error.ecdhFailed
        }
        return (ax.limbs, ay.limbs)
    }
}

/// Experimental constant-time Elliptic Curve Diffie-Hellman (ECDH) key agreement parameterized by
/// ``Secp384k1Profile`` (Stage 6).
///
/// Computes `S = [d]P` using the raw secret scalar `d` (`1 <= d < n`) and the peer's full validated
/// curve point `P` via constant-time variable-base scalar multiplication
/// (`CTProjectivePoint.scalarMultiplyPointCT(_:point:)`).
///
/// The default ``sharedSecret(secretKey:publicKey:)`` hashes `SHA384(((S.y.isOdd ? 0x03 : 0x02)) || S.x_be48)`,
/// matching MIT-licensed `callebtc/secp384k1@5ec1579` (`secp384k1_ecdh`) bit-for-bit.
///
/// - Warning: Experimental, non-standard, and not post-quantum. See `docs/security.md` and `ADR-003`.
public enum ECDH<Profile: Secp384k1Profile>: Sendable {
    /// Computes the 48-byte SHA-384 ECDH shared secret `SHA384(parityByte || ([d]P).x_be48)` in
    /// constant time, matching `callebtc/secp384k1` (`secp384k1_ecdh`).
    ///
    /// - Throws:
    ///   - ``SwiftSecp384k1Error/unsupportedProfile`` if `Profile` is not a built-in profile.
    ///   - ``SwiftSecp384k1Error/ecdhFailed`` if scalar multiplication unexpectedly produces infinity.
    public static func sharedSecret(
        secretKey: SecretKey<Profile>,
        publicKey: PublicKey<Profile>
    ) throws -> SharedSecret<Profile> {
        try sharedSecret(secretKey: secretKey, publicKey: publicKey) { xBytes, yBytes in
            var version: [UInt8] = [(yBytes[CurveSpec.fieldByteCount - 1] & 0x01) | 0x02]
            defer { CTZeroizer.zeroize(&version) }
            var hasher = SHA384(wipeWorkingState: true)
            hasher.update(version)
            hasher.update(xBytes)
            var digest = hasher.finalizeAndWipe()
            defer { CTZeroizer.zeroize(&digest) }
            return SharedSecret<Profile>(copyingFrom: digest)
        }
    }

    /// Computes the constant-time shared point `S = [d]P` and passes scoped big-endian `(x48, y48)`
    /// buffers to a caller-supplied KDF closure, wiping both buffers immediately upon return.
    ///
    /// - Throws:
    ///   - ``SwiftSecp384k1Error/unsupportedProfile`` if `Profile` is not a built-in profile.
    ///   - ``SwiftSecp384k1Error/ecdhFailed`` if scalar multiplication unexpectedly produces infinity.
    public static func sharedSecret<Output>(
        secretKey: SecretKey<Profile>,
        publicKey: PublicKey<Profile>,
        hash: (_ xBytes: UnsafeBufferPointer<UInt8>, _ yBytes: UnsafeBufferPointer<UInt8>) throws -> Output
    ) throws -> Output {
        guard let kind = Profile.verifiedKind else {
            throw SwiftSecp384k1Error.unsupportedProfile
        }
        return try secretKey.withRawSecretLimbs { rawLimbs in
            var (sxLimbs, syLimbs): (UInt384Limbs, UInt384Limbs)
            switch kind {
            case .roasbeef:
                (sxLimbs, syLimbs) = try CTECDHCore.computeSharedCoordinatesRoasbeef(
                    secretLimbs: rawLimbs,
                    peerX: publicKey.point.x.limbs,
                    peerY: publicKey.point.y.limbs
                )
            case .callebtc:
                (sxLimbs, syLimbs) = try CTECDHCore.computeSharedCoordinatesCallebtc(
                    secretLimbs: rawLimbs,
                    peerX: publicKey.point.x.limbs,
                    peerY: publicKey.point.y.limbs
                )
            }
            defer {
                CTZeroizer.zeroize(&sxLimbs)
                CTZeroizer.zeroize(&syLimbs)
            }

            var xBytes = sxLimbs.bigEndianBytes
            var yBytes = syLimbs.bigEndianBytes
            defer {
                CTZeroizer.zeroize(&xBytes)
                CTZeroizer.zeroize(&yBytes)
            }
            return try invokeHashWithCoordinates(xBytes: xBytes, yBytes: yBytes, hash: hash)
        }
    }

    private static func invokeHashWithCoordinates<Output>(
        xBytes: [UInt8],
        yBytes: [UInt8],
        hash: (_ xBytes: UnsafeBufferPointer<UInt8>, _ yBytes: UnsafeBufferPointer<UInt8>) throws -> Output
    ) rethrows -> Output {
        try xBytes.withUnsafeBufferPointer { xBuf in
            try yBytes.withUnsafeBufferPointer { yBuf in
                try hash(xBuf, yBuf)
            }
        }
    }
}
