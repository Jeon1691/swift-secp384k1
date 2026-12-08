// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

/// Experimental 48-byte private signing key bound at compile time to a ``Secp384k1Profile`` (Stage 5).
///
/// Design invariants:
/// - **Compile-time profile isolation:** `SecretKey<RoasbeefSecp384k1>` and
///   `SecretKey<CallebtcSecp384k1>` are distinct types and cannot be mixed across curves.
/// - **Strict canonical range:** enforces `1 <= d < n` (`0` and `>= n` throw
///   ``SwiftSecp384k1Error/scalarOutOfRange``).
/// - **Constant-time public-key derivation:** computes `P = [d]G` and even-`y` normalized signing
///   scalar `d'` once at initialization via `CTProjectivePoint.scalarMultiplyGeneratorCT(_:)`.
/// - **Automatic zeroization:** raw secret bytes and `d'` reside in a reference-counted heap buffer
///   that is wiped with `CTZeroizer` when the last reference is deallocated.
/// - **Leakage resistance:** intentionally omits `Hashable`, implements `==` in constant time,
///   redacts `description` / `debugDescription`, and provides an empty `CustomReflectable` mirror so
///   `Mirror` and `dump()` cannot inspect private scalar limbs or raw storage.
///
/// - Warning: Experimental, non-standard, and not post-quantum. See `docs/security.md` and `ADR-002`.
public struct SecretKey<Profile: Secp384k1Profile>: Equatable, Sendable, CustomStringConvertible,
    CustomDebugStringConvertible, CustomReflectable
{
    private final class Storage: @unchecked Sendable, CustomReflectable {
        let rawBytes: UnsafeMutableBufferPointer<UInt8>
        var evenYSecretLimbs: UInt384Limbs
        let publicKey: XOnlyPublicKey<Profile>
        let compressedPublicKey: PublicKey<Profile>

        init(
            rawBytesCopyFrom source: [UInt8],
            evenYSecretLimbs: UInt384Limbs,
            publicKey: XOnlyPublicKey<Profile>,
            compressedPublicKey: PublicKey<Profile>
        ) {
            precondition(source.count == CurveSpec.scalarByteCount)
            let buf = UnsafeMutableBufferPointer<UInt8>.allocate(capacity: CurveSpec.scalarByteCount)
            for idx in 0..<CurveSpec.scalarByteCount {
                buf[idx] = source[idx]
            }
            self.rawBytes = buf
            self.evenYSecretLimbs = evenYSecretLimbs
            self.publicKey = publicKey
            self.compressedPublicKey = compressedPublicKey
        }

        var customMirror: Mirror {
            Mirror(self, children: EmptyCollection(), displayStyle: .class)
        }

        deinit {
            if let base = rawBytes.baseAddress {
                CTZeroizer.zeroize(UnsafeMutableRawPointer(base), count: rawBytes.count)
            }
            rawBytes.deallocate()
            CTZeroizer.zeroize(&evenYSecretLimbs)
        }
    }

    private let storage: Storage

    /// Generates a fresh cryptographically random secret key in `[1, n - 1]` using the platform
    /// CSPRNG (`SystemRandomNumberGenerator`).
    ///
    /// - Throws: ``SwiftSecp384k1Error/unsupportedProfile`` if `Profile` is not a built-in profile.
    public init() throws {
        guard let kind = Profile.verifiedKind else {
            throw SwiftSecp384k1Error.unsupportedProfile
        }
        var rng = SystemRandomNumberGenerator()
        var candidate = [UInt8](repeating: 0, count: CurveSpec.scalarByteCount)
        defer { CTZeroizer.zeroize(&candidate) }

        for _ in 0..<1_024 {
            CTRandom.fill48Bytes(&candidate, using: &rng)
            var limbs = UInt384Limbs(unchecked48BigEndianBytes: candidate)
            defer { CTZeroizer.zeroize(&limbs) }
            let isNonZero = ~CTMask.limbsIsZeroMask(limbs)
            let isInRange = CTMask.limbsLessThanMask(limbs, Profile.arithmetic.groupOrder)
            if (isNonZero & isInRange) != 0 {
                self.storage = try Self.makeStorage(raw: candidate, limbs: limbs, kind: kind)
                return
            }
        }
        throw SwiftSecp384k1Error.signingFailed
    }

    /// Parses and validates a 48-byte big-endian secret key in `[1, n - 1]` for `Profile`.
    ///
    /// - Throws:
    ///   - ``SwiftSecp384k1Error/unsupportedProfile`` if `Profile` is not a built-in profile.
    ///   - ``SwiftSecp384k1Error/invalidByteLength(expected:actual:)`` if `bytes` does not yield 48 bytes.
    ///   - ``SwiftSecp384k1Error/scalarOutOfRange`` if `d == 0` or `d >= n`.
    public init<Bytes: Collection>(rawRepresentation bytes: Bytes) throws where Bytes.Element == UInt8 {
        guard let kind = Profile.verifiedKind else {
            throw SwiftSecp384k1Error.unsupportedProfile
        }
        var raw = [UInt8](repeating: 0, count: CurveSpec.scalarByteCount)
        defer { CTZeroizer.zeroize(&raw) }
        try FixedWidthByteReader.readExactInto(bytes, into: &raw)

        var limbs = UInt384Limbs(unchecked48BigEndianBytes: raw)
        defer { CTZeroizer.zeroize(&limbs) }

        let isNonZero = ~CTMask.limbsIsZeroMask(limbs)
        let isInRange = CTMask.limbsLessThanMask(limbs, Profile.arithmetic.groupOrder)
        guard (isNonZero & isInRange) != 0 else {
            throw SwiftSecp384k1Error.scalarOutOfRange
        }
        self.storage = try Self.makeStorage(raw: raw, limbs: limbs, kind: kind)
    }

    /// The validated x-only public key (`[d]G` with even `y`) derived in constant time.
    public var publicKey: XOnlyPublicKey<Profile> {
        storage.publicKey
    }

    /// The validated full SEC 1 compressed public key (`[d]G`, preserving exact `y` parity)
    /// derived in constant time (required by ``ECDH`` and ``MuSig2``).
    public var compressedPublicKey: PublicKey<Profile> {
        storage.compressedPublicKey
    }

    /// Internal even-`y` normalized secret scalar `d'` (`d` if `[d]G.y` is even, `n - d` if odd).
    var evenYSecretLimbs: UInt384Limbs {
        storage.evenYSecretLimbs
    }

    /// Provides scoped access to the raw canonical secret scalar limbs `d` (`1 <= d < n`), wiping the
    /// transient stack copy before returning (used by Stage 6 ``ECDH`` and ``MuSig2``).
    func withRawSecretLimbs<R>(_ body: (UInt384Limbs) throws -> R) rethrows -> R {
        try withExtendedLifetime(storage) {
            var limbs = UInt384Limbs(unchecked48BigEndianBuffer: UnsafeBufferPointer(storage.rawBytes))
            defer { CTZeroizer.zeroize(&limbs) }
            return try body(limbs)
        }
    }

    /// Provides scoped, zero-copy read access to the 48-byte big-endian secret scalar.
    public func withUnsafeBytes<R>(_ body: (UnsafeBufferPointer<UInt8>) throws -> R) rethrows -> R {
        try withExtendedLifetime(storage) {
            try body(UnsafeBufferPointer(storage.rawBytes))
        }
    }

    /// Constant-time equality comparison of raw secret key bytes.
    public static func == (lhs: Self, rhs: Self) -> Bool {
        withExtendedLifetime((lhs.storage, rhs.storage)) {
            CTMask.bytesEqualCT(
                UnsafeBufferPointer(lhs.storage.rawBytes),
                UnsafeBufferPointer(rhs.storage.rawBytes)
            )
        }
    }

    /// Redacted textual description (never exposes secret key material).
    public var description: String {
        "SecretKey<\(Profile.self)>(redacted)"
    }

    /// Redacted debug description (never exposes secret key material).
    public var debugDescription: String {
        "SecretKey<\(Profile.self)>(redacted)"
    }

    /// Empty reflection mirror so `Mirror(reflecting:)` and `dump()` never expose secret scalars or buffers.
    public var customMirror: Mirror {
        Mirror(self, children: EmptyCollection(), displayStyle: .struct)
    }

    private static func makeStorage(
        raw: [UInt8],
        limbs: UInt384Limbs,
        kind: CurveProfileKind
    ) throws -> Storage {
        switch kind {
        case .roasbeef:
            var (evenYLimbs, concretePub, concreteCompressed) =
                try CTSigningCore
                .derivePublicKeyAndEvenSecretRoasbeef(
                    secretLimbs: limbs
                )
            defer { CTZeroizer.zeroize(&evenYLimbs) }
            guard
                let typedPub = concretePub as? XOnlyPublicKey<Profile>,
                let typedCompressed = concreteCompressed as? PublicKey<Profile>
            else {
                throw SwiftSecp384k1Error.signingFailed
            }
            return Storage(
                rawBytesCopyFrom: raw,
                evenYSecretLimbs: evenYLimbs,
                publicKey: typedPub,
                compressedPublicKey: typedCompressed
            )
        case .callebtc:
            var (evenYLimbs, concretePub, concreteCompressed) =
                try CTSigningCore
                .derivePublicKeyAndEvenSecretCallebtc(
                    secretLimbs: limbs
                )
            defer { CTZeroizer.zeroize(&evenYLimbs) }
            guard
                let typedPub = concretePub as? XOnlyPublicKey<Profile>,
                let typedCompressed = concreteCompressed as? PublicKey<Profile>
            else {
                throw SwiftSecp384k1Error.signingFailed
            }
            return Storage(
                rawBytesCopyFrom: raw,
                evenYSecretLimbs: evenYLimbs,
                publicKey: typedPub,
                compressedPublicKey: typedCompressed
            )
        }
    }
}
