// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

/// Cached 96-byte BIP-340-style challenge tag prefixes (`SHA384(tag) || SHA384(tag)`),
/// kept in the Schnorr layer so `SHA384` remains independent of curve profiles.
enum SchnorrChallengePrefixCache {
    static let roasbeefPrefix96 = SHA384.taggedPrefix96(
        forTag: RoasbeefSecp384k1.parameters.challengeTag
    )
    static let callebtcPrefix96 = SHA384.taggedPrefix96(
        forTag: CallebtcSecp384k1.parameters.challengeTag
    )

    static func makeChallengeHasher(for kind: CurveProfileKind) -> SHA384 {
        switch kind {
        case .roasbeef:
            return SHA384(preloadedPrefix96: roasbeefPrefix96)
        case .callebtc:
            return SHA384(preloadedPrefix96: callebtcPrefix96)
        }
    }
}

/// Validated 96-byte experimental Schnorr signature (`R.x || s`) bound at compile time to `Profile`.
///
/// Enforces canonical wire bounds at construction:
/// - exact 96-byte length (`48`-byte `R.x` followed by `48`-byte `s`)
/// - `0 <= r < p` (`fieldElementOutOfRange` otherwise)
/// - `0 <= s < n` (`scalarOutOfRange` otherwise; `s == 0` is permitted at parse per BIP-340 / both references)
///
/// - Important: `SchnorrSignature<RoasbeefSecp384k1>` and `SchnorrSignature<CallebtcSecp384k1>` are
///   statically distinct types and cannot be mixed across curve profiles.
public struct SchnorrSignature<Profile: Secp384k1Profile>: Equatable, Hashable, Sendable {
    let r: FieldElement<Profile>
    let rBytes: [UInt8]
    let s: Scalar<Profile>

    /// Parses and range-validates a 96-byte big-endian Schnorr signature (`r || s`) for `Profile`.
    ///
    /// - Throws:
    ///   - ``SwiftSecp384k1Error/unsupportedProfile`` if `Profile` is not a library-verified built-in profile.
    ///   - ``SwiftSecp384k1Error/invalidByteLength(expected:actual:)`` if `bytes` does not yield 96 bytes.
    ///   - ``SwiftSecp384k1Error/fieldElementOutOfRange`` if `int_be(bytes[0..<48]) >= p`.
    ///   - ``SwiftSecp384k1Error/scalarOutOfRange`` if `int_be(bytes[48..<96]) >= n`.
    public init<Bytes: Collection>(rawRepresentation bytes: Bytes) throws where Bytes.Element == UInt8 {
        guard Profile.verifiedKind != nil else {
            throw SwiftSecp384k1Error.unsupportedProfile
        }
        let raw = try FixedWidthByteReader.readExact(bytes, expected: CurveSpec.signatureByteCount)
        let rSlice = raw[0..<CurveSpec.fieldByteCount]
        let sSlice = raw[CurveSpec.fieldByteCount..<CurveSpec.signatureByteCount]
        let parsedR = try FieldElement<Profile>(bigEndianBytes: rSlice)
        let parsedS = try Scalar<Profile>(bigEndianBytes: sSlice)
        self.r = parsedR
        self.rBytes = Array(rSlice)
        self.s = parsedS
    }

    /// Constructs a signature from already-validated profile-bound canonical components.
    ///
    /// - Throws: ``SwiftSecp384k1Error/unsupportedProfile`` if `Profile` is not a library-verified built-in profile.
    public init(
        rCoordinate: CanonicalFieldBytes<Profile>,
        sScalar: CanonicalScalarBytes<Profile>
    ) throws {
        guard Profile.verifiedKind != nil else {
            throw SwiftSecp384k1Error.unsupportedProfile
        }
        self.r = FieldElement<Profile>(rCoordinate)
        self.rBytes = rCoordinate.bytes
        self.s = Scalar<Profile>(sScalar)
    }

    /// Internal constructor from already-validated canonical field/scalar components (used by `Schnorr.sign`).
    ///
    /// Derives `rBytes` from `r` directly so `r` and its big-endian encoding share a single source of truth.
    init(uncheckedValidatedR r: FieldElement<Profile>, s: Scalar<Profile>) {
        precondition(Profile.verifiedKind != nil)
        self.r = r
        self.rBytes = r.bigEndianBytes
        self.s = s
    }

    /// Canonical 96-byte big-endian signature encoding (`R.x || s`).
    public var rawRepresentation: [UInt8] {
        var out = [UInt8]()
        out.reserveCapacity(CurveSpec.signatureByteCount)
        out.append(contentsOf: rBytes)
        out.append(contentsOf: s.bigEndianBytes)
        return out
    }

    /// Profile-bound canonical `R.x` field coordinate (`[0, p - 1]`).
    public var rCoordinate: CanonicalFieldBytes<Profile> {
        CanonicalFieldBytes(uncheckedCanonicalBytes: rBytes)
    }

    /// Profile-bound canonical `s` scalar (`[0, n - 1]`).
    public var sScalar: CanonicalScalarBytes<Profile> {
        CanonicalScalarBytes(uncheckedCanonicalBytes: s.bigEndianBytes)
    }

    public static func == (lhs: Self, rhs: Self) -> Bool {
        lhs.r == rhs.r && lhs.s == rhs.s
    }

    public func hash(into hasher: inout Hasher) {
        hasher.combine(rBytes)
        hasher.combine(s.bigEndianBytes)
    }
}

/// Experimental BIP-340-style 384-bit x-only Schnorr signature verifier parameterized by ``Secp384k1Profile``.
///
/// Verification rules shared by both ``RoasbeefSecp384k1`` (`secp384k1/challenge`) and
/// ``CallebtcSecp384k1`` (`BIP0340-384/challenge`):
/// 1. Arbitrary-length messages (including empty `[]`; hashing consumes all message bytes in `O(1)` memory).
/// 2. Signature is 96 bytes (`r || s`) with strict `r < p` and `s < n` (`s == 0` permitted at parse).
/// 3. Challenge `e = int_be(SHA384(prefix96 || r || P.x || msg)) mod n` (reduced modulo `n`).
/// 4. Compute `R = [s]G + [-e mod n]P`, reject if `R` is infinity (`R.Z == 0`), and accept iff
///    affine `R.x == r` and affine `R.y` is **even**.
///
/// - Warning: Experimental, non-standard, and not post-quantum. Provides public single/batch
///   verification (Stage 3–4, variable-time) and an isolated Stage 5 constant-time signing layer
///   (`sign`, `signDeterministic`, `sign(_:with:auxiliaryRandomness:)`; see `ADR-002` and `docs/security.md`).
public enum Schnorr<Profile: Secp384k1Profile>: Sendable {
    /// Verifies a parsed ``SchnorrSignature`` over an arbitrary-length `message` under `publicKey`.
    public static func verify<Message: Collection>(
        _ signature: SchnorrSignature<Profile>,
        for message: Message,
        publicKey: XOnlyPublicKey<Profile>
    ) -> Bool where Message.Element == UInt8 {
        guard let kind = Profile.verifiedKind else {
            return false
        }

        // Compute e = TaggedHash384(Profile.challengeTag, r || P.x || message) mod n.
        var hasher = SchnorrChallengePrefixCache.makeChallengeHasher(for: kind)
        hasher.update(signature.rBytes)
        hasher.update(publicKey.xBytes)
        hasher.update(message)
        let digest = hasher.finalize()

        // Dispatch into compile-time specialized concrete profile code inside `SwiftSecp384k1`
        // so external SwiftPM modules receive full WMO specialization (no generic witness dispatch),
        // guarded by checked runtime profile identity so a mismatch can never cross profiles.
        switch kind {
        case .roasbeef:
            return verifyEquationSpecialized(
                signature: signature,
                challengeDigest: digest,
                publicKey: publicKey,
                as: RoasbeefSecp384k1.self
            )
        case .callebtc:
            return verifyEquationSpecialized(
                signature: signature,
                challengeDigest: digest,
                publicKey: publicKey,
                as: CallebtcSecp384k1.self
            )
        }
    }

    private static func verifyEquationSpecialized<ConcreteProfile: Secp384k1Profile>(
        signature: SchnorrSignature<Profile>,
        challengeDigest: [UInt8],
        publicKey: XOnlyPublicKey<Profile>,
        as _: ConcreteProfile.Type
    ) -> Bool {
        precondition(ConcreteProfile.self == Profile.self, "Profile specialization mismatch")
        guard
            let r = signature.r as? FieldElement<ConcreteProfile>,
            let s = signature.s as? Scalar<ConcreteProfile>,
            let point = publicKey.point as? AffinePoint<ConcreteProfile>
        else {
            preconditionFailure("Profile specialization type cast failed")
        }
        let challenge = Scalar<ConcreteProfile>(reducing48BigEndianBytes: challengeDigest)

        // Compute R = [s]G + [-e mod n]P via 4-way GLV + w-NAF Strauss multi-scalar multiplication.
        let rPoint = JacobianPoint<ConcreteProfile>.linearCombinationGLVStrauss(
            generatorScalar: s,
            pointScalar: challenge.negated(),
            point: point
        )

        // Reject point at infinity (R.Z == 0) and early-reject wrong R.x before modular inversion.
        guard !rPoint.isInfinity, rPoint.hasAffineX(r) else {
            return false
        }

        // Convert to affine to check even R.y (re-checking affineR.x == r as defense-in-depth).
        guard let affineR = rPoint.toAffine() else {
            return false
        }
        return affineR.hasEvenY && affineR.x == r
    }

    /// Verifies a raw 96-byte signature over `message` under a validated ``XOnlyPublicKey``.
    ///
    /// Returns `false` if `Profile` is unsupported, `signature` is malformed or out of range,
    /// or the Schnorr verification equation fails.
    public static func verify<SignatureBytes: Collection, Message: Collection>(
        signature: SignatureBytes,
        for message: Message,
        publicKey: XOnlyPublicKey<Profile>
    ) -> Bool where SignatureBytes.Element == UInt8, Message.Element == UInt8 {
        guard let parsed = try? SchnorrSignature<Profile>(rawRepresentation: signature) else {
            return false
        }
        return verify(parsed, for: message, publicKey: publicKey)
    }

    /// One-shot verification from raw 96-byte `signature` and raw 48-byte x-only `publicKeyBytes`.
    ///
    /// Parses the signature before lifting `publicKeyBytes` so malformed or out-of-range signatures
    /// are rejected in `O(1)` without spending a modular square root on the public key.
    public static func verify<SignatureBytes: Collection, Message: Collection, PublicKeyBytes: Collection>(
        signature: SignatureBytes,
        for message: Message,
        publicKeyBytes: PublicKeyBytes
    ) -> Bool
    where SignatureBytes.Element == UInt8, Message.Element == UInt8, PublicKeyBytes.Element == UInt8 {
        guard
            let parsedSignature = try? SchnorrSignature<Profile>(rawRepresentation: signature),
            let parsedKey = try? XOnlyPublicKey<Profile>(rawRepresentation: publicKeyBytes)
        else {
            return false
        }
        return verify(parsedSignature, for: message, publicKey: parsedKey)
    }
}
