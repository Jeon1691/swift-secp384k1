// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

/// Cached 96-byte BIP-327-384 SHA-384 tagged-hash prefixes matching MIT `callebtc/secp384k1@5ec1579`.
enum MuSig2PrefixCache {
    static let keyAggListPrefix96 = SHA384.taggedPrefix96(forTag: "KeyAgg-384 list")
    static let keyAggCoefPrefix96 = SHA384.taggedPrefix96(forTag: "KeyAgg-384 coefficient")
    static let nonceAuxPrefix96 = SHA384.taggedPrefix96(forTag: "MuSig-384/aux")
    static let nonceGenPrefix96 = SHA384.taggedPrefix96(forTag: "MuSig-384/nonce")
    static let nonceCoefPrefix96 = SHA384.taggedPrefix96(forTag: "MuSig-384/noncecoef")
}

/// Experimental 384-bit MuSig2 (BIP-327-384) two-round multi-signature protocol parameterized by
/// ``Secp384k1Profile`` (Stage 6).
///
/// Implements key aggregation (``KeyAggContext``), plain EC and x-only tweaking, single-use
/// constant-time secret nonces (``SecretNonce``), nonce aggregation (``AggregatedNonce``),
/// session creation (``Session``), constant-time partial signing (``partialSign(secretNonce:secretKey:keyAggContext:session:)``),
/// partial signature verification (``verifyPartialSignature(_:publicNonce:publicKey:keyAggContext:session:)``),
/// and final 96-byte ``SchnorrSignature`` aggregation (``aggregatePartialSignatures(_:session:)``).
///
/// Matches MIT-licensed `callebtc/secp384k1@5ec1579` (`secp384k1_musig_*`) bit-for-bit on
/// ``CallebtcSecp384k1`` across the C library's 48-byte message / optional 48-byte `extraInput`
/// domain (while also supporting arbitrary-length messages per BIP-327), and supports
/// ``RoasbeefSecp384k1`` with strict compile-time profile isolation.
///
/// - Warning: Experimental, non-standard, and not post-quantum. Never serialize, share across
///   threads, or reuse a ``SecretNonce`` or `sessionRandomness` across signing sessions; nonce reuse
///   enables immediate private-key recovery.
public enum MuSig2<Profile: Secp384k1Profile>: Sendable {
    /// Aggregated key context produced by BIP-327-384 KeyAgg and optional plain EC / x-only tweaks.
    public struct KeyAggContext: Equatable, Sendable {
        let pksHash: [UInt8]
        let secondUniqueKey: PublicKey<Profile>?
        let memberKeys: Set<PublicKey<Profile>>
        let aggregatedPoint: AffinePoint<Profile>
        let tweakAcc: Scalar<Profile>
        let parityAcc: Bool

        /// Aggregates a non-empty ordered list of signer ``PublicKey`` values using BIP-327-384 KeyAgg.
        ///
        /// Preserves caller-supplied key ordering (callers wishing canonical ordering should sort
        /// keys lexicographically by ``PublicKey/rawRepresentation`` before calling).
        ///
        /// - Throws:
        ///   - ``SwiftSecp384k1Error/unsupportedProfile`` if `Profile` is not a built-in profile.
        ///   - ``SwiftSecp384k1Error/invalidMuSig2Input`` if `publicKeys` is empty or aggregates to infinity.
        public init(publicKeys: [PublicKey<Profile>]) throws {
            guard Profile.verifiedKind != nil else {
                throw SwiftSecp384k1Error.unsupportedProfile
            }
            guard let first = publicKeys.first else {
                throw SwiftSecp384k1Error.invalidMuSig2Input
            }

            var listHasher = SHA384(preloadedPrefix96: MuSig2PrefixCache.keyAggListPrefix96)
            var secondUnique: PublicKey<Profile>?
            var members = Set<PublicKey<Profile>>()
            members.reserveCapacity(publicKeys.count)
            for key in publicKeys {
                listHasher.update(key.compressedBytes)
                members.insert(key)
                if secondUnique == nil && key != first {
                    secondUnique = key
                }
            }
            let pksHash = listHasher.finalize()

            var acc = JacobianPoint<Profile>.infinity
            for key in publicKeys {
                let coef = Self.computeCoefficient(
                    pksHash: pksHash,
                    secondUniqueKey: secondUnique,
                    publicKey: key
                )
                let term = JacobianPoint<Profile>.scalarMultiply(coef, key.point)
                acc = acc.adding(term)
            }
            guard let affineAgg = acc.toAffine() else {
                throw SwiftSecp384k1Error.invalidMuSig2Input
            }

            self.pksHash = pksHash
            self.secondUniqueKey = secondUnique
            self.memberKeys = members
            self.aggregatedPoint = affineAgg
            self.tweakAcc = .zero
            self.parityAcc = false
        }

        private init(
            pksHash: [UInt8],
            secondUniqueKey: PublicKey<Profile>?,
            memberKeys: Set<PublicKey<Profile>>,
            aggregatedPoint: AffinePoint<Profile>,
            tweakAcc: Scalar<Profile>,
            parityAcc: Bool
        ) {
            self.pksHash = pksHash
            self.secondUniqueKey = secondUniqueKey
            self.memberKeys = memberKeys
            self.aggregatedPoint = aggregatedPoint
            self.tweakAcc = tweakAcc
            self.parityAcc = parityAcc
        }

        /// Full compressed aggregated public key `Q` (preserving exact `y` parity).
        public var aggregatedPublicKey: PublicKey<Profile> {
            guard let pk = PublicKey<Profile>(validatedPoint: aggregatedPoint) else {
                preconditionFailure("Validated KeyAggContext point failed PublicKey conversion")
            }
            return pk
        }

        /// Even-`y` x-only aggregated public key `Q_xonly` used to verify final Schnorr signatures.
        public var aggregatedXOnlyPublicKey: XOnlyPublicKey<Profile> {
            aggregatedPublicKey.xOnly.publicKey
        }

        /// Returns the BIP-327-384 KeyAgg coefficient `a_i` for `publicKey`, or `nil` if `publicKey`
        /// is not a member of this aggregation context.
        public func keyAggCoefficient(for publicKey: PublicKey<Profile>) -> CanonicalScalarBytes<Profile>? {
            guard memberKeys.contains(publicKey) else {
                return nil
            }
            let coef = Self.computeCoefficient(
                pksHash: pksHash,
                secondUniqueKey: secondUniqueKey,
                publicKey: publicKey
            )
            return CanonicalScalarBytes(uncheckedCanonicalBytes: coef.bigEndianBytes)
        }

        /// Applies a 48-byte big-endian plain elliptic-curve tweak `t` (`Q' = Q + [t]G`).
        ///
        /// - Throws:
        ///   - ``SwiftSecp384k1Error/unsupportedProfile`` if `Profile` is not a built-in profile.
        ///   - ``SwiftSecp384k1Error/invalidByteLength(expected:actual:)`` if `tweak` is not 48 bytes.
        ///   - ``SwiftSecp384k1Error/scalarOutOfRange`` if `int_be(tweak) >= n`.
        ///   - ``SwiftSecp384k1Error/invalidMuSig2Input`` if `Q + [t]G` is the point at infinity.
        public func applyingPlainTweak<Bytes: Collection>(
            _ tweak: Bytes
        ) throws -> Self where Bytes.Element == UInt8 {
            try applyTweak(tweak, isXOnly: false)
        }

        /// Applies a 48-byte big-endian BIP-341-style x-only tweak `t` (normalizes `Q` to even `y`,
        /// then computes `Q' = Q_even + [t]G`).
        ///
        /// - Throws:
        ///   - ``SwiftSecp384k1Error/unsupportedProfile`` if `Profile` is not a built-in profile.
        ///   - ``SwiftSecp384k1Error/invalidByteLength(expected:actual:)`` if `tweak` is not 48 bytes.
        ///   - ``SwiftSecp384k1Error/scalarOutOfRange`` if `int_be(tweak) >= n`.
        ///   - ``SwiftSecp384k1Error/invalidMuSig2Input`` if `Q_even + [t]G` is the point at infinity.
        public func applyingXOnlyTweak<Bytes: Collection>(
            _ tweak: Bytes
        ) throws -> Self where Bytes.Element == UInt8 {
            try applyTweak(tweak, isXOnly: true)
        }

        private func applyTweak<Bytes: Collection>(
            _ tweakBytes: Bytes,
            isXOnly: Bool
        ) throws -> Self where Bytes.Element == UInt8 {
            guard Profile.verifiedKind != nil else {
                throw SwiftSecp384k1Error.unsupportedProfile
            }
            let tweakScalar = try Scalar<Profile>(bigEndianBytes: tweakBytes)

            var basePoint = aggregatedPoint
            var nextParity = parityAcc
            var nextTweakAcc = tweakAcc
            if isXOnly && basePoint.y.isOdd {
                basePoint = basePoint.negated()
                nextParity = !nextParity
                nextTweakAcc = nextTweakAcc.negated()
            }

            let tweakPoint = JacobianPoint<Profile>.scalarMultiplyGenerator(tweakScalar)
            guard let updatedPoint = tweakPoint.adding(basePoint).toAffine() else {
                throw SwiftSecp384k1Error.invalidMuSig2Input
            }
            return Self(
                pksHash: pksHash,
                secondUniqueKey: secondUniqueKey,
                memberKeys: memberKeys,
                aggregatedPoint: updatedPoint,
                tweakAcc: nextTweakAcc.adding(tweakScalar),
                parityAcc: nextParity
            )
        }

        func coefficientScalar(for publicKey: PublicKey<Profile>) -> Scalar<Profile>? {
            guard memberKeys.contains(publicKey) else {
                return nil
            }
            return Self.computeCoefficient(
                pksHash: pksHash,
                secondUniqueKey: secondUniqueKey,
                publicKey: publicKey
            )
        }

        private static func computeCoefficient(
            pksHash: [UInt8],
            secondUniqueKey: PublicKey<Profile>?,
            publicKey: PublicKey<Profile>
        ) -> Scalar<Profile> {
            if let secondUniqueKey, publicKey == secondUniqueKey {
                return .one
            }
            var coefHasher = SHA384(preloadedPrefix96: MuSig2PrefixCache.keyAggCoefPrefix96)
            coefHasher.update(pksHash)
            coefHasher.update(publicKey.compressedBytes)
            return Scalar<Profile>(reducing48BigEndianBytes: coefHasher.finalize())
        }
    }

    /// Single-use secret nonce pair `(k1, k2)` bound to a signer's compressed public key.
    ///
    /// Design invariants:
    /// - **Single-use consumption:** ``MuSig2/partialSign(secretNonce:secretKey:keyAggContext:session:)``
    ///   unconditionally marks this nonce consumed and wipes `(k1, k2)` via `CTZeroizer` before
    ///   performing signing math (even if validation throws). Any second signing attempt throws
    ///   ``SwiftSecp384k1Error/nonceAlreadyUsed``.
    /// - **Single-threaded / non-`Sendable`:** `SecretNonce` is intentionally **not** `Sendable` and
    ///   is not thread-safe if aliased across threads without external synchronization. Keep each
    ///   `SecretNonce` confined to a single signing task/thread.
    /// - **Leakage resistance:** intentionally omits `Equatable`, `Hashable`, and `Sendable`,
    ///   redacts `description`/`debugDescription`, exposes an empty `CustomReflectable` mirror,
    ///   and wipes `(k1, k2)` in `Storage.deinit`.
    public struct SecretNonce: CustomStringConvertible, CustomDebugStringConvertible, CustomReflectable {
        private final class Storage: CustomReflectable {
            var k1Limbs: UInt384Limbs
            var k2Limbs: UInt384Limbs
            var consumed: Bool
            let publicKey: PublicKey<Profile>

            init(k1: UInt384Limbs, k2: UInt384Limbs, publicKey: PublicKey<Profile>) {
                self.k1Limbs = k1
                self.k2Limbs = k2
                self.consumed = false
                self.publicKey = publicKey
            }

            var customMirror: Mirror {
                Mirror(self, children: EmptyCollection(), displayStyle: .class)
            }

            deinit {
                CTZeroizer.zeroize(&k1Limbs)
                CTZeroizer.zeroize(&k2Limbs)
                consumed = true
            }
        }

        private let storage: Storage

        init(k1: UInt384Limbs, k2: UInt384Limbs, publicKey: PublicKey<Profile>) {
            precondition(Profile.verifiedKind != nil)
            self.storage = Storage(k1: k1, k2: k2, publicKey: publicKey)
        }

        /// Returns `true` once this single-use nonce has been consumed and wiped.
        public var isConsumed: Bool {
            storage.consumed
        }

        /// The signer's compressed public key bound to this secret nonce.
        public var publicKey: PublicKey<Profile> {
            storage.publicKey
        }

        /// Unconditionally consumes and wipes `(k1, k2)` from storage, throwing `.nonceAlreadyUsed`
        /// if already consumed.
        mutating func consume() throws -> (k1: UInt384Limbs, k2: UInt384Limbs, publicKey: PublicKey<Profile>) {
            guard !storage.consumed else {
                throw SwiftSecp384k1Error.nonceAlreadyUsed
            }
            storage.consumed = true
            let k1 = storage.k1Limbs
            let k2 = storage.k2Limbs
            CTZeroizer.zeroize(&storage.k1Limbs)
            CTZeroizer.zeroize(&storage.k2Limbs)
            return (k1, k2, storage.publicKey)
        }

        public var description: String {
            "MuSig2.SecretNonce<\(Profile.self)>(redacted)"
        }

        public var debugDescription: String {
            "MuSig2.SecretNonce<\(Profile.self)>(redacted)"
        }

        public var customMirror: Mirror {
            Mirror(self, children: EmptyCollection(), displayStyle: .struct)
        }
    }

    /// Validated 98-byte signer public nonce `(R1, R2)` encoded as two 49-byte SEC 1 compressed points.
    public struct PublicNonce: Equatable, Hashable, Sendable {
        let r1: AffinePoint<Profile>
        let r2: AffinePoint<Profile>
        let rawBytes: [UInt8]

        /// Parses and validates a 98-byte public nonce (`R1_49 || R2_49`).
        public init<Bytes: Collection>(rawRepresentation bytes: Bytes) throws where Bytes.Element == UInt8 {
            guard Profile.verifiedKind != nil else {
                throw SwiftSecp384k1Error.unsupportedProfile
            }
            let raw = try FixedWidthByteReader.readExact(
                bytes,
                expected: CurveSpec.muSig2PublicNonceByteCount
            )
            let mid = CurveSpec.compressedPublicKeyByteCount
            let pk1 = try PublicKey<Profile>(rawRepresentation: raw[0..<mid])
            let pk2 = try PublicKey<Profile>(rawRepresentation: raw[mid..<CurveSpec.muSig2PublicNonceByteCount])
            self.r1 = pk1.point
            self.r2 = pk2.point
            self.rawBytes = raw
        }

        init(r1: AffinePoint<Profile>, r2: AffinePoint<Profile>) {
            precondition(Profile.verifiedKind != nil)
            self.r1 = r1
            self.r2 = r2
            var out = [UInt8]()
            out.reserveCapacity(CurveSpec.muSig2PublicNonceByteCount)
            out.append(contentsOf: PublicKey<Profile>.encodeCompressed(r1))
            out.append(contentsOf: PublicKey<Profile>.encodeCompressed(r2))
            self.rawBytes = out
        }

        /// Canonical 98-byte wire representation (`R1_49 || R2_49`).
        public var rawRepresentation: [UInt8] {
            rawBytes
        }

        public static func == (lhs: Self, rhs: Self) -> Bool {
            lhs.r1 == rhs.r1 && lhs.r2 == rhs.r2
        }

        public func hash(into hasher: inout Hasher) {
            hasher.combine(rawBytes)
        }
    }

    /// Validated 98-byte aggregated public nonce `(AggR1, AggR2)` using BIP-327-384 extended 49-byte
    /// encoding (where point at infinity is represented as `0x00^49`).
    public struct AggregatedNonce: Equatable, Hashable, Sendable {
        let r1: AffinePoint<Profile>?
        let r2: AffinePoint<Profile>?
        let rawBytes: [UInt8]

        /// Parses and validates a 98-byte extended aggregated nonce (`R1_ext49 || R2_ext49`).
        public init<Bytes: Collection>(rawRepresentation bytes: Bytes) throws where Bytes.Element == UInt8 {
            guard Profile.verifiedKind != nil else {
                throw SwiftSecp384k1Error.unsupportedProfile
            }
            let raw = try FixedWidthByteReader.readExact(
                bytes,
                expected: CurveSpec.muSig2PublicNonceByteCount
            )
            let mid = CurveSpec.compressedPublicKeyByteCount
            let parsedR1 = try Self.parseExtended49(raw[0..<mid])
            let parsedR2 = try Self.parseExtended49(raw[mid..<CurveSpec.muSig2PublicNonceByteCount])
            self.r1 = parsedR1
            self.r2 = parsedR2
            self.rawBytes = raw
        }

        init(r1: AffinePoint<Profile>?, r2: AffinePoint<Profile>?) {
            precondition(Profile.verifiedKind != nil)
            self.r1 = r1
            self.r2 = r2
            var out = [UInt8]()
            out.reserveCapacity(CurveSpec.muSig2PublicNonceByteCount)
            out.append(contentsOf: Self.encodeExtended49(r1))
            out.append(contentsOf: Self.encodeExtended49(r2))
            self.rawBytes = out
        }

        /// Canonical 98-byte extended wire representation (`R1_ext49 || R2_ext49`).
        public var rawRepresentation: [UInt8] {
            rawBytes
        }

        public static func == (lhs: Self, rhs: Self) -> Bool {
            lhs.r1 == rhs.r1 && lhs.r2 == rhs.r2
        }

        public func hash(into hasher: inout Hasher) {
            hasher.combine(rawBytes)
        }

        private static func encodeExtended49(_ point: AffinePoint<Profile>?) -> [UInt8] {
            guard let point else {
                return [UInt8](repeating: 0, count: CurveSpec.compressedPublicKeyByteCount)
            }
            return PublicKey<Profile>.encodeCompressed(point)
        }

        private static func parseExtended49(_ slice: ArraySlice<UInt8>) throws -> AffinePoint<Profile>? {
            precondition(slice.count == CurveSpec.compressedPublicKeyByteCount)
            if slice.first == 0x00 {
                guard slice.allSatisfy({ $0 == 0x00 }) else {
                    throw SwiftSecp384k1Error.invalidPublicKeyEncoding
                }
                return nil
            }
            return try PublicKey<Profile>(rawRepresentation: slice).point
        }
    }

    /// Validated 48-byte MuSig2 partial signature scalar `s_i` (`0 <= s_i < n`).
    public struct PartialSignature: Equatable, Hashable, Sendable {
        let scalar: Scalar<Profile>

        /// Parses and validates a 48-byte big-endian partial signature scalar (`0 <= s < n`).
        public init<Bytes: Collection>(rawRepresentation bytes: Bytes) throws where Bytes.Element == UInt8 {
            guard Profile.verifiedKind != nil else {
                throw SwiftSecp384k1Error.unsupportedProfile
            }
            self.scalar = try Scalar<Profile>(bigEndianBytes: bytes)
        }

        init(validatedScalar scalar: Scalar<Profile>) {
            precondition(Profile.verifiedKind != nil)
            self.scalar = scalar
        }

        /// Canonical 48-byte big-endian encoding of the partial signature scalar.
        public var rawRepresentation: [UInt8] {
            scalar.bigEndianBytes
        }

        public static func == (lhs: Self, rhs: Self) -> Bool {
            lhs.scalar == rhs.scalar
        }

        public func hash(into hasher: inout Hasher) {
            hasher.combine(scalar.limbs)
        }
    }

    /// Processed MuSig2 signing session bound to its exact ``KeyAggContext``, containing the effective
    /// nonce, nonce coefficient `b`, BIP-340-384 challenge `e`, and accumulated tweak contribution `sPart`.
    public struct Session: Equatable, Sendable {
        let keyAggContext: KeyAggContext
        let nonceCoefB: Scalar<Profile>
        let challengeE: Scalar<Profile>
        let finNonceX: FieldElement<Profile>
        let finNonceHasOddY: Bool
        let sPart: Scalar<Profile>

        /// Creates a MuSig2 signing session from an aggregated nonce, arbitrary-length message, and
        /// ``KeyAggContext``.
        ///
        /// Snapshots `message` once into contiguous memory so stateful or concurrently mutated
        /// `Collection`s cannot diverge between `MuSig-384/noncecoef` and `Profile.challengeTag`.
        public init<Message: Collection>(
            aggregatedNonce: AggregatedNonce,
            message: Message,
            keyAggContext: KeyAggContext
        ) throws where Message.Element == UInt8 {
            guard let kind = Profile.verifiedKind else {
                throw SwiftSecp384k1Error.unsupportedProfile
            }
            let messageBytes = Array(message)
            let aggXBytes = keyAggContext.aggregatedXOnlyPublicKey.xBytes

            var bHasher = SHA384(preloadedPrefix96: MuSig2PrefixCache.nonceCoefPrefix96)
            bHasher.update(aggregatedNonce.rawBytes)
            bHasher.update(aggXBytes)
            bHasher.update(messageBytes)
            let bScalar = Scalar<Profile>(reducing48BigEndianBytes: bHasher.finalize())

            var rJac = aggregatedNonce.r1.map { $0.jacobian } ?? .infinity
            if let r2 = aggregatedNonce.r2 {
                rJac = rJac.adding(JacobianPoint<Profile>.scalarMultiply(bScalar, r2))
            }
            // BIP-327: if R1 + [b]R2 == O, substitute the profile's generator G.
            let finPoint = rJac.toAffine() ?? AffinePoint<Profile>.generator

            let finXBytes = finPoint.x.bigEndianBytes
            var challengeHasher = SchnorrChallengePrefixCache.makeChallengeHasher(for: kind)
            challengeHasher.update(finXBytes)
            challengeHasher.update(aggXBytes)
            challengeHasher.update(messageBytes)
            let challengeScalar = Scalar<Profile>(reducing48BigEndianBytes: challengeHasher.finalize())

            let sPart: Scalar<Profile>
            if keyAggContext.tweakAcc.isZero {
                sPart = .zero
            } else {
                let prod = challengeScalar.multiplied(by: keyAggContext.tweakAcc)
                sPart = keyAggContext.aggregatedPoint.y.isOdd ? prod.negated() : prod
            }

            self.keyAggContext = keyAggContext
            self.nonceCoefB = bScalar
            self.challengeE = challengeScalar
            self.finNonceX = finPoint.x
            self.finNonceHasOddY = finPoint.y.isOdd
            self.sPart = sPart
        }

        /// Canonical 48-byte big-endian `R.x` coordinate of the effective session nonce.
        public var finalNonceXCoordinate: CanonicalFieldBytes<Profile> {
            CanonicalFieldBytes(uncheckedCanonicalBytes: finNonceX.bigEndianBytes)
        }
    }

    /// Generates a fresh single-use ``SecretNonce`` and ``PublicNonce`` using 48 bytes of platform
    /// CSPRNG randomness (`SystemRandomNumberGenerator`).
    public static func generateNonce(
        secretKey: SecretKey<Profile>? = nil,
        publicKey: PublicKey<Profile>,
        aggregatedPublicKey: XOnlyPublicKey<Profile>? = nil,
        message: [UInt8]? = nil,
        extraInput: [UInt8]? = nil
    ) throws -> (secretNonce: SecretNonce, publicNonce: PublicNonce) {
        guard Profile.verifiedKind != nil else {
            throw SwiftSecp384k1Error.unsupportedProfile
        }
        var sessionRand = [UInt8](repeating: 0, count: CurveSpec.fieldByteCount)
        defer { CTZeroizer.zeroize(&sessionRand) }
        CTRandom.fill48Bytes(&sessionRand)
        return try generateNonce(
            sessionRandomness: &sessionRand,
            secretKey: secretKey,
            publicKey: publicKey,
            aggregatedPublicKey: aggregatedPublicKey,
            message: message,
            extraInput: extraInput
        )
    }

    /// Generates a BIP-327-384 ``SecretNonce`` and ``PublicNonce`` from caller-supplied 48-byte
    /// secret `sessionRandomness`, **immediately zeroing `sessionRandomness` in place** (matching
    /// MIT `callebtc/secp384k1@5ec1579` `secp384k1_musig_nonce_gen`) to prevent accidental reuse.
    ///
    /// - Important: Prefer ``generateNonce(secretKey:publicKey:aggregatedPublicKey:message:extraInput:)``
    ///   for application callers. Use this overload only when supplying fresh secret CSPRNG
    ///   randomness from an external entropy source or executing deterministic test vectors.
    /// - Warning: `sessionRandomness` MUST be 48 bytes of fresh, uniformly random, secret entropy
    ///   that is **never** repeated across sessions. Reusing identical `sessionRandomness` with the
    ///   same inputs regenerates identical `(k1, k2)` scalars and enables immediate private-key recovery.
    ///
    /// - Throws:
    ///   - ``SwiftSecp384k1Error/unsupportedProfile`` if `Profile` is not a built-in profile.
    ///   - ``SwiftSecp384k1Error/invalidByteLength(expected:actual:)`` if `sessionRandomness` is not 48 bytes.
    ///   - ``SwiftSecp384k1Error/invalidMuSig2Input`` if `sessionRandomness` is all zeros or `extraInput` exceeds `UInt32.max` bytes.
    ///   - ``SwiftSecp384k1Error/signingFailed`` if derived `k1 == 0` or `k2 == 0`.
    public static func generateNonce(
        sessionRandomness: inout [UInt8],
        secretKey: SecretKey<Profile>? = nil,
        publicKey: PublicKey<Profile>,
        aggregatedPublicKey: XOnlyPublicKey<Profile>? = nil,
        message: [UInt8]? = nil,
        extraInput: [UInt8]? = nil
    ) throws -> (secretNonce: SecretNonce, publicNonce: PublicNonce) {
        guard let kind = Profile.verifiedKind else {
            throw SwiftSecp384k1Error.unsupportedProfile
        }
        guard sessionRandomness.count == CurveSpec.fieldByteCount else {
            throw SwiftSecp384k1Error.invalidByteLength(
                expected: CurveSpec.fieldByteCount,
                actual: sessionRandomness.count
            )
        }
        var sessionRand = [UInt8](repeating: 0, count: CurveSpec.fieldByteCount)
        defer { CTZeroizer.zeroize(&sessionRand) }
        for idx in 0..<CurveSpec.fieldByteCount {
            sessionRand[idx] = sessionRandomness[idx]
        }
        // Immediately wipe caller-owned entropy in place (matching libsecp384k1's
        // secp384k1_musig_nonce_gen contract) so passing the same variable twice fails closed.
        CTZeroizer.zeroize(&sessionRandomness)

        // Reject all-zero session randomness in constant time (defense-in-depth against broken RNGs).
        var orAcc: UInt64 = 0
        for byte in sessionRand {
            orAcc |= UInt64(byte)
        }
        guard CTMask.fromNonZero(orAcc) != 0 else {
            throw SwiftSecp384k1Error.invalidMuSig2Input
        }
        if let extraInput, extraInput.count > Int(UInt32.max) {
            throw SwiftSecp384k1Error.invalidMuSig2Input
        }

        var rand48 = [UInt8](repeating: 0, count: CurveSpec.fieldByteCount)
        defer { CTZeroizer.zeroize(&rand48) }
        if let secretKey {
            var auxHasher = SHA384(preloadedPrefix96: MuSig2PrefixCache.nonceAuxPrefix96, wipeWorkingState: true)
            auxHasher.update(sessionRand)
            var auxMask = auxHasher.finalizeAndWipe()
            defer { CTZeroizer.zeroize(&auxMask) }
            secretKey.withUnsafeBytes { skBuf in
                for idx in 0..<CurveSpec.fieldByteCount {
                    rand48[idx] = skBuf[idx] ^ auxMask[idx]
                }
            }
        } else {
            for idx in 0..<CurveSpec.fieldByteCount {
                rand48[idx] = sessionRand[idx]
            }
        }

        var baseHasher = makeNonceGenHasher(
            rand48: rand48,
            publicKey: publicKey,
            aggregatedPublicKey: aggregatedPublicKey,
            message: message,
            extraInput: extraInput
        )
        defer { baseHasher.wipe() }

        var k1 = deriveNonceScalar(baseHasher: baseHasher, index: 0)
        var k2 = deriveNonceScalar(baseHasher: baseHasher, index: 1)
        defer {
            CTZeroizer.zeroize(&k1)
            CTZeroizer.zeroize(&k2)
        }
        guard k1.isZeroMask() == 0, k2.isZeroMask() == 0 else {
            throw SwiftSecp384k1Error.signingFailed
        }

        let (r1, r2) = try computePublicNoncePointsCT(k1Limbs: k1.limbs, k2Limbs: k2.limbs, kind: kind)
        let secNonce = SecretNonce(k1: k1.limbs, k2: k2.limbs, publicKey: publicKey)
        let pubNonce = PublicNonce(r1: r1, r2: r2)
        return (secNonce, pubNonce)
    }

    /// Aggregates a non-empty list of signer ``PublicNonce`` values into an ``AggregatedNonce``.
    public static func aggregateNonces(_ publicNonces: [PublicNonce]) throws -> AggregatedNonce {
        guard Profile.verifiedKind != nil else {
            throw SwiftSecp384k1Error.unsupportedProfile
        }
        guard !publicNonces.isEmpty else {
            throw SwiftSecp384k1Error.invalidMuSig2Input
        }
        var acc1 = JacobianPoint<Profile>.infinity
        var acc2 = JacobianPoint<Profile>.infinity
        for nonce in publicNonces {
            acc1 = acc1.adding(nonce.r1)
            acc2 = acc2.adding(nonce.r2)
        }
        return AggregatedNonce(r1: acc1.toAffine(), r2: acc2.toAffine())
    }

    /// Produces a constant-time MuSig2 partial signature, unconditionally consuming and wiping
    /// `secretNonce` before performing any signing arithmetic.
    ///
    /// - Throws:
    ///   - ``SwiftSecp384k1Error/unsupportedProfile`` if `Profile` is not a built-in profile.
    ///   - ``SwiftSecp384k1Error/nonceAlreadyUsed`` if `secretNonce` was already consumed.
    ///   - ``SwiftSecp384k1Error/invalidMuSig2Input`` if `secretKey.compressedPublicKey` does not match
    ///     `secretNonce.publicKey` or is not a member of `keyAggContext`.
    public static func partialSign(
        secretNonce: inout SecretNonce,
        secretKey: SecretKey<Profile>,
        keyAggContext: KeyAggContext,
        session: Session
    ) throws -> PartialSignature {
        guard let kind = Profile.verifiedKind else {
            throw SwiftSecp384k1Error.unsupportedProfile
        }
        // Unconditionally consume and zeroize the single-use SecretNonce FIRST, even if
        // subsequent public-key or context checks throw.
        let (k1Init, k2Init, noncePublicKey) = try secretNonce.consume()
        var k1Limbs = k1Init
        var k2Limbs = k2Init
        defer {
            CTZeroizer.zeroize(&k1Limbs)
            CTZeroizer.zeroize(&k2Limbs)
        }

        let signerPubKey = secretKey.compressedPublicKey
        guard
            session.keyAggContext == keyAggContext,
            signerPubKey == noncePublicKey,
            let keyAggCoef = keyAggContext.coefficientScalar(for: signerPubKey)
        else {
            throw SwiftSecp384k1Error.invalidMuSig2Input
        }

        let negateNonceMask = CTMask.fromBit(session.finNonceHasOddY ? 1 : 0)
        let negateSecretMask = CTMask.fromBit(
            (keyAggContext.aggregatedPoint.y.isOdd != keyAggContext.parityAcc) ? 1 : 0
        )

        return secretKey.withRawSecretLimbs { rawSecretLimbs in
            let bundle = PartialSignBundle(
                k1Limbs: k1Limbs,
                k2Limbs: k2Limbs,
                rawSecretLimbs: rawSecretLimbs,
                bLimbs: session.nonceCoefB.limbs,
                eLimbs: session.challengeE.limbs,
                coefLimbs: keyAggCoef.limbs,
                negateNonceMask: negateNonceMask,
                negateSecretMask: negateSecretMask
            )
            let sScalar = partialSignScalarCT(bundle, kind: kind)
            return PartialSignature(validatedScalar: sScalar)
        }
    }

    /// Verifies a signer's ``PartialSignature`` against their ``PublicNonce``, compressed ``PublicKey``,
    /// ``KeyAggContext``, and ``Session``.
    public static func verifyPartialSignature(
        _ partialSignature: PartialSignature,
        publicNonce: PublicNonce,
        publicKey: PublicKey<Profile>,
        keyAggContext: KeyAggContext,
        session: Session
    ) -> Bool {
        guard let kind = Profile.verifiedKind else {
            return false
        }
        guard
            session.keyAggContext == keyAggContext,
            let keyAggCoef = keyAggContext.coefficientScalar(for: publicKey)
        else {
            return false
        }
        switch kind {
        case .roasbeef:
            return verifyPartialSpecialized(
                partialSignature: partialSignature,
                publicNonce: publicNonce,
                publicKey: publicKey,
                keyAggCoef: keyAggCoef,
                session: session,
                as: RoasbeefSecp384k1.self
            )
        case .callebtc:
            return verifyPartialSpecialized(
                partialSignature: partialSignature,
                publicNonce: publicNonce,
                publicKey: publicKey,
                keyAggCoef: keyAggCoef,
                session: session,
                as: CallebtcSecp384k1.self
            )
        }
    }

    /// Aggregates a non-empty list of ``PartialSignature`` values into a final 96-byte
    /// ``SchnorrSignature`` verifiable by ``Schnorr/verify(_:for:publicKey:)``.
    public static func aggregatePartialSignatures(
        _ partialSignatures: [PartialSignature],
        session: Session
    ) throws -> SchnorrSignature<Profile> {
        guard Profile.verifiedKind != nil else {
            throw SwiftSecp384k1Error.unsupportedProfile
        }
        guard !partialSignatures.isEmpty else {
            throw SwiftSecp384k1Error.invalidMuSig2Input
        }
        var total = session.sPart
        for partial in partialSignatures {
            total = total.adding(partial.scalar)
        }
        return SchnorrSignature<Profile>(uncheckedValidatedR: session.finNonceX, s: total)
    }

    // MARK: - Private Helpers

    private static func makeNonceGenHasher(
        rand48: [UInt8],
        publicKey: PublicKey<Profile>,
        aggregatedPublicKey: XOnlyPublicKey<Profile>?,
        message: [UInt8]?,
        extraInput: [UInt8]?
    ) -> SHA384 {
        var hasher = SHA384(preloadedPrefix96: MuSig2PrefixCache.nonceGenPrefix96, wipeWorkingState: true)
        hasher.update(rand48)
        hasher.update([UInt8(CurveSpec.compressedPublicKeyByteCount)])
        hasher.update(publicKey.compressedBytes)

        if let aggregatedPublicKey {
            hasher.update([UInt8(CurveSpec.publicKeyByteCount)])
            hasher.update(aggregatedPublicKey.xBytes)
        } else {
            hasher.update([0])
        }

        if let message {
            hasher.update([1])
            let msgLen = UInt64(message.count)
            hasher.update([
                UInt8(truncatingIfNeeded: msgLen >> 56),
                UInt8(truncatingIfNeeded: msgLen >> 48),
                UInt8(truncatingIfNeeded: msgLen >> 40),
                UInt8(truncatingIfNeeded: msgLen >> 32),
                UInt8(truncatingIfNeeded: msgLen >> 24),
                UInt8(truncatingIfNeeded: msgLen >> 16),
                UInt8(truncatingIfNeeded: msgLen >> 8),
                UInt8(truncatingIfNeeded: msgLen),
            ])
            hasher.update(message)
        } else {
            hasher.update([0])
        }

        if let extraInput {
            let extraLen = UInt32(extraInput.count)
            hasher.update([
                UInt8(truncatingIfNeeded: extraLen >> 24),
                UInt8(truncatingIfNeeded: extraLen >> 16),
                UInt8(truncatingIfNeeded: extraLen >> 8),
                UInt8(truncatingIfNeeded: extraLen),
            ])
            hasher.update(extraInput)
        } else {
            hasher.update([0, 0, 0, 0])
        }
        return hasher
    }

    private static func deriveNonceScalar(baseHasher: SHA384, index: UInt8) -> CTScalar<Profile> {
        var branchHasher = baseHasher
        branchHasher.update([index])
        var digest = branchHasher.finalizeAndWipe()
        defer { CTZeroizer.zeroize(&digest) }
        return CTScalar<Profile>(reducing48BigEndianBytes: digest)
    }

    private static func computePublicNoncePointsCT(
        k1Limbs: UInt384Limbs,
        k2Limbs: UInt384Limbs,
        kind: CurveProfileKind
    ) throws -> (r1: AffinePoint<Profile>, r2: AffinePoint<Profile>) {
        switch kind {
        case .roasbeef:
            let (r1, r2) = try CTSigningCore.computeMuSig2PublicNoncePointsRoasbeef(
                k1Limbs: k1Limbs,
                k2Limbs: k2Limbs
            )
            guard
                let typedR1 = r1 as? AffinePoint<Profile>,
                let typedR2 = r2 as? AffinePoint<Profile>
            else {
                preconditionFailure("Profile specialization mismatch for RoasbeefSecp384k1")
            }
            return (typedR1, typedR2)
        case .callebtc:
            let (r1, r2) = try CTSigningCore.computeMuSig2PublicNoncePointsCallebtc(
                k1Limbs: k1Limbs,
                k2Limbs: k2Limbs
            )
            guard
                let typedR1 = r1 as? AffinePoint<Profile>,
                let typedR2 = r2 as? AffinePoint<Profile>
            else {
                preconditionFailure("Profile specialization mismatch for CallebtcSecp384k1")
            }
            return (typedR1, typedR2)
        }
    }

    private struct PartialSignBundle {
        let k1Limbs: UInt384Limbs
        let k2Limbs: UInt384Limbs
        let rawSecretLimbs: UInt384Limbs
        let bLimbs: UInt384Limbs
        let eLimbs: UInt384Limbs
        let coefLimbs: UInt384Limbs
        let negateNonceMask: UInt64
        let negateSecretMask: UInt64
    }

    private static func partialSignScalarCT(
        _ bundle: PartialSignBundle,
        kind: CurveProfileKind
    ) -> Scalar<Profile> {
        let sLimbs: UInt384Limbs
        switch kind {
        case .roasbeef:
            let inputs = MuSig2PartialSignInputs<RoasbeefSecp384k1>(
                b: CTScalar(canonical: bundle.bLimbs),
                e: CTScalar(canonical: bundle.eLimbs),
                keyAggCoef: CTScalar(canonical: bundle.coefLimbs),
                negateNonceMask: bundle.negateNonceMask,
                negateSecretMask: bundle.negateSecretMask
            )
            sLimbs =
                CTSigningCore.muSig2PartialSignRoasbeef(
                    k1: CTScalar(canonical: bundle.k1Limbs),
                    k2: CTScalar(canonical: bundle.k2Limbs),
                    rawSecret: CTScalar(canonical: bundle.rawSecretLimbs),
                    inputs: inputs
                ).limbs
        case .callebtc:
            let inputs = MuSig2PartialSignInputs<CallebtcSecp384k1>(
                b: CTScalar(canonical: bundle.bLimbs),
                e: CTScalar(canonical: bundle.eLimbs),
                keyAggCoef: CTScalar(canonical: bundle.coefLimbs),
                negateNonceMask: bundle.negateNonceMask,
                negateSecretMask: bundle.negateSecretMask
            )
            sLimbs =
                CTSigningCore.muSig2PartialSignCallebtc(
                    k1: CTScalar(canonical: bundle.k1Limbs),
                    k2: CTScalar(canonical: bundle.k2Limbs),
                    rawSecret: CTScalar(canonical: bundle.rawSecretLimbs),
                    inputs: inputs
                ).limbs
        }
        return Scalar<Profile>(canonical: sLimbs)
    }

    private static func verifyPartialSpecialized<ConcreteProfile: Secp384k1Profile>(
        partialSignature: PartialSignature,
        publicNonce: PublicNonce,
        publicKey: PublicKey<Profile>,
        keyAggCoef: Scalar<Profile>,
        session: Session,
        as _: ConcreteProfile.Type
    ) -> Bool {
        precondition(ConcreteProfile.self == Profile.self, "Profile specialization mismatch")
        guard
            let sScalar = partialSignature.scalar as? Scalar<ConcreteProfile>,
            let r1 = publicNonce.r1 as? AffinePoint<ConcreteProfile>,
            let r2 = publicNonce.r2 as? AffinePoint<ConcreteProfile>,
            let pkPoint = publicKey.point as? AffinePoint<ConcreteProfile>,
            let coef = keyAggCoef as? Scalar<ConcreteProfile>,
            let bScalar = session.nonceCoefB as? Scalar<ConcreteProfile>,
            let eScalar = session.challengeE as? Scalar<ConcreteProfile>
        else {
            preconditionFailure("Profile specialization type cast failed")
        }

        // Compute R_eff = (-1)^finNonceHasOddY * (R1 + [b]R2).
        var rEff = JacobianPoint<ConcreteProfile>.scalarMultiply(bScalar, r2).adding(r1)
        if session.finNonceHasOddY {
            rEff = rEff.negated()
        }

        // Compute e_adj = (-1)^negateKey * (e * a_i) and verify [-s]G + [e_adj]P + R_eff == O.
        let negateKey = session.keyAggContext.aggregatedPoint.y.isOdd != session.keyAggContext.parityAcc
        var eAdj = eScalar.multiplied(by: coef)
        if negateKey {
            eAdj = eAdj.negated()
        }
        let lhs = JacobianPoint<ConcreteProfile>.linearCombinationGLVStrauss(
            generatorScalar: sScalar.negated(),
            pointScalar: eAdj,
            point: pkPoint
        )
        return lhs.adding(rEff).isInfinity
    }
}

@available(*, unavailable)
extension MuSig2.SecretNonce: Sendable {}
