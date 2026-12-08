// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

/// Cached 96-byte BIP-340-style signing tag prefixes (`aux` and `nonce`) for both built-in profiles.
enum SchnorrSigningPrefixCache {
    static let roasbeefAuxPrefix96 = SHA384.taggedPrefix96(
        forTag: RoasbeefSecp384k1.parameters.auxTag
    )
    static let roasbeefNoncePrefix96 = SHA384.taggedPrefix96(
        forTag: RoasbeefSecp384k1.parameters.nonceTag
    )
    static let callebtcAuxPrefix96 = SHA384.taggedPrefix96(
        forTag: CallebtcSecp384k1.parameters.auxTag
    )
    static let callebtcNoncePrefix96 = SHA384.taggedPrefix96(
        forTag: CallebtcSecp384k1.parameters.nonceTag
    )

    static func makeAuxHasher(for kind: CurveProfileKind) -> SHA384 {
        switch kind {
        case .roasbeef:
            return SHA384(preloadedPrefix96: roasbeefAuxPrefix96, wipeWorkingState: true)
        case .callebtc:
            return SHA384(preloadedPrefix96: callebtcAuxPrefix96, wipeWorkingState: true)
        }
    }

    static func makeNonceHasher(for kind: CurveProfileKind) -> SHA384 {
        switch kind {
        case .roasbeef:
            return SHA384(preloadedPrefix96: roasbeefNoncePrefix96, wipeWorkingState: true)
        case .callebtc:
            return SHA384(preloadedPrefix96: callebtcNoncePrefix96, wipeWorkingState: true)
        }
    }
}

/// Non-generic concrete CT signing kernels so WMO emits concrete zero-witness specializations
/// for both ``RoasbeefSecp384k1`` and ``CallebtcSecp384k1``.
enum CTSigningCore {
    @inline(never)
    static func finalizeScalarRoasbeef(
        k: CTScalar<RoasbeefSecp384k1>,
        challenge: CTScalar<RoasbeefSecp384k1>,
        dPrime: CTScalar<RoasbeefSecp384k1>
    ) -> CTScalar<RoasbeefSecp384k1> {
        k.adding(challenge.multiplied(by: dPrime))
    }

    @inline(never)
    static func finalizeScalarCallebtc(
        k: CTScalar<CallebtcSecp384k1>,
        challenge: CTScalar<CallebtcSecp384k1>,
        dPrime: CTScalar<CallebtcSecp384k1>
    ) -> CTScalar<CallebtcSecp384k1> {
        k.adding(challenge.multiplied(by: dPrime))
    }

    @inline(never)
    static func computeNoncePointRoasbeef(
        k0: CTScalar<RoasbeefSecp384k1>
    ) throws -> (rxField: FieldElement<RoasbeefSecp384k1>, k: CTScalar<RoasbeefSecp384k1>) {
        var rProj = CTProjectivePoint<RoasbeefSecp384k1>.scalarMultiplyGeneratorCT(k0)
        var (rxCT, ryCT, rInfMask) = rProj.toAffineCT()
        defer {
            CTZeroizer.zeroize(&rProj)
            CTZeroizer.zeroize(&rxCT)
            CTZeroizer.zeroize(&ryCT)
        }
        guard rInfMask == 0 else {
            throw SwiftSecp384k1Error.signingFailed
        }
        let k = k0.conditionalNegate(mask: ryCT.isOddMask())
        return (rxCT.publicFieldElement, k)
    }

    @inline(never)
    static func computeNoncePointCallebtc(
        k0: CTScalar<CallebtcSecp384k1>
    ) throws -> (rxField: FieldElement<CallebtcSecp384k1>, k: CTScalar<CallebtcSecp384k1>) {
        var rProj = CTProjectivePoint<CallebtcSecp384k1>.scalarMultiplyGeneratorCT(k0)
        var (rxCT, ryCT, rInfMask) = rProj.toAffineCT()
        defer {
            CTZeroizer.zeroize(&rProj)
            CTZeroizer.zeroize(&rxCT)
            CTZeroizer.zeroize(&ryCT)
        }
        guard rInfMask == 0 else {
            throw SwiftSecp384k1Error.signingFailed
        }
        let k = k0.conditionalNegate(mask: ryCT.isOddMask())
        return (rxCT.publicFieldElement, k)
    }

    @inline(never)
    static func derivePublicKeyAndEvenSecretRoasbeef(
        secretLimbs: UInt384Limbs
    ) throws -> (evenYSecretLimbs: UInt384Limbs, publicKey: XOnlyPublicKey<RoasbeefSecp384k1>) {
        try derivePublicKeyAndEvenSecretConcrete(secretLimbs: secretLimbs, as: RoasbeefSecp384k1.self)
    }

    @inline(never)
    static func derivePublicKeyAndEvenSecretCallebtc(
        secretLimbs: UInt384Limbs
    ) throws -> (evenYSecretLimbs: UInt384Limbs, publicKey: XOnlyPublicKey<CallebtcSecp384k1>) {
        try derivePublicKeyAndEvenSecretConcrete(secretLimbs: secretLimbs, as: CallebtcSecp384k1.self)
    }

    @inline(__always)
    private static func derivePublicKeyAndEvenSecretConcrete<ConcreteProfile: Secp384k1Profile>(
        secretLimbs: UInt384Limbs,
        as _: ConcreteProfile.Type
    ) throws -> (evenYSecretLimbs: UInt384Limbs, publicKey: XOnlyPublicKey<ConcreteProfile>) {
        var secret = CTScalar<ConcreteProfile>(canonical: secretLimbs)
        defer { CTZeroizer.zeroize(&secret) }

        var proj = CTProjectivePoint<ConcreteProfile>.scalarMultiplyGeneratorCT(secret)
        var (ax, ay, isInfMask) = proj.toAffineCT()
        defer {
            CTZeroizer.zeroize(&proj)
            CTZeroizer.zeroize(&ax)
            CTZeroizer.zeroize(&ay)
        }
        guard isInfMask == 0 else {
            throw SwiftSecp384k1Error.signingFailed
        }

        let oddMask = ay.isOddMask()
        var evenYSecret = secret.conditionalNegate(mask: oddMask)
        let evenYLimbs = evenYSecret.limbs
        CTZeroizer.zeroize(&evenYSecret)
        let evenY = ay.conditionalNegate(mask: oddMask)

        guard
            let affine = try? AffinePoint<ConcreteProfile>(x: ax.publicFieldElement, y: evenY.publicFieldElement),
            let concretePub = XOnlyPublicKey<ConcreteProfile>(validatedEvenYPoint: affine)
        else {
            throw SwiftSecp384k1Error.signingFailed
        }
        return (evenYLimbs, concretePub)
    }

    @inline(never)
    static func signRawCTRoasbeef(
        messageBytes: [UInt8],
        evenYSecretLimbs: UInt384Limbs,
        publicKeyXBytes: [UInt8],
        aux48: [UInt8]
    ) throws -> SchnorrSignature<RoasbeefSecp384k1> {
        var dPrime = CTScalar<RoasbeefSecp384k1>(canonical: evenYSecretLimbs)
        defer { CTZeroizer.zeroize(&dPrime) }

        var nonceDigest = deriveNonceDigest(
            messageBytes: messageBytes,
            dPrimeLimbs: dPrime.limbs,
            publicKeyXBytes: publicKeyXBytes,
            aux48: aux48,
            kind: .roasbeef
        )
        defer { CTZeroizer.zeroize(&nonceDigest) }

        var k0 = CTScalar<RoasbeefSecp384k1>(reducing48BigEndianBytes: nonceDigest)
        defer { CTZeroizer.zeroize(&k0) }
        guard k0.isZeroMask() == 0 else {
            throw SwiftSecp384k1Error.signingFailed
        }

        var (rxField, k) = try computeNoncePointRoasbeef(k0: k0)
        defer { CTZeroizer.zeroize(&k) }

        let rxBytes = rxField.bigEndianBytes
        var challengeHasher = SchnorrChallengePrefixCache.makeChallengeHasher(for: .roasbeef)
        challengeHasher.update(rxBytes)
        challengeHasher.update(publicKeyXBytes)
        challengeHasher.update(messageBytes)
        let challenge = CTScalar<RoasbeefSecp384k1>(reducing48BigEndianBytes: challengeHasher.finalize())

        let sCT = finalizeScalarRoasbeef(k: k, challenge: challenge, dPrime: dPrime)
        return SchnorrSignature<RoasbeefSecp384k1>(uncheckedValidatedR: rxField, s: sCT.publicScalar)
    }

    @inline(never)
    static func signRawCTCallebtc(
        messageBytes: [UInt8],
        evenYSecretLimbs: UInt384Limbs,
        publicKeyXBytes: [UInt8],
        aux48: [UInt8]
    ) throws -> SchnorrSignature<CallebtcSecp384k1> {
        var dPrime = CTScalar<CallebtcSecp384k1>(canonical: evenYSecretLimbs)
        defer { CTZeroizer.zeroize(&dPrime) }

        var nonceDigest = deriveNonceDigest(
            messageBytes: messageBytes,
            dPrimeLimbs: dPrime.limbs,
            publicKeyXBytes: publicKeyXBytes,
            aux48: aux48,
            kind: .callebtc
        )
        defer { CTZeroizer.zeroize(&nonceDigest) }

        var k0 = CTScalar<CallebtcSecp384k1>(reducing48BigEndianBytes: nonceDigest)
        defer { CTZeroizer.zeroize(&k0) }
        guard k0.isZeroMask() == 0 else {
            throw SwiftSecp384k1Error.signingFailed
        }

        var (rxField, k) = try computeNoncePointCallebtc(k0: k0)
        defer { CTZeroizer.zeroize(&k) }

        let rxBytes = rxField.bigEndianBytes
        var challengeHasher = SchnorrChallengePrefixCache.makeChallengeHasher(for: .callebtc)
        challengeHasher.update(rxBytes)
        challengeHasher.update(publicKeyXBytes)
        challengeHasher.update(messageBytes)
        let challenge = CTScalar<CallebtcSecp384k1>(reducing48BigEndianBytes: challengeHasher.finalize())

        let sCT = finalizeScalarCallebtc(k: k, challenge: challenge, dPrime: dPrime)
        return SchnorrSignature<CallebtcSecp384k1>(uncheckedValidatedR: rxField, s: sCT.publicScalar)
    }

    private static func deriveNonceDigest(
        messageBytes: [UInt8],
        dPrimeLimbs: UInt384Limbs,
        publicKeyXBytes: [UInt8],
        aux48: [UInt8],
        kind: CurveProfileKind
    ) -> [UInt8] {
        var auxHasher = SchnorrSigningPrefixCache.makeAuxHasher(for: kind)
        auxHasher.update(aux48)
        var auxMask = auxHasher.finalizeAndWipe()
        defer { CTZeroizer.zeroize(&auxMask) }

        var dPrimeBytes = dPrimeLimbs.bigEndianBytes
        defer { CTZeroizer.zeroize(&dPrimeBytes) }

        var maskedKey = [UInt8](repeating: 0, count: CurveSpec.fieldByteCount)
        defer { CTZeroizer.zeroize(&maskedKey) }
        for idx in 0..<CurveSpec.fieldByteCount {
            maskedKey[idx] = dPrimeBytes[idx] ^ auxMask[idx]
        }

        var nonceHasher = SchnorrSigningPrefixCache.makeNonceHasher(for: kind)
        nonceHasher.update(maskedKey)
        nonceHasher.update(publicKeyXBytes)
        nonceHasher.update(messageBytes)
        return nonceHasher.finalizeAndWipe()
    }
}

extension Schnorr {
    /// Signs an arbitrary-length `message` using hedged BIP-340-style 384-bit Schnorr signing
    /// with 48 bytes of fresh platform CSPRNG auxiliary randomness (`SystemRandomNumberGenerator`).
    ///
    /// Executes all secret-dependent arithmetic through the dedicated Stage 5 constant-time layer
    /// (`CTFieldElement`, `CTScalar`, `CTProjectivePoint`), wipes transient secret buffers, and
    /// verifies the resulting signature before returning to defend against fault-injection attacks.
    ///
    /// - Throws:
    ///   - ``SwiftSecp384k1Error/unsupportedProfile`` if `Profile` is not a built-in profile.
    ///   - ``SwiftSecp384k1Error/signingFailed`` if nonce derivation yields `0` or self-verification fails.
    public static func sign<Message: Collection>(
        _ message: Message,
        with secretKey: SecretKey<Profile>
    ) throws -> SchnorrSignature<Profile> where Message.Element == UInt8 {
        guard Profile.verifiedKind != nil else {
            throw SwiftSecp384k1Error.unsupportedProfile
        }
        var rng = SystemRandomNumberGenerator()
        var aux = [UInt8](repeating: 0, count: CurveSpec.fieldByteCount)
        defer { CTZeroizer.zeroize(&aux) }
        for wordIndex in 0..<6 {
            let word = rng.next()
            let base = wordIndex * 8
            aux[base] = UInt8(truncatingIfNeeded: word >> 56)
            aux[base + 1] = UInt8(truncatingIfNeeded: word >> 48)
            aux[base + 2] = UInt8(truncatingIfNeeded: word >> 40)
            aux[base + 3] = UInt8(truncatingIfNeeded: word >> 32)
            aux[base + 4] = UInt8(truncatingIfNeeded: word >> 24)
            aux[base + 5] = UInt8(truncatingIfNeeded: word >> 16)
            aux[base + 6] = UInt8(truncatingIfNeeded: word >> 8)
            aux[base + 7] = UInt8(truncatingIfNeeded: word)
        }
        return try sign(message, with: secretKey, auxiliaryRandomness: aux)
    }

    /// Deterministically signs `message` using all-zero 48-byte auxiliary randomness, matching both
    /// `Roasbeef/secp384k1` `Sign(msg, nil)` and `callebtc/secp384k1` `sign_custom(..., NULL)`.
    public static func signDeterministic<Message: Collection>(
        _ message: Message,
        with secretKey: SecretKey<Profile>
    ) throws -> SchnorrSignature<Profile> where Message.Element == UInt8 {
        let zeroAux = [UInt8](repeating: 0, count: CurveSpec.fieldByteCount)
        return try sign(message, with: secretKey, auxiliaryRandomness: zeroAux)
    }

    /// Signs `message` with an explicit 48-byte `auxiliaryRandomness` input following BIP-340-style
    /// 384-bit nonce derivation (`t = d' XOR TaggedHash384(auxTag, aux48)`,
    /// `k0 = TaggedHash384(nonceTag, t || P.x || message) mod n`).
    ///
    /// Produces bit-for-bit identical signatures to both `Roasbeef/secp384k1@b6cb651` (for
    /// ``RoasbeefSecp384k1``) and `callebtc/secp384k1@5ec1579` (for ``CallebtcSecp384k1``).
    ///
    /// - Throws:
    ///   - ``SwiftSecp384k1Error/unsupportedProfile`` if `Profile` is not a built-in profile.
    ///   - ``SwiftSecp384k1Error/invalidByteLength(expected:actual:)`` if `auxiliaryRandomness` is not 48 bytes.
    ///   - ``SwiftSecp384k1Error/signingFailed`` if nonce derivation yields `0` or self-verification fails.
    public static func sign<Message: Collection, AuxBytes: Collection>(
        _ message: Message,
        with secretKey: SecretKey<Profile>,
        auxiliaryRandomness: AuxBytes
    ) throws -> SchnorrSignature<Profile> where Message.Element == UInt8, AuxBytes.Element == UInt8 {
        guard let kind = Profile.verifiedKind else {
            throw SwiftSecp384k1Error.unsupportedProfile
        }
        var aux = [UInt8](repeating: 0, count: CurveSpec.fieldByteCount)
        defer { CTZeroizer.zeroize(&aux) }
        try FixedWidthByteReader.readExactInto(auxiliaryRandomness, into: &aux)

        // Snapshot message bytes ONCE so stateful, lazy, or concurrently-mutated Collections
        // cannot yield distinct bytes across nonce derivation, challenge hashing, and self-verify
        // (which would otherwise risk nonce-reuse private-key recovery).
        let messageBytes = Array(message)
        let signature = try signRawCT(messageBytes, with: secretKey, aux48: aux, kind: kind)

        // Fault-injection countermeasure: re-parse the exact 96-byte wire encoding and verify it
        // against the snapshotted message before emitting.
        guard
            let wireSignature = try? SchnorrSignature<Profile>(rawRepresentation: signature.rawRepresentation),
            verify(wireSignature, for: messageBytes, publicKey: secretKey.publicKey)
        else {
            throw SwiftSecp384k1Error.signingFailed
        }
        return signature
    }

    /// Internal constant-time signing core prior to the public-output fault-injection verification check.
    ///
    /// Exposed `internal` so statistical timing audits (`dudect`) can independently evaluate the
    /// secret-dependent CT core without variance from variable-time public-output verification.
    static func signRawCT(
        _ messageBytes: [UInt8],
        with secretKey: SecretKey<Profile>,
        aux48: [UInt8],
        kind: CurveProfileKind
    ) throws -> SchnorrSignature<Profile> {
        precondition(aux48.count == CurveSpec.fieldByteCount)
        switch kind {
        case .roasbeef:
            let concreteSig = try CTSigningCore.signRawCTRoasbeef(
                messageBytes: messageBytes,
                evenYSecretLimbs: secretKey.evenYSecretLimbs,
                publicKeyXBytes: secretKey.publicKey.xBytes,
                aux48: aux48
            )
            guard let typedSig = concreteSig as? SchnorrSignature<Profile> else {
                preconditionFailure("Profile specialization type cast failed for RoasbeefSecp384k1")
            }
            return typedSig
        case .callebtc:
            let concreteSig = try CTSigningCore.signRawCTCallebtc(
                messageBytes: messageBytes,
                evenYSecretLimbs: secretKey.evenYSecretLimbs,
                publicKeyXBytes: secretKey.publicKey.xBytes,
                aux48: aux48
            )
            guard let typedSig = concreteSig as? SchnorrSignature<Profile> else {
                preconditionFailure("Profile specialization type cast failed for CallebtcSecp384k1")
            }
            return typedSig
        }
    }
}
