// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

import XCTest

@testable import SwiftSecp384k1

final class Stage6ProtocolsTests: XCTestCase {
    private enum UnsupportedProfile: Secp384k1Profile {}

    /// Stateful non-contiguous collection that mutates its yield on a second iteration.
    private final class MutatingSecondPassBytes: Collection {
        private let firstPass: [UInt8]
        private var started = false
        private var passNumber = 0

        init(_ bytes: [UInt8]) {
            self.firstPass = bytes
        }

        var startIndex: Int { 0 }
        var endIndex: Int { firstPass.count }
        func index(after i: Int) -> Int { i + 1 }

        subscript(position: Int) -> UInt8 {
            if position == 0 {
                if started {
                    passNumber += 1
                }
                started = true
            }
            return passNumber == 0 ? firstPass[position] : (firstPass[position] ^ 0xff)
        }
    }

    private func makeSecretKey<Profile: Secp384k1Profile>(
        seed: UInt8,
        as _: Profile.Type
    ) throws -> SecretKey<Profile> {
        var raw = [UInt8](repeating: 0, count: CurveSpec.scalarByteCount)
        raw[0] = seed
        raw[23] = seed &+ 0x31
        raw[47] = seed == 0 ? 1 : seed
        return try SecretKey<Profile>(rawRepresentation: raw)
    }

    private func makeRand48(seed: UInt8) -> [UInt8] {
        var out = [UInt8](repeating: 0, count: CurveSpec.fieldByteCount)
        let seedInt = Int(seed)
        for idx in 0..<CurveSpec.fieldByteCount {
            let mixed = idx * 17 + seedInt * 29 + 1
            out[idx] = UInt8(truncatingIfNeeded: mixed)
        }
        return out
    }

    // MARK: - PublicKey Tests

    func testPublicKeyGeneratorParityAndEncodingRoundTrip() throws {
        var one = [UInt8](repeating: 0, count: CurveSpec.scalarByteCount)
        one[CurveSpec.scalarByteCount - 1] = 1

        // Roasbeef G has odd y (0x03), Callebtc G has even y (0x02).
        let skR = try SecretKey<RoasbeefSecp384k1>(rawRepresentation: one)
        let pkR = skR.compressedPublicKey
        XCTAssertTrue(pkR.hasOddY)
        XCTAssertEqual(pkR.rawRepresentation.count, CurveSpec.compressedPublicKeyByteCount)
        XCTAssertEqual(pkR.rawRepresentation[0], 0x03)
        XCTAssertEqual(Array(pkR.rawRepresentation.dropFirst()), RoasbeefSecp384k1.generatorXBytes)
        XCTAssertEqual(pkR.uncompressedRepresentation.count, CurveSpec.uncompressedPublicKeyByteCount)
        XCTAssertEqual(pkR.uncompressedRepresentation[0], 0x04)
        XCTAssertEqual(Array(pkR.uncompressedRepresentation[1..<49]), RoasbeefSecp384k1.generatorXBytes)
        XCTAssertEqual(Array(pkR.uncompressedRepresentation[49..<97]), RoasbeefSecp384k1.generatorYBytes)

        let parsedCompR = try PublicKey<RoasbeefSecp384k1>(rawRepresentation: pkR.rawRepresentation)
        let parsedUncompR = try PublicKey<RoasbeefSecp384k1>(
            uncompressedRepresentation: pkR.uncompressedRepresentation
        )
        XCTAssertEqual(parsedCompR, pkR)
        XCTAssertEqual(parsedUncompR, pkR)
        XCTAssertEqual(Set([parsedCompR, parsedUncompR]).count, 1)
        XCTAssertEqual(pkR.xOnly.publicKey, skR.publicKey)
        XCTAssertTrue(pkR.xOnly.parityIsOdd)
        XCTAssertFalse(skR.publicKey.compressedPublicKey.hasOddY)
        XCTAssertEqual(skR.publicKey.compressedPublicKey.rawRepresentation[0], 0x02)

        let skC = try SecretKey<CallebtcSecp384k1>(rawRepresentation: one)
        let pkC = skC.compressedPublicKey
        XCTAssertFalse(pkC.hasOddY)
        XCTAssertEqual(pkC.rawRepresentation[0], 0x02)
        XCTAssertEqual(Array(pkC.rawRepresentation.dropFirst()), CallebtcSecp384k1.generatorXBytes)
        XCTAssertEqual(Array(pkC.uncompressedRepresentation[49..<97]), CallebtcSecp384k1.generatorYBytes)
        XCTAssertEqual(pkC.xOnly.publicKey, skC.publicKey)
        XCTAssertFalse(pkC.xOnly.parityIsOdd)
        XCTAssertEqual(skC.publicKey.compressedPublicKey, pkC)

        // Parsing from non-contiguous Collection slices works cleanly.
        let lazyComp = pkC.rawRepresentation.lazy.map { $0 }
        let lazyUncomp = pkC.uncompressedRepresentation.lazy.map { $0 }
        XCTAssertEqual(try PublicKey<CallebtcSecp384k1>(rawRepresentation: lazyComp), pkC)
        XCTAssertEqual(try PublicKey<CallebtcSecp384k1>(uncompressedRepresentation: lazyUncomp), pkC)
    }

    func testPublicKeyRejectsInvalidEncodingsLengthsOffCurveAndUnsupportedProfile() throws {
        let sk = try makeSecretKey(seed: 0x12, as: CallebtcSecp384k1.self)
        let validComp = sk.compressedPublicKey.rawRepresentation
        let validUncomp = sk.compressedPublicKey.uncompressedRepresentation

        // Invalid prefix bytes.
        for badPrefix: UInt8 in [0x00, 0x01, 0x04, 0x05, 0xff] {
            var bad = validComp
            bad[0] = badPrefix
            XCTAssertThrowsError(try PublicKey<CallebtcSecp384k1>(rawRepresentation: bad)) { err in
                XCTAssertEqual(err as? SwiftSecp384k1Error, .invalidPublicKeyEncoding)
            }
        }
        for badPrefix: UInt8 in [0x00, 0x02, 0x03, 0x06, 0xff] {
            var bad = validUncomp
            bad[0] = badPrefix
            XCTAssertThrowsError(try PublicKey<CallebtcSecp384k1>(uncompressedRepresentation: bad)) { err in
                XCTAssertEqual(err as? SwiftSecp384k1Error, .invalidPublicKeyEncoding)
            }
        }

        // Invalid lengths (short, long, oversized lazy).
        XCTAssertThrowsError(try PublicKey<CallebtcSecp384k1>(rawRepresentation: Array(validComp.dropLast()))) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .invalidByteLength(expected: 49, actual: 48))
        }
        XCTAssertThrowsError(
            try PublicKey<CallebtcSecp384k1>(uncompressedRepresentation: Array(validUncomp.dropLast()))
        ) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .invalidByteLength(expected: 97, actual: 96))
        }
        let oversized = repeatElement(UInt8(0x02), count: 1_000_000)
        XCTAssertThrowsError(try PublicKey<CallebtcSecp384k1>(rawRepresentation: oversized)) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .invalidByteLength(expected: 49, actual: nil))
        }

        // Field out of range (x == p, y == p).
        let xEqP = [UInt8(0x02)] + CallebtcSecp384k1.fieldModulusBytes
        XCTAssertThrowsError(try PublicKey<CallebtcSecp384k1>(rawRepresentation: xEqP)) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .fieldElementOutOfRange)
        }
        let uncompYEqP = [UInt8(0x04)] + Array(validUncomp[1..<49]) + CallebtcSecp384k1.fieldModulusBytes
        XCTAssertThrowsError(try PublicKey<CallebtcSecp384k1>(uncompressedRepresentation: uncompYEqP)) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .fieldElementOutOfRange)
        }

        // Off-curve BMM invalid-curve rejection (tampered y in uncompressed & non-residue x in compressed).
        var offCurveUncomp = validUncomp
        offCurveUncomp[96] ^= 0x01
        XCTAssertThrowsError(try PublicKey<CallebtcSecp384k1>(uncompressedRepresentation: offCurveUncomp)) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .publicKeyNotOnCurve)
        }

        // x = 0 has x^3 + 10 = 10; find a guaranteed non-residue x in 0...20.
        var foundNonResidue = false
        for smallX in UInt8(0)...20 {
            var raw = [UInt8](repeating: 0, count: 49)
            raw[0] = 0x02
            raw[48] = smallX
            do {
                _ = try PublicKey<CallebtcSecp384k1>(rawRepresentation: raw)
            } catch SwiftSecp384k1Error.publicKeyNotOnCurve {
                foundNonResidue = true
                break
            }
        }
        XCTAssertTrue(foundNonResidue)

        // Unsupported custom profile.
        XCTAssertThrowsError(try PublicKey<UnsupportedProfile>(rawRepresentation: validComp)) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .unsupportedProfile)
        }
        XCTAssertThrowsError(try PublicKey<UnsupportedProfile>(uncompressedRepresentation: validUncomp)) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .unsupportedProfile)
        }
    }

    // MARK: - ECDH & SharedSecret Tests

    func testECDHSymmetryAndRedactionForBothProfiles() throws {
        try verifyECDHSymmetry(for: RoasbeefSecp384k1.self)
        try verifyECDHSymmetry(for: CallebtcSecp384k1.self)
    }

    private func verifyECDHSymmetry<Profile: Secp384k1Profile>(for _: Profile.Type) throws {
        let skA = try makeSecretKey(seed: 0x07, as: Profile.self)
        let skB = try makeSecretKey(seed: 0x29, as: Profile.self)
        let skC = try makeSecretKey(seed: 0x83, as: Profile.self)

        let secAB = try ECDH<Profile>.sharedSecret(secretKey: skA, publicKey: skB.compressedPublicKey)
        let secBA = try ECDH<Profile>.sharedSecret(secretKey: skB, publicKey: skA.compressedPublicKey)
        let secAC = try ECDH<Profile>.sharedSecret(secretKey: skA, publicKey: skC.compressedPublicKey)
        XCTAssertEqual(secAB, secBA)
        XCTAssertNotEqual(secAB, secAC)

        // Verify default SHA-384 derivation matches custom (x, y) KDF closure bit-for-bit.
        let manualDigest: [UInt8] = try ECDH<Profile>.sharedSecret(
            secretKey: skA,
            publicKey: skB.compressedPublicKey
        ) { xBuf, yBuf in
            XCTAssertEqual(xBuf.count, CurveSpec.fieldByteCount)
            XCTAssertEqual(yBuf.count, CurveSpec.fieldByteCount)
            let version: UInt8 = (yBuf[47] & 0x01) | 0x02
            var input = [version]
            input.append(contentsOf: xBuf)
            return SHA384.hash(input)
        }
        let defaultBytes = secAB.withUnsafeBytes { Array($0) }
        XCTAssertEqual(defaultBytes.count, CurveSpec.sharedSecretByteCount)
        XCTAssertEqual(defaultBytes, manualDigest)

        // Verify exact consistency with reference variable-time scalar multiplication [dA]PB.
        let refPoint = skA.withRawSecretLimbs { dLimbs in
            JacobianPoint<Profile>.scalarMultiply(Scalar(canonical: dLimbs), skB.compressedPublicKey.point).toAffine()!
        }
        let expectedVersion: UInt8 = refPoint.y.isOdd ? 0x03 : 0x02
        XCTAssertEqual(defaultBytes, SHA384.hash([expectedVersion] + refPoint.x.bigEndianBytes))

        // Verify redaction and Mirror/dump non-exposure on SharedSecret.
        XCTAssertTrue(secAB.description.contains("redacted"))
        XCTAssertTrue(secAB.debugDescription.contains("redacted"))
        XCTAssertTrue(Mirror(reflecting: secAB).children.isEmpty)
        var dumped = ""
        dump(secAB, to: &dumped)
        let hexPrefix = defaultBytes.prefix(4).map { String(format: "%02x", $0) }.joined()
        XCTAssertFalse(dumped.contains(hexPrefix))
        XCTAssertFalse(dumped.contains("Storage"))
    }

    func testECDHCustomHashErrorPropagationAndNegatedPeerParity() throws {
        struct CustomKDFError: Error, Equatable {}
        let skA = try makeSecretKey(seed: 0x05, as: RoasbeefSecp384k1.self)
        let skB = try makeSecretKey(seed: 0x0b, as: RoasbeefSecp384k1.self)

        XCTAssertThrowsError(
            try ECDH<RoasbeefSecp384k1>.sharedSecret(secretKey: skA, publicKey: skB.compressedPublicKey) { _, _ in
                throw CustomKDFError()
            }
        ) { err in
            XCTAssertTrue(err is CustomKDFError)
        }

        // Negating the peer's y-coordinate flips the shared point's y-parity and MUST change the SHA-384 output.
        var negatedPeerBytes = skB.compressedPublicKey.rawRepresentation
        negatedPeerBytes[0] = negatedPeerBytes[0] == 0x02 ? 0x03 : 0x02
        let negatedPeer = try PublicKey<RoasbeefSecp384k1>(rawRepresentation: negatedPeerBytes)
        let secNormal = try ECDH<RoasbeefSecp384k1>.sharedSecret(secretKey: skA, publicKey: skB.compressedPublicKey)
        let secNegated = try ECDH<RoasbeefSecp384k1>.sharedSecret(secretKey: skA, publicKey: negatedPeer)
        XCTAssertNotEqual(secNormal, secNegated)
    }

    // MARK: - MuSig2 Tagged Hash Prefix Parity

    func testMuSig2TaggedHashPrefixesMatchCallebtc() {
        func first8Hex(_ bytes: [UInt8]) -> String {
            bytes.prefix(8).map { String(format: "%02x", $0) }.joined()
        }
        XCTAssertEqual(first8Hex(MuSig2PrefixCache.keyAggListPrefix96), "fd1eda7afd2a1365")
        XCTAssertEqual(first8Hex(MuSig2PrefixCache.keyAggCoefPrefix96), "a6b99dafed07f29d")
        XCTAssertEqual(first8Hex(MuSig2PrefixCache.nonceAuxPrefix96), "49a2f2a3560b2146")
        XCTAssertEqual(first8Hex(MuSig2PrefixCache.nonceGenPrefix96), "ca6699899c75baac")
        XCTAssertEqual(first8Hex(MuSig2PrefixCache.nonceCoefPrefix96), "d59b2ae14185263c")
    }

    // MARK: - MuSig2 End-to-End Scenarios (Both Profiles)

    func testMuSig2EndToEndUntweakedTweakedDuplicateAndAllSame() throws {
        try verifyMuSig2FullSuite(for: RoasbeefSecp384k1.self)
        try verifyMuSig2FullSuite(for: CallebtcSecp384k1.self)
    }

    private func verifyMuSig2FullSuite<Profile: Secp384k1Profile>(for _: Profile.Type) throws {
        let sk0 = try makeSecretKey(seed: 0x11, as: Profile.self)
        let sk1 = try makeSecretKey(seed: 0x33, as: Profile.self)
        let sk2 = try makeSecretKey(seed: 0x55, as: Profile.self)
        let skOutsider = try makeSecretKey(seed: 0x77, as: Profile.self)

        // 1. 1-of-1 untweaked.
        try runMuSig2Round(
            signers: [sk0],
            tweaks: [],
            message: Array("musig2-1of1".utf8),
            useCSPRNG: true,
            as: Profile.self
        )

        // 2. 2-of-2 untweaked (deterministic nonce gen with all optional params).
        try runMuSig2Round(
            signers: [sk0, sk1],
            tweaks: [],
            message: Array("musig2-2of2-untweaked".utf8),
            useCSPRNG: false,
            as: Profile.self
        )

        // 3. 3-of-3 with duplicate signer [sk0, sk1, sk0] + chained plain EC & x-only tweaks.
        let plainTweak = makeRand48(seed: 0x41)
        let xOnlyTweak1 = makeRand48(seed: 0x42)
        let xOnlyTweak2 = makeRand48(seed: 0x43)
        let zeroTweak = [UInt8](repeating: 0, count: 48)
        try runMuSig2Round(
            signers: [sk0, sk1, sk0],
            tweaks: [
                (false, zeroTweak),
                (false, plainTweak),
                (true, xOnlyTweak1),
                (true, xOnlyTweak2),
            ],
            message: Array("musig2-3of3-tweaked".utf8),
            useCSPRNG: false,
            as: Profile.self
        )

        // 4. All-same keys [sk2, sk2] (secondUniqueKey == nil) + empty message [].
        let allSameCtx = try MuSig2<Profile>.KeyAggContext(publicKeys: [
            sk2.compressedPublicKey, sk2.compressedPublicKey,
        ])
        XCTAssertNotEqual(
            allSameCtx.keyAggCoefficient(for: sk2.compressedPublicKey)?.bytes,
            [UInt8](repeating: 0, count: 47) + [1]
        )
        XCTAssertNil(allSameCtx.keyAggCoefficient(for: skOutsider.compressedPublicKey))
        try runMuSig2Round(
            signers: [sk2, sk2],
            tweaks: [(true, xOnlyTweak1)],
            message: [],
            useCSPRNG: false,
            as: Profile.self
        )

        // 5. Key ordering sensitivity & secondUniqueKey coefficient == 1.
        let ctxAB = try MuSig2<Profile>.KeyAggContext(publicKeys: [
            sk0.compressedPublicKey, sk1.compressedPublicKey,
        ])
        let ctxBA = try MuSig2<Profile>.KeyAggContext(publicKeys: [
            sk1.compressedPublicKey, sk0.compressedPublicKey,
        ])
        XCTAssertNotEqual(ctxAB.aggregatedPublicKey, ctxBA.aggregatedPublicKey)
        XCTAssertEqual(
            ctxAB.keyAggCoefficient(for: sk1.compressedPublicKey)?.bytes,
            [UInt8](repeating: 0, count: 47) + [1]
        )
        XCTAssertNil(ctxAB.keyAggCoefficient(for: skOutsider.compressedPublicKey))
    }

    private func runMuSig2Round<Profile: Secp384k1Profile>(
        signers: [SecretKey<Profile>],
        tweaks: [(isXOnly: Bool, bytes: [UInt8])],
        message: [UInt8],
        useCSPRNG: Bool,
        as _: Profile.Type
    ) throws {
        var ctx = try MuSig2<Profile>.KeyAggContext(publicKeys: signers.map(\.compressedPublicKey))
        for (isXOnly, bytes) in tweaks {
            ctx = isXOnly ? try ctx.applyingXOnlyTweak(bytes) : try ctx.applyingPlainTweak(bytes)
        }

        var secNonces: [MuSig2<Profile>.SecretNonce] = []
        var pubNonces: [MuSig2<Profile>.PublicNonce] = []
        for (idx, sk) in signers.enumerated() {
            let pair: (secretNonce: MuSig2<Profile>.SecretNonce, publicNonce: MuSig2<Profile>.PublicNonce)
            if useCSPRNG {
                pair = try MuSig2<Profile>.generateNonce(
                    secretKey: sk,
                    publicKey: sk.compressedPublicKey,
                    aggregatedPublicKey: ctx.aggregatedXOnlyPublicKey,
                    message: message,
                    extraInput: makeRand48(seed: UInt8(idx + 1))
                )
            } else {
                var rand = makeRand48(seed: UInt8(idx + 50))
                pair = try MuSig2<Profile>.generateNonce(
                    sessionRandomness: &rand,
                    secretKey: idx == 0 ? sk : nil,
                    publicKey: sk.compressedPublicKey,
                    aggregatedPublicKey: idx == 0 ? ctx.aggregatedXOnlyPublicKey : nil,
                    message: idx == 0 ? message : nil,
                    extraInput: idx == 0 ? makeRand48(seed: 0x99) : nil
                )
                XCTAssertTrue(rand.allSatisfy { $0 == 0 })
            }
            XCTAssertFalse(pair.secretNonce.isConsumed)
            XCTAssertEqual(pair.secretNonce.publicKey, sk.compressedPublicKey)
            let reparsedPN = try MuSig2<Profile>.PublicNonce(rawRepresentation: pair.publicNonce.rawRepresentation)
            XCTAssertEqual(reparsedPN, pair.publicNonce)
            secNonces.append(pair.secretNonce)
            pubNonces.append(pair.publicNonce)
        }

        let aggNonce = try MuSig2<Profile>.aggregateNonces(pubNonces)
        let reparsedAgg = try MuSig2<Profile>.AggregatedNonce(rawRepresentation: aggNonce.rawRepresentation)
        XCTAssertEqual(reparsedAgg, aggNonce)
        XCTAssertEqual(Set([aggNonce, reparsedAgg]).count, 1)

        let session = try MuSig2<Profile>.Session(
            aggregatedNonce: aggNonce,
            message: message,
            keyAggContext: ctx
        )
        XCTAssertEqual(session.finalNonceXCoordinate.bytes.count, CurveSpec.fieldByteCount)

        var partials: [MuSig2<Profile>.PartialSignature] = []
        for (idx, sk) in signers.enumerated() {
            var sn = secNonces[idx]
            let psig = try MuSig2<Profile>.partialSign(
                secretNonce: &sn,
                secretKey: sk,
                keyAggContext: ctx,
                session: session
            )
            XCTAssertTrue(sn.isConsumed)
            let reparsedPS = try MuSig2<Profile>.PartialSignature(rawRepresentation: psig.rawRepresentation)
            XCTAssertEqual(reparsedPS, psig)
            XCTAssertEqual(Set([psig, reparsedPS]).count, 1)
            XCTAssertTrue(
                MuSig2<Profile>.verifyPartialSignature(
                    psig,
                    publicNonce: pubNonces[idx],
                    publicKey: sk.compressedPublicKey,
                    keyAggContext: ctx,
                    session: session
                )
            )
            partials.append(psig)
        }

        let finalSig = try MuSig2<Profile>.aggregatePartialSignatures(partials, session: session)
        XCTAssertTrue(Schnorr<Profile>.verify(finalSig, for: message, publicKey: ctx.aggregatedXOnlyPublicKey))
        let batchItem = SchnorrBatchItem(
            signature: finalSig,
            message: message,
            publicKey: ctx.aggregatedXOnlyPublicKey
        )
        XCTAssertTrue(Schnorr<Profile>.verifyBatch([batchItem, batchItem]))
    }

    // MARK: - MuSig2 Security & Edge-Case Tests

    func testMuSig2SingleUseNonceConsumptionRedactionAndFailureWipe() throws {
        let sk0 = try makeSecretKey(seed: 0x15, as: CallebtcSecp384k1.self)
        let sk1 = try makeSecretKey(seed: 0x25, as: CallebtcSecp384k1.self)
        let skOutsider = try makeSecretKey(seed: 0x35, as: CallebtcSecp384k1.self)
        let ctx = try MuSig2<CallebtcSecp384k1>.KeyAggContext(publicKeys: [
            sk0.compressedPublicKey, sk1.compressedPublicKey,
        ])
        var rand0 = makeRand48(seed: 1)
        let (sn0Original, pn0) = try MuSig2<CallebtcSecp384k1>.generateNonce(
            sessionRandomness: &rand0,
            secretKey: sk0,
            publicKey: sk0.compressedPublicKey
        )
        // Caller-supplied sessionRandomness MUST be wiped in place so passing it again fails closed.
        XCTAssertTrue(rand0.allSatisfy { $0 == 0 })
        XCTAssertThrowsError(
            try MuSig2<CallebtcSecp384k1>.generateNonce(
                sessionRandomness: &rand0,
                secretKey: sk0,
                publicKey: sk0.compressedPublicKey
            )
        ) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .invalidMuSig2Input)
        }
        var rand1 = makeRand48(seed: 2)
        let (_, pn1) = try MuSig2<CallebtcSecp384k1>.generateNonce(
            sessionRandomness: &rand1,
            secretKey: sk1,
            publicKey: sk1.compressedPublicKey
        )
        let agg = try MuSig2<CallebtcSecp384k1>.aggregateNonces([pn0, pn1])
        let session = try MuSig2<CallebtcSecp384k1>.Session(
            aggregatedNonce: agg,
            message: Array("nonce-reuse-guard".utf8),
            keyAggContext: ctx
        )

        // Verify SecretNonce redaction & Mirror non-exposure.
        XCTAssertTrue(sn0Original.description.contains("redacted"))
        XCTAssertTrue(sn0Original.debugDescription.contains("redacted"))
        XCTAssertTrue(Mirror(reflecting: sn0Original).children.isEmpty)
        var dumped = ""
        dump(sn0Original, to: &dumped)
        XCTAssertFalse(dumped.contains("k1Limbs"))
        XCTAssertFalse(dumped.contains("Storage"))

        // Copy struct alias BEFORE consuming: consuming original MUST also invalidate the alias.
        var sn0 = sn0Original
        var sn0Alias = sn0Original
        _ = try MuSig2<CallebtcSecp384k1>.partialSign(
            secretNonce: &sn0,
            secretKey: sk0,
            keyAggContext: ctx,
            session: session
        )
        XCTAssertTrue(sn0.isConsumed)
        XCTAssertTrue(sn0Alias.isConsumed)
        XCTAssertThrowsError(
            try MuSig2<CallebtcSecp384k1>.partialSign(
                secretNonce: &sn0,
                secretKey: sk0,
                keyAggContext: ctx,
                session: session
            )
        ) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .nonceAlreadyUsed)
        }
        XCTAssertThrowsError(
            try MuSig2<CallebtcSecp384k1>.partialSign(
                secretNonce: &sn0Alias,
                secretKey: sk0,
                keyAggContext: ctx,
                session: session
            )
        ) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .nonceAlreadyUsed)
        }

        // Failing partialSign (mismatched secretKey) MUST STILL consume & zeroize the SecretNonce.
        var randMismatch = makeRand48(seed: 3)
        let (snMismatchInit, _) = try MuSig2<CallebtcSecp384k1>.generateNonce(
            sessionRandomness: &randMismatch,
            publicKey: sk0.compressedPublicKey
        )
        var snMismatch = snMismatchInit
        XCTAssertThrowsError(
            try MuSig2<CallebtcSecp384k1>.partialSign(
                secretNonce: &snMismatch,
                secretKey: sk1,
                keyAggContext: ctx,
                session: session
            )
        ) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .invalidMuSig2Input)
        }
        XCTAssertTrue(snMismatch.isConsumed)
        XCTAssertThrowsError(
            try MuSig2<CallebtcSecp384k1>.partialSign(
                secretNonce: &snMismatch,
                secretKey: sk0,
                keyAggContext: ctx,
                session: session
            )
        ) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .nonceAlreadyUsed)
        }

        // Non-member key in partialSign also consumes nonce and rejects with .invalidMuSig2Input.
        var randOutsider = makeRand48(seed: 4)
        let (snOutsiderInit, _) = try MuSig2<CallebtcSecp384k1>.generateNonce(
            sessionRandomness: &randOutsider,
            publicKey: skOutsider.compressedPublicKey
        )
        var snOutsider = snOutsiderInit
        XCTAssertThrowsError(
            try MuSig2<CallebtcSecp384k1>.partialSign(
                secretNonce: &snOutsider,
                secretKey: skOutsider,
                keyAggContext: ctx,
                session: session
            )
        ) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .invalidMuSig2Input)
        }
        XCTAssertTrue(snOutsider.isConsumed)

        // Mismatched Session vs KeyAggContext (even when sharing signer sk0) MUST be rejected by
        // both partialSign (while consuming the nonce) and verifyPartialSignature.
        let otherCtx = try MuSig2<CallebtcSecp384k1>.KeyAggContext(publicKeys: [
            sk0.compressedPublicKey, skOutsider.compressedPublicKey,
        ])
        var randMix = makeRand48(seed: 5)
        let (snMixInit, pnMix) = try MuSig2<CallebtcSecp384k1>.generateNonce(
            sessionRandomness: &randMix,
            publicKey: sk0.compressedPublicKey
        )
        var snMix = snMixInit
        XCTAssertThrowsError(
            try MuSig2<CallebtcSecp384k1>.partialSign(
                secretNonce: &snMix,
                secretKey: sk0,
                keyAggContext: otherCtx,
                session: session
            )
        ) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .invalidMuSig2Input)
        }
        XCTAssertTrue(snMix.isConsumed)
        let dummyPsig = try MuSig2<CallebtcSecp384k1>.PartialSignature(
            rawRepresentation: [UInt8](repeating: 0, count: 47) + [1]
        )
        XCTAssertFalse(
            MuSig2<CallebtcSecp384k1>.verifyPartialSignature(
                dummyPsig,
                publicNonce: pnMix,
                publicKey: sk0.compressedPublicKey,
                keyAggContext: otherCtx,
                session: session
            )
        )
    }

    func testMuSig2AggregatedNonceInfinityEncodingAndGeneratorFallback() throws {
        let sk = try makeSecretKey(seed: 0x22, as: RoasbeefSecp384k1.self)
        let ctx = try MuSig2<RoasbeefSecp384k1>.KeyAggContext(publicKeys: [sk.compressedPublicKey])
        var randInf = makeRand48(seed: 7)
        let (_, pn) = try MuSig2<RoasbeefSecp384k1>.generateNonce(
            sessionRandomness: &randInf,
            publicKey: sk.compressedPublicKey
        )

        // Negate both R1 and R2 to construct a cancelling PublicNonce so AggR1 = O and AggR2 = O.
        var negBytes = pn.rawRepresentation
        negBytes[0] = negBytes[0] == 0x02 ? 0x03 : 0x02
        negBytes[49] = negBytes[49] == 0x02 ? 0x03 : 0x02
        let pnNeg = try MuSig2<RoasbeefSecp384k1>.PublicNonce(rawRepresentation: negBytes)

        let infAgg = try MuSig2<RoasbeefSecp384k1>.aggregateNonces([pn, pnNeg])
        XCTAssertEqual(infAgg.rawRepresentation, [UInt8](repeating: 0, count: 98))
        let reparsedInf = try MuSig2<RoasbeefSecp384k1>.AggregatedNonce(
            rawRepresentation: [UInt8](repeating: 0, count: 98)
        )
        XCTAssertEqual(reparsedInf, infAgg)

        // BIP-327: when AggR1 + [b]AggR2 == O, Session falls back to generator G.
        let session = try MuSig2<RoasbeefSecp384k1>.Session(
            aggregatedNonce: infAgg,
            message: Array("infinity-fallback".utf8),
            keyAggContext: ctx
        )
        XCTAssertEqual(session.finalNonceXCoordinate.bytes, RoasbeefSecp384k1.generatorXBytes)

        // Non-zero bytes after 0x00 prefix in AggregatedNonce MUST be rejected.
        var badExt = [UInt8](repeating: 0, count: 98)
        badExt[48] = 1
        XCTAssertThrowsError(try MuSig2<RoasbeefSecp384k1>.AggregatedNonce(rawRepresentation: badExt)) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .invalidPublicKeyEncoding)
        }
    }

    func testMuSig2RejectsTamperedPartialSigZeroRandEmptyInputsInfinityTweakAndUnsupportedProfile() throws {
        let sk0 = try makeSecretKey(seed: 0x31, as: CallebtcSecp384k1.self)
        let sk1 = try makeSecretKey(seed: 0x32, as: CallebtcSecp384k1.self)
        let skOut = try makeSecretKey(seed: 0x33, as: CallebtcSecp384k1.self)

        // Empty lists.
        XCTAssertThrowsError(try MuSig2<CallebtcSecp384k1>.KeyAggContext(publicKeys: [])) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .invalidMuSig2Input)
        }
        XCTAssertThrowsError(try MuSig2<CallebtcSecp384k1>.aggregateNonces([])) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .invalidMuSig2Input)
        }

        // All-zero session randomness and wrong-length session randomness rejected.
        var zeroRand = [UInt8](repeating: 0, count: 48)
        XCTAssertThrowsError(
            try MuSig2<CallebtcSecp384k1>.generateNonce(
                sessionRandomness: &zeroRand,
                publicKey: sk0.compressedPublicKey
            )
        ) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .invalidMuSig2Input)
        }
        var shortRand = [UInt8](repeating: 1, count: 47)
        XCTAssertThrowsError(
            try MuSig2<CallebtcSecp384k1>.generateNonce(
                sessionRandomness: &shortRand,
                publicKey: sk0.compressedPublicKey
            )
        ) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .invalidByteLength(expected: 48, actual: 47))
        }

        // Tweak cancelling Q to infinity throws .invalidMuSig2Input.
        let ctx1 = try MuSig2<CallebtcSecp384k1>.KeyAggContext(publicKeys: [sk0.compressedPublicKey])
        let a0 = Scalar<CallebtcSecp384k1>(ctx1.keyAggCoefficient(for: sk0.compressedPublicKey)!)
        let negEffectiveSecret: [UInt8] = sk0.withRawSecretLimbs { dLimbs in
            a0.multiplied(by: Scalar(canonical: dLimbs)).negated().bigEndianBytes
        }
        XCTAssertThrowsError(try ctx1.applyingPlainTweak(negEffectiveSecret)) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .invalidMuSig2Input)
        }

        // Out-of-range tweak & partial signature rejected.
        XCTAssertThrowsError(try ctx1.applyingPlainTweak(CallebtcSecp384k1.groupOrderBytes)) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .scalarOutOfRange)
        }
        XCTAssertThrowsError(
            try MuSig2<CallebtcSecp384k1>.PartialSignature(rawRepresentation: CallebtcSecp384k1.groupOrderBytes)
        ) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .scalarOutOfRange)
        }

        // Partial signature verification tamper checks + empty partial sig aggregation.
        let ctx2 = try MuSig2<CallebtcSecp384k1>.KeyAggContext(publicKeys: [
            sk0.compressedPublicKey, sk1.compressedPublicKey,
        ])
        var rand11 = makeRand48(seed: 11)
        let (sn0Init, pn0) = try MuSig2<CallebtcSecp384k1>.generateNonce(
            sessionRandomness: &rand11,
            publicKey: sk0.compressedPublicKey
        )
        var sn0 = sn0Init
        var rand12 = makeRand48(seed: 12)
        let (_, pn1) = try MuSig2<CallebtcSecp384k1>.generateNonce(
            sessionRandomness: &rand12,
            publicKey: sk1.compressedPublicKey
        )
        let agg = try MuSig2<CallebtcSecp384k1>.aggregateNonces([pn0, pn1])
        let session = try MuSig2<CallebtcSecp384k1>.Session(
            aggregatedNonce: agg,
            message: Array("tamper-check".utf8),
            keyAggContext: ctx2
        )
        let psig0 = try MuSig2<CallebtcSecp384k1>.partialSign(
            secretNonce: &sn0,
            secretKey: sk0,
            keyAggContext: ctx2,
            session: session
        )
        var tamperedBytes = psig0.rawRepresentation
        tamperedBytes[47] ^= 0x01
        let tamperedPsig = try MuSig2<CallebtcSecp384k1>.PartialSignature(rawRepresentation: tamperedBytes)
        XCTAssertFalse(
            MuSig2<CallebtcSecp384k1>.verifyPartialSignature(
                tamperedPsig,
                publicNonce: pn0,
                publicKey: sk0.compressedPublicKey,
                keyAggContext: ctx2,
                session: session
            )
        )
        XCTAssertFalse(
            MuSig2<CallebtcSecp384k1>.verifyPartialSignature(
                psig0,
                publicNonce: pn1,
                publicKey: sk0.compressedPublicKey,
                keyAggContext: ctx2,
                session: session
            )
        )
        XCTAssertFalse(
            MuSig2<CallebtcSecp384k1>.verifyPartialSignature(
                psig0,
                publicNonce: pn0,
                publicKey: skOut.compressedPublicKey,
                keyAggContext: ctx2,
                session: session
            )
        )
        XCTAssertThrowsError(try MuSig2<CallebtcSecp384k1>.aggregatePartialSignatures([], session: session)) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .invalidMuSig2Input)
        }

        // Single-pass message snapshotting in MuSig2.Session.
        let rawMsg = Array("single-pass-musig2-message".utf8)
        let mutating = MutatingSecondPassBytes(rawMsg)
        let snapSession = try MuSig2<CallebtcSecp384k1>.Session(
            aggregatedNonce: agg,
            message: mutating,
            keyAggContext: ctx2
        )
        let normalSession = try MuSig2<CallebtcSecp384k1>.Session(
            aggregatedNonce: agg,
            message: rawMsg,
            keyAggContext: ctx2
        )
        XCTAssertEqual(snapSession, normalSession)

        // Unsupported profile checks.
        XCTAssertThrowsError(try MuSig2<UnsupportedProfile>.KeyAggContext(publicKeys: [])) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .unsupportedProfile)
        }
        XCTAssertThrowsError(try MuSig2<UnsupportedProfile>.aggregateNonces([])) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .unsupportedProfile)
        }
        XCTAssertThrowsError(
            try MuSig2<UnsupportedProfile>.PublicNonce(rawRepresentation: pn0.rawRepresentation)
        ) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .unsupportedProfile)
        }
        XCTAssertThrowsError(
            try MuSig2<UnsupportedProfile>.AggregatedNonce(rawRepresentation: agg.rawRepresentation)
        ) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .unsupportedProfile)
        }
        XCTAssertThrowsError(
            try MuSig2<UnsupportedProfile>.PartialSignature(rawRepresentation: psig0.rawRepresentation)
        ) { err in
            XCTAssertEqual(err as? SwiftSecp384k1Error, .unsupportedProfile)
        }
    }
}
