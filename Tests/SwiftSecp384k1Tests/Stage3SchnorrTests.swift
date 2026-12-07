// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

import Foundation
@testable import SwiftSecp384k1
import XCTest

private struct Stage3FixtureError: Error, CustomStringConvertible {
    let description: String
}

private struct Stage3SHA384VectorFile: Decodable {
    struct HashCase: Decodable {
        let label: String
        let messageHex: String
        let digest: String
    }

    struct TaggedHashCase: Decodable {
        let profile: String
        let tag: String
        let prefix96: String
        let label: String
        let payloadHex: String
        let digest: String
    }

    let profile: String
    let sha384Cases: [HashCase]
    let taggedHashCases: [TaggedHashCase]
}

private struct Stage3SchnorrVectorFile: Decodable {
    struct ValidCase: Decodable {
        let label: String
        let publicKey: String
        let messageHex: String
        let signature: String
        let expected: Bool
    }

    struct InvalidCase: Decodable {
        let label: String
        let reason: String
        let publicKey: String
        let messageHex: String
        let signature: String
        let expected: Bool
    }

    let profile: String
    let challengeTag: String
    let validSignatures: [ValidCase]
    let invalidSignatures: [InvalidCase]
}

final class Stage3SchnorrTests: XCTestCase {
    private enum RogueExternalProfile: Secp384k1Profile {}

    private struct NonContiguousBytes: Collection {
        let storage: [UInt8]
        let reportedCount: Int

        init(_ bytes: [UInt8], reportedCount: Int? = nil) {
            self.storage = bytes
            self.reportedCount = reportedCount ?? bytes.count
        }

        var startIndex: Int { storage.startIndex }
        var endIndex: Int { storage.endIndex }
        var count: Int { reportedCount }

        func index(after i: Int) -> Int { storage.index(after: i) }
        subscript(position: Int) -> UInt8 { storage[position] }
    }

    /// Instrumented generic collection that fails the test if `withContiguousStorageIfAvailable`
    /// is ever invoked (proving generic paths never trigger unexpected lazy materialization).
    private struct MaterializationTrapCollection: Collection {
        let storage: [UInt8]

        var startIndex: Int { storage.startIndex }
        var endIndex: Int { storage.endIndex }
        func index(after i: Int) -> Int { storage.index(after: i) }
        subscript(position: Int) -> UInt8 { storage[position] }

        func withContiguousStorageIfAvailable<R>(_ body: (UnsafeBufferPointer<UInt8>) throws -> R) rethrows -> R? {
            XCTFail("Unexpected withContiguousStorageIfAvailable call on generic Collection")
            return nil
        }
    }

    private static func decodeHex(_ hex: String, expectedByteCount: Int? = nil) throws -> [UInt8] {
        let chars = Array(hex)
        guard chars.count % 2 == 0 else {
            throw Stage3FixtureError(description: "Odd hex length: \(chars.count)")
        }
        let byteCount = chars.count / 2
        if let expected = expectedByteCount, byteCount != expected {
            throw Stage3FixtureError(description: "Expected \(expected) bytes, got \(byteCount)")
        }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(byteCount)
        var index = 0
        while index < chars.count {
            let pair = String(chars[index..<(index + 2)])
            guard let value = UInt8(pair, radix: 16) else {
                throw Stage3FixtureError(description: "Invalid hex byte '\(pair)'")
            }
            bytes.append(value)
            index += 2
        }
        return bytes
    }

    private static func loadFixture<T: Decodable>(_ type: T.Type, named resourceName: String) throws -> T {
        guard
            let url = Bundle.module.url(
                forResource: resourceName,
                withExtension: "json",
                subdirectory: "Vectors"
            )
        else {
            throw Stage3FixtureError(description: "Missing vector fixture \(resourceName).json")
        }
        let data = try Data(contentsOf: url)
        return try JSONDecoder().decode(T.self, from: data)
    }

    func testNISTBoundaryAndPreloadedTaggedSHA384Vectors() throws {
        let file = try Self.loadFixture(Stage3SHA384VectorFile.self, named: "stage3-sha384")
        XCTAssertEqual(file.profile, "sha384-common")
        XCTAssertGreaterThanOrEqual(file.sha384Cases.count, 20)
        XCTAssertGreaterThanOrEqual(file.taggedHashCases.count, 8)

        for item in file.sha384Cases {
            let message = try Self.decodeHex(item.messageHex)
            let expected = try Self.decodeHex(item.digest, expectedByteCount: CurveSpec.digestByteCount)

            // 1. One-shot contiguous path
            XCTAssertEqual(SHA384.hash(message), expected, "SHA-384 one-shot failed for \(item.label)")

            // 2. ContiguousArray fast path & non-contiguous collection path
            XCTAssertEqual(SHA384.hash(ContiguousArray(message)), expected)
            XCTAssertEqual(
                SHA384.hash(NonContiguousBytes(message)),
                expected,
                "SHA-384 non-contiguous failed for \(item.label)"
            )

            // 3. Multi-chunk streaming (1-byte, 7-byte, and 127-byte chunks)
            for chunkSize in [1, 7, 127] {
                var streaming = SHA384()
                var offset = 0
                while offset < message.count {
                    let end = min(offset + chunkSize, message.count)
                    streaming.update(message[offset..<end])
                    offset = end
                }
                if message.isEmpty {
                    streaming.update([UInt8]())
                }
                XCTAssertEqual(
                    streaming.finalize(),
                    expected,
                    "SHA-384 chunk(\(chunkSize)) failed for \(item.label)"
                )
            }
        }

        // Snapshot finalize() must be idempotent and allow subsequent updates cleanly.
        var reusable = SHA384()
        let emptyExpected = SHA384.hash([UInt8]())
        XCTAssertEqual(reusable.finalize(), emptyExpected)
        XCTAssertEqual(reusable.finalize(), emptyExpected)
        reusable.update(Array("abc".utf8))
        let abcExpected = SHA384.hash(Array("abc".utf8))
        XCTAssertEqual(reusable.finalize(), abcExpected)
        XCTAssertEqual(reusable.finalize(), abcExpected)
        reusable.update(NonContiguousBytes(Array("def".utf8)))
        XCTAssertEqual(reusable.finalize(), SHA384.hash(Array("abcdef".utf8)))

        // Verify 128-bit bit-length encoding carry across 64-bit boundary and max valid FIPS domain (2^125 - 1 bytes).
        let carryEdge = SHA384.encodeBitLength128(bytesLow: UInt64(1) << 61, bytesHigh: 0)
        XCTAssertEqual(carryEdge.hi, 1)
        XCTAssertEqual(carryEdge.lo, 0)
        let maxFipsBytesHigh = (UInt64(1) << 61) - 1
        let maxFips = SHA384.encodeBitLength128(bytesLow: UInt64.max, bytesHigh: maxFipsBytesHigh)
        XCTAssertEqual(maxFips.hi, UInt64.max)
        XCTAssertEqual(maxFips.lo, UInt64.max << 3)

        // Verify 96-byte preloaded tagged-hash hashers (including mixed contiguous + non-contiguous streaming).
        for item in file.taggedHashCases {
            let expectedPrefix = try Self.decodeHex(
                item.prefix96,
                expectedByteCount: CurveSpec.taggedHashPrefixByteCount
            )
            let payload = try Self.decodeHex(item.payloadHex)
            let expectedDigest = try Self.decodeHex(item.digest, expectedByteCount: CurveSpec.digestByteCount)

            XCTAssertEqual(SHA384.taggedPrefix96(forTag: item.tag), expectedPrefix)

            let kind: CurveProfileKind
            switch item.profile {
            case "roasbeef":
                kind = .roasbeef
            case "callebtc":
                kind = .callebtc
            default:
                XCTFail("Unexpected tagged hash profile \(item.profile)")
                return
            }
            var preloaded = SchnorrChallengePrefixCache.makeChallengeHasher(for: kind)
            preloaded.update(payload)
            XCTAssertEqual(preloaded.finalize(), expectedDigest, "Preloaded tagged hash failed for \(item.label)")

            // Mixed contiguous + non-contiguous split update on preloaded hasher.
            var mixed = SchnorrChallengePrefixCache.makeChallengeHasher(for: kind)
            let splitPoint = payload.count / 2
            mixed.update(payload[0..<splitPoint])
            mixed.update(NonContiguousBytes(Array(payload[splitPoint..<payload.count])))
            XCTAssertEqual(mixed.finalize(), expectedDigest)

            let manual = SHA384.hash(expectedPrefix + payload)
            XCTAssertEqual(manual, expectedDigest)
        }
    }

    private func verifyProfileSchnorrVectors<P: Secp384k1InternalProfile>(
        _ profileType: P.Type,
        resourceName: String,
        expectedProfile: String
    ) throws {
        let file = try Self.loadFixture(Stage3SchnorrVectorFile.self, named: resourceName)
        XCTAssertEqual(file.profile, expectedProfile)
        XCTAssertEqual(file.challengeTag, P.challengeTag)
        XCTAssertGreaterThanOrEqual(file.validSignatures.count, 17)
        XCTAssertGreaterThanOrEqual(file.invalidSignatures.count, 19)

        let kind = try XCTUnwrap(P.verifiedKind)

        // 1. Valid signatures across all overloads, symmetric init(rCoordinate:sScalar:), and Shamir cross-check.
        for item in file.validSignatures {
            XCTAssertTrue(item.expected, "Expected valid case \(item.label) to have expected=true")
            let pkBytes = try Self.decodeHex(item.publicKey, expectedByteCount: CurveSpec.publicKeyByteCount)
            let msgBytes = try Self.decodeHex(item.messageHex)
            let sigBytes = try Self.decodeHex(item.signature, expectedByteCount: CurveSpec.signatureByteCount)

            let pubKey = try XOnlyPublicKey<P>(rawRepresentation: pkBytes)
            let signature = try SchnorrSignature<P>(rawRepresentation: sigBytes)
            let fromComponents = try SchnorrSignature<P>(
                rCoordinate: signature.rCoordinate,
                sScalar: signature.sScalar
            )
            XCTAssertEqual(signature, fromComponents)
            XCTAssertEqual(signature.rawRepresentation, sigBytes)
            XCTAssertEqual(signature.rCoordinate.bytes, Array(sigBytes[0..<48]))
            XCTAssertEqual(signature.sScalar.bytes, Array(sigBytes[48..<96]))
            XCTAssertEqual(signature, try SchnorrSignature<P>(rawRepresentation: NonContiguousBytes(sigBytes)))
            XCTAssertEqual(signature, try SchnorrSignature<P>(rawRepresentation: ContiguousArray(sigBytes)))
            let sigSet: Set<SchnorrSignature<P>> = [signature, fromComponents]
            XCTAssertEqual(sigSet.count, 1)

            XCTAssertTrue(
                Schnorr<P>.verify(signature, for: msgBytes, publicKey: pubKey),
                "Parsed verify failed for \(item.label)"
            )
            XCTAssertTrue(
                Schnorr<P>.verify(signature, for: NonContiguousBytes(msgBytes), publicKey: pubKey),
                "Non-contiguous message verify failed for \(item.label)"
            )
            XCTAssertTrue(
                Schnorr<P>.verify(signature: sigBytes, for: msgBytes, publicKey: pubKey),
                "Raw-sig verify failed for \(item.label)"
            )
            XCTAssertTrue(
                Schnorr<P>.verify(signature: sigBytes, for: msgBytes, publicKeyBytes: pkBytes),
                "One-shot verify failed for \(item.label)"
            )

            // Cross-check Shamir joint linear combination against two independent scalar multiplications.
            var h = SchnorrChallengePrefixCache.makeChallengeHasher(for: kind)
            h.update(signature.rBytes)
            h.update(pubKey.rawRepresentation)
            h.update(msgBytes)
            let e = Scalar<P>(reducing48BigEndianBytes: h.finalize())
            let shamir = JacobianPoint<P>.linearCombinationGeneratorAndPoint(
                generatorScalar: signature.s,
                pointScalar: e.negated(),
                point: pubKey.point
            )
            let separate = JacobianPoint<P>.scalarMultiplyGenerator(signature.s)
                .adding(JacobianPoint<P>.scalarMultiply(e.negated(), pubKey.point))
            XCTAssertEqual(shamir, separate, "Shamir mismatch for \(item.label)")
        }

        // 2. Adversarial / invalid vectors must all return false and hit the exact expected rejection branch.
        for item in file.invalidSignatures {
            XCTAssertFalse(item.expected, "Expected invalid case \(item.label) to have expected=false")
            let pkBytes = try Self.decodeHex(item.publicKey)
            let msgBytes = try Self.decodeHex(item.messageHex)
            let sigBytes = try Self.decodeHex(item.signature)

            XCTAssertFalse(
                Schnorr<P>.verify(signature: sigBytes, for: msgBytes, publicKeyBytes: pkBytes),
                "One-shot verify unexpectedly accepted \(item.label) (\(item.reason))"
            )

            if let validKey = try? XOnlyPublicKey<P>(rawRepresentation: pkBytes) {
                XCTAssertFalse(
                    Schnorr<P>.verify(signature: sigBytes, for: msgBytes, publicKey: validKey),
                    "Raw-sig verify unexpectedly accepted \(item.label)"
                )
            }

            switch item.reason {
            case "zero-s":
                let parsed = try SchnorrSignature<P>(rawRepresentation: sigBytes)
                XCTAssertTrue(parsed.s.isZero)
                let validKey = try XOnlyPublicKey<P>(rawRepresentation: pkBytes)
                XCTAssertFalse(Schnorr<P>.verify(parsed, for: msgBytes, publicKey: validKey))
            case "R-is-infinity":
                let parsed = try SchnorrSignature<P>(rawRepresentation: sigBytes)
                let validKey = try XOnlyPublicKey<P>(rawRepresentation: pkBytes)
                var h = SchnorrChallengePrefixCache.makeChallengeHasher(for: kind)
                h.update(parsed.rBytes)
                h.update(validKey.rawRepresentation)
                h.update(msgBytes)
                let e = Scalar<P>(reducing48BigEndianBytes: h.finalize())
                let rPt = JacobianPoint<P>.linearCombinationGeneratorAndPoint(
                    generatorScalar: parsed.s,
                    pointScalar: e.negated(),
                    point: validKey.point
                )
                XCTAssertTrue(rPt.isInfinity, "Expected R-is-infinity vector to compute infinity")
            case "odd-R-y":
                let parsed = try SchnorrSignature<P>(rawRepresentation: sigBytes)
                let validKey = try XOnlyPublicKey<P>(rawRepresentation: pkBytes)
                var h = SchnorrChallengePrefixCache.makeChallengeHasher(for: kind)
                h.update(parsed.rBytes)
                h.update(validKey.rawRepresentation)
                h.update(msgBytes)
                let e = Scalar<P>(reducing48BigEndianBytes: h.finalize())
                let rPt = JacobianPoint<P>.linearCombinationGeneratorAndPoint(
                    generatorScalar: parsed.s,
                    pointScalar: e.negated(),
                    point: validKey.point
                )
                XCTAssertTrue(rPt.hasAffineX(parsed.r), "Expected odd-R-y forgery to pass early Jacobian x check")
                let affineR = try XCTUnwrap(rPt.toAffine())
                XCTAssertEqual(affineR.x, parsed.r)
                XCTAssertFalse(affineR.hasEvenY, "Expected odd-R-y forgery to fail strictly on odd affine y")
            case "cross-profile-liftable":
                // Prove BOTH key and signature parse cleanly on the destination curve before verify rejects.
                let parsedKey = try XOnlyPublicKey<P>(rawRepresentation: pkBytes)
                let parsedSig = try SchnorrSignature<P>(rawRepresentation: sigBytes)
                XCTAssertFalse(Schnorr<P>.verify(parsedSig, for: msgBytes, publicKey: parsedKey))
            case "r-out-of-range":
                XCTAssertThrowsError(try SchnorrSignature<P>(rawRepresentation: sigBytes)) { error in
                    XCTAssertEqual(error as? SwiftSecp384k1Error, .fieldElementOutOfRange)
                }
            case "s-out-of-range":
                XCTAssertThrowsError(try SchnorrSignature<P>(rawRepresentation: sigBytes)) { error in
                    XCTAssertEqual(error as? SwiftSecp384k1Error, .scalarOutOfRange)
                }
            case "invalid-sig-length":
                XCTAssertThrowsError(try SchnorrSignature<P>(rawRepresentation: sigBytes)) { error in
                    XCTAssertEqual(
                        error as? SwiftSecp384k1Error,
                        .invalidByteLength(expected: CurveSpec.signatureByteCount, actual: sigBytes.count)
                    )
                }
            default:
                break
            }
        }
    }

    func testRoasbeefStage3SchnorrVectors() throws {
        try verifyProfileSchnorrVectors(
            RoasbeefSecp384k1.self,
            resourceName: "stage3-roasbeef",
            expectedProfile: "roasbeef"
        )
    }

    func testCallebtcStage3SchnorrVectors() throws {
        try verifyProfileSchnorrVectors(
            CallebtcSecp384k1.self,
            resourceName: "stage3-callebtc",
            expectedProfile: "callebtc"
        )
    }

    func testChallengeDigestReductionBoundariesDirectly() {
        func verifyDigestReduction<P: Secp384k1InternalProfile>(_ profileType: P.Type) {
            let nBytes = P.groupOrderBytes
            var nMinus1 = nBytes
            nMinus1[47] &-= 1
            var nPlus1 = nBytes
            for idx in stride(from: 47, through: 0, by: -1) {
                let (next, overflow) = nPlus1[idx].addingReportingOverflow(1)
                nPlus1[idx] = next
                if !overflow { break }
            }
            let max384 = [UInt8](repeating: 0xff, count: CurveSpec.digestByteCount)

            let reducedNMinus1 = Scalar<P>(reducing48BigEndianBytes: nMinus1)
            XCTAssertEqual(reducedNMinus1, Scalar<P>.one.negated())

            let reducedN = Scalar<P>(reducing48BigEndianBytes: nBytes)
            XCTAssertEqual(reducedN, .zero)
            XCTAssertEqual(reducedN.negated(), .zero)

            let reducedNPlus1 = Scalar<P>(reducing48BigEndianBytes: nPlus1)
            XCTAssertEqual(reducedNPlus1, .one)

            let reducedMax = Scalar<P>(reducing48BigEndianBytes: max384)
            let expectedMax = Scalar<P>(reducing48BigEndianBytes: P.arithmetic.scalarComplement.bigEndianBytes)
                .subtracting(.one)
            XCTAssertEqual(reducedMax, expectedMax)
        }

        verifyDigestReduction(RoasbeefSecp384k1.self)
        verifyDigestReduction(CallebtcSecp384k1.self)
    }

    func testShamirEdgeCasesZeroScalarsAndGeneratorMatches() throws {
        func verifyShamirEdges<P: Secp384k1Profile>(_ profileType: P.Type) throws {
            let gen = AffinePoint<P>.generator
            let negGen = gen.negated()
            let sFive = Scalar<P>(5)
            let sSeven = Scalar<P>(7)
            let sThree = Scalar<P>(3)

            // s == 0 and u == 0 shortcuts
            XCTAssertEqual(
                JacobianPoint<P>.linearCombinationGeneratorAndPoint(
                    generatorScalar: .zero,
                    pointScalar: sSeven,
                    point: negGen
                ),
                JacobianPoint<P>.scalarMultiply(sSeven, negGen)
            )
            XCTAssertEqual(
                JacobianPoint<P>.linearCombinationGeneratorAndPoint(
                    generatorScalar: sFive,
                    pointScalar: .zero,
                    point: negGen
                ),
                JacobianPoint<P>.scalarMultiplyGenerator(sFive)
            )
            XCTAssertTrue(
                JacobianPoint<P>.linearCombinationGeneratorAndPoint(
                    generatorScalar: .zero,
                    pointScalar: .zero,
                    point: gen
                ).isInfinity
            )
            // P == -G with equal scalars -> infinity throughout.
            XCTAssertTrue(
                JacobianPoint<P>.linearCombinationGeneratorAndPoint(
                    generatorScalar: sFive,
                    pointScalar: sFive,
                    point: negGen
                ).isInfinity
            )
            // P == -G with s = 7 (0b111), u = 3 (0b011): exercises adding the infinity table entry
            // onto an ALREADY-FINITE accumulator (bit 2 sets acc = G, then bits 1 & 0 hit (1,1)).
            XCTAssertEqual(
                JacobianPoint<P>.linearCombinationGeneratorAndPoint(
                    generatorScalar: sSeven,
                    pointScalar: sThree,
                    point: negGen
                ),
                JacobianPoint<P>.scalarMultiplyGenerator(Scalar<P>(4))
            )
            // P == G with s = n - 1, u = 1: group-order wrap with both scalars nonzero.
            XCTAssertTrue(
                JacobianPoint<P>.linearCombinationGeneratorAndPoint(
                    generatorScalar: Scalar<P>.one.negated(),
                    pointScalar: .one,
                    point: gen
                ).isInfinity
            )
            // P == G => G + P == 2G; [5]G + [7]G == [12]G.
            XCTAssertEqual(
                JacobianPoint<P>.linearCombinationGeneratorAndPoint(
                    generatorScalar: sFive,
                    pointScalar: sSeven,
                    point: gen
                ),
                JacobianPoint<P>.scalarMultiplyGenerator(Scalar<P>(12))
            )
        }

        try verifyShamirEdges(RoasbeefSecp384k1.self)
        try verifyShamirEdges(CallebtcSecp384k1.self)
    }

    func testSchnorrSecurityBoundariesUnsupportedProfileMaterializationAndSlices() throws {
        let zero96 = [UInt8](repeating: 0, count: CurveSpec.signatureByteCount)
        let zero48 = [UInt8](repeating: 0, count: CurveSpec.publicKeyByteCount)

        // Unsupported external Secp384k1Profile conformer must throw or return false cleanly (never trap).
        XCTAssertThrowsError(try SchnorrSignature<RogueExternalProfile>(rawRepresentation: zero96)) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .unsupportedProfile)
        }
        XCTAssertFalse(
            Schnorr<RogueExternalProfile>.verify(
                signature: zero96,
                for: [UInt8](),
                publicKeyBytes: zero48
            )
        )

        // Oversized lazy signature collection must fail in O(1) time/memory without allocation DoS.
        let hugeLazy = repeatElement(UInt8(0), count: 400_000_000)
        XCTAssertThrowsError(try SchnorrSignature<RoasbeefSecp384k1>(rawRepresentation: hugeLazy)) { error in
            XCTAssertEqual(
                error as? SwiftSecp384k1Error,
                .invalidByteLength(expected: CurveSpec.signatureByteCount, actual: nil)
            )
        }
        XCTAssertFalse(
            Schnorr<CallebtcSecp384k1>.verify(
                signature: hugeLazy,
                for: [UInt8](),
                publicKeyBytes: CallebtcSecp384k1.generatorXBytes
            )
        )

        // Lying Collection.count on signature must never trap.
        let shortLying = NonContiguousBytes([UInt8](repeating: 0, count: 20), reportedCount: 96)
        XCTAssertThrowsError(try SchnorrSignature<CallebtcSecp384k1>(rawRepresentation: shortLying)) { error in
            XCTAssertEqual(
                error as? SwiftSecp384k1Error,
                .invalidByteLength(expected: CurveSpec.signatureByteCount, actual: 20)
            )
        }

        // Offset ArraySlice inputs with NON-EMPTY message ("abc") + MaterializationTrapCollection check.
        let file = try Self.loadFixture(Stage3SchnorrVectorFile.self, named: "stage3-callebtc")
        let abcValid = try XCTUnwrap(file.validSignatures.first { $0.label == "generator-d1-abc-msg" })
        let pkBytes = try Self.decodeHex(abcValid.publicKey, expectedByteCount: CurveSpec.publicKeyByteCount)
        let msgBytes = try Self.decodeHex(abcValid.messageHex)
        XCTAssertEqual(msgBytes, Array("abc".utf8))
        let sigBytes = try Self.decodeHex(abcValid.signature, expectedByteCount: CurveSpec.signatureByteCount)

        let paddedSig = [UInt8](repeating: 0xaa, count: 4) + sigBytes + [0xbb]
        let paddedPk = [UInt8](repeating: 0xcc, count: 3) + pkBytes + [0xdd]
        let paddedMsg = [UInt8](repeating: 0xee, count: 2) + msgBytes + [0xff]
        XCTAssertTrue(
            Schnorr<CallebtcSecp384k1>.verify(
                signature: paddedSig[4..<(4 + 96)],
                for: paddedMsg[2..<(2 + msgBytes.count)],
                publicKeyBytes: paddedPk[3..<(3 + 48)]
            )
        )

        // Prove generic Collection paths NEVER call withContiguousStorageIfAvailable on custom collections.
        let trapPk = MaterializationTrapCollection(storage: pkBytes)
        let trapSig = MaterializationTrapCollection(storage: sigBytes)
        let trapMsg = MaterializationTrapCollection(storage: msgBytes)
        XCTAssertTrue(
            Schnorr<CallebtcSecp384k1>.verify(
                signature: trapSig,
                for: trapMsg,
                publicKeyBytes: trapPk
            )
        )
    }
}
