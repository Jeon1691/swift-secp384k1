// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

import Foundation
import XCTest

@testable import SwiftSecp384k1

private struct FakeBatchProfile: Secp384k1Profile {}

final class Stage4BatchVerificationTests: XCTestCase {
    private struct SplitMix64 {
        var state: UInt64

        mutating func next() -> UInt64 {
            state &+= 0x9e37_79b9_7f4a_7c15
            var z = state
            z = (z ^ (z >> 30)) &* 0xbf58_476d_1ce4_e5b9
            z = (z ^ (z >> 27)) &* 0x94d0_49bb_1331_11eb
            return z ^ (z >> 31)
        }

        mutating func nextUInt192() -> UInt192Limbs {
            UInt192Limbs(l0: next(), l1: next(), l2: next())
        }
    }

    private struct Stage3VectorFile: Decodable {
        struct Entry: Decodable {
            let label: String
            let publicKey: String
            let messageHex: String
            let signature: String
            let expected: Bool
        }

        let validSignatures: [Entry]
        let invalidSignatures: [Entry]
    }

    private func loadStage3Vectors(named filename: String) throws -> Stage3VectorFile {
        let url = try XCTUnwrap(
            Bundle.module.url(
                forResource: filename,
                withExtension: "json",
                subdirectory: "Vectors"
            )
                ?? Bundle.module.url(forResource: filename, withExtension: "json")
        )
        let data = try Data(contentsOf: url)
        return try JSONDecoder().decode(Stage3VectorFile.self, from: data)
    }

    private func hexBytes(_ hex: String) -> [UInt8] {
        let chars = Array(hex.utf8)
        XCTAssertEqual(chars.count % 2, 0)
        var out: [UInt8] = []
        out.reserveCapacity(chars.count / 2)
        func nib(_ b: UInt8) -> UInt8 {
            switch b {
            case UInt8(ascii: "0")...UInt8(ascii: "9"): return b - UInt8(ascii: "0")
            case UInt8(ascii: "a")...UInt8(ascii: "f"): return b - UInt8(ascii: "a") + 10
            case UInt8(ascii: "A")...UInt8(ascii: "F"): return b - UInt8(ascii: "A") + 10
            default: fatalError("Invalid hex byte")
            }
        }
        var idx = 0
        while idx < chars.count {
            out.append((nib(chars[idx]) << 4) | nib(chars[idx + 1]))
            idx += 2
        }
        return out
    }

    // MARK: - 1. PippengerMSM Direct Differential Tests

    func testPippengerMSMMatchesNaiveSumAcrossAllWindowWidthsAndCarryBoundaries() {
        verifyPippengerMSM(for: RoasbeefSecp384k1.self, seed: 0xBA7C_0001_0002_0003)
        verifyPippengerMSM(for: CallebtcSecp384k1.self, seed: 0xBA7C_0004_0005_0006)
    }

    private func verifyPippengerMSM<Profile: Secp384k1Profile>(
        for _: Profile.Type,
        seed: UInt64
    ) {
        XCTAssertTrue(PippengerMSM<Profile>.sum([]).isInfinity)

        let gen = AffinePoint<Profile>.generator
        let negGen = gen.negated()
        let phiG = gen.endomorphism()
        let max192 = UInt192Limbs(l0: .max, l1: .max, l2: .max)

        // Exercise top-carry path when 192 % c == 0 (c = 4, 6, 8) and non-divisible widths (c = 5, 7).
        let boundaryTerms: [PippengerTerm<Profile>] = [
            PippengerTerm(scalar: max192, point: gen),
            PippengerTerm(scalar: UInt192Limbs(l0: 1, l1: 0, l2: 0), point: gen),
            PippengerTerm(scalar: UInt192Limbs(l0: 0, l1: 0, l2: 1 << 63), point: phiG),
            PippengerTerm(scalar: UInt192Limbs(l0: 42, l1: 0, l2: 0), point: negGen),
        ]
        var expectedBoundary = JacobianPoint<Profile>.infinity
        for term in boundaryTerms {
            let s = Scalar<Profile>(
                canonical: UInt384Limbs(
                    l0: term.scalar.l0,
                    l1: term.scalar.l1,
                    l2: term.scalar.l2,
                    l3: 0,
                    l4: 0,
                    l5: 0
                )
            )
            expectedBoundary = expectedBoundary.adding(JacobianPoint<Profile>.scalarMultiply(s, term.point))
        }
        for c in 3...8 {
            let actual = PippengerMSM<Profile>.sum(boundaryTerms, windowWidth: c)
            XCTAssertEqual(actual, expectedBoundary, "Pippenger boundary mismatch for c=\(c)")
        }

        // Exact cancellation to infinity: [max192]G + [max192](-G) == infinity.
        let cancelTerms: [PippengerTerm<Profile>] = [
            PippengerTerm(scalar: max192, point: gen),
            PippengerTerm(scalar: max192, point: negGen),
        ]
        for c in 3...8 {
            XCTAssertTrue(PippengerMSM<Profile>.sum(cancelTerms, windowWidth: c).isInfinity)
        }

        // Verify Pippenger window width selection thresholds across term counts.
        XCTAssertEqual(PippengerMSM<Profile>.windowWidth(forTermCount: 8), 3)
        XCTAssertEqual(PippengerMSM<Profile>.windowWidth(forTermCount: 24), 3)
        XCTAssertEqual(PippengerMSM<Profile>.windowWidth(forTermCount: 25), 4)
        XCTAssertEqual(PippengerMSM<Profile>.windowWidth(forTermCount: 57), 5)
        XCTAssertEqual(PippengerMSM<Profile>.windowWidth(forTermCount: 131), 6)
        XCTAssertEqual(PippengerMSM<Profile>.windowWidth(forTermCount: 301), 7)
        XCTAssertEqual(PippengerMSM<Profile>.windowWidth(forTermCount: 701), 8)

        // Random 18-term MSM checked against naive scalar multiplication across all widths 3...8.
        var rng = SplitMix64(state: seed)
        var points: [AffinePoint<Profile>] = [gen]
        var cur = gen.jacobian
        for _ in 1..<18 {
            cur = cur.doubled().adding(gen)
            points.append(cur.toAffine()!)
        }
        let randomTerms: [PippengerTerm<Profile>] = points.map { pt in
            var s = rng.nextUInt192()
            if s.isZero { s.l0 = 1 }
            return PippengerTerm(scalar: s, point: pt)
        }
        var expectedRandom = JacobianPoint<Profile>.infinity
        for term in randomTerms {
            let s = Scalar<Profile>(
                canonical: UInt384Limbs(
                    l0: term.scalar.l0,
                    l1: term.scalar.l1,
                    l2: term.scalar.l2,
                    l3: 0,
                    l4: 0,
                    l5: 0
                )
            )
            expectedRandom = expectedRandom.adding(JacobianPoint<Profile>.scalarMultiply(s, term.point))
        }
        for c in 3...8 {
            let actual = PippengerMSM<Profile>.sum(randomTerms, windowWidth: c)
            XCTAssertEqual(actual, expectedRandom, "Pippenger random mismatch for c=\(c)")
        }
    }

    // MARK: - 2. Schnorr.verifyBatch Security, Soundness & Edge Cases

    func testUnsupportedProfileRejectsEmptyBatch() {
        XCTAssertFalse(Schnorr<FakeBatchProfile>.verifyBatch([]))
        XCTAssertFalse(
            Schnorr<FakeBatchProfile>.verifyBatchDeterministic(
                [],
                seedEntropy: [UInt8](repeating: 0x42, count: CurveSpec.digestByteCount)
            )
        )
    }

    func testBatchVerificationForBothProfilesAllVectorsCorruptionsAndCancellingForgery() throws {
        try verifyBatchSuite(for: RoasbeefSecp384k1.self, vectorFile: "stage3-roasbeef")
        try verifyBatchSuite(for: CallebtcSecp384k1.self, vectorFile: "stage3-callebtc")
    }

    private func verifyBatchSuite<Profile: Secp384k1Profile>(
        for _: Profile.Type,
        vectorFile: String
    ) throws {
        let fixtures = try loadStage3Vectors(named: vectorFile)

        // Empty batch is vacuously valid on verified built-in profiles.
        XCTAssertTrue(Schnorr<Profile>.verifyBatch([]))

        let validItems: [SchnorrBatchItem<Profile>] = try fixtures.validSignatures.map { entry in
            XCTAssertTrue(entry.expected)
            return SchnorrBatchItem(
                signature: try SchnorrSignature<Profile>(rawRepresentation: hexBytes(entry.signature)),
                message: hexBytes(entry.messageHex),
                publicKey: try XOnlyPublicKey<Profile>(rawRepresentation: hexBytes(entry.publicKey))
            )
        }
        XCTAssertGreaterThanOrEqual(validItems.count, 16)

        // Single-item delegation (valid + invalid).
        XCTAssertTrue(Schnorr<Profile>.verifyBatch([validItems[0]]))
        var singleBadSig = validItems[0].signature.rawRepresentation
        singleBadSig[95] ^= 0x01
        let singleBadItem = SchnorrBatchItem(
            signature: try SchnorrSignature<Profile>(rawRepresentation: singleBadSig),
            message: validItems[0].message,
            publicKey: validItems[0].publicKey
        )
        XCTAssertFalse(Schnorr<Profile>.verifyBatch([singleBadItem]))

        // Full valid batch (contains distinct keys, repeated keys, empty messages, and SHA-384 boundaries).
        XCTAssertTrue(Schnorr<Profile>.verifyBatch(validItems))
        let fixedEntropy = (0..<CurveSpec.digestByteCount).map { UInt8($0 &+ 0x5A) }
        XCTAssertTrue(Schnorr<Profile>.verifyBatchDeterministic(validItems, seedEntropy: fixedEntropy))

        // Large batch (44 items -> ~70 Pippenger terms with 12 unique keys, exercising c = 5)
        let largeBatch = validItems + validItems + Array(validItems.prefix(10))
        XCTAssertTrue(Schnorr<Profile>.verifyBatch(largeBatch))

        // Zero-generator-scalar accumulator edge case (all s_i == 0 -> totalS == 0 in Pippenger path;
        // invalid signatures with valid on-curve R.x must still be rejected cleanly without trapping).
        let zeroScalarBytes = try CanonicalScalarBytes<Profile>([UInt8](repeating: 0, count: 48))
        let zeroSSig = try SchnorrSignature<Profile>(
            rCoordinate: validItems[0].signature.rCoordinate,
            sScalar: zeroScalarBytes
        )
        let zeroSItem = SchnorrBatchItem(
            signature: zeroSSig,
            message: validItems[0].message,
            publicKey: validItems[0].publicKey
        )
        XCTAssertFalse(
            Schnorr<Profile>.verifyBatch([SchnorrBatchItem<Profile>](repeating: zeroSItem, count: 5))
        )

        // Same-key batch (exercises pointIndexByX deduplication path heavily).
        let sameKeyBatch = [SchnorrBatchItem<Profile>](repeating: validItems[3], count: 16)
        XCTAssertTrue(Schnorr<Profile>.verifyBatch(sameKeyBatch))

        // Corrupting a SINGLE item at start (0), middle, or end MUST reject the entire batch.
        let batch16 = Array(validItems.prefix(16))
        for badIdx in [0, 1, 7, 15] {
            // 1) Tamper s scalar (+1 bit)
            var badS = batch16
            var sBytes = badS[badIdx].signature.rawRepresentation
            sBytes[95] ^= 0x01
            badS[badIdx] = SchnorrBatchItem(
                signature: try SchnorrSignature<Profile>(rawRepresentation: sBytes),
                message: badS[badIdx].message,
                publicKey: badS[badIdx].publicKey
            )
            XCTAssertFalse(Schnorr<Profile>.verifyBatch(badS), "Failed to reject tampered s at index \(badIdx)")

            // 2) Tamper message byte
            var badMsg = batch16
            badMsg[badIdx] = SchnorrBatchItem(
                signature: badMsg[badIdx].signature,
                message: badMsg[badIdx].message + [0xFF],
                publicKey: badMsg[badIdx].publicKey
            )
            XCTAssertFalse(Schnorr<Profile>.verifyBatch(badMsg), "Failed to reject tampered msg at index \(badIdx)")

            // 3) Swap public key with another valid item's key
            var badPk = batch16
            let otherIdx = (badIdx + 3) % batch16.count
            if badPk[badIdx].publicKey != badPk[otherIdx].publicKey {
                badPk[badIdx] = SchnorrBatchItem(
                    signature: badPk[badIdx].signature,
                    message: badPk[badIdx].message,
                    publicKey: badPk[otherIdx].publicKey
                )
                XCTAssertFalse(Schnorr<Profile>.verifyBatch(badPk), "Failed to reject swapped pk at index \(badIdx)")
            }
        }

        // Reject every parseable invalid fixture (including odd-R.y, R == infinity, s == 0, off-curve R.x)
        // inside a 5-item batch so every case actually executes the randomized Pippenger + liftX(r) path.
        for entry in fixtures.invalidSignatures {
            XCTAssertFalse(entry.expected)
            guard
                let sig = try? SchnorrSignature<Profile>(rawRepresentation: hexBytes(entry.signature)),
                let pk = try? XOnlyPublicKey<Profile>(rawRepresentation: hexBytes(entry.publicKey))
            else {
                continue
            }
            let invalidItem = SchnorrBatchItem(signature: sig, message: hexBytes(entry.messageHex), publicKey: pk)
            let batchWithInvalid = [validItems[0], validItems[1], invalidItem, validItems[2], validItems[3]]
            XCTAssertFalse(
                Schnorr<Profile>.verifyBatch(batchWithInvalid),
                "Batch (n=5 Pippenger) accepted invalid fixture: \(entry.label)"
            )
            XCTAssertFalse(
                Schnorr<Profile>.verifyBatchDeterministic(batchWithInvalid, seedEntropy: fixedEntropy),
                "Deterministic batch (n=5) accepted invalid fixture: \(entry.label)"
            )
        }

        // Adversarial cancelling-error forgery test:
        // Take two valid signatures (s0, r0) and (s1, r1), and perturb s0' = s0 + 1, s1' = s1 - 1.
        // Under unweighted sum, ([s0+1]G - R0 - e0*P0) + ([s1-1]G - R1 - e1*P1) = G + (-G) == infinity!
        // With randomized 192-bit weights (a0 = 1, a1 != 1), this forgery MUST be rejected.
        let s0Plus1 = validItems[0].signature.s.adding(.one)
        let s1Minus1 = validItems[1].signature.s.subtracting(.one)
        let forged0 = SchnorrBatchItem(
            signature: try SchnorrSignature<Profile>(
                rCoordinate: validItems[0].signature.rCoordinate,
                sScalar: CanonicalScalarBytes(uncheckedCanonicalBytes: s0Plus1.bigEndianBytes)
            ),
            message: validItems[0].message,
            publicKey: validItems[0].publicKey
        )
        let forged1 = SchnorrBatchItem(
            signature: try SchnorrSignature<Profile>(
                rCoordinate: validItems[1].signature.rCoordinate,
                sScalar: CanonicalScalarBytes(uncheckedCanonicalBytes: s1Minus1.bigEndianBytes)
            ),
            message: validItems[1].message,
            publicKey: validItems[1].publicKey
        )
        XCTAssertFalse(Schnorr<Profile>.verify(forged0.signature, for: forged0.message, publicKey: forged0.publicKey))
        XCTAssertFalse(Schnorr<Profile>.verify(forged1.signature, for: forged1.message, publicKey: forged1.publicKey))
        XCTAssertFalse(Schnorr<Profile>.verifyBatch([forged0, forged1]))
        XCTAssertFalse(Schnorr<Profile>.verifyBatchDeterministic([forged0, forged1], seedEntropy: fixedEntropy))
        // Also test size >= 5 through public verifyBatch so randomized Pippenger + CSPRNG rejects cancelling forgery.
        XCTAssertFalse(
            Schnorr<Profile>.verifyBatch([validItems[2], forged0, validItems[3], forged1, validItems[4], validItems[5]])
        )
    }
}
