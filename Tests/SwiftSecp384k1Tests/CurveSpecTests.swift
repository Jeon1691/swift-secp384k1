// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

import Foundation
@testable import SwiftSecp384k1
import XCTest

final class CurveSpecTests: XCTestCase {
    private static func decodeHex(_ hex: String) throws -> [UInt8] {
        let chars = Array(hex)
        XCTAssertEqual(chars.count % 2, 0)
        var result: [UInt8] = []
        result.reserveCapacity(chars.count / 2)
        var index = 0
        while index < chars.count {
            let pair = String(chars[index..<(index + 2)])
            guard let byte = UInt8(pair, radix: 16) else {
                XCTFail("Invalid hex byte: \(pair)")
                return []
            }
            result.append(byte)
            index += 2
        }
        return result
    }

    private static func add384(_ lhs: UInt384Limbs, _ rhs: UInt384Limbs) -> (sum: UInt384Limbs, carryOut: UInt64) {
        func adc(_ a: UInt64, _ b: UInt64, _ carry: UInt64) -> (UInt64, UInt64) {
            let (s1, c1) = a.addingReportingOverflow(b)
            let (s2, c2) = s1.addingReportingOverflow(carry)
            return (s2, (c1 ? 1 : 0) + (c2 ? 1 : 0))
        }

        let (r0, c0) = adc(lhs.l0, rhs.l0, 0)
        let (r1, c1) = adc(lhs.l1, rhs.l1, c0)
        let (r2, c2) = adc(lhs.l2, rhs.l2, c1)
        let (r3, c3) = adc(lhs.l3, rhs.l3, c2)
        let (r4, c4) = adc(lhs.l4, rhs.l4, c3)
        let (r5, c5) = adc(lhs.l5, rhs.l5, c4)
        return (UInt384Limbs(l0: r0, l1: r1, l2: r2, l3: r3, l4: r4, l5: r5), c5)
    }

    private struct LyingCountCollection: Collection {
        let storage: [UInt8]
        let reportedCount: Int

        var startIndex: Int { storage.startIndex }
        var endIndex: Int { storage.endIndex }
        var count: Int { reportedCount }

        func index(after i: Int) -> Int { storage.index(after: i) }
        subscript(position: Int) -> UInt8 { storage[position] }
    }

    private func assertProfileInvariants<P: Secp384k1InternalProfile>(_ profileType: P.Type) throws {
        let arith = profileType.arithmetic
        let fold = UInt384Limbs(l0: arith.fieldFoldConstant, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)
        let (pPlusC, carryP) = Self.add384(arith.fieldModulus, fold)
        XCTAssertTrue(pPlusC.isZero)
        XCTAssertEqual(carryP, 1)

        // Structural arithmetic bounds required by FieldElement & Scalar reduction paths.
        XCTAssertLessThan(arith.fieldFoldConstant, UInt64(1) << 28)
        XCTAssertEqual(arith.scalarComplement.l3, 1)
        XCTAssertEqual(arith.scalarComplement.l4, 0)
        XCTAssertEqual(arith.scalarComplement.l5, 0)

        let (nPlusD, carryN) = Self.add384(arith.groupOrder, arith.scalarComplement)
        XCTAssertTrue(nPlusD.isZero)
        XCTAssertEqual(carryN, 1)

        // p == 7 mod 12 => p mod 4 == 3 and p mod 3 == 1.
        XCTAssertEqual(arith.fieldModulus.l0 & 3, 3)
        let mod3 =
            ((arith.fieldModulus.l0 % 3)
                + (arith.fieldModulus.l1 % 3)
                + (arith.fieldModulus.l2 % 3)
                + (arith.fieldModulus.l3 % 3)
                + (arith.fieldModulus.l4 % 3)
                + (arith.fieldModulus.l5 % 3)) % 3
        XCTAssertEqual(mod3, 1)

        // Addition-chain tail bounds and low-word exponent reconstruction for (p - 2) and (p + 1) / 4.
        XCTAssertGreaterThanOrEqual(arith.leadingOneBitCount, 350)
        XCTAssertEqual(arith.leadingOneBitCount + arith.inverseExponentTailBits, UInt384Limbs.bitWidth)
        XCTAssertEqual(arith.leadingOneBitCount + arith.sqrtExponentTailBits, UInt384Limbs.bitWidth - 2)
        XCTAssertLessThan(UInt64(arith.inverseExponentTail), UInt64(1) << arith.inverseExponentTailBits)
        XCTAssertLessThan(UInt64(arith.sqrtExponentTail), UInt64(1) << arith.sqrtExponentTailBits)
        let invMask = (UInt64(1) << arith.inverseExponentTailBits) - 1
        XCTAssertEqual(UInt64(arith.inverseExponentTail), (arith.fieldModulus.l0 &- 2) & invMask)
        let sqrtMask = (UInt64(1) << arith.sqrtExponentTailBits) - 1
        let pPlusOneOver4Low = (arith.fieldModulus.l0 &+ 1) >> 2
        XCTAssertEqual(UInt64(arith.sqrtExponentTail), pPlusOneOver4Low & sqrtMask)

        XCTAssertTrue(arith.groupOrder.isLessThan(arith.fieldModulus))
        XCTAssertFalse(arith.fieldModulus.isLessThan(arith.groupOrder))
        XCTAssertFalse(arith.fieldModulus.isLessThan(arith.fieldModulus))
        XCTAssertTrue(arith.generatorX.isLessThan(arith.fieldModulus))
        XCTAssertTrue(arith.generatorY.isLessThan(arith.fieldModulus))
        XCTAssertEqual(arith.generatorY.isOdd, profileType.generatorHasOddY)
        XCTAssertEqual(profileType.a, 0)
        XCTAssertEqual(profileType.cofactor, 1)

        // Public identifier hygiene: never reuse NIST P-384 or 256-bit BIP-340 tags.
        let id = profileType.curveIdentifier.lowercased()
        XCTAssertFalse(id.contains("secp384r1"))
        XCTAssertFalse(id.contains("p-384"))
        XCTAssertFalse(id.contains("1.3.132.0.34"))
        for tag in [profileType.auxTag, profileType.nonceTag, profileType.challengeTag] {
            XCTAssertFalse(tag.hasPrefix("BIP0340/"))
        }

        // Canonical boundary validation: Gx, Gy, and 0 pass; p and n fail their respective bounds.
        XCTAssertEqual(try CanonicalFieldBytes<P>(profileType.generatorXBytes).bytes, profileType.generatorXBytes)
        XCTAssertEqual(try CanonicalFieldBytes<P>(profileType.generatorYBytes).bytes, profileType.generatorYBytes)
        XCTAssertEqual(
            try CanonicalScalarBytes<P>([UInt8](repeating: 0, count: CurveSpec.scalarByteCount)).bytes,
            [UInt8](repeating: 0, count: CurveSpec.scalarByteCount)
        )
        XCTAssertThrowsError(try CanonicalFieldBytes<P>(profileType.fieldModulusBytes)) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .fieldElementOutOfRange)
        }
        XCTAssertThrowsError(try CanonicalScalarBytes<P>(profileType.groupOrderBytes)) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .scalarOutOfRange)
        }
        // Because n < p, p - 1 is valid as a field element but rejected as a scalar.
        var pMinusOne = profileType.fieldModulusBytes
        pMinusOne[47] &-= 1
        XCTAssertEqual(try CanonicalFieldBytes<P>(pMinusOne).bytes, pMinusOne)
        XCTAssertThrowsError(try CanonicalScalarBytes<P>(pMinusOne)) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .scalarOutOfRange)
        }
    }

    func testRoasbeefProfileConstantsAndBoundaries() throws {
        let expectedP = try Self.decodeHex(
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff29506ff"
        )
        let expectedN = try Self.decodeHex(
            "fffffffffffffffffffffffffffffffffffffffffffffffe267ad6b9071c17330362ea374cbd1d5136432c91592e0c71"
        )
        let expectedGx = try Self.decodeHex(
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001"
        )
        let expectedGy = try Self.decodeHex(
            "74ca6fba6612e219b7e2e1100ca93b9ca808c90a692df81d671c842fceeaed9422614bee9aece32569bd9f8e6eef0065"
        )

        XCTAssertEqual(RoasbeefSecp384k1.upstreamRepository, "https://github.com/Roasbeef/secp384k1")
        XCTAssertEqual(RoasbeefSecp384k1.upstreamCommit, "b6cb6510c1d1a0613d27fbaf805a49e9012e4cb8")
        XCTAssertNil(RoasbeefSecp384k1.upstreamLicense)
        XCTAssertEqual(RoasbeefSecp384k1.b, 7)
        XCTAssertEqual(RoasbeefSecp384k1.fieldFoldConstant, 225_114_369)
        XCTAssertEqual(RoasbeefSecp384k1.auxTag, "secp384k1/aux")
        XCTAssertEqual(RoasbeefSecp384k1.nonceTag, "secp384k1/nonce")
        XCTAssertEqual(RoasbeefSecp384k1.challengeTag, "secp384k1/challenge")
        XCTAssertEqual(RoasbeefSecp384k1.fieldModulusBytes, expectedP)
        XCTAssertEqual(RoasbeefSecp384k1.groupOrderBytes, expectedN)
        XCTAssertEqual(RoasbeefSecp384k1.generatorXBytes, expectedGx)
        XCTAssertEqual(RoasbeefSecp384k1.generatorYBytes, expectedGy)
        XCTAssertTrue(RoasbeefSecp384k1.generatorHasOddY)

        try assertProfileInvariants(RoasbeefSecp384k1.self)
    }

    func testCallebtcProfileConstantsAndBoundaries() throws {
        let expectedP = try Self.decodeHex(
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe7b984b"
        )
        let expectedN = try Self.decodeHex(
            "fffffffffffffffffffffffffffffffffffffffffffffffe86e734718d057d608e6711619496b4993b7dddc71b3d1467"
        )
        let expectedGx = try Self.decodeHex(
            "a7b1e206f9d3d7f8a4f19de3de57a6692a6877201701c7af742de371bcbba9c4e77634f3ff4ad0c4a2ba9c395c21b3b7"
        )
        let expectedGy = try Self.decodeHex(
            "b0e851823f76687991bef698cf98c23c01a852af26ff38e5fb3bf83731a9ae40599818792cf1a1952592789ca35e1abc"
        )

        XCTAssertEqual(CallebtcSecp384k1.upstreamRepository, "https://github.com/callebtc/secp384k1")
        XCTAssertEqual(CallebtcSecp384k1.upstreamCommit, "5ec157929d09afa74906572a656eaaa05d9553a0")
        XCTAssertEqual(CallebtcSecp384k1.upstreamLicense, "MIT")
        XCTAssertEqual(CallebtcSecp384k1.b, 10)
        XCTAssertEqual(CallebtcSecp384k1.fieldFoldConstant, 25_454_517)
        XCTAssertEqual(CallebtcSecp384k1.auxTag, "BIP0340-384/aux")
        XCTAssertEqual(CallebtcSecp384k1.nonceTag, "BIP0340-384/nonce")
        XCTAssertEqual(CallebtcSecp384k1.challengeTag, "BIP0340-384/challenge")
        XCTAssertEqual(CallebtcSecp384k1.fieldModulusBytes, expectedP)
        XCTAssertEqual(CallebtcSecp384k1.groupOrderBytes, expectedN)
        XCTAssertEqual(CallebtcSecp384k1.generatorXBytes, expectedGx)
        XCTAssertEqual(CallebtcSecp384k1.generatorYBytes, expectedGy)
        XCTAssertFalse(CallebtcSecp384k1.generatorHasOddY)

        try assertProfileInvariants(CallebtcSecp384k1.self)

        // Profiles must remain strictly distinct.
        XCTAssertNotEqual(RoasbeefSecp384k1.arithmetic, CallebtcSecp384k1.arithmetic)
        XCTAssertNotEqual(RoasbeefSecp384k1.parameters, CallebtcSecp384k1.parameters)
        XCTAssertNotEqual(RoasbeefSecp384k1.curveIdentifier, CallebtcSecp384k1.curveIdentifier)
        XCTAssertNotEqual(RoasbeefSecp384k1.encodingProfile, CallebtcSecp384k1.encodingProfile)
        XCTAssertNotEqual(RoasbeefSecp384k1.challengeTag, CallebtcSecp384k1.challengeTag)
    }

    func testCrossProfileRangeBoundaryBetweenModuli() throws {
        // Because p_roasbeef < p_callebtc, p_roasbeef is rejected on Roasbeef but accepted on Callebtc.
        XCTAssertThrowsError(try CanonicalFieldBytes<RoasbeefSecp384k1>(RoasbeefSecp384k1.fieldModulusBytes)) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .fieldElementOutOfRange)
        }
        XCTAssertEqual(
            try CanonicalFieldBytes<CallebtcSecp384k1>(RoasbeefSecp384k1.fieldModulusBytes).bytes,
            RoasbeefSecp384k1.fieldModulusBytes
        )

        // Because n_roasbeef < n_callebtc, n_roasbeef is rejected on Roasbeef but accepted on Callebtc.
        XCTAssertThrowsError(try CanonicalScalarBytes<RoasbeefSecp384k1>(RoasbeefSecp384k1.groupOrderBytes)) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .scalarOutOfRange)
        }
        XCTAssertEqual(
            try CanonicalScalarBytes<CallebtcSecp384k1>(RoasbeefSecp384k1.groupOrderBytes).bytes,
            RoasbeefSecp384k1.groupOrderBytes
        )
    }

    func testLimbsComparisonAndWireWidthConstants() {
        XCTAssertEqual(CurveSpec.fieldByteCount, 48)
        XCTAssertEqual(CurveSpec.scalarByteCount, 48)
        XCTAssertEqual(CurveSpec.publicKeyByteCount, 48)
        XCTAssertEqual(CurveSpec.signatureByteCount, 96)
        XCTAssertEqual(CurveSpec.digestByteCount, 48)
        XCTAssertEqual(CurveSpec.taggedHashPrefixByteCount, 96)

        let zero = UInt384Limbs(l0: 0, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)
        XCTAssertTrue(zero.isZero)
        XCTAssertFalse(zero.isOdd)
        XCTAssertTrue(zero.isLessThan(UInt384Limbs(l0: 1, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)))
        XCTAssertTrue(zero.isLessThan(UInt384Limbs(l0: 0, l1: 1, l2: 0, l3: 0, l4: 0, l5: 0)))
        XCTAssertTrue(zero.isLessThan(UInt384Limbs(l0: 0, l1: 0, l2: 1, l3: 0, l4: 0, l5: 0)))
        XCTAssertTrue(zero.isLessThan(UInt384Limbs(l0: 0, l1: 0, l2: 0, l3: 1, l4: 0, l5: 0)))
        XCTAssertTrue(zero.isLessThan(UInt384Limbs(l0: 0, l1: 0, l2: 0, l3: 0, l4: 1, l5: 0)))
        XCTAssertTrue(zero.isLessThan(UInt384Limbs(l0: 0, l1: 0, l2: 0, l3: 0, l4: 0, l5: 1)))
    }

    func testInvalidByteLengthsThrowTypedError() {
        for length in [0, 1, 32, 47, 49, 96] {
            let input = [UInt8](repeating: 0, count: length)
            XCTAssertThrowsError(try CanonicalFieldBytes<RoasbeefSecp384k1>(input)) { error in
                XCTAssertEqual(
                    error as? SwiftSecp384k1Error,
                    .invalidByteLength(expected: CurveSpec.fieldByteCount, actual: length)
                )
            }
            XCTAssertThrowsError(try CanonicalScalarBytes<CallebtcSecp384k1>(input)) { error in
                XCTAssertEqual(
                    error as? SwiftSecp384k1Error,
                    .invalidByteLength(expected: CurveSpec.scalarByteCount, actual: length)
                )
            }
        }

        // A Collection whose `count` disagrees with its actual materialized elements must throw, not trap.
        // Short lying collections report exact iterated length; oversized non-contiguous collections stop at byte 49 (actual: nil).
        let shortLying = LyingCountCollection(storage: [UInt8](repeating: 0, count: 16), reportedCount: 48)
        XCTAssertThrowsError(try CanonicalFieldBytes<RoasbeefSecp384k1>(shortLying)) { error in
            XCTAssertEqual(
                error as? SwiftSecp384k1Error,
                .invalidByteLength(expected: CurveSpec.fieldByteCount, actual: 16)
            )
        }
        let longLying = LyingCountCollection(storage: [UInt8](repeating: 0, count: 64), reportedCount: 48)
        XCTAssertThrowsError(try CanonicalScalarBytes<CallebtcSecp384k1>(longLying)) { error in
            XCTAssertEqual(
                error as? SwiftSecp384k1Error,
                .invalidByteLength(expected: CurveSpec.scalarByteCount, actual: nil)
            )
        }
        let exactLying = LyingCountCollection(storage: RoasbeefSecp384k1.generatorXBytes, reportedCount: 1)
        XCTAssertEqual(try CanonicalFieldBytes<RoasbeefSecp384k1>(exactLying).bytes, RoasbeefSecp384k1.generatorXBytes)

        // Massive lazy collection must reject in O(1) time/memory without allocating 400 MB.
        let hugeLazy = repeatElement(UInt8(0), count: 400_000_000)
        XCTAssertThrowsError(try CanonicalFieldBytes<RoasbeefSecp384k1>(hugeLazy)) { error in
            XCTAssertEqual(
                error as? SwiftSecp384k1Error,
                .invalidByteLength(expected: CurveSpec.fieldByteCount, actual: nil)
            )
        }
    }

    func testVectorManifestLoadsBothPinnedUpstreams() throws {
        guard
            let url = Bundle.module.url(
                forResource: "manifest",
                withExtension: "json",
                subdirectory: "Vectors"
            )
        else {
            XCTFail("Missing Vectors/manifest.json resource")
            return
        }
        let data = try Data(contentsOf: url)
        let json = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        let upstreams = try XCTUnwrap(json["upstreams"] as? [String: Any])
        let roasbeef = try XCTUnwrap(upstreams["roasbeef"] as? [String: Any])
        let callebtc = try XCTUnwrap(upstreams["callebtc"] as? [String: Any])
        XCTAssertEqual(roasbeef["commit"] as? String, RoasbeefSecp384k1.upstreamCommit)
        XCTAssertEqual(callebtc["commit"] as? String, CallebtcSecp384k1.upstreamCommit)
    }
}
