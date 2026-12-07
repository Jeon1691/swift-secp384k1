// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

import Foundation
@testable import SwiftSecp384k1
import XCTest

private struct Stage1FixtureError: Error, CustomStringConvertible {
    let description: String
}

private struct Stage1VectorFile: Decodable {
    struct BinaryCase: Decodable {
        let a: String
        let b: String
        let add: String
        let sub: String
        let mul: String
    }

    struct FieldUnaryCase: Decodable {
        let a: String
        let neg: String
        let double: String
        let sqr: String
        let inv: String?
        let hasSqrt: Bool
        let sqrt: String?
        let mulSmall: [String: String]
    }

    struct CurveRhsSqrtCase: Decodable {
        let x: UInt64
        let rhs: String
        let hasSqrt: Bool
        let sqrt: String?
    }

    struct ScalarUnaryCase: Decodable {
        let a: String
        let neg: String
        let sqr: String
    }

    struct DigestReductionCase: Decodable {
        let input: String
        let reduced: String
    }

    let profile: String
    let fieldOutOfRange: [String]
    let scalarOutOfRange: [String]
    let fieldBinary: [BinaryCase]
    let fieldUnary: [FieldUnaryCase]
    let curveRhsSqrt: [CurveRhsSqrtCase]
    let scalarBinary: [BinaryCase]
    let scalarUnary: [ScalarUnaryCase]
    let scalarDigestReduction: [DigestReductionCase]
}

final class Stage1ArithmeticTests: XCTestCase {
    private static func decodeHex48(_ hex: String) throws -> [UInt8] {
        let chars = Array(hex)
        guard chars.count == CurveSpec.fieldByteCount * 2 else {
            throw Stage1FixtureError(description: "Expected 96 hex characters, got \(chars.count)")
        }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(CurveSpec.fieldByteCount)
        var index = 0
        while index < chars.count {
            let pair = String(chars[index..<(index + 2)])
            guard let value = UInt8(pair, radix: 16) else {
                throw Stage1FixtureError(description: "Invalid hex byte '\(pair)' in fixture")
            }
            bytes.append(value)
            index += 2
        }
        return bytes
    }

    private static func loadVectors(named resourceName: String, expectedProfile: String) throws -> Stage1VectorFile {
        guard
            let url = Bundle.module.url(
                forResource: resourceName,
                withExtension: "json",
                subdirectory: "Vectors"
            )
        else {
            throw Stage1FixtureError(description: "Missing vector fixture \(resourceName).json")
        }
        let data = try Data(contentsOf: url)
        let file = try JSONDecoder().decode(Stage1VectorFile.self, from: data)
        guard file.profile == expectedProfile else {
            throw Stage1FixtureError(
                description: "Fixture profile mismatch: expected \(expectedProfile), got \(file.profile)"
            )
        }
        XCTAssertGreaterThanOrEqual(file.fieldOutOfRange.count, 3)
        XCTAssertGreaterThanOrEqual(file.scalarOutOfRange.count, 5)
        XCTAssertGreaterThanOrEqual(file.fieldBinary.count, 50)
        XCTAssertGreaterThanOrEqual(file.fieldUnary.count, 35)
        XCTAssertGreaterThanOrEqual(file.curveRhsSqrt.count, 10)
        XCTAssertGreaterThanOrEqual(file.scalarBinary.count, 50)
        XCTAssertGreaterThanOrEqual(file.scalarUnary.count, 35)
        XCTAssertGreaterThanOrEqual(file.scalarDigestReduction.count, 10)
        return file
    }

    private func verifyProfileVectors<P: Secp384k1InternalProfile>(
        _ profileType: P.Type,
        resourceName: String,
        expectedProfile: String
    ) throws {
        let file = try Self.loadVectors(named: resourceName, expectedProfile: expectedProfile)
        let modulus = P.arithmetic.fieldModulus
        let order = P.arithmetic.groupOrder

        // 1. Strict external range rejection (no silent reduction)
        for hex in file.fieldOutOfRange {
            let raw = try Self.decodeHex48(hex)
            XCTAssertThrowsError(try FieldElement<P>(bigEndianBytes: raw)) { error in
                XCTAssertEqual(error as? SwiftSecp384k1Error, .fieldElementOutOfRange)
            }
        }
        for hex in file.scalarOutOfRange {
            let raw = try Self.decodeHex48(hex)
            XCTAssertThrowsError(try Scalar<P>(bigEndianBytes: raw)) { error in
                XCTAssertEqual(error as? SwiftSecp384k1Error, .scalarOutOfRange)
            }
        }

        // 2. Field binary operations against Python reference
        for item in file.fieldBinary {
            let a = try FieldElement<P>(bigEndianBytes: Self.decodeHex48(item.a))
            let b = try FieldElement<P>(bigEndianBytes: Self.decodeHex48(item.b))
            let expectedAdd = try FieldElement<P>(bigEndianBytes: Self.decodeHex48(item.add))
            let expectedSub = try FieldElement<P>(bigEndianBytes: Self.decodeHex48(item.sub))
            let expectedMul = try FieldElement<P>(bigEndianBytes: Self.decodeHex48(item.mul))

            let sum = a.adding(b)
            let diff = a.subtracting(b)
            let prod = a.multiplied(by: b)

            XCTAssertTrue(sum.limbs.isLessThan(modulus))
            XCTAssertTrue(diff.limbs.isLessThan(modulus))
            XCTAssertTrue(prod.limbs.isLessThan(modulus))
            XCTAssertEqual(sum, expectedAdd)
            XCTAssertEqual(diff, expectedSub)
            XCTAssertEqual(prod, expectedMul)
            XCTAssertEqual(sum.bigEndianBytes, try Self.decodeHex48(item.add))
            XCTAssertEqual(diff.bigEndianBytes, try Self.decodeHex48(item.sub))
            XCTAssertEqual(prod.bigEndianBytes, try Self.decodeHex48(item.mul))
        }

        // 3. Field unary, small multiplication, Fermat inverse, and square root
        for item in file.fieldUnary {
            let raw = try Self.decodeHex48(item.a)
            let a = try FieldElement<P>(bigEndianBytes: raw)
            let fromCanonical = FieldElement<P>(try CanonicalFieldBytes<P>(raw))
            XCTAssertEqual(a, fromCanonical)
            XCTAssertEqual(a.isOdd, (raw[47] & 1) == 1)

            let neg = a.negated()
            let dbl = a.doubled()
            let sqr = a.squared()
            let inv = a.inversePublicVarTime()

            XCTAssertEqual(neg.bigEndianBytes, try Self.decodeHex48(item.neg))
            XCTAssertEqual(dbl.bigEndianBytes, try Self.decodeHex48(item.double))
            XCTAssertEqual(sqr.bigEndianBytes, try Self.decodeHex48(item.sqr))
            XCTAssertEqual(a.adding(neg), .zero)
            if let expectedInvHex = item.inv {
                let unwrappedInv = try XCTUnwrap(inv)
                XCTAssertEqual(unwrappedInv.bigEndianBytes, try Self.decodeHex48(expectedInvHex))
                XCTAssertEqual(a.multiplied(by: unwrappedInv), .one)
            } else {
                XCTAssertTrue(a.isZero)
                XCTAssertNil(inv)
            }

            let root = a.squareRoot()
            if item.hasSqrt {
                let unwrapped = try XCTUnwrap(root)
                XCTAssertEqual(unwrapped.squared(), a)
                let expectedRoot = try FieldElement<P>(bigEndianBytes: Self.decodeHex48(try XCTUnwrap(item.sqrt)))
                XCTAssertTrue(unwrapped == expectedRoot || unwrapped == expectedRoot.negated())
            } else {
                XCTAssertNil(root)
            }

            for (multiplierKey, expectedHex) in item.mulSmall {
                let mult = try XCTUnwrap(UInt32(multiplierKey))
                let actual = a.multiplied(bySmall: mult)
                XCTAssertTrue(actual.limbs.isLessThan(modulus))
                XCTAssertEqual(actual.bigEndianBytes, try Self.decodeHex48(expectedHex))
            }
        }

        // 4. Curve equation RHS square-root checks (x = 0..9)
        let bConst = FieldElement<P>.curveB
        for item in file.curveRhsSqrt {
            let x = FieldElement<P>(item.x)
            let rhs = x.squared().multiplied(by: x).adding(bConst)
            XCTAssertEqual(rhs.bigEndianBytes, try Self.decodeHex48(item.rhs))
            let root = rhs.squareRoot()
            if item.hasSqrt {
                let unwrapped = try XCTUnwrap(root)
                XCTAssertEqual(unwrapped.squared(), rhs)
            } else {
                XCTAssertNil(root)
            }
        }

        // 5. Scalar binary & unary operations against Python reference
        for item in file.scalarBinary {
            let a = try Scalar<P>(bigEndianBytes: Self.decodeHex48(item.a))
            let b = try Scalar<P>(bigEndianBytes: Self.decodeHex48(item.b))
            let expectedAdd = try Scalar<P>(bigEndianBytes: Self.decodeHex48(item.add))
            let expectedSub = try Scalar<P>(bigEndianBytes: Self.decodeHex48(item.sub))
            let expectedMul = try Scalar<P>(bigEndianBytes: Self.decodeHex48(item.mul))

            let sum = a.adding(b)
            let diff = a.subtracting(b)
            let prod = a.multiplied(by: b)

            XCTAssertTrue(sum.limbs.isLessThan(order))
            XCTAssertTrue(diff.limbs.isLessThan(order))
            XCTAssertTrue(prod.limbs.isLessThan(order))
            XCTAssertEqual(sum, expectedAdd)
            XCTAssertEqual(diff, expectedSub)
            XCTAssertEqual(prod, expectedMul)
        }

        for item in file.scalarUnary {
            let raw = try Self.decodeHex48(item.a)
            let a = try Scalar<P>(bigEndianBytes: raw)
            let fromCanonical = Scalar<P>(try CanonicalScalarBytes<P>(raw))
            XCTAssertEqual(a, fromCanonical)

            let neg = a.negated()
            let sqr = a.squared()
            XCTAssertEqual(neg.bigEndianBytes, try Self.decodeHex48(item.neg))
            XCTAssertEqual(sqr.bigEndianBytes, try Self.decodeHex48(item.sqr))
            XCTAssertEqual(a.adding(neg), .zero)
        }

        // 6. Dedicated SHA-384 challenge digest reduction path (must reduce >= n instead of throwing)
        for item in file.scalarDigestReduction {
            let reduced = try Scalar<P>(reducingBigEndianBytes: Self.decodeHex48(item.input))
            XCTAssertTrue(reduced.limbs.isLessThan(order))
            XCTAssertEqual(reduced.bigEndianBytes, try Self.decodeHex48(item.reduced))
        }
    }

    private func verifyAlgebraicLaws<P: Secp384k1InternalProfile>(
        _ profileType: P.Type,
        seed: UInt64
    ) throws {
        var state = seed
        func nextWord() -> UInt64 {
            // SplitMix64 deterministic stream for reproducible algebraic property checks.
            state &+= 0x9e37_79b9_7f4a_7c15
            var z = state
            z = (z ^ (z >> 30)) &* 0xbf58_476d_1ce4_e5b9
            z = (z ^ (z >> 27)) &* 0x94d0_49bb_1331_11eb
            return z ^ (z >> 31)
        }

        func next48Bytes() -> [UInt8] {
            var bytes = [UInt8](repeating: 0, count: CurveSpec.fieldByteCount)
            for wordIndex in 0..<6 {
                let word = nextWord()
                let offset = wordIndex * 8
                bytes[offset] = UInt8(truncatingIfNeeded: word >> 56)
                bytes[offset + 1] = UInt8(truncatingIfNeeded: word >> 48)
                bytes[offset + 2] = UInt8(truncatingIfNeeded: word >> 40)
                bytes[offset + 3] = UInt8(truncatingIfNeeded: word >> 32)
                bytes[offset + 4] = UInt8(truncatingIfNeeded: word >> 24)
                bytes[offset + 5] = UInt8(truncatingIfNeeded: word >> 16)
                bytes[offset + 6] = UInt8(truncatingIfNeeded: word >> 8)
                bytes[offset + 7] = UInt8(truncatingIfNeeded: word)
            }
            // Clear top bit so the generated integer is guaranteed strictly < n < p.
            bytes[0] &= 0x7f
            return bytes
        }

        for _ in 0..<24 {
            let aBytes = next48Bytes()
            let bBytes = next48Bytes()
            let cBytes = next48Bytes()

            let fa = try FieldElement<P>(bigEndianBytes: aBytes)
            let fb = try FieldElement<P>(bigEndianBytes: bBytes)
            let fc = try FieldElement<P>(bigEndianBytes: cBytes)

            XCTAssertEqual(fa.subtracting(fb).adding(fb), fa)
            XCTAssertEqual(fa.adding(fb).multiplied(by: fc), fa.multiplied(by: fc).adding(fb.multiplied(by: fc)))
            if let inv = fa.inversePublicVarTime() {
                XCTAssertEqual(fa.multiplied(by: inv), .one)
            } else {
                XCTAssertTrue(fa.isZero)
            }
            let faSq = fa.squared()
            let root = try XCTUnwrap(faSq.squareRoot())
            XCTAssertTrue(root == fa || root == fa.negated())

            let sa = try Scalar<P>(bigEndianBytes: aBytes)
            let sb = try Scalar<P>(bigEndianBytes: bBytes)
            let sc = try Scalar<P>(bigEndianBytes: cBytes)
            XCTAssertEqual(sa.subtracting(sb).adding(sb), sa)
            XCTAssertEqual(sa.adding(sb).multiplied(by: sc), sa.multiplied(by: sc).adding(sb.multiplied(by: sc)))
        }
    }

    private func verifyCompleteScalarBitMatrix<P: Secp384k1InternalProfile>(_ profileType: P.Type) throws {
        // Test every bit position 0..<384 with a one-hot 48-byte big-endian scalar (since 2^383 < n).
        for position in 0..<UInt384Limbs.bitWidth {
            var bytes = [UInt8](repeating: 0, count: CurveSpec.scalarByteCount)
            let byteIndex = (CurveSpec.scalarByteCount - 1) - (position >> 3)
            let bitInByte = UInt8(1) << (position & 7)
            bytes[byteIndex] = bitInByte

            let scalar = try Scalar<P>(bigEndianBytes: bytes)
            XCTAssertTrue(scalar.bit(at: position))
            if position > 0 {
                XCTAssertFalse(scalar.bit(at: position - 1))
            }
            if position + 1 < UInt384Limbs.bitWidth {
                XCTAssertFalse(scalar.bit(at: position + 1))
            }
            // Verify zero in every other limb at the same intra-limb offset to catch limb-switch swaps.
            let intraLimb = position & 63
            for limbIndex in 0..<6 {
                let candidate = limbIndex * 64 + intraLimb
                XCTAssertEqual(scalar.bit(at: candidate), candidate == position)
            }
        }

        // Full 384-bit round-trip check against a dense multi-limb value (2^383 - 1 < n).
        var allLowerBits = [UInt8](repeating: 0xff, count: CurveSpec.scalarByteCount)
        allLowerBits[0] = 0x7f
        let dense = try Scalar<P>(bigEndianBytes: allLowerBits)
        for position in 0..<UInt384Limbs.bitWidth {
            XCTAssertEqual(dense.bit(at: position), position < 383)
        }
    }

    func testRoasbeefFieldAndScalarVectors() throws {
        try verifyProfileVectors(
            RoasbeefSecp384k1.self,
            resourceName: "stage1-roasbeef",
            expectedProfile: "roasbeef"
        )
    }

    func testCallebtcFieldAndScalarVectors() throws {
        try verifyProfileVectors(
            CallebtcSecp384k1.self,
            resourceName: "stage1-callebtc",
            expectedProfile: "callebtc"
        )
    }

    func testAlgebraicPropertyLawsForBothProfiles() throws {
        try verifyAlgebraicLaws(RoasbeefSecp384k1.self, seed: 0x3841_abcd_0001)
        try verifyAlgebraicLaws(CallebtcSecp384k1.self, seed: 0x3841_abcd_0002)
    }

    func testLimbArithmeticDirect768BitAndOverflowBoundaries() throws {
        // Maximum 128-bit mac: (2^64 - 1)^2 + 2*(2^64 - 1) == 2^128 - 1.
        let maxU64 = UInt64.max
        let maxMac = LimbArithmetic.mac(maxU64, maxU64, maxU64, maxU64)
        XCTAssertEqual(maxMac.lo, maxU64)
        XCTAssertEqual(maxMac.hi, maxU64)

        // mac exercising both low-word overflow flags simultaneously: (2^64 - 1) + 4 + (2^64 - 1) = 2 * 2^64 + 2.
        let dualOverflowMac = LimbArithmetic.mac(maxU64, 2, 2, maxU64)
        XCTAssertEqual(dualOverflowMac.lo, 2)
        XCTAssertEqual(dualOverflowMac.hi, 2)

        // Maximum adc / sbb carry and borrow boundaries.
        let maxAdc = LimbArithmetic.adc(maxU64, maxU64, 1)
        XCTAssertEqual(maxAdc.sum, maxU64)
        XCTAssertEqual(maxAdc.carryOut, 1)

        let maxSbb = LimbArithmetic.sbb(0, maxU64, 1)
        XCTAssertEqual(maxSbb.diff, 0)
        XCTAssertEqual(maxSbb.borrowOut, 1)

        // Exact 768-bit product: (2^384 - 1)^2 = 2^768 - 2*2^384 + 1.
        let allOnes = UInt384Limbs(l0: maxU64, l1: maxU64, l2: maxU64, l3: maxU64, l4: maxU64, l5: maxU64)
        let sqAllOnes = LimbArithmetic.multiplyFull(allOnes, allOnes)
        let expectedAllOnesSq = UInt768Limbs(
            w0: 1,
            w1: 0,
            w2: 0,
            w3: 0,
            w4: 0,
            w5: 0,
            w6: maxU64 - 1,
            w7: maxU64,
            w8: maxU64,
            w9: maxU64,
            w10: maxU64,
            w11: maxU64
        )
        XCTAssertEqual(sqAllOnes, expectedAllOnesSq)
    }

    func testCompleteScalarBitMatrixForBothProfiles() throws {
        try verifyCompleteScalarBitMatrix(RoasbeefSecp384k1.self)
        try verifyCompleteScalarBitMatrix(CallebtcSecp384k1.self)
    }

    func testCrossProfileRangesWrongLengthsAndOffsetSlices() throws {
        // Explicit cross-profile range gaps: [p_R, p_C) and [n_R, n_C).
        let pRoasbeef = RoasbeefSecp384k1.fieldModulusBytes
        XCTAssertThrowsError(try FieldElement<RoasbeefSecp384k1>(bigEndianBytes: pRoasbeef)) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .fieldElementOutOfRange)
        }
        XCTAssertEqual(
            try FieldElement<CallebtcSecp384k1>(bigEndianBytes: pRoasbeef).bigEndianBytes,
            pRoasbeef
        )

        let nRoasbeef = RoasbeefSecp384k1.groupOrderBytes
        XCTAssertThrowsError(try Scalar<RoasbeefSecp384k1>(bigEndianBytes: nRoasbeef)) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .scalarOutOfRange)
        }
        XCTAssertEqual(
            try Scalar<CallebtcSecp384k1>(bigEndianBytes: nRoasbeef).bigEndianBytes,
            nRoasbeef
        )

        // Wrong-length rejection on strict and reducing Stage 1 entry points.
        for badLength in [0, 47, 49] {
            let raw = [UInt8](repeating: 0, count: badLength)
            XCTAssertThrowsError(try FieldElement<RoasbeefSecp384k1>(bigEndianBytes: raw)) { error in
                XCTAssertEqual(
                    error as? SwiftSecp384k1Error,
                    .invalidByteLength(expected: CurveSpec.fieldByteCount, actual: badLength)
                )
            }
            XCTAssertThrowsError(try Scalar<CallebtcSecp384k1>(bigEndianBytes: raw)) { error in
                XCTAssertEqual(
                    error as? SwiftSecp384k1Error,
                    .invalidByteLength(expected: CurveSpec.scalarByteCount, actual: badLength)
                )
            }
            XCTAssertThrowsError(try Scalar<RoasbeefSecp384k1>(reducingBigEndianBytes: raw)) { error in
                XCTAssertEqual(
                    error as? SwiftSecp384k1Error,
                    .invalidByteLength(expected: CurveSpec.scalarByteCount, actual: badLength)
                )
            }
        }

        // Non-zero-based ArraySlice decoding works identically to full Array.
        let padded = [UInt8](repeating: 0xaa, count: 5) + RoasbeefSecp384k1.generatorYBytes + [0xbb, 0xcc]
        let slice = padded[5..<53]
        XCTAssertEqual(
            try FieldElement<RoasbeefSecp384k1>(bigEndianBytes: slice),
            FieldElement<RoasbeefSecp384k1>.generatorY
        )
        XCTAssertEqual(
            try Scalar<CallebtcSecp384k1>(reducingBigEndianBytes: slice).bigEndianBytes,
            RoasbeefSecp384k1.generatorYBytes
        )
    }

    func testGeneratorCurveEquationInPureSwiftForBothProfiles() {
        // Verify Gy^2 == Gx^3 + b (mod p) for RoasbeefSecp384k1.
        let rGx = FieldElement<RoasbeefSecp384k1>.generatorX
        let rGy = FieldElement<RoasbeefSecp384k1>.generatorY
        let rRhs = rGx.squared().multiplied(by: rGx).adding(.curveB)
        XCTAssertEqual(rGy.squared(), rRhs)

        // Verify Gy^2 == Gx^3 + b (mod p) for CallebtcSecp384k1.
        let cGx = FieldElement<CallebtcSecp384k1>.generatorX
        let cGy = FieldElement<CallebtcSecp384k1>.generatorY
        let cRhs = cGx.squared().multiplied(by: cGx).adding(.curveB)
        XCTAssertEqual(cGy.squared(), cRhs)
    }
}
