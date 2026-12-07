// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

import Foundation
@testable import SwiftSecp384k1
import XCTest

private struct Stage2FixtureError: Error, CustomStringConvertible {
    let description: String
}

private struct Stage2VectorFile: Decodable {
    struct PointJSON: Decodable {
        let infinity: Bool
        let x: String?
        let y: String?
    }

    struct LiftXCase: Decodable {
        let x: String
        let isOnCurve: Bool
        let evenY: String?
    }

    struct DoublingCase: Decodable {
        let p: PointJSON
        let result: PointJSON
    }

    struct AdditionCase: Decodable {
        let p: PointJSON
        let q: PointJSON
        let result: PointJSON
    }

    struct ScalarMulGenCase: Decodable {
        let k: String
        let result: PointJSON
    }

    struct ScalarMulArbCase: Decodable {
        let k: String
        let p: PointJSON
        let result: PointJSON
    }

    struct SchnorrLinearCase: Decodable {
        let s: String
        let e: String
        let pubkeyX: String
        let result: PointJSON
    }

    let profile: String
    let liftX: [LiftXCase]
    let pointDoubling: [DoublingCase]
    let pointAddition: [AdditionCase]
    let scalarMulGenerator: [ScalarMulGenCase]
    let scalarMulArbitrary: [ScalarMulArbCase]
    let schnorrLinearCombination: [SchnorrLinearCase]
}

final class Stage2PointTests: XCTestCase {
    private enum RogueExternalProfile: Secp384k1Profile {}

    private struct LyingCountCollection: Collection {
        let storage: [UInt8]
        let reportedCount: Int

        var startIndex: Int { storage.startIndex }
        var endIndex: Int { storage.endIndex }
        var count: Int { reportedCount }

        func index(after i: Int) -> Int { storage.index(after: i) }
        subscript(position: Int) -> UInt8 { storage[position] }
    }

    private static func decodeHex48(_ hex: String) throws -> [UInt8] {
        let chars = Array(hex)
        guard chars.count == CurveSpec.fieldByteCount * 2 else {
            throw Stage2FixtureError(description: "Expected 96 hex characters, got \(chars.count)")
        }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(CurveSpec.fieldByteCount)
        var index = 0
        while index < chars.count {
            let pair = String(chars[index..<(index + 2)])
            guard let value = UInt8(pair, radix: 16) else {
                throw Stage2FixtureError(description: "Invalid hex byte '\(pair)' in fixture")
            }
            bytes.append(value)
            index += 2
        }
        return bytes
    }

    private static func loadVectors(named resourceName: String, expectedProfile: String) throws -> Stage2VectorFile {
        guard
            let url = Bundle.module.url(
                forResource: resourceName,
                withExtension: "json",
                subdirectory: "Vectors"
            )
        else {
            throw Stage2FixtureError(description: "Missing vector fixture \(resourceName).json")
        }
        let data = try Data(contentsOf: url)
        let file = try JSONDecoder().decode(Stage2VectorFile.self, from: data)
        guard file.profile == expectedProfile else {
            throw Stage2FixtureError(
                description: "Fixture profile mismatch: expected \(expectedProfile), got \(file.profile)"
            )
        }
        XCTAssertGreaterThanOrEqual(file.liftX.count, 30)
        XCTAssertGreaterThanOrEqual(file.pointDoubling.count, 10)
        XCTAssertGreaterThanOrEqual(file.pointAddition.count, 15)
        XCTAssertGreaterThanOrEqual(file.scalarMulGenerator.count, 25)
        XCTAssertGreaterThanOrEqual(file.scalarMulArbitrary.count, 10)
        XCTAssertGreaterThanOrEqual(file.schnorrLinearCombination.count, 7)
        return file
    }

    private static func decodeAffinePoint<P: Secp384k1Profile>(
        _ json: Stage2VectorFile.PointJSON,
        as profileType: P.Type
    ) throws -> AffinePoint<P>? {
        if json.infinity {
            return nil
        }
        let xHex = try XCTUnwrap(json.x)
        let yHex = try XCTUnwrap(json.y)
        let x = try FieldElement<P>(bigEndianBytes: decodeHex48(xHex))
        let y = try FieldElement<P>(bigEndianBytes: decodeHex48(yHex))
        return try AffinePoint<P>(x: x, y: y)
    }

    private func assertJacobianMatchesExpected<P: Secp384k1Profile>(
        _ actual: JacobianPoint<P>,
        expected: AffinePoint<P>?
    ) {
        XCTAssertTrue(actual.isOnCurve)
        if let expectedAffine = expected {
            XCTAssertFalse(actual.isInfinity)
            XCTAssertTrue(actual.hasAffineX(expectedAffine.x))
            XCTAssertFalse(actual.hasAffineX(expectedAffine.x.adding(.one)))
            XCTAssertEqual(actual, expectedAffine.jacobian)
            XCTAssertEqual(actual.toAffine(), expectedAffine)
        } else {
            XCTAssertTrue(actual.isInfinity)
            XCTAssertNil(actual.toAffine())
            XCTAssertFalse(actual.hasAffineX(.one))
        }
    }

    private func verifyProfileVectors<P: Secp384k1Profile>(
        _ profileType: P.Type,
        resourceName: String,
        expectedProfile: String
    ) throws {
        let file = try Self.loadVectors(named: resourceName, expectedProfile: expectedProfile)
        let nonTrivialZ1 = FieldElement<P>(0x1357_9bdf_2468_ace1)
        let nonTrivialZ2 = FieldElement<P>(0x0fed_cba9_8765_4321).negated()

        // 1. lift_x and public XOnlyPublicKey<P> parsing
        for item in file.liftX {
            let xBytes = try Self.decodeHex48(item.x)
            let xField = try FieldElement<P>(bigEndianBytes: xBytes)
            let canonical = try CanonicalFieldBytes<P>(xBytes)

            if item.isOnCurve {
                let expectedY = try FieldElement<P>(bigEndianBytes: Self.decodeHex48(try XCTUnwrap(item.evenY)))
                let lifted = try XCTUnwrap(AffinePoint<P>.liftX(xField))
                XCTAssertEqual(lifted.x, xField)
                XCTAssertEqual(lifted.y, expectedY)
                XCTAssertTrue(lifted.hasEvenY)
                XCTAssertTrue(AffinePoint<P>.satisfiesCurveEquation(x: lifted.x, y: lifted.y))

                let keyFromRaw = try XOnlyPublicKey<P>(rawRepresentation: xBytes)
                let keyFromCanonical = try XOnlyPublicKey<P>(xCoordinate: canonical)
                XCTAssertEqual(keyFromRaw, keyFromCanonical)
                XCTAssertEqual(keyFromRaw.hashValue, keyFromCanonical.hashValue)
                XCTAssertEqual(keyFromRaw.rawRepresentation, xBytes)
                XCTAssertEqual(keyFromRaw.xCoordinate, canonical)
                XCTAssertEqual(keyFromRaw.point, lifted)
            } else {
                XCTAssertNil(AffinePoint<P>.liftX(xField))
                XCTAssertThrowsError(try XOnlyPublicKey<P>(rawRepresentation: xBytes)) { error in
                    XCTAssertEqual(error as? SwiftSecp384k1Error, .publicKeyNotOnCurve)
                }
                XCTAssertThrowsError(try XOnlyPublicKey<P>(xCoordinate: canonical)) { error in
                    XCTAssertEqual(error as? SwiftSecp384k1Error, .publicKeyNotOnCurve)
                }
            }
        }

        // 2. Point doubling (Z == 1 and non-trivial rescaled Z != 1)
        for item in file.pointDoubling {
            let pAffine = try XCTUnwrap(Self.decodeAffinePoint(item.p, as: P.self))
            let expected = try Self.decodeAffinePoint(item.result, as: P.self)
            assertJacobianMatchesExpected(pAffine.jacobian.doubled(), expected: expected)
            assertJacobianMatchesExpected(pAffine.jacobian.rescaled(by: nonTrivialZ1).doubled(), expected: expected)
        }

        // 3. Point addition (mixed Jacobian+Affine and full Jacobian+Jacobian with distinct Z)
        for item in file.pointAddition {
            let pAffine = try XCTUnwrap(Self.decodeAffinePoint(item.p, as: P.self))
            let qAffine = try XCTUnwrap(Self.decodeAffinePoint(item.q, as: P.self))
            let expected = try Self.decodeAffinePoint(item.result, as: P.self)

            let mixed1 = pAffine.jacobian.adding(qAffine)
            let mixed2 = pAffine.jacobian.rescaled(by: nonTrivialZ1).adding(qAffine)
            let full1 = pAffine.jacobian.adding(qAffine.jacobian)
            let full2 = pAffine.jacobian.rescaled(by: nonTrivialZ1).adding(qAffine.jacobian.rescaled(by: nonTrivialZ2))

            assertJacobianMatchesExpected(mixed1, expected: expected)
            assertJacobianMatchesExpected(mixed2, expected: expected)
            assertJacobianMatchesExpected(full1, expected: expected)
            assertJacobianMatchesExpected(full2, expected: expected)
        }

        // 4. Scalar multiplication of generator G
        for item in file.scalarMulGenerator {
            let k = try Scalar<P>(bigEndianBytes: Self.decodeHex48(item.k))
            let expected = try Self.decodeAffinePoint(item.result, as: P.self)
            let actual = JacobianPoint<P>.scalarMultiplyGenerator(k)
            assertJacobianMatchesExpected(actual, expected: expected)
        }

        // 5. Scalar multiplication of arbitrary affine and rescaled Jacobian bases
        for item in file.scalarMulArbitrary {
            let k = try Scalar<P>(bigEndianBytes: Self.decodeHex48(item.k))
            let pAffine = try XCTUnwrap(Self.decodeAffinePoint(item.p, as: P.self))
            let expected = try Self.decodeAffinePoint(item.result, as: P.self)

            let fromAffine = JacobianPoint<P>.scalarMultiply(k, pAffine)
            let fromJacobian = JacobianPoint<P>.scalarMultiply(k, pAffine.jacobian.rescaled(by: nonTrivialZ1))
            assertJacobianMatchesExpected(fromAffine, expected: expected)
            assertJacobianMatchesExpected(fromJacobian, expected: expected)
        }

        // 6. Schnorr-shaped linear combination: R = [s]G + [-e mod n]P
        for item in file.schnorrLinearCombination {
            let s = try Scalar<P>(bigEndianBytes: Self.decodeHex48(item.s))
            let e = try Scalar<P>(bigEndianBytes: Self.decodeHex48(item.e))
            let pubKey = try XOnlyPublicKey<P>(rawRepresentation: Self.decodeHex48(item.pubkeyX))
            let expected = try Self.decodeAffinePoint(item.result, as: P.self)

            let sG = JacobianPoint<P>.scalarMultiplyGenerator(s)
            let negEP = JacobianPoint<P>.scalarMultiply(e.negated(), pubKey.point)
            let rPoint = sG.adding(negEP)
            assertJacobianMatchesExpected(rPoint, expected: expected)
            if let expectedFinite = expected {
                XCTAssertTrue(expectedFinite.hasEvenY)
                XCTAssertTrue(rPoint.hasAffineX(expectedFinite.x))
                XCTAssertFalse(rPoint.hasAffineX(expectedFinite.x.adding(.one)))

                // Negating both scalars produces -R (same x, ODD affine y): hasAffineX is parity-blind,
                // while toAffine().hasEvenY must reject it.
                let negR = JacobianPoint<P>.scalarMultiplyGenerator(s.negated())
                    .adding(JacobianPoint<P>.scalarMultiply(e, pubKey.point))
                XCTAssertTrue(negR.hasAffineX(expectedFinite.x))
                let negRAffine = try XCTUnwrap(negR.toAffine())
                XCTAssertEqual(negRAffine.x, expectedFinite.x)
                XCTAssertFalse(negRAffine.hasEvenY)

                // Rescaling by -1 flips raw Jacobian Y parity while preserving even affine y.
                let rescaledNegOne = rPoint.rescaled(by: FieldElement<P>.one.negated())
                XCTAssertNotEqual(rescaledNegOne.y.isOdd, rPoint.y.isOdd)
                let rescaledAffine = try XCTUnwrap(rescaledNegOne.toAffine())
                XCTAssertTrue(rescaledAffine.hasEvenY)
                XCTAssertEqual(rescaledAffine, expectedFinite)
            }
        }
    }

    private func verifySmallMultiplesGroupLaws<P: Secp384k1Profile>(_ profileType: P.Type) throws {
        let g = AffinePoint<P>.generator
        let zFactorA = FieldElement<P>(7)
        let zFactorB = FieldElement<P>(11).negated()

        // Exhaustive 21 x 21 = 441 pairs for i, j in -10...10 testing all group axioms & edge cases.
        var table: [Int: JacobianPoint<P>] = [0: .infinity]
        var pos = JacobianPoint<P>.infinity
        for i in 1...10 {
            pos = pos.adding(g)
            table[i] = pos
            table[-i] = pos.negated()
        }

        // Verify infinity identities explicitly.
        XCTAssertTrue(JacobianPoint<P>.infinity.isInfinity)
        XCTAssertTrue(JacobianPoint<P>.infinity.isOnCurve)
        XCTAssertTrue(JacobianPoint<P>.infinity.negated().isInfinity)
        XCTAssertTrue(JacobianPoint<P>.infinity.doubled().isInfinity)
        XCTAssertTrue(JacobianPoint<P>.infinity.rescaled(by: zFactorA).isInfinity)
        XCTAssertTrue(JacobianPoint<P>.infinity.adding(.infinity).isInfinity)
        XCTAssertEqual(JacobianPoint<P>.infinity.adding(g), g.jacobian)
        XCTAssertEqual(JacobianPoint<P>.infinity.adding(g.jacobian), g.jacobian)
        XCTAssertEqual(g.jacobian.adding(.infinity), g.jacobian)
        XCTAssertTrue(JacobianPoint<P>.scalarMultiply(Scalar<P>(5), JacobianPoint<P>.infinity).isInfinity)
        XCTAssertNotEqual(JacobianPoint<P>.infinity, g.jacobian)
        XCTAssertNotEqual(g.jacobian, .infinity)
        XCTAssertNotEqual(g.jacobian, g.negated().jacobian)

        for i in -10...10 {
            let pi = try XCTUnwrap(table[i])
            let piRescaled = pi.rescaled(by: zFactorA)
            XCTAssertEqual(pi, piRescaled)

            for j in -10...10 {
                let pj = try XCTUnwrap(table[j])
                let sumFull = piRescaled.adding(pj.rescaled(by: zFactorB))
                let sumComm = pj.adding(pi)
                XCTAssertEqual(sumFull, sumComm)

                if let expected = table[i + j] {
                    XCTAssertEqual(sumFull, expected)
                }
                if let pjAffine = pj.toAffine() {
                    let sumMixed = piRescaled.adding(pjAffine)
                    XCTAssertEqual(sumMixed, sumFull)
                }
            }
        }

        // Verify associativity (P + Q) + R == P + (Q + R) on rescaled triples.
        let p3 = try XCTUnwrap(table[3]).rescaled(by: zFactorA)
        let p5 = try XCTUnwrap(table[5]).rescaled(by: zFactorB)
        let pMinus7 = try XCTUnwrap(table[-7]).rescaled(by: FieldElement<P>(19))
        XCTAssertEqual(p3.adding(p5).adding(pMinus7), p3.adding(p5.adding(pMinus7)))
        XCTAssertEqual(p3.adding(p5).adding(pMinus7), table[1])
    }

    private func verifyOrderNAndCofactor1<P: Secp384k1InternalProfile>(_ profileType: P.Type) throws {
        // Construct n - 1 canonically by negating 1 mod n.
        let nMinusOne = Scalar<P>.one.negated()
        let g = AffinePoint<P>.generator
        let nMinusOneG = JacobianPoint<P>.scalarMultiplyGenerator(nMinusOne)
        XCTAssertEqual(nMinusOneG.toAffine(), g.negated())
        XCTAssertTrue(nMinusOneG.adding(g).isInfinity)
        XCTAssertNil(nMinusOneG.adding(g).toAffine())
        XCTAssertTrue(nMinusOneG.adding(g.jacobian.rescaled(by: FieldElement<P>(3))).isInfinity)

        // Split n = ((n - 1) / 2) + ((n + 1) / 2) directly from groupOrderBytes and verify sum == infinity.
        let orderBytes = P.groupOrderBytes
        var carry: UInt16 = 0
        var halfFloorBytes = [UInt8](repeating: 0, count: CurveSpec.scalarByteCount)
        for idx in 0..<CurveSpec.scalarByteCount {
            let value = (carry << 8) | UInt16(orderBytes[idx])
            halfFloorBytes[idx] = UInt8(value >> 1)
            carry = value & 1
        }
        XCTAssertEqual(carry, 1, "Prime group order n must be odd")
        let halfFloor = try Scalar<P>(bigEndianBytes: halfFloorBytes)
        let halfCeil = halfFloor.adding(.one)
        XCTAssertEqual(halfFloor.adding(halfCeil), .zero)
        let left = JacobianPoint<P>.scalarMultiplyGenerator(halfFloor)
        let right = JacobianPoint<P>.scalarMultiplyGenerator(halfCeil)
        XCTAssertTrue(left.adding(right).isInfinity)

        // Verify [n]P_4 == infinity for non-generator P_4 = liftX(4) as well.
        // Together with prime n, non-identity [n]G == infinity, Lagrange's theorem, and Hasse-interval
        // uniqueness in scripts/verify-curve-params.py, this confirms #E(Fp) = n (cofactor h = 1).
        let p4 = try XCTUnwrap(AffinePoint<P>.liftX(FieldElement<P>(4)))
        let nMinusOneP4 = JacobianPoint<P>.scalarMultiply(nMinusOne, p4)
        XCTAssertEqual(nMinusOneP4.toAffine(), p4.negated())
        XCTAssertTrue(nMinusOneP4.adding(p4).isInfinity)
    }

    func testRoasbeefStage2Vectors() throws {
        try verifyProfileVectors(
            RoasbeefSecp384k1.self,
            resourceName: "stage2-roasbeef",
            expectedProfile: "roasbeef"
        )
    }

    func testCallebtcStage2Vectors() throws {
        try verifyProfileVectors(
            CallebtcSecp384k1.self,
            resourceName: "stage2-callebtc",
            expectedProfile: "callebtc"
        )
    }

    func testGeneratorLiftXParityDifferenceAndOrderNInPureSwift() throws {
        // RoasbeefSecp384k1: Gy is ODD => lift_x(Gx) == -G (even y), NOT G!
        let rGen = AffinePoint<RoasbeefSecp384k1>.generator
        XCTAssertFalse(rGen.hasEvenY)
        let rLiftedGen = try XCTUnwrap(AffinePoint<RoasbeefSecp384k1>.liftX(rGen.x))
        XCTAssertTrue(rLiftedGen.hasEvenY)
        XCTAssertNotEqual(rLiftedGen, rGen)
        XCTAssertEqual(rLiftedGen, rGen.negated())
        let rKey = try XOnlyPublicKey<RoasbeefSecp384k1>(rawRepresentation: RoasbeefSecp384k1.generatorXBytes)
        XCTAssertEqual(rKey.point, rGen.negated())

        // CallebtcSecp384k1: Gy is EVEN => lift_x(Gx) == G!
        let cGen = AffinePoint<CallebtcSecp384k1>.generator
        XCTAssertTrue(cGen.hasEvenY)
        let cLiftedGen = try XCTUnwrap(AffinePoint<CallebtcSecp384k1>.liftX(cGen.x))
        XCTAssertTrue(cLiftedGen.hasEvenY)
        XCTAssertEqual(cLiftedGen, cGen)
        let cKey = try XOnlyPublicKey<CallebtcSecp384k1>(rawRepresentation: CallebtcSecp384k1.generatorXBytes)
        XCTAssertEqual(cKey.point, cGen)

        // Verify [n]G == infinity and [n]P_4 == infinity in pure Swift for both profiles.
        try verifyOrderNAndCofactor1(RoasbeefSecp384k1.self)
        try verifyOrderNAndCofactor1(CallebtcSecp384k1.self)
    }

    func testExhaustiveSmallMultiplesGroupLawsForBothProfiles() throws {
        try verifySmallMultiplesGroupLaws(RoasbeefSecp384k1.self)
        try verifySmallMultiplesGroupLaws(CallebtcSecp384k1.self)
    }

    func testInvalidCurveBMMRejectionAndCrossProfileIsolation() throws {
        // 1. (0, 0) and small-order off-curve points must be rejected on BOTH curves (Biehl-Meyer-Muller invariant).
        func assertOffCurveRejected<P: Secp384k1Profile>(_ profileType: P.Type) {
            let invalidPairs: [(FieldElement<P>, FieldElement<P>)] = [
                (.zero, .zero),  // singular / uninitialized trap
                (.zero, .one),  // order-3 point on y^2 = x^3 + 1
                (.one, .zero),  // order-2 point on y^2 = x^3 - 1
                (FieldElement<P>.one.negated(), .zero),  // order-2 point on y^2 = x^3 + 1
                (FieldElement<P>.generatorX, FieldElement<P>.generatorY.adding(.one)),  // perturbed Gy
            ]
            for (x, y) in invalidPairs {
                XCTAssertFalse(AffinePoint<P>.satisfiesCurveEquation(x: x, y: y))
                XCTAssertThrowsError(try AffinePoint<P>(x: x, y: y)) { error in
                    XCTAssertEqual(error as? SwiftSecp384k1Error, .publicKeyNotOnCurve)
                }
            }
        }
        assertOffCurveRejected(RoasbeefSecp384k1.self)
        assertOffCurveRejected(CallebtcSecp384k1.self)

        // 2. Cross-curve generators must fail the other curve's equation.
        let rGxOnC = try FieldElement<CallebtcSecp384k1>(bigEndianBytes: RoasbeefSecp384k1.generatorXBytes)
        let rGyOnC = try FieldElement<CallebtcSecp384k1>(bigEndianBytes: RoasbeefSecp384k1.generatorYBytes)
        XCTAssertThrowsError(try AffinePoint<CallebtcSecp384k1>(x: rGxOnC, y: rGyOnC)) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .publicKeyNotOnCurve)
        }
        let cGxOnR = try FieldElement<RoasbeefSecp384k1>(bigEndianBytes: CallebtcSecp384k1.generatorXBytes)
        let cGyOnR = try FieldElement<RoasbeefSecp384k1>(bigEndianBytes: CallebtcSecp384k1.generatorYBytes)
        XCTAssertThrowsError(try AffinePoint<RoasbeefSecp384k1>(x: cGxOnR, y: cGyOnR)) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .publicKeyNotOnCurve)
        }

        // 3. Cross-curve x = 4 collision lifts cleanly on BOTH profiles to distinct even-y points
        //    under statically incompatible XOnlyPublicKey<Profile> types.
        var xEquals4 = [UInt8](repeating: 0, count: CurveSpec.publicKeyByteCount)
        xEquals4[CurveSpec.publicKeyByteCount - 1] = 4
        let roasbeefKey = try XOnlyPublicKey<RoasbeefSecp384k1>(rawRepresentation: xEquals4)
        let callebtcKey = try XOnlyPublicKey<CallebtcSecp384k1>(rawRepresentation: xEquals4)
        XCTAssertTrue(roasbeefKey.point.hasEvenY)
        XCTAssertTrue(callebtcKey.point.hasEvenY)
        XCTAssertNotEqual(roasbeefKey.point.y.bigEndianBytes, callebtcKey.point.y.bigEndianBytes)

        // Compile-time type isolation smoke check.
        func acceptRoasbeef(_ key: XOnlyPublicKey<RoasbeefSecp384k1>) -> [UInt8] { key.rawRepresentation }
        func acceptCallebtc(_ key: XOnlyPublicKey<CallebtcSecp384k1>) -> [UInt8] { key.rawRepresentation }
        XCTAssertEqual(acceptRoasbeef(roasbeefKey), xEquals4)
        XCTAssertEqual(acceptCallebtc(callebtcKey), xEquals4)

        // 4. XOnlyPublicKey length, lying Collection, range, cross-profile gap, and ArraySlice checks.
        for badLength in [0, 47, 49, 96] {
            let bad = [UInt8](repeating: 0, count: badLength)
            XCTAssertThrowsError(try XOnlyPublicKey<RoasbeefSecp384k1>(rawRepresentation: bad)) { error in
                XCTAssertEqual(
                    error as? SwiftSecp384k1Error,
                    .invalidByteLength(expected: CurveSpec.publicKeyByteCount, actual: badLength)
                )
            }
        }
        let lying = LyingCountCollection(storage: [UInt8](repeating: 0, count: 12), reportedCount: 48)
        XCTAssertThrowsError(try XOnlyPublicKey<CallebtcSecp384k1>(rawRepresentation: lying)) { error in
            XCTAssertEqual(
                error as? SwiftSecp384k1Error,
                .invalidByteLength(expected: CurveSpec.publicKeyByteCount, actual: 12)
            )
        }
        let oversizedLazy = repeatElement(UInt8(0), count: 400_000_000)
        XCTAssertThrowsError(try XOnlyPublicKey<RoasbeefSecp384k1>(rawRepresentation: oversizedLazy)) { error in
            XCTAssertEqual(
                error as? SwiftSecp384k1Error,
                .invalidByteLength(expected: CurveSpec.publicKeyByteCount, actual: nil)
            )
        }

        // Out-of-range x in [p, 2^384) and cross-profile modulus gap [p_R, p_C).
        func bigEndianPlusOne(_ input: [UInt8]) -> [UInt8] {
            var out = input
            for idx in stride(from: out.count - 1, through: 0, by: -1) {
                let (next, overflow) = out[idx].addingReportingOverflow(1)
                out[idx] = next
                if !overflow { break }
            }
            return out
        }
        let max384 = [UInt8](repeating: 0xff, count: CurveSpec.publicKeyByteCount)
        let roasbeefPPlus1 = bigEndianPlusOne(RoasbeefSecp384k1.fieldModulusBytes)
        let callebtcPPlus1 = bigEndianPlusOne(CallebtcSecp384k1.fieldModulusBytes)
        for badRoasbeef in [RoasbeefSecp384k1.fieldModulusBytes, roasbeefPPlus1, max384] {
            XCTAssertThrowsError(try XOnlyPublicKey<RoasbeefSecp384k1>(rawRepresentation: badRoasbeef)) { error in
                XCTAssertEqual(error as? SwiftSecp384k1Error, .fieldElementOutOfRange)
            }
        }
        // p_R lies in [p_R, p_C): valid field element on Callebtc (must NOT throw fieldElementOutOfRange).
        do {
            let lifted = try XOnlyPublicKey<CallebtcSecp384k1>(rawRepresentation: RoasbeefSecp384k1.fieldModulusBytes)
            XCTAssertEqual(lifted.rawRepresentation, RoasbeefSecp384k1.fieldModulusBytes)
        } catch let error as SwiftSecp384k1Error {
            XCTAssertEqual(error, .publicKeyNotOnCurve)
        }
        for badCallebtc in [CallebtcSecp384k1.fieldModulusBytes, callebtcPPlus1, max384] {
            XCTAssertThrowsError(try XOnlyPublicKey<CallebtcSecp384k1>(rawRepresentation: badCallebtc)) { error in
                XCTAssertEqual(error as? SwiftSecp384k1Error, .fieldElementOutOfRange)
            }
        }

        // 5. External/custom Secp384k1Profile conformers must be rejected with `.unsupportedProfile`.
        XCTAssertThrowsError(try CanonicalFieldBytes<RogueExternalProfile>(xEquals4)) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .unsupportedProfile)
        }
        XCTAssertThrowsError(try CanonicalScalarBytes<RogueExternalProfile>(xEquals4)) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .unsupportedProfile)
        }
        XCTAssertThrowsError(try XOnlyPublicKey<RogueExternalProfile>(rawRepresentation: xEquals4)) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .unsupportedProfile)
        }
        XCTAssertThrowsError(try FieldElement<RogueExternalProfile>(bigEndianBytes: xEquals4)) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .unsupportedProfile)
        }
        XCTAssertThrowsError(try Scalar<RogueExternalProfile>(bigEndianBytes: xEquals4)) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .unsupportedProfile)
        }
        XCTAssertThrowsError(try Scalar<RogueExternalProfile>(reducingBigEndianBytes: xEquals4)) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .unsupportedProfile)
        }

        // Offset ArraySlice & Set/Hashable conformance.
        let padded = [UInt8](repeating: 0x55, count: 3) + xEquals4 + [0x99]
        let sliceKey = try XOnlyPublicKey<RoasbeefSecp384k1>(rawRepresentation: padded[3..<51])
        XCTAssertEqual(sliceKey, roasbeefKey)
        let keySet: Set<XOnlyPublicKey<RoasbeefSecp384k1>> = [roasbeefKey, sliceKey]
        XCTAssertEqual(keySet.count, 1)

        // Exact metatype identity resolution checks.
        XCTAssertEqual(RoasbeefSecp384k1.verifiedKind, .roasbeef)
        XCTAssertEqual(CallebtcSecp384k1.verifiedKind, .callebtc)
        XCTAssertNil(RogueExternalProfile.verifiedKind)
        XCTAssertEqual(RoasbeefSecp384k1.verifiedParameters, RoasbeefSecp384k1.parameters)
        XCTAssertEqual(CallebtcSecp384k1.verifiedParameters, CallebtcSecp384k1.parameters)
        XCTAssertNil(RogueExternalProfile.verifiedParameters)
    }

    func testDeterministicScalarMultiplicationAlgebraicLaws() throws {
        func verifyScalarLaws<P: Secp384k1Profile>(_ profileType: P.Type, seed: UInt64) throws {
            var state = seed
            func nextScalar() throws -> Scalar<P> {
                var bytes = [UInt8](repeating: 0, count: CurveSpec.scalarByteCount)
                for wordIdx in 0..<6 {
                    state &+= 0x9e37_79b9_7f4a_7c15
                    var z = state
                    z = (z ^ (z >> 30)) &* 0xbf58_476d_1ce4_e5b9
                    z = (z ^ (z >> 27)) &* 0x94d0_49bb_1331_11eb
                    let word = z ^ (z >> 31)
                    let base = wordIdx * 8
                    for shiftIdx in 0..<8 {
                        bytes[base + shiftIdx] = UInt8(truncatingIfNeeded: word >> (56 - shiftIdx * 8))
                    }
                }
                return try Scalar<P>(reducingBigEndianBytes: bytes)
            }

            for _ in 0..<4 {
                let a = try nextScalar()
                let b = try nextScalar()
                let aG = JacobianPoint<P>.scalarMultiplyGenerator(a)
                let bG = JacobianPoint<P>.scalarMultiplyGenerator(b)
                let sumG = JacobianPoint<P>.scalarMultiplyGenerator(a.adding(b))
                XCTAssertEqual(aG.adding(bG), sumG)

                let prodG = JacobianPoint<P>.scalarMultiplyGenerator(a.multiplied(by: b))
                let nestedG = JacobianPoint<P>.scalarMultiply(a, bG)
                XCTAssertEqual(nestedG, prodG)
            }
        }

        try verifyScalarLaws(RoasbeefSecp384k1.self, seed: 0x3842_0001)
        try verifyScalarLaws(CallebtcSecp384k1.self, seed: 0x3842_0002)
    }
}
