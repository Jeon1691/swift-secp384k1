// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

import Foundation
import XCTest

@testable import SwiftSecp384k1

private struct FakeSigningProfile: Secp384k1Profile {}

final class Stage5CTSigningTests: XCTestCase {
    private struct SplitMix64 {
        var state: UInt64

        mutating func next() -> UInt64 {
            state &+= 0x9e37_79b9_7f4a_7c15
            var z = state
            z = (z ^ (z >> 30)) &* 0xbf58_476d_1ce4_e5b9
            z = (z ^ (z >> 27)) &* 0x94d0_49bb_1331_11eb
            return z ^ (z >> 31)
        }

        mutating func nextLimbs() -> UInt384Limbs {
            UInt384Limbs(l0: next(), l1: next(), l2: next(), l3: next(), l4: next(), l5: next())
        }
    }

    private struct Stage3Fixture: Decodable {
        struct Entry: Decodable {
            let label: String
            let publicKey: String
            let messageHex: String
            let signature: String
            let expected: Bool
        }
        let validSignatures: [Entry]
    }

    private struct Stage1ScalarFixture: Decodable {
        struct BinaryCase: Decodable {
            let a: String
            let b: String
            let add: String
            let sub: String
            let mul: String
        }
        struct DigestReductionCase: Decodable {
            let input: String
            let reduced: String
        }
        let scalarBinary: [BinaryCase]
        let scalarDigestReduction: [DigestReductionCase]
    }

    /// Deliberately adversarial stateful Collection that returns distinct bytes on a second
    /// traversal, verifying Schnorr.sign snapshots message bytes exactly once.
    private final class MutatingOnSecondPassCollection: Collection {
        private let firstPass: [UInt8]
        private let secondPass: [UInt8]
        private var passCount = 0

        init(firstPass: [UInt8], secondPass: [UInt8]) {
            precondition(firstPass.count == secondPass.count)
            self.firstPass = firstPass
            self.secondPass = secondPass
        }

        var startIndex: Int { 0 }
        var endIndex: Int { firstPass.count }
        func index(after i: Int) -> Int { i + 1 }

        subscript(position: Int) -> UInt8 {
            if position == 0 {
                passCount += 1
            }
            return passCount <= 1 ? firstPass[position] : secondPass[position]
        }
    }

    private func decodeHex(_ hex: String) -> [UInt8] {
        let chars = Array(hex.utf8)
        XCTAssertEqual(chars.count % 2, 0)
        var out: [UInt8] = []
        out.reserveCapacity(chars.count / 2)
        func nibble(_ b: UInt8) -> UInt8 {
            switch b {
            case UInt8(ascii: "0")...UInt8(ascii: "9"): return b - UInt8(ascii: "0")
            case UInt8(ascii: "a")...UInt8(ascii: "f"): return b - UInt8(ascii: "a") + 10
            case UInt8(ascii: "A")...UInt8(ascii: "F"): return b - UInt8(ascii: "A") + 10
            default:
                XCTFail("Invalid hex byte \(b)")
                return 0
            }
        }
        var idx = 0
        while idx < chars.count {
            out.append((nibble(chars[idx]) << 4) | nibble(chars[idx + 1]))
            idx += 2
        }
        return out
    }

    private func loadStage3Fixture(named filename: String) throws -> Stage3Fixture {
        let dir = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .appendingPathComponent("Vectors", isDirectory: true)
        let data = try Data(contentsOf: dir.appendingPathComponent(filename))
        return try JSONDecoder().decode(Stage3Fixture.self, from: data)
    }

    private func loadStage1ScalarFixture(named filename: String) throws -> Stage1ScalarFixture {
        let dir = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .appendingPathComponent("Vectors", isDirectory: true)
        let data = try Data(contentsOf: dir.appendingPathComponent(filename))
        return try JSONDecoder().decode(Stage1ScalarFixture.self, from: data)
    }

    private func smallSecretBytes(_ value: UInt64) -> [UInt8] {
        var bytes = [UInt8](repeating: 0, count: CurveSpec.scalarByteCount)
        for shift in 0..<8 {
            bytes[CurveSpec.scalarByteCount - 1 - shift] = UInt8(truncatingIfNeeded: value >> (shift * 8))
        }
        return bytes
    }

    func testCTMaskZeroizerAndSHA384FinalizeAndWipe() {
        let testValues: [UInt64] = [0, 1, 2, 0x7fff_ffff_ffff_ffff, 0x8000_0000_0000_0000, UInt64.max]
        for x in testValues {
            XCTAssertEqual(CTMask.fromBit(x), (x & 1) == 1 ? UInt64.max : 0)
            XCTAssertEqual(CTMask.fromNonZero(x), x != 0 ? UInt64.max : 0)
            XCTAssertEqual(CTMask.fromZero(x), x == 0 ? UInt64.max : 0)
            for y in testValues {
                XCTAssertEqual(CTMask.fromEqual(x, y), x == y ? UInt64.max : 0)
            }
            XCTAssertEqual(CTMask.select(mask: UInt64.max, x, ~x), x)
            XCTAssertEqual(CTMask.select(mask: 0, x, ~x), ~x)
        }

        let zero = UInt384Limbs(l0: 0, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)
        let one = UInt384Limbs(l0: 1, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)
        let high = UInt384Limbs(l0: 0, l1: 0, l2: 0, l3: 0, l4: 0, l5: 1)
        XCTAssertEqual(CTMask.limbsIsZeroMask(zero), UInt64.max)
        XCTAssertEqual(CTMask.limbsIsZeroMask(one), 0)
        XCTAssertEqual(CTMask.limbsIsZeroMask(high), 0)
        XCTAssertEqual(CTMask.limbsEqualMask(one, one), UInt64.max)
        XCTAssertEqual(CTMask.limbsEqualMask(one, high), 0)
        XCTAssertEqual(CTMask.limbsLessThanMask(zero, one), UInt64.max)
        XCTAssertEqual(CTMask.limbsLessThanMask(one, one), 0)
        XCTAssertEqual(CTMask.limbsLessThanMask(one, zero), 0)
        XCTAssertEqual(CTMask.limbsLessThanMask(one, high), UInt64.max)
        XCTAssertEqual(CTMask.limbsLessThanMask(high, one), 0)

        let a: [UInt8] = Array(0..<48)
        var b = a
        XCTAssertTrue(
            a.withUnsafeBufferPointer { ap in b.withUnsafeBufferPointer { bp in CTMask.bytesEqualCT(ap, bp) } }
        )
        b[47] ^= 0x01
        XCTAssertFalse(
            a.withUnsafeBufferPointer { ap in b.withUnsafeBufferPointer { bp in CTMask.bytesEqualCT(ap, bp) } }
        )
        let short: [UInt8] = [1, 2, 3]
        XCTAssertFalse(
            a.withUnsafeBufferPointer { ap in short.withUnsafeBufferPointer { sp in CTMask.bytesEqualCT(ap, sp) } }
        )

        CTZeroizer.zeroize(&b)
        XCTAssertEqual(b, [UInt8](repeating: 0, count: 48))

        var limbVal = high
        CTZeroizer.zeroize(&limbVal)
        XCTAssertEqual(limbVal, zero)

        // Verify SHA384 finalizeAndWipe matches finalize on multi-block (>128B) input AND zeroes
        // every chaining register, counter, and byte of the internal block buffer.
        let payload =
            Array(repeating: UInt8(0xa5), count: 300)
            + Array("stage5-ct-sha384-wipe-test-payload-spanning-multiple-blocks".utf8)
        let expected = SHA384.hash(payload)
        var hasher = SHA384(wipeWorkingState: true)
        hasher.update(payload)
        XCTAssertFalse(hasher.isZeroedState)
        let wipedDigest = hasher.finalizeAndWipe()
        XCTAssertEqual(wipedDigest, expected)
        XCTAssertTrue(hasher.isZeroedState)
    }

    func testCTFieldAndScalarMatchReferencesForBothProfiles() throws {
        try verifyCTFieldAndScalar(
            for: RoasbeefSecp384k1.self,
            seed: 0x51a9_0001,
            stage1Fixture: "stage1-roasbeef.json"
        )
        try verifyCTFieldAndScalar(
            for: CallebtcSecp384k1.self,
            seed: 0x51a9_0002,
            stage1Fixture: "stage1-callebtc.json"
        )
    }

    private func verifyCTFieldAndScalar<Profile: Secp384k1Profile>(
        for _: Profile.Type,
        seed: UInt64,
        stage1Fixture: String
    ) throws {
        var rng = SplitMix64(state: seed)
        let p = Profile.arithmetic.fieldModulus
        let n = Profile.arithmetic.groupOrder
        let pMinus1 = LimbArithmetic.subtract(p, UInt384Limbs(l0: 1, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)).diff
        let nMinus1 = LimbArithmetic.subtract(n, UInt384Limbs(l0: 1, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)).diff

        var fieldCases: [UInt384Limbs] = [
            UInt384Limbs(l0: 0, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0),
            UInt384Limbs(l0: 1, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0),
            UInt384Limbs(l0: 2, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0),
            pMinus1,
        ]
        while fieldCases.count < 24 {
            let candidate = rng.nextLimbs()
            if candidate.isLessThan(p) {
                fieldCases.append(candidate)
            }
        }

        let b3 = UInt32(Profile.arithmetic.b * 3)
        for idx in 0..<fieldCases.count {
            let aLimbs = fieldCases[idx]
            let bLimbs = fieldCases[(idx + 7) % fieldCases.count]
            let refA = FieldElement<Profile>(canonical: aLimbs)
            let refB = FieldElement<Profile>(canonical: bLimbs)
            let ctA = CTFieldElement<Profile>(canonical: aLimbs)
            let ctB = CTFieldElement<Profile>(canonical: bLimbs)

            XCTAssertEqual(ctA.adding(ctB).limbs, refA.adding(refB).limbs)
            XCTAssertEqual(ctA.subtracting(ctB).limbs, refA.subtracting(refB).limbs)
            XCTAssertEqual(ctA.negated().limbs, refA.negated().limbs)
            XCTAssertEqual(ctA.doubled().limbs, refA.doubled().limbs)
            XCTAssertEqual(ctA.multipliedBy3().limbs, refA.adding(refA).adding(refA).limbs)
            XCTAssertEqual(ctA.multipliedBy8().limbs, refA.multipliedBy8().limbs)
            XCTAssertEqual(ctA.multipliedBy3B().limbs, refA.multiplied(bySmall: b3).limbs)
            XCTAssertEqual(ctA.multiplied(by: ctB).limbs, refA.multiplied(by: refB).limbs)
            XCTAssertEqual(ctA.squared().limbs, refA.squared().limbs)
            XCTAssertEqual(ctA.isOddMask(), refA.isOdd ? UInt64.max : 0)
            XCTAssertEqual(ctA.isZeroMask(), refA.isZero ? UInt64.max : 0)
            XCTAssertEqual(ctA.equalsMask(ctA), UInt64.max)
            XCTAssertEqual(ctA.conditionalNegate(mask: UInt64.max).limbs, refA.negated().limbs)
            XCTAssertEqual(ctA.conditionalNegate(mask: 0).limbs, refA.limbs)

            let invCT = ctA.inverseCT()
            if refA.isZero {
                XCTAssertEqual(invCT.isZeroMask(), UInt64.max)
            } else {
                XCTAssertEqual(invCT.limbs, refA.inverseFermat()?.limbs)
                XCTAssertEqual(ctA.multiplied(by: invCT).limbs, CTFieldElement<Profile>.one.limbs)
            }
        }

        var scalarCases: [UInt384Limbs] = [
            UInt384Limbs(l0: 0, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0),
            UInt384Limbs(l0: 1, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0),
            nMinus1,
        ]
        while scalarCases.count < 24 {
            let candidate = rng.nextLimbs()
            if candidate.isLessThan(n) {
                scalarCases.append(candidate)
            }
        }
        for idx in 0..<scalarCases.count {
            let aLimbs = scalarCases[idx]
            let bLimbs = scalarCases[(idx + 5) % scalarCases.count]
            let refA = Scalar<Profile>(canonical: aLimbs)
            let refB = Scalar<Profile>(canonical: bLimbs)
            let ctA = CTScalar<Profile>(canonical: aLimbs)
            let ctB = CTScalar<Profile>(canonical: bLimbs)

            XCTAssertEqual(ctA.adding(ctB).limbs, refA.adding(refB).limbs)
            XCTAssertEqual(ctA.subtracting(ctB).limbs, refA.subtracting(refB).limbs)
            XCTAssertEqual(ctA.negated().limbs, refA.negated().limbs)
            XCTAssertEqual(ctA.multiplied(by: ctB).limbs, refA.multiplied(by: refB).limbs)
            XCTAssertEqual(ctA.conditionalNegate(mask: UInt64.max).limbs, refA.negated().limbs)
            XCTAssertEqual(ctA.conditionalNegate(mask: 0).limbs, refA.limbs)
        }

        // Verify CTScalar against ALL Stage 1 targeted terminal-fold carry boundary fixtures.
        let stage1 = try loadStage1ScalarFixture(named: stage1Fixture)
        XCTAssertGreaterThanOrEqual(stage1.scalarBinary.count, 50)
        for entry in stage1.scalarBinary {
            let a = CTScalar<Profile>(canonical: UInt384Limbs(unchecked48BigEndianBytes: decodeHex(entry.a)))
            let b = CTScalar<Profile>(canonical: UInt384Limbs(unchecked48BigEndianBytes: decodeHex(entry.b)))
            XCTAssertEqual(a.adding(b).limbs.bigEndianBytes, decodeHex(entry.add))
            XCTAssertEqual(a.subtracting(b).limbs.bigEndianBytes, decodeHex(entry.sub))
            XCTAssertEqual(a.multiplied(by: b).limbs.bigEndianBytes, decodeHex(entry.mul))
        }
        for entry in stage1.scalarDigestReduction {
            let reduced = CTScalar<Profile>(reducing48BigEndianBytes: decodeHex(entry.input))
            XCTAssertEqual(reduced.limbs.bigEndianBytes, decodeHex(entry.reduced))
        }
    }

    func testCTCompletePointArithmeticAndGeneratorCombForBothProfiles() {
        verifyCTPoints(for: RoasbeefSecp384k1.self, seed: 0x51a9_0010)
        verifyCTPoints(for: CallebtcSecp384k1.self, seed: 0x51a9_0020)
    }

    private func verifyCTPoints<Profile: Secp384k1Profile>(
        for _: Profile.Type,
        seed: UInt64
    ) {
        let inf = CTProjectivePoint<Profile>.infinity
        let gen = CTProjectivePoint<Profile>.generator
        let negGen = CTProjectivePoint<Profile>(x: gen.x, y: gen.y.negated(), z: gen.z)

        // Complete RCB edge cases: O+O, O+G, G+O, G+(-G), G+G, dbl(O), dbl(G).
        XCTAssertEqual(inf.addingCT(inf).toAffineCT().isInfinityMask, UInt64.max)
        XCTAssertEqual(inf.doubledCT().toAffineCT().isInfinityMask, UInt64.max)
        XCTAssertEqual(gen.addingCT(negGen).toAffineCT().isInfinityMask, UInt64.max)

        let infPlusG = inf.addingCT(gen).toAffineCT()
        XCTAssertEqual(infPlusG.isInfinityMask, 0)
        XCTAssertEqual(infPlusG.x.limbs, gen.x.limbs)
        XCTAssertEqual(infPlusG.y.limbs, gen.y.limbs)

        let gPlusInf = gen.addingCT(inf).toAffineCT()
        XCTAssertEqual(gPlusInf.isInfinityMask, 0)
        XCTAssertEqual(gPlusInf.x.limbs, gen.x.limbs)
        XCTAssertEqual(gPlusInf.y.limbs, gen.y.limbs)

        let ref2G = JacobianPoint<Profile>.generator.doubled().toAffine()!
        let add2G = gen.addingCT(gen).toAffineCT()
        let dbl2G = gen.doubledCT().toAffineCT()
        XCTAssertEqual(add2G.x.limbs, ref2G.x.limbs)
        XCTAssertEqual(add2G.y.limbs, ref2G.y.limbs)
        XCTAssertEqual(dbl2G.x.limbs, ref2G.x.limbs)
        XCTAssertEqual(dbl2G.y.limbs, ref2G.y.limbs)

        // Test 4x16 strided CT comb [k]G on critical boundaries and random scalars.
        let n = Profile.arithmetic.groupOrder
        let nMinus1 = LimbArithmetic.subtract(n, UInt384Limbs(l0: 1, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)).diff
        let nMinus2 = LimbArithmetic.subtract(n, UInt384Limbs(l0: 2, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)).diff
        var scalars: [UInt384Limbs] = [
            UInt384Limbs(l0: 0, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0),
            UInt384Limbs(l0: 1, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0),
            UInt384Limbs(l0: 2, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0),
            UInt384Limbs(l0: 15, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0),
            UInt384Limbs(l0: 16, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0),
            UInt384Limbs(l0: UInt64.max, l1: 0xffff_ffff, l2: 0, l3: 0, l4: 0, l5: 0),  // 2^96 - 1
            UInt384Limbs(l0: 0, l1: 0x1_0000_0000, l2: 0, l3: 0, l4: 0, l5: 0),  // 2^96
            UInt384Limbs(l0: 0, l1: 0, l2: 0, l3: 1, l4: 0, l5: 0),  // 2^192
            UInt384Limbs(l0: 0, l1: 0, l2: 0, l3: 0, l4: 0x1_0000_0000, l5: 0),  // 2^288
            nMinus2,
            nMinus1,
        ]
        var rng = SplitMix64(state: seed)
        while scalars.count < 20 {
            let candidate = rng.nextLimbs()
            if candidate.isLessThan(n) {
                scalars.append(candidate)
            }
        }

        for limbs in scalars {
            let ctRes = CTProjectivePoint<Profile>.scalarMultiplyGeneratorCT(CTScalar(canonical: limbs)).toAffineCT()
            let refRes = JacobianPoint<Profile>.scalarMultiply(
                Scalar(canonical: limbs),
                AffinePoint<Profile>.generator
            ).toAffine()
            if let expected = refRes {
                XCTAssertEqual(ctRes.isInfinityMask, 0)
                XCTAssertEqual(ctRes.x.limbs, expected.x.limbs)
                XCTAssertEqual(ctRes.y.limbs, expected.y.limbs)
            } else {
                XCTAssertEqual(ctRes.isInfinityMask, UInt64.max)
            }
        }
    }

    func testSecretKeyLifecycleBoundariesRedactionAndIsolation() throws {
        // Unsupported profile rejected cleanly.
        XCTAssertThrowsError(try SecretKey<FakeSigningProfile>()) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .unsupportedProfile)
        }
        XCTAssertThrowsError(try SecretKey<FakeSigningProfile>(rawRepresentation: smallSecretBytes(1))) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .unsupportedProfile)
        }

        try verifySecretKeyBoundaries(for: RoasbeefSecp384k1.self)
        try verifySecretKeyBoundaries(for: CallebtcSecp384k1.self)

        // Cross-profile range boundary: scalar = roasbeef.n (rejected on Roasbeef, valid on Callebtc!).
        let roasbeefNBytes = RoasbeefSecp384k1.groupOrderBytes
        XCTAssertThrowsError(try SecretKey<RoasbeefSecp384k1>(rawRepresentation: roasbeefNBytes)) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .scalarOutOfRange)
        }
        let callebtcAtRoasbeefN = try SecretKey<CallebtcSecp384k1>(rawRepresentation: roasbeefNBytes)
        let sig = try Schnorr<CallebtcSecp384k1>.signDeterministic(Array("boundary".utf8), with: callebtcAtRoasbeefN)
        XCTAssertTrue(
            Schnorr<CallebtcSecp384k1>.verify(
                sig,
                for: Array("boundary".utf8),
                publicKey: callebtcAtRoasbeefN.publicKey
            )
        )
    }

    private func verifySecretKeyBoundaries<Profile: Secp384k1Profile>(for _: Profile.Type) throws {
        // Random key generation produces distinct valid keys with redacted descriptions.
        let r1 = try SecretKey<Profile>()
        let r2 = try SecretKey<Profile>()
        XCTAssertNotEqual(r1, r2)
        XCTAssertEqual(r1, r1)
        XCTAssertTrue(r1.description.contains("redacted"))
        XCTAssertTrue(r1.debugDescription.contains("redacted"))
        let mirror = Mirror(reflecting: r1)
        XCTAssertEqual(mirror.children.count, 0)
        var dumped = ""
        dump(r1, to: &dumped)
        XCTAssertFalse(dumped.contains("evenYSecretLimbs"))
        XCTAssertFalse(dumped.contains("rawBytes"))
        r1.withUnsafeBytes { buf in
            XCTAssertEqual(buf.count, CurveSpec.scalarByteCount)
            let hex = buf.map { String(format: "%02x", $0) }.joined()
            XCTAssertFalse(r1.description.contains(hex))
            XCTAssertFalse(r1.debugDescription.contains(hex))
            XCTAssertFalse(dumped.contains(hex))
            let limb0 = UInt384Limbs(unchecked48BigEndianBytes: Array(buf)).l0
            XCTAssertFalse(dumped.contains("\(limb0)"))
        }

        // Reject zero, n, >= n, wrong lengths, and oversized lazy collections without materializing.
        XCTAssertThrowsError(try SecretKey<Profile>(rawRepresentation: [UInt8](repeating: 0, count: 48))) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .scalarOutOfRange)
        }
        XCTAssertThrowsError(
            try SecretKey<Profile>(rawRepresentation: Profile.arithmetic.groupOrder.bigEndianBytes)
        ) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .scalarOutOfRange)
        }
        XCTAssertThrowsError(try SecretKey<Profile>(rawRepresentation: [UInt8](repeating: 0xff, count: 48))) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .scalarOutOfRange)
        }
        XCTAssertThrowsError(try SecretKey<Profile>(rawRepresentation: [UInt8](repeating: 1, count: 47))) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .invalidByteLength(expected: 48, actual: 47))
        }
        XCTAssertThrowsError(try SecretKey<Profile>(rawRepresentation: [UInt8](repeating: 1, count: 49))) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .invalidByteLength(expected: 48, actual: 49))
        }
        let oversizedLazy = (0..<1_000_000).lazy.map { UInt8(truncatingIfNeeded: $0) }
        XCTAssertThrowsError(try SecretKey<Profile>(rawRepresentation: oversizedLazy)) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .invalidByteLength(expected: 48, actual: nil))
        }

        // d = 1 and d = n - 1 must derive the exact same x-only public key and deterministic signature!
        let nMinus1 = LimbArithmetic.subtract(
            Profile.arithmetic.groupOrder,
            UInt384Limbs(l0: 1, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)
        ).diff.bigEndianBytes
        let sk1 = try SecretKey<Profile>(rawRepresentation: smallSecretBytes(1))
        let skNeg1 = try SecretKey<Profile>(rawRepresentation: nMinus1)
        XCTAssertNotEqual(sk1, skNeg1)
        XCTAssertEqual(sk1.publicKey, skNeg1.publicKey)
        XCTAssertEqual(sk1.publicKey.rawRepresentation, Profile.arithmetic.generatorX.bigEndianBytes)
        let sig1 = try Schnorr<Profile>.signDeterministic(Array("parity".utf8), with: sk1)
        let sigNeg1 = try Schnorr<Profile>.signDeterministic(Array("parity".utf8), with: skNeg1)
        XCTAssertEqual(sig1, sigNeg1)
        XCTAssertTrue(Schnorr<Profile>.verify(sig1, for: Array("parity".utf8), publicKey: sk1.publicKey))
    }

    func testDeterministicSigningMatchesCleanRoomStage3VectorsBitForBit() throws {
        try verifySigningMatchesStage3Fixture(for: RoasbeefSecp384k1.self, filename: "stage3-roasbeef.json")
        try verifySigningMatchesStage3Fixture(for: CallebtcSecp384k1.self, filename: "stage3-callebtc.json")
    }

    private func verifySigningMatchesStage3Fixture<Profile: Secp384k1Profile>(
        for _: Profile.Type,
        filename: String
    ) throws {
        let fixture = try loadStage3Fixture(named: filename)
        let byLabel = Dictionary(uniqueKeysWithValues: fixture.validSignatures.map { ($0.label, $0) })

        let nMinus1 = LimbArithmetic.subtract(
            Profile.arithmetic.groupOrder,
            UInt384Limbs(l0: 1, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)
        ).diff.bigEndianBytes

        // Known deterministic (label, seckeyBytes) pairs from scripts/generate-stage3-vectors.py (aux = nil / 0^48).
        let exactCases: [(String, [UInt8])] = [
            ("generator-d1-empty-msg", smallSecretBytes(1)),
            ("generator-d1-abc-msg", smallSecretBytes(1)),
            ("seckey-n-minus-1-empty-msg", nMinus1),
            ("seckey-2-48b-msg", smallSecretBytes(2)),
            ("seckey-2-47b-proto-pad-boundary", smallSecretBytes(2)),
            ("seckey-2-63b-proto-block-boundary", smallSecretBytes(2)),
            ("seckey-2-64b-proto-block-boundary", smallSecretBytes(2)),
            ("seckey-3-111b-pad-boundary", smallSecretBytes(3)),
            ("seckey-5-112b-pad-boundary", smallSecretBytes(5)),
            ("seckey-7-127b-pad-boundary", smallSecretBytes(7)),
            ("seckey-9-128b-pad-boundary", smallSecretBytes(9)),
        ]

        var batchItems: [SchnorrBatchItem<Profile>] = []
        for (label, skBytes) in exactCases {
            let entry = try XCTUnwrap(byLabel[label], "Missing fixture \(label)")
            let sk = try SecretKey<Profile>(rawRepresentation: skBytes)
            XCTAssertEqual(sk.publicKey.rawRepresentation, decodeHex(entry.publicKey), "Pubkey mismatch on \(label)")

            let msg = decodeHex(entry.messageHex)
            let sig = try Schnorr<Profile>.signDeterministic(msg, with: sk)
            XCTAssertEqual(sig.rawRepresentation, decodeHex(entry.signature), "Signature mismatch on \(label)")
            XCTAssertTrue(Schnorr<Profile>.verify(sig, for: msg, publicKey: sk.publicKey))
            batchItems.append(SchnorrBatchItem(signature: sig, message: msg, publicKey: sk.publicKey))
        }
        XCTAssertTrue(Schnorr<Profile>.verifyBatch(batchItems))

        // Verify hedged signing (CSPRNG aux) produces distinct valid signatures, and bad aux length throws.
        let sk = try SecretKey<Profile>()
        let hedgedMsg = Array("hedged-bip340-384-test".utf8)
        let h1 = try Schnorr<Profile>.sign(hedgedMsg, with: sk)
        let h2 = try Schnorr<Profile>.sign(hedgedMsg, with: sk)
        XCTAssertNotEqual(h1, h2)
        XCTAssertTrue(Schnorr<Profile>.verify(h1, for: hedgedMsg, publicKey: sk.publicKey))
        XCTAssertTrue(Schnorr<Profile>.verify(h2, for: hedgedMsg, publicKey: sk.publicKey))

        // Explicit 48-byte aux randomness is deterministic and sensitive to single-bit aux flips.
        var auxA = [UInt8](repeating: 0x33, count: 48)
        let sA1 = try Schnorr<Profile>.sign(hedgedMsg, with: sk, auxiliaryRandomness: auxA)
        let sA2 = try Schnorr<Profile>.sign(hedgedMsg, with: sk, auxiliaryRandomness: auxA)
        XCTAssertEqual(sA1, sA2)
        auxA[47] ^= 0x01
        let sB = try Schnorr<Profile>.sign(hedgedMsg, with: sk, auxiliaryRandomness: auxA)
        XCTAssertNotEqual(sA1, sB)
        XCTAssertTrue(Schnorr<Profile>.verify(sB, for: hedgedMsg, publicKey: sk.publicKey))

        // Reject invalid aux lengths (0, 32, 47, 49, oversized lazy collection).
        XCTAssertThrowsError(try Schnorr<Profile>.sign(hedgedMsg, with: sk, auxiliaryRandomness: [UInt8]())) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .invalidByteLength(expected: 48, actual: 0))
        }
        XCTAssertThrowsError(
            try Schnorr<Profile>.sign(hedgedMsg, with: sk, auxiliaryRandomness: [UInt8](repeating: 0, count: 32))
        ) { error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .invalidByteLength(expected: 48, actual: 32))
        }
        let oversizedAux = (0..<100_000).lazy.map { UInt8(truncatingIfNeeded: $0) }
        XCTAssertThrowsError(try Schnorr<Profile>.sign(hedgedMsg, with: sk, auxiliaryRandomness: oversizedAux)) {
            error in
            XCTAssertEqual(error as? SwiftSecp384k1Error, .invalidByteLength(expected: 48, actual: nil))
        }

        // Verify stateful Collection is snapshotted once (first-pass bytes govern nonce, challenge,
        // and self-verify, preventing nonce-reuse key recovery under mutating inputs).
        let msgFirst = Array("single-pass-snapshot-message-A".utf8)
        let msgSecond = Array("single-pass-snapshot-message-B".utf8)
        let stateful = MutatingOnSecondPassCollection(firstPass: msgFirst, secondPass: msgSecond)
        let sigFromStateful = try Schnorr<Profile>.signDeterministic(stateful, with: sk)
        let sigExpected = try Schnorr<Profile>.signDeterministic(msgFirst, with: sk)
        XCTAssertEqual(sigFromStateful, sigExpected)
        XCTAssertTrue(Schnorr<Profile>.verify(sigFromStateful, for: msgFirst, publicKey: sk.publicKey))
        XCTAssertFalse(Schnorr<Profile>.verify(sigFromStateful, for: msgSecond, publicKey: sk.publicKey))
    }
}
