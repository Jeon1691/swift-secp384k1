// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

import XCTest

@testable import SwiftSecp384k1

final class Stage4OptimizationTests: XCTestCase {
    /// Deterministic SplitMix64 PRNG for reproducible differential tests across macOS, Linux, and iOS.
    private struct SplitMix64 {
        var state: UInt64

        mutating func next() -> UInt64 {
            state &+= 0x9e37_79b9_7f4a_7c15
            var z = state
            z = (z ^ (z >> 30)) &* 0xbf58_476d_1ce4_e5b9
            z = (z ^ (z >> 27)) &* 0x94d0_49bb_1331_11eb
            return z ^ (z >> 31)
        }

        mutating func nextUInt384() -> UInt384Limbs {
            UInt384Limbs(
                l0: next(),
                l1: next(),
                l2: next(),
                l3: next(),
                l4: next(),
                l5: next()
            )
        }

        mutating func nextFieldElement<Profile: Secp384k1Profile>(
            for _: Profile.Type
        ) -> FieldElement<Profile> {
            let p = Profile.arithmetic.fieldModulus
            while true {
                let candidate = nextUInt384()
                if candidate.isLessThan(p) {
                    return FieldElement(canonical: candidate)
                }
            }
        }

        mutating func nextScalar<Profile: Secp384k1Profile>(
            for _: Profile.Type
        ) -> Scalar<Profile> {
            let n = Profile.arithmetic.groupOrder
            while true {
                let candidate = nextUInt384()
                if candidate.isLessThan(n) {
                    return Scalar(canonical: candidate)
                }
            }
        }
    }

    // MARK: - 1. Dedicated Squaring & Fast Field Helpers

    func testDedicatedSquareFullMatchesMultiplyFullOnBoundariesAndRandomInputs() {
        var rng = SplitMix64(state: 0x5347_345F_5351_5541)
        var inputs: [UInt384Limbs] = [
            UInt384Limbs(l0: 0, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0),
            UInt384Limbs(l0: 1, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0),
            UInt384Limbs(l0: 2, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0),
            UInt384Limbs(l0: .max, l1: .max, l2: .max, l3: .max, l4: .max, l5: .max),
            UInt384Limbs(l0: .max, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0),
            UInt384Limbs(l0: 0, l1: 0, l2: 0, l3: 0, l4: 0, l5: .max),
            UInt384Limbs(l0: 0, l1: 0, l2: 0, l3: 0, l4: 0, l5: 1 << 63),
            UInt384Limbs(
                l0: 0xaaaa_aaaa_aaaa_aaaa,
                l1: 0x5555_5555_5555_5555,
                l2: 0xaaaa_aaaa_aaaa_aaaa,
                l3: 0x5555_5555_5555_5555,
                l4: 0xaaaa_aaaa_aaaa_aaaa,
                l5: 0x5555_5555_5555_5555
            ),
            RoasbeefSecp384k1.arithmetic.fieldModulus,
            CallebtcSecp384k1.arithmetic.fieldModulus,
            RoasbeefSecp384k1.arithmetic.glvBeta,
            CallebtcSecp384k1.arithmetic.glvBeta,
        ]
        for bit in 0..<6 {
            var limbs = [UInt64](repeating: 0, count: 6)
            limbs[bit] = 1 << 63
            inputs.append(
                UInt384Limbs(
                    l0: limbs[0],
                    l1: limbs[1],
                    l2: limbs[2],
                    l3: limbs[3],
                    l4: limbs[4],
                    l5: limbs[5]
                )
            )
            limbs[bit] = .max
            inputs.append(
                UInt384Limbs(
                    l0: limbs[0],
                    l1: limbs[1],
                    l2: limbs[2],
                    l3: limbs[3],
                    l4: limbs[4],
                    l5: limbs[5]
                )
            )
        }
        for _ in 0..<250 {
            inputs.append(rng.nextUInt384())
        }

        for x in inputs {
            XCTAssertEqual(LimbArithmetic.squareFull(x), LimbArithmetic.multiplyFull(x, x))
        }
    }

    func testFieldSquaringDoubledAndMultipliedBy8MatchReferencesForBothProfiles() {
        verifyFieldFastOps(for: RoasbeefSecp384k1.self, seed: 0x1111_2222_3333_4444)
        verifyFieldFastOps(for: CallebtcSecp384k1.self, seed: 0x5555_6666_7777_8888)
    }

    private func verifyFieldFastOps<Profile: Secp384k1Profile>(
        for _: Profile.Type,
        seed: UInt64
    ) {
        var rng = SplitMix64(state: seed)
        let p = Profile.arithmetic.fieldModulus
        let pMinus1 = FieldElement<Profile>.zero.subtracting(.one)
        let pMinus2 = pMinus1.subtracting(.one)
        let foldC = FieldElement<Profile>(Profile.arithmetic.fieldFoldConstant)

        var values: [FieldElement<Profile>] = [
            .zero,
            .one,
            FieldElement(2),
            FieldElement(3),
            FieldElement(7),
            foldC,
            foldC.negated(),
            pMinus1,
            pMinus2,
            FieldElement(canonical: UInt384Limbs(l0: 0, l1: 0, l2: 0, l3: 0, l4: 0, l5: 1 << 63)),
            FieldElement(canonical: UInt384Limbs(l0: 0, l1: 0, l2: 0, l3: 0, l4: 0, l5: 7 << 61)),
            // 2^382 - 1 exercises shifted + folded carry-out == 1 inside multipliedBy8().
            FieldElement(
                canonical: UInt384Limbs(
                    l0: .max,
                    l1: .max,
                    l2: .max,
                    l3: .max,
                    l4: .max,
                    l5: (UInt64(1) << 62) - 1
                )
            ),
            FieldElement(canonical: UInt384Limbs(l0: p.l0 &- 1, l1: .max, l2: .max, l3: .max, l4: .max, l5: .max)),
            .generatorX,
            .generatorY,
            .glvBeta,
        ]
        for _ in 0..<150 {
            values.append(rng.nextFieldElement(for: Profile.self))
        }

        for x in values {
            XCTAssertEqual(x.squared(), x.multiplied(by: x))
            XCTAssertEqual(x.doubled(), x.adding(x))
            XCTAssertEqual(x.multipliedBy8(), x.multiplied(bySmall: 8))
            XCTAssertEqual(x.adding(x.negated()), .zero)
            XCTAssertEqual(x.subtracting(x), .zero)
            XCTAssertTrue(x.squared().limbs.isLessThan(p))
            XCTAssertTrue(x.doubled().limbs.isLessThan(p))
            XCTAssertTrue(x.multipliedBy8().limbs.isLessThan(p))
        }

        // Explicitly exercise the rare carry == 0 && l5 == UInt64.max reduction branch (both < p and >= p).
        let nearP = FieldElement<Profile>(
            canonical: UInt384Limbs(l0: p.l0 &- 10, l1: .max, l2: .max, l3: .max, l4: .max, l5: .max)
        )
        XCTAssertEqual(nearP.adding(FieldElement(9)), pMinus1)
        XCTAssertEqual(nearP.adding(FieldElement(10)), .zero)
        XCTAssertEqual(nearP.adding(FieldElement(11)), .one)
    }

    // MARK: - 2. Bernstein-Yang SafeGCD Differential & Boundary Tests

    func testSigned60LimbsRoundTripAndDivsteps60FixedVarParity() {
        var rng = SplitMix64(state: 0x5AFE_6C0D_0000_0001)
        let boundaryValues: [UInt384Limbs] = [
            UInt384Limbs(l0: 0, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0),
            UInt384Limbs(l0: 1, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0),
            UInt384Limbs(l0: .max, l1: .max, l2: .max, l3: .max, l4: .max, l5: .max),
            RoasbeefSecp384k1.arithmetic.fieldModulus,
            CallebtcSecp384k1.arithmetic.fieldModulus,
            UInt384Limbs(l0: 1 << 60, l1: 1 << 56, l2: 1 << 52, l3: 1 << 48, l4: 1 << 44, l5: 1 << 40),
        ]
        for u in boundaryValues {
            XCTAssertEqual(Signed60Limbs(u).toUInt384Limbs(), u)
        }
        for _ in 0..<200 {
            let u = rng.nextUInt384()
            XCTAssertEqual(Signed60Limbs(u).toUInt384Limbs(), u)
        }

        // Verify divsteps60Fixed and divsteps60Var produce identical (k, u, v, q, r) for edge & random states.
        let kSeeds: [Int64] = [-500, -1, 0, 1, 2, 60, 500]
        let gSeeds: [Int64] = [0, 1, 2, 3, 4, 1 << 59, Signed60Limbs.mask60, Signed60Limbs.mask60 - 1]
        for kInit in kSeeds {
            for g0 in gSeeds {
                let f0 = Int64(bitPattern: (rng.next() & Signed60Limbs.mask60UInt) | 1)
                var kFixed = kInit
                var kVar = kInit
                let tFixed = SafeGCD.divsteps60Fixed(k: &kFixed, f0: f0, g0: g0)
                let tVar = SafeGCD.divsteps60Var(k: &kVar, f0: f0, g0: g0)
                XCTAssertEqual(kFixed, kVar)
                XCTAssertEqual(tFixed.u, tVar.u)
                XCTAssertEqual(tFixed.v, tVar.v)
                XCTAssertEqual(tFixed.q, tVar.q)
                XCTAssertEqual(tFixed.r, tVar.r)
            }
        }
    }

    func testSafeGCDFixedAndVarMatchFermatInverseForBothProfiles() {
        verifySafeGCD(for: RoasbeefSecp384k1.self, seed: 0xAA01_BB02_CC03_DD04)
        verifySafeGCD(for: CallebtcSecp384k1.self, seed: 0xEE05_FF06_1107_2208)
    }

    private func verifySafeGCD<Profile: Secp384k1Profile>(
        for _: Profile.Type,
        seed: UInt64
    ) {
        XCTAssertNil(FieldElement<Profile>.zero.inverseFermat())
        XCTAssertNil(FieldElement<Profile>.zero.inverseSafeGCDFixed())
        XCTAssertNil(FieldElement<Profile>.zero.inverseSafeGCDVar())
        XCTAssertNil(FieldElement<Profile>.zero.inversePublicVarTime())

        var rng = SplitMix64(state: seed)
        let pMinus1 = FieldElement<Profile>.zero.subtracting(.one)
        let foldC = FieldElement<Profile>(Profile.arithmetic.fieldFoldConstant)

        var cases: [FieldElement<Profile>] = [
            .one,
            FieldElement(2),
            FieldElement(3),
            FieldElement(4),
            FieldElement(7),
            FieldElement(10),
            foldC,
            foldC.adding(.one),
            foldC.negated(),
            pMinus1,
            pMinus1.subtracting(.one),
            pMinus1.subtracting(FieldElement(2)),
            .generatorX,
            .generatorY,
            .glvBeta,
        ]

        // All 384 powers of 2 modulo p (tests long trailing-zero runs in SafeGCD).
        var power = FieldElement<Profile>.one
        for _ in 0..<384 {
            cases.append(power)
            cases.append(power.negated())
            power = power.doubled()
        }

        // Large Fibonacci sequence values up to p (classical worst-case GCD continued fractions).
        var fibA = FieldElement<Profile>.one
        var fibB = FieldElement<Profile>(2)
        for _ in 0..<550 {
            let next = fibA.adding(fibB)
            fibA = fibB
            fibB = next
        }
        cases.append(fibA)
        cases.append(fibB)
        cases.append(fibA.negated())
        cases.append(fibB.negated())

        // Alternating bit patterns.
        let altA = UInt384Limbs(
            l0: 0xaaaa_aaaa_aaaa_aaaa,
            l1: 0xaaaa_aaaa_aaaa_aaaa,
            l2: 0xaaaa_aaaa_aaaa_aaaa,
            l3: 0xaaaa_aaaa_aaaa_aaaa,
            l4: 0xaaaa_aaaa_aaaa_aaaa,
            l5: 0xaaaa_aaaa_aaaa_aaaa
        )
        let alt5 = UInt384Limbs(
            l0: 0x5555_5555_5555_5555,
            l1: 0x5555_5555_5555_5555,
            l2: 0x5555_5555_5555_5555,
            l3: 0x5555_5555_5555_5555,
            l4: 0x5555_5555_5555_5555,
            l5: 0x5555_5555_5555_5555
        )
        cases.append(FieldElement(canonical: altA))
        cases.append(FieldElement(canonical: alt5))

        for _ in 0..<150 {
            let candidate = rng.nextFieldElement(for: Profile.self)
            if !candidate.isZero {
                cases.append(candidate)
            }
        }

        for x in cases {
            guard
                let expected = x.inverseFermat(),
                let fixed = x.inverseSafeGCDFixed(),
                let variable = x.inverseSafeGCDVar()
            else {
                XCTFail("Unexpected nil inverse for non-zero element")
                return
            }
            XCTAssertEqual(fixed, expected)
            XCTAssertEqual(variable, expected)
            XCTAssertEqual(x.multiplied(by: fixed), .one)
            XCTAssertEqual(x.multiplied(by: variable), .one)
        }
    }

    // MARK: - 3. GLV Endomorphism, Split, w-NAF, and 4-Way Strauss MSM

    func testGLVEndomorphismAndGeneratorTablesForBothProfiles() {
        verifyEndomorphismAndTables(for: RoasbeefSecp384k1.self)
        verifyEndomorphismAndTables(for: CallebtcSecp384k1.self)
    }

    private func verifyEndomorphismAndTables<Profile: Secp384k1Profile>(for _: Profile.Type) {
        let gen = AffinePoint<Profile>.generator
        let phiG = gen.endomorphism()
        let lambdaG = JacobianPoint<Profile>.scalarMultiply(.glvLambda, gen).toAffine()
        XCTAssertEqual(phiG, lambdaG)
        XCTAssertEqual(phiG.endomorphism().endomorphism(), gen)
        XCTAssertTrue(gen.jacobian.adding(phiG).adding(phiG.endomorphism()).isInfinity)

        // Verify Jacobian endomorphism preserves infinity and projective equivalence under rescaling.
        XCTAssertTrue(JacobianPoint<Profile>.infinity.endomorphism().isInfinity)
        let rescaled = gen.jacobian.rescaled(by: FieldElement(42))
        XCTAssertEqual(rescaled.endomorphism(), phiG.jacobian)

        // Verify EFD dbl-2009-l matches adding(self) on rescaled points and infinity.
        XCTAssertTrue(JacobianPoint<Profile>.infinity.doubled().isInfinity)
        XCTAssertEqual(rescaled.doubled(), rescaled.adding(rescaled))
        XCTAssertEqual(rescaled.doubled().toAffine(), gen.jacobian.adding(gen).toAffine())

        // Verify every precomputed static generator table entry matches exact reference scalar multiplication.
        let (rawG, rawPhiG) = GLVGeneratorTables.tables(for: Profile.verifiedKind!)
        XCTAssertEqual(rawG.count, GLVGeneratorTables.tableSize)
        XCTAssertEqual(rawPhiG.count, GLVGeneratorTables.tableSize)
        for idx in 0..<rawG.count {
            let oddMultiple = Scalar<Profile>(UInt64(2 * idx + 1))
            let expectedG = JacobianPoint<Profile>.scalarMultiply(oddMultiple, gen).toAffine()
            let expectedPhiG = JacobianPoint<Profile>.scalarMultiply(
                oddMultiple.multiplied(by: .glvLambda),
                gen
            ).toAffine()
            XCTAssertEqual(rawG[idx].affine(as: Profile.self), expectedG)
            XCTAssertEqual(rawPhiG[idx].affine(as: Profile.self), expectedPhiG)
        }
    }

    func testGLVSplitAndWNAFInvariantsAcrossEdgesAndRandomScalars() {
        verifyGLVSplitAndWNAF(for: RoasbeefSecp384k1.self, seed: 0x61F0_0001_0002_0003)
        verifyGLVSplitAndWNAF(for: CallebtcSecp384k1.self, seed: 0x61F0_0004_0005_0006)
    }

    private func verifyGLVSplitAndWNAF<Profile: Secp384k1Profile>(
        for _: Profile.Type,
        seed: UInt64
    ) {
        var rng = SplitMix64(state: seed)
        let arith = Profile.arithmetic
        let nMinus1 = Scalar<Profile>.zero.subtracting(.one)
        let minusB1 = Scalar<Profile>(canonical: arith.glvMinusB1)
        let b2 = Scalar<Profile>(canonical: arith.glvB2)

        var scalars: [Scalar<Profile>] = [
            .zero,
            .one,
            Scalar(2),
            Scalar(3),
            nMinus1,
            nMinus1.subtracting(.one),
            nMinus1.subtracting(Scalar(2)),
            .glvLambda,
            Scalar<Profile>.glvLambda.negated(),
            Scalar<Profile>.glvLambda.squared(),
            minusB1,
            minusB1.negated(),
            b2,
            b2.negated(),
        ]
        var pow2 = Scalar<Profile>.one
        for _ in 0..<384 {
            scalars.append(pow2)
            pow2 = pow2.adding(pow2)
        }
        for _ in 0..<300 {
            scalars.append(rng.nextScalar(for: Profile.self))
        }

        func scalarFromHalf(_ half: GLVHalfScalar) -> Scalar<Profile> {
            let pos = Scalar<Profile>(
                canonical: UInt384Limbs(
                    l0: half.magnitude.l0,
                    l1: half.magnitude.l1,
                    l2: half.magnitude.l2,
                    l3: 0,
                    l4: 0,
                    l5: 0
                )
            )
            return half.isNegative ? pos.negated() : pos
        }

        func verifyWNAFEncoding(_ half: GLVHalfScalar, width: Int) {
            var digits = [Int8](repeating: 0, count: GLV<Profile>.maxWNAFLength)
            let len = digits.withUnsafeMutableBufferPointer { buf in
                GLV<Profile>.encodeWNAF(half, width: width, into: buf)
            }
            XCTAssertGreaterThanOrEqual(len, 0)
            XCTAssertLessThanOrEqual(len, GLV<Profile>.maxWNAFLength)
            if len > 0 {
                XCTAssertNotEqual(digits[len - 1], 0)
            }

            let bound = 1 << (width - 1)
            var lastNonZero = -width
            var reconstructed = Scalar<Profile>.zero
            for idx in stride(from: len - 1, through: 0, by: -1) {
                reconstructed = reconstructed.adding(reconstructed)
                let d = Int(digits[idx])
                if d != 0 {
                    XCTAssertEqual(abs(d) & 1, 1)
                    XCTAssertLessThan(abs(d), bound)
                    if d > 0 {
                        reconstructed = reconstructed.adding(Scalar(UInt64(d)))
                    } else {
                        reconstructed = reconstructed.subtracting(Scalar(UInt64(-d)))
                    }
                }
            }
            for idx in 0..<len where digits[idx] != 0 {
                XCTAssertGreaterThanOrEqual(idx - lastNonZero, width)
                lastNonZero = idx
            }
            XCTAssertEqual(reconstructed, scalarFromHalf(half))
        }

        for k in scalars {
            let (k1, k2) = GLV<Profile>.split(k)
            let s1 = scalarFromHalf(k1)
            let s2 = scalarFromHalf(k2)
            XCTAssertEqual(s1.adding(s2.multiplied(by: .glvLambda)), k)
            verifyWNAFEncoding(k1, width: 6)
            verifyWNAFEncoding(k2, width: 5)
        }

        // Exercise synthetic max 192-bit magnitude (2^192 - 1) to cover the 193rd carry slot across widths 2...8,
        // plus explicit width-8 +/-127 boundary magnitudes (127 and 129 = -127 + 256).
        let max192 = UInt192Limbs(l0: .max, l1: .max, l2: .max)
        for isNeg in [false, true] {
            let synthetic = GLVHalfScalar(magnitude: max192, isNegative: isNeg)
            for width in 2...8 {
                verifyWNAFEncoding(synthetic, width: width)
            }
            verifyWNAFEncoding(
                GLVHalfScalar(magnitude: UInt192Limbs(l0: 127, l1: 0, l2: 0), isNegative: isNeg),
                width: 8
            )
            var digits129 = [Int8](repeating: 0, count: GLV<Profile>.maxWNAFLength)
            let half129 = GLVHalfScalar(magnitude: UInt192Limbs(l0: 129, l1: 0, l2: 0), isNegative: isNeg)
            let len129 = digits129.withUnsafeMutableBufferPointer { buf in
                GLV<Profile>.encodeWNAF(half129, width: 8, into: buf)
            }
            XCTAssertEqual(len129, 9)
            XCTAssertEqual(digits129[0], isNeg ? 127 : -127)
            XCTAssertEqual(digits129[8], isNeg ? -1 : 1)
            verifyWNAFEncoding(half129, width: 8)
        }
    }

    func testIndependentPythonOracleVectorsForGLVSplitSafeGCDAndXOnlyHashing() throws {
        func hexBytes(_ hex: String) -> [UInt8] {
            let chars = Array(hex.utf8)
            var out: [UInt8] = []
            out.reserveCapacity(chars.count / 2)
            func nib(_ b: UInt8) -> UInt8 {
                b >= UInt8(ascii: "a") ? (b - UInt8(ascii: "a") + 10) : (b - UInt8(ascii: "0"))
            }
            var i = 0
            while i < chars.count {
                out.append((nib(chars[i]) << 4) | nib(chars[i + 1]))
                i += 2
            }
            return out
        }

        func limbs192(fromHex hex48: String) throws -> UInt192Limbs {
            let full = try UInt384Limbs(bigEndianBytes: [UInt8](repeating: 0, count: 24) + hexBytes(hex48))
            return UInt192Limbs(l0: full.l0, l1: full.l1, l2: full.l2)
        }

        func verifyPinnedVectors<Profile: Secp384k1Profile>(
            for _: Profile.Type,
            splitVectors: [(kHex: String, k1Neg: Bool, k1AbsHex: String, k2Neg: Bool, k2AbsHex: String)],
            invVectors: [(xHex: String, invHex: String)]
        ) throws {
            for vec in splitVectors {
                let k = try Scalar<Profile>(bigEndianBytes: hexBytes(vec.kHex))
                let (k1, k2) = GLV<Profile>.split(k)
                XCTAssertEqual(k1.isNegative, vec.k1Neg)
                XCTAssertEqual(k1.magnitude, try limbs192(fromHex: vec.k1AbsHex))
                XCTAssertEqual(k2.isNegative, vec.k2Neg)
                XCTAssertEqual(k2.magnitude, try limbs192(fromHex: vec.k2AbsHex))
            }
            for vec in invVectors {
                let x = try FieldElement<Profile>(bigEndianBytes: hexBytes(vec.xHex))
                let expected = try FieldElement<Profile>(bigEndianBytes: hexBytes(vec.invHex))
                XCTAssertEqual(x.inverseSafeGCDFixed(), expected)
                XCTAssertEqual(x.inverseSafeGCDVar(), expected)
                XCTAssertEqual(x.inversePublicVarTime(), expected)
            }
        }

        try verifyPinnedVectors(
            for: RoasbeefSecp384k1.self,
            splitVectors: [
                (
                    "7fffffffffffffffffffffffffffffffffffffffffffffff133d6b5c838e0b9981b1751ba65e8ea89b219648ac970638",
                    false, "927ceb2f164b2e44d376ffbda9d6d9904c96e51b50d5aea2",
                    false, "5a45a9746626c621aad78b26afca97c71847849bfbddcea4"
                ),
                (
                    "000000000000000000000000000000000000000000000000dfb0d3e584277736712685da57a27c36e4b0d216e53954bc",
                    false, "2b2580fcb7d9eaf31b776f8cf80d4ca8b421c8deed7db774",
                    false, "706e83756048d046513ee92df4188392689ec0fea9efbffd"
                ),
                (
                    "000000000000000000000000000000000000000000002a22f61a36e1d323c0566aacbe0bfa77f31a12c31213c9a7306f",
                    false, "369a9bd3283d002225698993ffbb1b348f9e5de3f61422ea",
                    false, "8e49a2990cfd3fca08d61ff891013104a73dfbab46785590"
                ),
                (
                    "00000000000000000000000000000000000000000001e3258d2cccddc42b2247318af474041c5b09e66873a5b0d5325a",
                    false, "3edb62b4e337722e5a88b27b73391e7ad7575df7c36475fd",
                    true, "2724b63688a07406dbd828d912184463a97c6727e82bf8ff"
                ),
                (
                    "314159265358979323846264338327950288419716939937510582097494459230781640628620899862803482534211",
                    false, "275f250e6b99edcd7d2803e8d0134a6a34b97178e0b7c1a9",
                    true, "4aabc06427ad9290e902e8b7dae6c1357dcf9fe336140ded"
                ),
            ],
            invVectors: [
                (
                    "314159265358979323846264338327950288419716939937510582097494459230781640628620899862803482534211",
                    "9cb2ecf66212ae21947deaa694676a7476031750c82e7c81a9f91fece1929e6a4aa04eb0052e90a85d12b687d3250680"
                ),
                (
                    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff29506fc",
                    "555555555555555555555555555555555555555555555555555555555555555555555555555555555555555550dc57aa"
                ),
                (
                    "3fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                    "0b3324a1d7be9fea5b9d5857a9bae389c1a73b4fc982fa1bad66a0e43f0f28a0ecd65dcd66e6873ad4dd02a604bf364e"
                ),
            ]
        )

        try verifyPinnedVectors(
            for: CallebtcSecp384k1.self,
            splitVectors: [
                (
                    "7fffffffffffffffffffffffffffffffffffffffffffffff43739a38c682beb0473388b0ca4b5a4c9dbeeee38d9e8a33",
                    true, "2c494b688a0cdc49e61546fb978587c0bd0f3c7b8321c353",
                    true, "90431a5eaf706505d2b730539e2f1df2a531d4a0ee7d7e9f"
                ),
                (
                    "000000000000000000000000000000000000000000000000e324602590aef9ad53b504c46fe8ce140d056cea21594ac7",
                    false, "1b30c23945e7e8357a7132146295a1b03cc03c9f4aa1d42e",
                    false, "589296d11419b893cc2a8df72f0b0f817a1e78f7064386a5"
                ),
                (
                    "000000000000000000000000000000000000000000002ac96520737e05c617499432e4b89179a4e7eaa126622ae708f0",
                    true, "17eecf7b889de13b2169c874741d833c5cf77ba8c5e26de7",
                    true, "4df603405799693ab802f7042ebc01d967fc8ce87d894127"
                ),
                (
                    "00000000000000000000000000000000000000000002654b1caaec5aa7499a233de53b38beb324efab69c90e83dac9a3",
                    false, "030ecc01675eb20c062fb6d944612bcd5f75df3be59b60c8",
                    true, "015ac175a5b471f623fed7e1d073968dc24da6978f140b10"
                ),
                (
                    "314159265358979323846264338327950288419716939937510582097494459230781640628620899862803482534211",
                    false, "1a97430f916903ffc0d0a829284d89ca70f60ff35a2ba6f9",
                    false, "8e1a386fa17a566983b803c242036fa06154ceec8c206d4e"
                ),
            ],
            invVectors: [
                (
                    "314159265358979323846264338327950288419716939937510582097494459230781640628620899862803482534211",
                    "09ac2811a55cfbcc09c842a58452eae299734b70dc221d79c34769848c35f04959c86f2cf5908bdcd8fa725374b12b74"
                ),
                (
                    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe7b9848",
                    "555555555555555555555555555555555555555555555555555555555555555555555555555555555555555554d3dd6e"
                ),
                (
                    "3fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
                    "c483b2e595bb64ffddd65363cd5211d3d95c6b3cabd70905139c1b78178c33ab11734453ab9bc7b36d59b2588eb57040"
                ),
            ]
        )

        // Verify XOnlyPublicKey Equatable/Hashable/Set consistency across both initializers for both profiles.
        let rBytes = RoasbeefSecp384k1.generatorXBytes
        let rKeyRaw = try XOnlyPublicKey<RoasbeefSecp384k1>(rawRepresentation: rBytes)
        let rKeyCanon = try XOnlyPublicKey<RoasbeefSecp384k1>(
            xCoordinate: CanonicalFieldBytes<RoasbeefSecp384k1>(rBytes)
        )
        XCTAssertEqual(rKeyRaw, rKeyCanon)
        XCTAssertEqual(Set([rKeyRaw, rKeyCanon]).count, 1)
        XCTAssertEqual(rKeyRaw.rawRepresentation, rBytes)

        let cBytes = CallebtcSecp384k1.generatorXBytes
        let cKeyRaw = try XOnlyPublicKey<CallebtcSecp384k1>(rawRepresentation: cBytes)
        let cKeyCanon = try XOnlyPublicKey<CallebtcSecp384k1>(
            xCoordinate: CanonicalFieldBytes<CallebtcSecp384k1>(cBytes)
        )
        XCTAssertEqual(cKeyRaw, cKeyCanon)
        XCTAssertEqual(Set([cKeyRaw, cKeyCanon]).count, 1)
        XCTAssertEqual(cKeyRaw.rawRepresentation, cBytes)
    }

    func testGLVStraussMatchesShamirOnEdgeCasesWindowWidthsAndRandomTuples() {
        verifyGLVStrauss(for: RoasbeefSecp384k1.self, seed: 0xDEAD_BEEF_1001_2002)
        verifyGLVStrauss(for: CallebtcSecp384k1.self, seed: 0xDEAD_BEEF_3003_4004)
    }

    private func verifyGLVStrauss<Profile: Secp384k1Profile>(
        for _: Profile.Type,
        seed: UInt64
    ) {
        var rng = SplitMix64(state: seed)
        let gen = AffinePoint<Profile>.generator
        let negGen = gen.negated()
        let phiG = gen.endomorphism()
        let negPhiG = phiG.negated()
        let phi2G = phiG.endomorphism()
        let nMinus1 = Scalar<Profile>.zero.subtracting(.one)
        let lam = Scalar<Profile>.glvLambda

        let edgeCases: [(Scalar<Profile>, Scalar<Profile>, AffinePoint<Profile>)] = [
            (.zero, .zero, gen),
            (.zero, .one, gen),
            (.zero, nMinus1, gen),
            (.one, .zero, gen),
            (nMinus1, .zero, gen),
            (.one, nMinus1, gen),  // G + (-G) == infinity
            (.one, .one, negGen),  // G + (-G) == infinity
            (Scalar(7), Scalar(3), gen),  // [10]G
            (Scalar(7), Scalar(3), negGen),  // [4]G
            (Scalar(65), Scalar(64), negGen),  // Intermediate cancellation to infinity at bit 6, then recovers to G
            (lam, nMinus1, phiG),  // [lambda]G - phi(G) == infinity
            (lam, .one, negPhiG),  // [lambda]G + (-phi(G)) == infinity
            (lam, lam.negated(), gen),  // infinity
            (.one, .one, phi2G),  // G + phi^2(G) == -phi(G)
            (nMinus1, nMinus1, phiG),
            (Scalar(123_456_789), Scalar(987_654_321), phiG),
        ]

        for (s, u, p) in edgeCases {
            let expected = JacobianPoint<Profile>.linearCombinationGeneratorAndPoint(
                generatorScalar: s,
                pointScalar: u,
                point: p
            )
            for wP in 2...8 {
                let actual = JacobianPoint<Profile>.linearCombinationGLVStrauss(
                    generatorScalar: s,
                    pointScalar: u,
                    point: p,
                    pointWindowWidth: wP
                )
                XCTAssertEqual(actual, expected, "Mismatch for wP=\(wP)")
                XCTAssertTrue(actual.isOnCurve)
            }
        }

        // Differential check over 60 deterministic independent random (s, u, P = [random]G) triples
        // sweeping all window widths wP in 2...8.
        for idx in 0..<60 {
            let s = rng.nextScalar(for: Profile.self)
            let u = rng.nextScalar(for: Profile.self)
            var pScalar = rng.nextScalar(for: Profile.self)
            if pScalar.isZero {
                pScalar = .one
            }
            guard let affineP = JacobianPoint<Profile>.scalarMultiplyGenerator(pScalar).toAffine() else {
                XCTFail("Unexpected infinity for non-zero scalar")
                return
            }
            let expected = JacobianPoint<Profile>.linearCombinationGeneratorAndPoint(
                generatorScalar: s,
                pointScalar: u,
                point: affineP
            )
            let wP = 2 + (idx % 7)  // sweeps wP = 2, 3, 4, 5, 6, 7, 8
            let actual = JacobianPoint<Profile>.linearCombinationGLVStrauss(
                generatorScalar: s,
                pointScalar: u,
                point: affineP,
                pointWindowWidth: wP
            )
            XCTAssertEqual(actual, expected)
            XCTAssertTrue(actual.isOnCurve)
        }
    }
}
