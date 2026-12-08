// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

/// Fixed-size 192-bit unsigned integer stored inline as three little-endian 64-bit limbs.
struct UInt192Limbs: Equatable, Hashable, Sendable {
    var l0: UInt64
    var l1: UInt64
    var l2: UInt64

    static let zero = Self(l0: 0, l1: 0, l2: 0)

    @inline(__always)
    var isZero: Bool {
        (l0 | l1 | l2) == 0
    }
}

/// Signed GLV decomposition component `(-1)^isNegative * magnitude` with proven `magnitude < 2^192`.
struct GLVHalfScalar: Equatable, Sendable {
    let magnitude: UInt192Limbs
    let isNegative: Bool

    @inline(__always)
    var isZero: Bool {
        magnitude.isZero
    }
}

/// Pure-POD affine coordinate pair used to store static per-profile generator tables without
/// generic type erasure or `unsafeBitCast`.
struct RawAffinePoint: Equatable, Sendable {
    let x: UInt384Limbs
    let y: UInt384Limbs

    init<Profile: Secp384k1Profile>(_ point: AffinePoint<Profile>) {
        self.x = point.x.limbs
        self.y = point.y.limbs
    }

    @inline(__always)
    func affine<Profile: Secp384k1Profile>(as _: Profile.Type) -> AffinePoint<Profile> {
        AffinePoint(
            uncheckedOnCurveX: FieldElement(canonical: x),
            y: FieldElement(canonical: y)
        )
    }
}

/// Lazily initialized, thread-safe affine odd-multiple tables (`w = 6`: 16 points each for `G` and `phi(G)`)
/// for both verified built-in curve profiles.
enum GLVGeneratorTables {
    /// Window width for precomputed affine tables of `G` and `phi(G)` (`2^(6 - 2) = 16` odd multiples each).
    static let windowWidth = 6
    static let tableSize = 1 << (windowWidth - 2)

    static let roasbeefG: [RawAffinePoint] = buildRawTable(for: RoasbeefSecp384k1.self)
    static let roasbeefPhiG: [RawAffinePoint] = buildRawPhiTable(
        from: roasbeefG,
        for: RoasbeefSecp384k1.self
    )
    static let callebtcG: [RawAffinePoint] = buildRawTable(for: CallebtcSecp384k1.self)
    static let callebtcPhiG: [RawAffinePoint] = buildRawPhiTable(
        from: callebtcG,
        for: CallebtcSecp384k1.self
    )

    @inline(__always)
    static func tables(for kind: CurveProfileKind) -> (g: [RawAffinePoint], phiG: [RawAffinePoint]) {
        switch kind {
        case .roasbeef:
            return (roasbeefG, roasbeefPhiG)
        case .callebtc:
            return (callebtcG, callebtcPhiG)
        }
    }

    private static func buildRawTable<Profile: Secp384k1Profile>(
        for _: Profile.Type
    ) -> [RawAffinePoint] {
        let points = GLV<Profile>.buildAffineOddMultiples(
            of: AffinePoint<Profile>.generator,
            count: tableSize
        )
        return points.map { RawAffinePoint($0) }
    }

    private static func buildRawPhiTable<Profile: Secp384k1Profile>(
        from gTable: [RawAffinePoint],
        for _: Profile.Type
    ) -> [RawAffinePoint] {
        gTable.map { raw in
            RawAffinePoint(raw.affine(as: Profile.self).endomorphism())
        }
    }
}

/// GLV endomorphism decomposition (`k == k1 + k2 * lambda mod n`, `|k1|, |k2| < 2^192`),
/// width-`w` NAF encoding, and affine odd-multiple table construction for `j = 0` curves.
enum GLV<Profile: Secp384k1Profile> {
    /// Maximum number of `w`-NAF digits for any 192-bit unsigned magnitude (`192 + 1` carry slot).
    static var maxWNAFLength: Int { 193 }

    /// Default window width for on-the-fly affine tables of `P` and `phi(P)` (`2^(5 - 2) = 8` odd multiples each).
    static var defaultPointWindowWidth: Int { 5 }

    /// Decomposes a canonical scalar `k in [0, n - 1]` into `(k1, k2)` satisfying
    /// `k1 + k2 * lambda == k (mod n)` and `|k1|, |k2| < 2^192` using 576-bit Babai rounding.
    static func split(_ scalar: Scalar<Profile>) -> (k1: GLVHalfScalar, k2: GLVHalfScalar) {
        let arith = Profile.arithmetic
        let c1Limbs = mulShift576Plus2Pow384(scalar.limbs, lowConstant: arith.glvG1Low)
        let c2Limbs = mulShift576(scalar.limbs, constant: arith.glvG2)

        let c1 = Scalar<Profile>(canonical: c1Limbs)
        let c2 = Scalar<Profile>(canonical: c2Limbs)
        let minusB1 = Scalar<Profile>(canonical: arith.glvMinusB1)
        let b2 = Scalar<Profile>(canonical: arith.glvB2)

        // r2 = c1 * (-b1) - c2 * b2 (mod n), r1 = k - r2 * lambda (mod n).
        // r1 + r2 * lambda == k (mod n) holds identically by construction.
        let r2Mod = c1.multiplied(by: minusB1).subtracting(c2.multiplied(by: b2))
        let r1Mod = scalar.subtracting(r2Mod.multiplied(by: .glvLambda))

        return (toHalfScalar(r1Mod), toHalfScalar(r2Mod))
    }

    /// Computes `round(k * (2^384 + lowConstant) / 2^576)` where `576 == 9 * 64` is word-aligned.
    private static func mulShift576Plus2Pow384(
        _ k: UInt384Limbs,
        lowConstant: UInt384Limbs
    ) -> UInt384Limbs {
        let prod = LimbArithmetic.multiplyFull(k, lowConstant)

        // Add k * 2^384 into prod.w6..prod.w11 producing 13th limb s12.
        let (s6, c6) = LimbArithmetic.adc(prod.w6, k.l0, 0)
        let (s7, c7) = LimbArithmetic.adc(prod.w7, k.l1, c6)
        let (s8, c8) = LimbArithmetic.adc(prod.w8, k.l2, c7)
        let (s9, c9) = LimbArithmetic.adc(prod.w9, k.l3, c8)
        let (s10, c10) = LimbArithmetic.adc(prod.w10, k.l4, c9)
        let (s11, s12) = LimbArithmetic.adc(prod.w11, k.l5, c10)
        _ = (s6, s7)

        // Bit 575 is the MSB of word 8 (8 * 64 + 63 == 575).
        let roundBit = s8 >> 63
        let (r0, rC0) = LimbArithmetic.adc(s9, roundBit, 0)
        let (r1, rC1) = LimbArithmetic.adc(s10, 0, rC0)
        let (r2, rC2) = LimbArithmetic.adc(s11, 0, rC1)
        let (r3, rC3) = LimbArithmetic.adc(s12, 0, rC2)
        assert(rC3 == 0)
        return UInt384Limbs(l0: r0, l1: r1, l2: r2, l3: r3, l4: 0, l5: 0)
    }

    /// Computes `round(k * constant / 2^576)` where `576 == 9 * 64` is word-aligned.
    private static func mulShift576(
        _ k: UInt384Limbs,
        constant: UInt384Limbs
    ) -> UInt384Limbs {
        let prod = LimbArithmetic.multiplyFull(k, constant)
        let roundBit = prod.w8 >> 63
        let (r0, rC0) = LimbArithmetic.adc(prod.w9, roundBit, 0)
        let (r1, rC1) = LimbArithmetic.adc(prod.w10, 0, rC0)
        let (r2, rC2) = LimbArithmetic.adc(prod.w11, 0, rC1)
        assert(rC2 == 0)
        return UInt384Limbs(l0: r0, l1: r1, l2: r2, l3: 0, l4: 0, l5: 0)
    }

    /// Converts a residue modulo `n` known to satisfy `|r| < 2^192` into a signed 192-bit half-scalar.
    private static func toHalfScalar(_ residue: Scalar<Profile>) -> GLVHalfScalar {
        let l = residue.limbs
        if (l.l3 | l.l4 | l.l5) == 0 {
            return GLVHalfScalar(
                magnitude: UInt192Limbs(l0: l.l0, l1: l.l1, l2: l.l2),
                isNegative: false
            )
        }
        let neg = residue.negated().limbs
        precondition((neg.l3 | neg.l4 | neg.l5) == 0, "GLV split component exceeded 2^192 bound")
        return GLVHalfScalar(
            magnitude: UInt192Limbs(l0: neg.l0, l1: neg.l1, l2: neg.l2),
            isNegative: true
        )
    }

    /// Encodes a signed 192-bit `GLVHalfScalar` in width-`width` Non-Adjacent Form (`2 <= width <= 8`)
    /// into `output[0..<maxWNAFLength]`, returning the exact active digit count (`0...maxWNAFLength`).
    ///
    /// Negative half-scalars emit negated digits directly so callers never need to negate lookup tables.
    static func encodeWNAF(
        _ half: GLVHalfScalar,
        width: Int,
        into output: UnsafeMutableBufferPointer<Int8>
    ) -> Int {
        precondition(width >= 2 && width <= 8)
        precondition(output.count >= maxWNAFLength)

        var l0 = half.magnitude.l0
        var l1 = half.magnitude.l1
        var l2 = half.magnitude.l2
        var l3: UInt64 = 0

        let windowMask = (UInt64(1) << width) - 1
        let halfWindow = UInt64(1) << (width - 1)
        let fullWindow = UInt64(1) << width
        var index = 0

        while (l0 | l1 | l2 | l3) != 0 {
            precondition(index < maxWNAFLength)
            let digit: Int8
            if (l0 & 1) == 1 {
                let raw = l0 & windowMask
                if raw >= halfWindow {
                    let absDigit = fullWindow &- raw
                    // Subtract negative digit (-absDigit) == add absDigit to (l0, l1, l2, l3).
                    let (n0, c0) = LimbArithmetic.adc(l0, absDigit, 0)
                    let (n1, c1) = LimbArithmetic.adc(l1, 0, c0)
                    let (n2, c2) = LimbArithmetic.adc(l2, 0, c1)
                    l0 = n0
                    l1 = n1
                    l2 = n2
                    l3 &+= c2
                    let signedDigit = -Int8(absDigit)
                    digit = half.isNegative ? -signedDigit : signedDigit
                } else {
                    // Subtract positive digit `raw`: because `l0` is odd and `l0 & windowMask == raw`,
                    // `l0 >= raw`, so subtraction cannot borrow into `l1`.
                    l0 &-= raw
                    let signedDigit = Int8(raw)
                    digit = half.isNegative ? -signedDigit : signedDigit
                }
            } else {
                digit = 0
            }
            output[index] = digit
            index += 1

            // Logical right shift (l0, l1, l2, l3) by 1 bit.
            l0 = (l0 >> 1) | (l1 << 63)
            l1 = (l1 >> 1) | (l2 << 63)
            l2 = (l2 >> 1) | (l3 << 63)
            l3 >>= 1
        }

        return index
    }

    /// Builds `count` affine odd multiples `[1]point, [3]point, ..., [2*count - 1]point`
    /// directly into `output`, plus `phi` multiples into `phiOutput`, using Montgomery's batch
    /// inversion trick and Swift temporary buffers (`withUnsafeTemporaryAllocation`, stack-backed
    /// with runtime heap fallback for large capacities).
    ///
    /// - Precondition: `count >= 1`, `output` and `phiOutput` must be initialized, disjoint
    ///   buffers each with `count` or more elements.
    static func fillAffineOddMultiples(
        of point: AffinePoint<Profile>,
        count: Int,
        into output: UnsafeMutableBufferPointer<AffinePoint<Profile>>,
        phiInto phiOutput: UnsafeMutableBufferPointer<AffinePoint<Profile>>
    ) {
        precondition(count >= 1 && output.count >= count && phiOutput.count >= count)
        output[0] = point
        phiOutput[0] = point.endomorphism()
        if count == 1 {
            return
        }

        let extraCount = count - 1
        let twoP = point.jacobian.doubled()
        withUnsafeTemporaryAllocation(of: JacobianPoint<Profile>.self, capacity: extraCount) { jacBuf in
            withUnsafeTemporaryAllocation(of: FieldElement<Profile>.self, capacity: extraCount) { prefixBuf in
                var current = twoP.adding(point)  // [3]P via mixed addition
                jacBuf.initializeElement(at: 0, to: current)
                var runningZ = current.z
                prefixBuf.initializeElement(at: 0, to: runningZ)

                for idx in 1..<extraCount {
                    current = current.adding(twoP)
                    jacBuf.initializeElement(at: idx, to: current)
                    runningZ = runningZ.multiplied(by: current.z)
                    prefixBuf.initializeElement(at: idx, to: runningZ)
                }
                defer {
                    jacBuf.deinitialize()
                    prefixBuf.deinitialize()
                }

                guard var invAcc = runningZ.inversePublicVarTime() else {
                    preconditionFailure("Unexpected point at infinity in odd-multiples batch inversion")
                }

                for idx in stride(from: extraCount - 1, through: 1, by: -1) {
                    let zInv = invAcc.multiplied(by: prefixBuf[idx - 1])
                    invAcc = invAcc.multiplied(by: jacBuf[idx].z)
                    let zInvSq = zInv.squared()
                    let zInvCu = zInvSq.multiplied(by: zInv)
                    let aff = AffinePoint(
                        uncheckedOnCurveX: jacBuf[idx].x.multiplied(by: zInvSq),
                        y: jacBuf[idx].y.multiplied(by: zInvCu)
                    )
                    output[idx + 1] = aff
                    phiOutput[idx + 1] = aff.endomorphism()
                }

                let z0InvSq = invAcc.squared()
                let z0InvCu = z0InvSq.multiplied(by: invAcc)
                let aff0 = AffinePoint(
                    uncheckedOnCurveX: jacBuf[0].x.multiplied(by: z0InvSq),
                    y: jacBuf[0].y.multiplied(by: z0InvCu)
                )
                output[1] = aff0
                phiOutput[1] = aff0.endomorphism()
            }
        }
    }

    /// Builds `count` affine odd multiples `[1]point, [3]point, ..., [2*count - 1]point`
    /// using Montgomery's batch inversion trick (1 modular inversion total for `count >= 2`).
    static func buildAffineOddMultiples(
        of point: AffinePoint<Profile>,
        count: Int
    ) -> [AffinePoint<Profile>] {
        precondition(count >= 1)
        var table = [AffinePoint<Profile>](repeating: point, count: count)
        var phiTable = [AffinePoint<Profile>](repeating: point, count: count)
        table.withUnsafeMutableBufferPointer { tableBuf in
            phiTable.withUnsafeMutableBufferPointer { phiBuf in
                fillAffineOddMultiples(of: point, count: count, into: tableBuf, phiInto: phiBuf)
            }
        }
        return table
    }
}

extension AffinePoint {
    /// Applies the efficient curve endomorphism `phi(x, y) = (beta * x, y)` in 1 field multiplication.
    ///
    /// Satisfies `phi(P) == [lambda]P` for every point `P` on the `j = 0` curve `Profile`.
    func endomorphism() -> Self {
        Self(uncheckedOnCurveX: x.multiplied(by: .glvBeta), y: y)
    }
}

extension JacobianPoint {
    /// Applies the efficient curve endomorphism `phi(X : Y : Z) = (beta * X : Y : Z)` in 1 field multiplication.
    func endomorphism() -> Self {
        if isInfinity {
            return .infinity
        }
        let result = Self(uncheckedX: x.multiplied(by: .glvBeta), y: y, z: z)
        assert(result.isOnCurve)
        return result
    }

    /// 4-way GLV + `w`-NAF Strauss multi-scalar multiplication computing
    /// `[generatorScalar]G + [pointScalar]point` for public verification inputs.
    ///
    /// Decomposes both 384-bit scalars into 192-bit signed halves (`s = s1 + s2*lambda`,
    /// `u = u1 + u2*lambda`), reducing doublings from 384 to at most 192, uses cached affine
    /// `w = 6` tables for `G` and `phi(G)`, and builds an on-the-fly batch-affine `w`-NAF
    /// table for `point` plus a 1-mul-per-entry `phi(point)` table.
    ///
    /// **Public verification inputs only** (variable-time `w`-NAF digit scanning and table indexing).
    static func linearCombinationGLVStrauss(
        generatorScalar: Scalar<Profile>,
        pointScalar: Scalar<Profile>,
        point: AffinePoint<Profile>,
        pointWindowWidth: Int = GLV<Profile>.defaultPointWindowWidth
    ) -> Self {
        precondition(pointWindowWidth >= 2 && pointWindowWidth <= 8)
        guard let kind = Profile.verifiedKind else {
            preconditionFailure("Unsupported Secp384k1Profile reached GLV Strauss MSM")
        }

        let hasG = !generatorScalar.isZero
        let hasP = !pointScalar.isZero
        if !hasG && !hasP {
            return .infinity
        }

        let (gRawTable, phiGRawTable) = GLVGeneratorTables.tables(for: kind)
        let pTableSize = hasP ? (1 << (pointWindowWidth - 2)) : 0
        let maxLen = GLV<Profile>.maxWNAFLength

        // Temporary storage uses Swift's `withUnsafeTemporaryAllocation` (stack-allocated for small
        // window sizes, with runtime heap fallback if capacity exceeds stack thresholds). When
        // `hasP == false`, `pTableSize == 0` yields empty initialized buffers safely without dereference.
        return withUnsafeTemporaryAllocation(of: AffinePoint<Profile>.self, capacity: pTableSize * 2) { pStorage in
            pStorage.initialize(repeating: point)
            defer { pStorage.deinitialize() }

            let pTable = UnsafeMutableBufferPointer(start: pStorage.baseAddress, count: pTableSize)
            let phiPTable = UnsafeMutableBufferPointer(
                start: pStorage.baseAddress?.advanced(by: pTableSize),
                count: pTableSize
            )
            if hasP {
                GLV<Profile>.fillAffineOddMultiples(
                    of: point,
                    count: pTableSize,
                    into: pTable,
                    phiInto: phiPTable
                )
            }

            return withUnsafeTemporaryAllocation(of: Int8.self, capacity: maxLen * 4) { storage in
                storage.initialize(repeating: 0)
                defer { storage.deinitialize() }

                let base = storage.baseAddress!
                let nafS1 = UnsafeMutableBufferPointer(start: base, count: maxLen)
                let nafS2 = UnsafeMutableBufferPointer(start: base.advanced(by: maxLen), count: maxLen)
                let nafU1 = UnsafeMutableBufferPointer(start: base.advanced(by: maxLen * 2), count: maxLen)
                let nafU2 = UnsafeMutableBufferPointer(start: base.advanced(by: maxLen * 3), count: maxLen)

                var lenS1 = 0
                var lenS2 = 0
                if hasG {
                    let (s1, s2) = GLV<Profile>.split(generatorScalar)
                    lenS1 = GLV<Profile>.encodeWNAF(s1, width: GLVGeneratorTables.windowWidth, into: nafS1)
                    lenS2 = GLV<Profile>.encodeWNAF(s2, width: GLVGeneratorTables.windowWidth, into: nafS2)
                }

                var lenU1 = 0
                var lenU2 = 0
                if hasP {
                    let (u1, u2) = GLV<Profile>.split(pointScalar)
                    lenU1 = GLV<Profile>.encodeWNAF(u1, width: pointWindowWidth, into: nafU1)
                    lenU2 = GLV<Profile>.encodeWNAF(u2, width: pointWindowWidth, into: nafU2)
                }

                let topLen = max(max(lenS1, lenS2), max(lenU1, lenU2))
                if topLen == 0 {
                    return .infinity
                }

                return Self.evaluateGLVStraussLoop(
                    topLen: topLen,
                    genTables: (gRawTable, phiGRawTable),
                    pointTables: (pTable, phiPTable),
                    nafs: ((nafS1, lenS1), (nafS2, lenS2), (nafU1, lenU1), (nafU2, lenU2))
                )
            }
        }
    }

    @inline(__always)
    private static func evaluateGLVStraussLoop(
        topLen: Int,
        genTables: (g: [RawAffinePoint], phiG: [RawAffinePoint]),
        pointTables: (
            p: UnsafeMutableBufferPointer<AffinePoint<Profile>>,
            phiP: UnsafeMutableBufferPointer<AffinePoint<Profile>>
        ),
        nafs: (
            s1: (UnsafeMutableBufferPointer<Int8>, Int),
            s2: (UnsafeMutableBufferPointer<Int8>, Int),
            u1: (UnsafeMutableBufferPointer<Int8>, Int),
            u2: (UnsafeMutableBufferPointer<Int8>, Int)
        )
    ) -> Self {
        genTables.g.withUnsafeBufferPointer { gBuf in
            genTables.phiG.withUnsafeBufferPointer { phiGBuf in
                var acc = Self.infinity
                for bitIndex in stride(from: topLen - 1, through: 0, by: -1) {
                    if !acc.isInfinity {
                        acc = acc.doubled()
                    }
                    if bitIndex < nafs.s1.1 {
                        let d = nafs.s1.0[bitIndex]
                        if d > 0 {
                            let idx = (Int(d) - 1) >> 1
                            acc = acc.adding(gBuf[idx].affine(as: Profile.self))
                        } else if d < 0 {
                            let idx = (-Int(d) - 1) >> 1
                            acc = acc.adding(gBuf[idx].affine(as: Profile.self).negated())
                        }
                    }
                    if bitIndex < nafs.s2.1 {
                        let d = nafs.s2.0[bitIndex]
                        if d > 0 {
                            let idx = (Int(d) - 1) >> 1
                            acc = acc.adding(phiGBuf[idx].affine(as: Profile.self))
                        } else if d < 0 {
                            let idx = (-Int(d) - 1) >> 1
                            acc = acc.adding(phiGBuf[idx].affine(as: Profile.self).negated())
                        }
                    }
                    if bitIndex < nafs.u1.1 {
                        let d = nafs.u1.0[bitIndex]
                        if d > 0 {
                            let idx = (Int(d) - 1) >> 1
                            acc = acc.adding(pointTables.p[idx])
                        } else if d < 0 {
                            let idx = (-Int(d) - 1) >> 1
                            acc = acc.adding(pointTables.p[idx].negated())
                        }
                    }
                    if bitIndex < nafs.u2.1 {
                        let d = nafs.u2.0[bitIndex]
                        if d > 0 {
                            let idx = (Int(d) - 1) >> 1
                            acc = acc.adding(pointTables.phiP[idx])
                        } else if d < 0 {
                            let idx = (-Int(d) - 1) >> 1
                            acc = acc.adding(pointTables.phiP[idx].negated())
                        }
                    }
                }
                return acc
            }
        }
    }
}
