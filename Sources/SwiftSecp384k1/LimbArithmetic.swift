// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

/// Fixed-size 768-bit unsigned product stored inline as twelve little-endian 64-bit limbs.
struct UInt768Limbs: Equatable, Sendable {
    var w0: UInt64
    var w1: UInt64
    var w2: UInt64
    var w3: UInt64
    var w4: UInt64
    var w5: UInt64
    var w6: UInt64
    var w7: UInt64
    var w8: UInt64
    var w9: UInt64
    var w10: UInt64
    var w11: UInt64

    static let zero = Self(
        w0: 0,
        w1: 0,
        w2: 0,
        w3: 0,
        w4: 0,
        w5: 0,
        w6: 0,
        w7: 0,
        w8: 0,
        w9: 0,
        w10: 0,
        w11: 0
    )
}

/// Pure Swift standard-library multi-precision limb arithmetic primitives (`6 x UInt64`).
enum LimbArithmetic {
    /// Adds `a + b + carryIn` (`carryIn <= 1`) returning `(sum, carryOut)` where `carryOut <= 1`.
    @inline(__always)
    static func adc(_ a: UInt64, _ b: UInt64, _ carryIn: UInt64) -> (sum: UInt64, carryOut: UInt64) {
        let (sum1, overflow1) = a.addingReportingOverflow(b)
        let (sum2, overflow2) = sum1.addingReportingOverflow(carryIn)
        let carryOut: UInt64 = (overflow1 ? 1 : 0) &+ (overflow2 ? 1 : 0)
        return (sum2, carryOut)
    }

    /// Subtracts `a - b - borrowIn` (`borrowIn <= 1`) returning `(diff, borrowOut)` where `borrowOut <= 1`.
    @inline(__always)
    static func sbb(_ a: UInt64, _ b: UInt64, _ borrowIn: UInt64) -> (diff: UInt64, borrowOut: UInt64) {
        let (diff1, borrow1) = a.subtractingReportingOverflow(b)
        let (diff2, borrow2) = diff1.subtractingReportingOverflow(borrowIn)
        let borrowOut: UInt64 = (borrow1 ? 1 : 0) &+ (borrow2 ? 1 : 0)
        return (diff2, borrowOut)
    }

    /// Computes exact 128-bit `acc + a * b + carryIn` returning `(lo, hi)`.
    ///
    /// Cannot overflow 128 bits because `(2^64 - 1)^2 + 2 * (2^64 - 1) == 2^128 - 1`.
    @inline(__always)
    static func mac(_ acc: UInt64, _ a: UInt64, _ b: UInt64, _ carryIn: UInt64) -> (lo: UInt64, hi: UInt64) {
        let product = a.multipliedFullWidth(by: b)
        let (lo1, carry1) = product.low.addingReportingOverflow(acc)
        let (lo2, carry2) = lo1.addingReportingOverflow(carryIn)
        let hi = product.high &+ (carry1 ? 1 : 0) &+ (carry2 ? 1 : 0)
        return (lo2, hi)
    }

    /// Computes `lhs + rhs` over six limbs returning `(sum, carryOut)`.
    static func add(_ lhs: UInt384Limbs, _ rhs: UInt384Limbs) -> (sum: UInt384Limbs, carryOut: UInt64) {
        let (r0, c0) = adc(lhs.l0, rhs.l0, 0)
        let (r1, c1) = adc(lhs.l1, rhs.l1, c0)
        let (r2, c2) = adc(lhs.l2, rhs.l2, c1)
        let (r3, c3) = adc(lhs.l3, rhs.l3, c2)
        let (r4, c4) = adc(lhs.l4, rhs.l4, c3)
        let (r5, c5) = adc(lhs.l5, rhs.l5, c4)
        return (UInt384Limbs(l0: r0, l1: r1, l2: r2, l3: r3, l4: r4, l5: r5), c5)
    }

    /// Computes `lhs - rhs` over six limbs returning `(diff, borrowOut)`.
    static func subtract(_ lhs: UInt384Limbs, _ rhs: UInt384Limbs) -> (diff: UInt384Limbs, borrowOut: UInt64) {
        let (r0, b0) = sbb(lhs.l0, rhs.l0, 0)
        let (r1, b1) = sbb(lhs.l1, rhs.l1, b0)
        let (r2, b2) = sbb(lhs.l2, rhs.l2, b1)
        let (r3, b3) = sbb(lhs.l3, rhs.l3, b2)
        let (r4, b4) = sbb(lhs.l4, rhs.l4, b3)
        let (r5, b5) = sbb(lhs.l5, rhs.l5, b4)
        return (UInt384Limbs(l0: r0, l1: r1, l2: r2, l3: r3, l4: r4, l5: r5), b5)
    }

    /// Selects `whenTrue` if `condition` is true, else `whenFalse`, via a source-level bitwise mask.
    ///
    /// - Note: Stages 1-3 target public-input signature verification only; this helper expresses
    ///   branch-free intent at the Swift source level and is **not** a compiler-verified
    ///   constant-time guarantee for secret data (LLVM may still lower loads via operand-dependent
    ///   address selection). Secret-input constant-time verification is deferred to Stage 4.
    static func conditionalSelect(
        if condition: Bool,
        _ whenTrue: UInt384Limbs,
        _ whenFalse: UInt384Limbs
    ) -> UInt384Limbs {
        let mask: UInt64 = condition ? ~UInt64(0) : 0
        let invMask = ~mask
        return UInt384Limbs(
            l0: (whenTrue.l0 & mask) | (whenFalse.l0 & invMask),
            l1: (whenTrue.l1 & mask) | (whenFalse.l1 & invMask),
            l2: (whenTrue.l2 & mask) | (whenFalse.l2 & invMask),
            l3: (whenTrue.l3 & mask) | (whenFalse.l3 & invMask),
            l4: (whenTrue.l4 & mask) | (whenFalse.l4 & invMask),
            l5: (whenTrue.l5 & mask) | (whenFalse.l5 & invMask)
        )
    }

    /// Multiplies `lhs` by a single 64-bit word `multiplier`, returning the 6 low limbs and top carry word.
    static func multiplyByWord(
        _ lhs: UInt384Limbs,
        _ multiplier: UInt64
    ) -> (low: UInt384Limbs, highWord: UInt64) {
        let (r0, c0) = mac(0, lhs.l0, multiplier, 0)
        let (r1, c1) = mac(0, lhs.l1, multiplier, c0)
        let (r2, c2) = mac(0, lhs.l2, multiplier, c1)
        let (r3, c3) = mac(0, lhs.l3, multiplier, c2)
        let (r4, c4) = mac(0, lhs.l4, multiplier, c3)
        let (r5, c5) = mac(0, lhs.l5, multiplier, c4)
        return (UInt384Limbs(l0: r0, l1: r1, l2: r2, l3: r3, l4: r4, l5: r5), c5)
    }

    /// Multiplies two 384-bit integers (`lhs * rhs`) into an exact 768-bit product.
    static func multiplyFull(_ lhs: UInt384Limbs, _ rhs: UInt384Limbs) -> UInt768Limbs {
        var out = UInt768Limbs.zero

        // Row 0: lhs.l0 * rhs -> w0..w6
        let r0 = multiplyByWord(rhs, lhs.l0)
        out.w0 = r0.low.l0
        out.w1 = r0.low.l1
        out.w2 = r0.low.l2
        out.w3 = r0.low.l3
        out.w4 = r0.low.l4
        out.w5 = r0.low.l5
        out.w6 = r0.highWord

        // Row 1: lhs.l1 * rhs -> w1..w7
        out.w7 = accumulateRow(
            factor: lhs.l1,
            rhs: rhs,
            w0: &out.w1,
            w1: &out.w2,
            w2: &out.w3,
            w3: &out.w4,
            w4: &out.w5,
            w5: &out.w6
        )

        // Row 2: lhs.l2 * rhs -> w2..w8
        out.w8 = accumulateRow(
            factor: lhs.l2,
            rhs: rhs,
            w0: &out.w2,
            w1: &out.w3,
            w2: &out.w4,
            w3: &out.w5,
            w4: &out.w6,
            w5: &out.w7
        )

        // Row 3: lhs.l3 * rhs -> w3..w9
        out.w9 = accumulateRow(
            factor: lhs.l3,
            rhs: rhs,
            w0: &out.w3,
            w1: &out.w4,
            w2: &out.w5,
            w3: &out.w6,
            w4: &out.w7,
            w5: &out.w8
        )

        // Row 4: lhs.l4 * rhs -> w4..w10
        out.w10 = accumulateRow(
            factor: lhs.l4,
            rhs: rhs,
            w0: &out.w4,
            w1: &out.w5,
            w2: &out.w6,
            w3: &out.w7,
            w4: &out.w8,
            w5: &out.w9
        )

        // Row 5: lhs.l5 * rhs -> w5..w11
        out.w11 = accumulateRow(
            factor: lhs.l5,
            rhs: rhs,
            w0: &out.w5,
            w1: &out.w6,
            w2: &out.w7,
            w3: &out.w8,
            w4: &out.w9,
            w5: &out.w10
        )

        return out
    }

    private static func accumulateRow(
        factor: UInt64,
        rhs: UInt384Limbs,
        w0: inout UInt64,
        w1: inout UInt64,
        w2: inout UInt64,
        w3: inout UInt64,
        w4: inout UInt64,
        w5: inout UInt64
    ) -> UInt64 {
        let (n0, c0) = mac(w0, factor, rhs.l0, 0)
        let (n1, c1) = mac(w1, factor, rhs.l1, c0)
        let (n2, c2) = mac(w2, factor, rhs.l2, c1)
        let (n3, c3) = mac(w3, factor, rhs.l3, c2)
        let (n4, c4) = mac(w4, factor, rhs.l4, c3)
        let (n5, c5) = mac(w5, factor, rhs.l5, c4)
        w0 = n0
        w1 = n1
        w2 = n2
        w3 = n3
        w4 = n4
        w5 = n5
        return c5
    }
}
