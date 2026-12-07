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
    /// - Note: This library targets public-input signature verification only. While this helper
    ///   expresses branch-free intent at the Swift source level (used by `Scalar`), Stage 4 field
    ///   and multi-scalar verification paths intentionally use variable-time fast paths, and no
    ///   LLVM assembly constant-time audit has been performed for secret data. See `docs/security.md`.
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
    @inline(__always)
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

    /// Computes the exact 768-bit square `x * x` using 21 `multipliedFullWidth` operations
    /// (15 off-diagonal products doubled + 6 diagonal squares) instead of 36.
    @inline(__always)
    static func squareFull(_ x: UInt384Limbs) -> UInt768Limbs {
        // Off-diagonal upper triangle T = sum_{0 <= i < j <= 5} x_i * x_j * 2^(64*(i+j)).
        // Row i = 0 (j = 1..5) -> t1..t6
        let (t1, r0c0) = mac(0, x.l0, x.l1, 0)
        let (t2, r0c1) = mac(0, x.l0, x.l2, r0c0)
        var (t3, r0c2) = mac(0, x.l0, x.l3, r0c1)
        var (t4, r0c3) = mac(0, x.l0, x.l4, r0c2)
        var (t5, r0c4) = mac(0, x.l0, x.l5, r0c3)
        var t6 = r0c4

        // Row i = 1 (j = 2..5) -> t3..t7
        let r1c0: UInt64
        let r1c1: UInt64
        let r1c2: UInt64
        let r1c3: UInt64
        (t3, r1c0) = mac(t3, x.l1, x.l2, 0)
        (t4, r1c1) = mac(t4, x.l1, x.l3, r1c0)
        (t5, r1c2) = mac(t5, x.l1, x.l4, r1c1)
        (t6, r1c3) = mac(t6, x.l1, x.l5, r1c2)
        var t7 = r1c3

        // Row i = 2 (j = 3..5) -> t5..t8
        let r2c0: UInt64
        let r2c1: UInt64
        let r2c2: UInt64
        (t5, r2c0) = mac(t5, x.l2, x.l3, 0)
        (t6, r2c1) = mac(t6, x.l2, x.l4, r2c0)
        (t7, r2c2) = mac(t7, x.l2, x.l5, r2c1)
        var t8 = r2c2

        // Row i = 3 (j = 4..5) -> t7..t9
        let r3c0: UInt64
        let r3c1: UInt64
        (t7, r3c0) = mac(t7, x.l3, x.l4, 0)
        (t8, r3c1) = mac(t8, x.l3, x.l5, r3c0)
        var t9 = r3c1

        // Row i = 4 (j = 5) -> t9..t10
        let t10: UInt64
        (t9, t10) = mac(t9, x.l4, x.l5, 0)

        // Double the off-diagonal sum: 2 * T -> w1..w11 (w0 = 0).
        var w1 = t1 << 1
        var w2 = (t2 << 1) | (t1 >> 63)
        var w3 = (t3 << 1) | (t2 >> 63)
        var w4 = (t4 << 1) | (t3 >> 63)
        var w5 = (t5 << 1) | (t4 >> 63)
        var w6 = (t6 << 1) | (t5 >> 63)
        var w7 = (t7 << 1) | (t6 >> 63)
        var w8 = (t8 << 1) | (t7 >> 63)
        var w9 = (t9 << 1) | (t8 >> 63)
        var w10 = (t10 << 1) | (t9 >> 63)
        var w11 = t10 >> 63

        // Add the 6 diagonal squares x_i^2 * 2^(128*i).
        let d0 = x.l0.multipliedFullWidth(by: x.l0)
        let w0 = d0.low
        var carry: UInt64
        (w1, carry) = adc(w1, d0.high, 0)

        let d1 = x.l1.multipliedFullWidth(by: x.l1)
        (w2, carry) = adc(w2, d1.low, carry)
        (w3, carry) = adc(w3, d1.high, carry)

        let d2 = x.l2.multipliedFullWidth(by: x.l2)
        (w4, carry) = adc(w4, d2.low, carry)
        (w5, carry) = adc(w5, d2.high, carry)

        let d3 = x.l3.multipliedFullWidth(by: x.l3)
        (w6, carry) = adc(w6, d3.low, carry)
        (w7, carry) = adc(w7, d3.high, carry)

        let d4 = x.l4.multipliedFullWidth(by: x.l4)
        (w8, carry) = adc(w8, d4.low, carry)
        (w9, carry) = adc(w9, d4.high, carry)

        let d5 = x.l5.multipliedFullWidth(by: x.l5)
        (w10, carry) = adc(w10, d5.low, carry)
        (w11, carry) = adc(w11, d5.high, carry)
        assert(carry == 0)

        return UInt768Limbs(
            w0: w0,
            w1: w1,
            w2: w2,
            w3: w3,
            w4: w4,
            w5: w5,
            w6: w6,
            w7: w7,
            w8: w8,
            w9: w9,
            w10: w10,
            w11: w11
        )
    }

    @inline(__always)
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
