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

/// Zero-cost carry/borrow kernel allowing ``LimbArithmetic`` to share a single multi-precision
/// implementation between Stage 4 public-verification fast paths (``FastLimbCarryKernel``, hardware
/// overflow flags) and Stage 5 constant-time signing (``CTLimbCarryKernel``, pure bitwise carries
/// audited for `0/0` conditional branches in Release WMO disassembly).
protocol LimbCarryKernel {
    @inline(__always)
    static func adc(_ a: UInt64, _ b: UInt64, _ carryIn: UInt64) -> (sum: UInt64, carryOut: UInt64)
    @inline(__always)
    static func sbb(_ a: UInt64, _ b: UInt64, _ borrowIn: UInt64) -> (diff: UInt64, borrowOut: UInt64)
    @inline(__always)
    static func mac(_ acc: UInt64, _ a: UInt64, _ b: UInt64, _ carryIn: UInt64) -> (lo: UInt64, hi: UInt64)
}

/// Hardware overflow-reporting carry kernel for Stage 4 public verification paths.
enum FastLimbCarryKernel: LimbCarryKernel {
    @inline(__always)
    static func adc(_ a: UInt64, _ b: UInt64, _ carryIn: UInt64) -> (sum: UInt64, carryOut: UInt64) {
        let (sum1, overflow1) = a.addingReportingOverflow(b)
        let (sum2, overflow2) = sum1.addingReportingOverflow(carryIn)
        let carryOut: UInt64 = (overflow1 ? 1 : 0) &+ (overflow2 ? 1 : 0)
        return (sum2, carryOut)
    }

    @inline(__always)
    static func sbb(_ a: UInt64, _ b: UInt64, _ borrowIn: UInt64) -> (diff: UInt64, borrowOut: UInt64) {
        let (diff1, borrow1) = a.subtractingReportingOverflow(b)
        let (diff2, borrow2) = diff1.subtractingReportingOverflow(borrowIn)
        let borrowOut: UInt64 = (borrow1 ? 1 : 0) &+ (borrow2 ? 1 : 0)
        return (diff2, borrowOut)
    }

    @inline(__always)
    static func mac(_ acc: UInt64, _ a: UInt64, _ b: UInt64, _ carryIn: UInt64) -> (lo: UInt64, hi: UInt64) {
        let product = a.multipliedFullWidth(by: b)
        let (lo1, carry1) = product.low.addingReportingOverflow(acc)
        let (lo2, carry2) = lo1.addingReportingOverflow(carryIn)
        let hi = product.high &+ (carry1 ? 1 : 0) &+ (carry2 ? 1 : 0)
        return (lo2, hi)
    }
}

/// Pure bitwise branch-free carry kernel for Stage 5 constant-time signing (zero `Bool` predicates
/// that LLVM can convert into carry/borrow branches).
enum CTLimbCarryKernel: LimbCarryKernel {
    @inline(__always)
    static func adc(_ a: UInt64, _ b: UInt64, _ carryIn: UInt64) -> (sum: UInt64, carryOut: UInt64) {
        let s1 = a &+ b
        let c1 = ((a & b) | ((a | b) & ~s1)) >> 63
        let s2 = s1 &+ carryIn
        let c2 = (s1 & ~s2) >> 63
        return (s2, c1 &+ c2)
    }

    @inline(__always)
    static func sbb(_ a: UInt64, _ b: UInt64, _ borrowIn: UInt64) -> (diff: UInt64, borrowOut: UInt64) {
        let d1 = a &- b
        let b1 = ((~a & b) | (~(a ^ b) & d1)) >> 63
        let d2 = d1 &- borrowIn
        let b2 = (~d1 & d2) >> 63
        return (d2, b1 &+ b2)
    }

    @inline(__always)
    static func mac(_ acc: UInt64, _ a: UInt64, _ b: UInt64, _ carryIn: UInt64) -> (lo: UInt64, hi: UInt64) {
        let product = a.multipliedFullWidth(by: b)
        let lo1 = product.low &+ acc
        let c1 = ((product.low & acc) | ((product.low | acc) & ~lo1)) >> 63
        let lo2 = lo1 &+ carryIn
        let c2 = ((lo1 & carryIn) | ((lo1 | carryIn) & ~lo2)) >> 63
        return (lo2, product.high &+ c1 &+ c2)
    }
}

/// Pure Swift standard-library multi-precision limb arithmetic primitives (`6 x UInt64`).
enum LimbArithmetic {
    /// Adds `a + b + carryIn` (`carryIn <= 1`) using ``FastLimbCarryKernel``.
    @inline(__always)
    static func adc(_ a: UInt64, _ b: UInt64, _ carryIn: UInt64) -> (sum: UInt64, carryOut: UInt64) {
        FastLimbCarryKernel.adc(a, b, carryIn)
    }

    /// Subtracts `a - b - borrowIn` (`borrowIn <= 1`) using ``FastLimbCarryKernel``.
    @inline(__always)
    static func sbb(_ a: UInt64, _ b: UInt64, _ borrowIn: UInt64) -> (diff: UInt64, borrowOut: UInt64) {
        FastLimbCarryKernel.sbb(a, b, borrowIn)
    }

    /// Computes exact 128-bit `acc + a * b + carryIn` using ``FastLimbCarryKernel``.
    @inline(__always)
    static func mac(_ acc: UInt64, _ a: UInt64, _ b: UInt64, _ carryIn: UInt64) -> (lo: UInt64, hi: UInt64) {
        FastLimbCarryKernel.mac(acc, a, b, carryIn)
    }

    /// Computes `lhs + rhs` over six limbs using the specified ``LimbCarryKernel``.
    @inline(__always)
    static func add<K: LimbCarryKernel>(
        _ lhs: UInt384Limbs,
        _ rhs: UInt384Limbs,
        using _: K.Type
    ) -> (sum: UInt384Limbs, carryOut: UInt64) {
        let (r0, c0) = K.adc(lhs.l0, rhs.l0, 0)
        let (r1, c1) = K.adc(lhs.l1, rhs.l1, c0)
        let (r2, c2) = K.adc(lhs.l2, rhs.l2, c1)
        let (r3, c3) = K.adc(lhs.l3, rhs.l3, c2)
        let (r4, c4) = K.adc(lhs.l4, rhs.l4, c3)
        let (r5, c5) = K.adc(lhs.l5, rhs.l5, c4)
        return (UInt384Limbs(l0: r0, l1: r1, l2: r2, l3: r3, l4: r4, l5: r5), c5)
    }

    /// Computes `lhs + rhs` over six limbs using ``FastLimbCarryKernel``.
    @inline(__always)
    static func add(_ lhs: UInt384Limbs, _ rhs: UInt384Limbs) -> (sum: UInt384Limbs, carryOut: UInt64) {
        add(lhs, rhs, using: FastLimbCarryKernel.self)
    }

    /// Computes `lhs - rhs` over six limbs using the specified ``LimbCarryKernel``.
    @inline(__always)
    static func subtract<K: LimbCarryKernel>(
        _ lhs: UInt384Limbs,
        _ rhs: UInt384Limbs,
        using _: K.Type
    ) -> (diff: UInt384Limbs, borrowOut: UInt64) {
        let (r0, b0) = K.sbb(lhs.l0, rhs.l0, 0)
        let (r1, b1) = K.sbb(lhs.l1, rhs.l1, b0)
        let (r2, b2) = K.sbb(lhs.l2, rhs.l2, b1)
        let (r3, b3) = K.sbb(lhs.l3, rhs.l3, b2)
        let (r4, b4) = K.sbb(lhs.l4, rhs.l4, b3)
        let (r5, b5) = K.sbb(lhs.l5, rhs.l5, b4)
        return (UInt384Limbs(l0: r0, l1: r1, l2: r2, l3: r3, l4: r4, l5: r5), b5)
    }

    /// Computes `lhs - rhs` over six limbs using ``FastLimbCarryKernel``.
    @inline(__always)
    static func subtract(_ lhs: UInt384Limbs, _ rhs: UInt384Limbs) -> (diff: UInt384Limbs, borrowOut: UInt64) {
        subtract(lhs, rhs, using: FastLimbCarryKernel.self)
    }

    /// Branch-free 1-bit left shift returning `(limbs << 1, carryOut)`.
    @inline(__always)
    static func shiftLeftBy1(_ limbs: UInt384Limbs) -> (shifted: UInt384Limbs, carryOut: UInt64) {
        let shifted = UInt384Limbs(
            l0: limbs.l0 << 1,
            l1: (limbs.l1 << 1) | (limbs.l0 >> 63),
            l2: (limbs.l2 << 1) | (limbs.l1 >> 63),
            l3: (limbs.l3 << 1) | (limbs.l2 >> 63),
            l4: (limbs.l4 << 1) | (limbs.l3 >> 63),
            l5: (limbs.l5 << 1) | (limbs.l4 >> 63)
        )
        return (shifted, limbs.l5 >> 63)
    }

    /// Branch-free 3-bit left shift returning `(limbs << 3, topBits)`.
    @inline(__always)
    static func shiftLeftBy3(_ limbs: UInt384Limbs) -> (shifted: UInt384Limbs, topBits: UInt64) {
        let shifted = UInt384Limbs(
            l0: limbs.l0 << 3,
            l1: (limbs.l1 << 3) | (limbs.l0 >> 61),
            l2: (limbs.l2 << 3) | (limbs.l1 >> 61),
            l3: (limbs.l3 << 3) | (limbs.l2 >> 61),
            l4: (limbs.l4 << 3) | (limbs.l3 >> 61),
            l5: (limbs.l5 << 3) | (limbs.l4 >> 61)
        )
        return (shifted, limbs.l5 >> 61)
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

    /// Multiplies `lhs` by a single 64-bit word `multiplier` using the specified ``LimbCarryKernel``.
    @inline(__always)
    static func multiplyByWord<K: LimbCarryKernel>(
        _ lhs: UInt384Limbs,
        _ multiplier: UInt64,
        using _: K.Type
    ) -> (low: UInt384Limbs, highWord: UInt64) {
        let (r0, c0) = K.mac(0, lhs.l0, multiplier, 0)
        let (r1, c1) = K.mac(0, lhs.l1, multiplier, c0)
        let (r2, c2) = K.mac(0, lhs.l2, multiplier, c1)
        let (r3, c3) = K.mac(0, lhs.l3, multiplier, c2)
        let (r4, c4) = K.mac(0, lhs.l4, multiplier, c3)
        let (r5, c5) = K.mac(0, lhs.l5, multiplier, c4)
        return (UInt384Limbs(l0: r0, l1: r1, l2: r2, l3: r3, l4: r4, l5: r5), c5)
    }

    /// Multiplies `lhs` by a single 64-bit word `multiplier` using ``FastLimbCarryKernel``.
    @inline(__always)
    static func multiplyByWord(
        _ lhs: UInt384Limbs,
        _ multiplier: UInt64
    ) -> (low: UInt384Limbs, highWord: UInt64) {
        multiplyByWord(lhs, multiplier, using: FastLimbCarryKernel.self)
    }

    /// Multiplies two 384-bit integers (`lhs * rhs`) into an exact 768-bit product using `K`.
    @inline(__always)
    static func multiplyFull<K: LimbCarryKernel>(
        _ lhs: UInt384Limbs,
        _ rhs: UInt384Limbs,
        using _: K.Type
    ) -> UInt768Limbs {
        var out = UInt768Limbs.zero

        // Row 0: lhs.l0 * rhs -> w0..w6
        let r0 = multiplyByWord(rhs, lhs.l0, using: K.self)
        out.w0 = r0.low.l0
        out.w1 = r0.low.l1
        out.w2 = r0.low.l2
        out.w3 = r0.low.l3
        out.w4 = r0.low.l4
        out.w5 = r0.low.l5
        out.w6 = r0.highWord

        // Row 1: lhs.l1 * rhs -> w1..w7
        var row = (out.w1, out.w2, out.w3, out.w4, out.w5, out.w6)
        out.w7 = accumulateRow(factor: lhs.l1, rhs: rhs, into: &row, using: K.self)
        out.w1 = row.0

        // Row 2: lhs.l2 * rhs -> w2..w8
        row = (row.1, row.2, row.3, row.4, row.5, out.w7)
        out.w8 = accumulateRow(factor: lhs.l2, rhs: rhs, into: &row, using: K.self)
        out.w2 = row.0

        // Row 3: lhs.l3 * rhs -> w3..w9
        row = (row.1, row.2, row.3, row.4, row.5, out.w8)
        out.w9 = accumulateRow(factor: lhs.l3, rhs: rhs, into: &row, using: K.self)
        out.w3 = row.0

        // Row 4: lhs.l4 * rhs -> w4..w10
        row = (row.1, row.2, row.3, row.4, row.5, out.w9)
        out.w10 = accumulateRow(factor: lhs.l4, rhs: rhs, into: &row, using: K.self)
        out.w4 = row.0

        // Row 5: lhs.l5 * rhs -> w5..w11
        row = (row.1, row.2, row.3, row.4, row.5, out.w10)
        out.w11 = accumulateRow(factor: lhs.l5, rhs: rhs, into: &row, using: K.self)
        out.w5 = row.0
        out.w6 = row.1
        out.w7 = row.2
        out.w8 = row.3
        out.w9 = row.4
        out.w10 = row.5

        return out
    }

    /// Multiplies two 384-bit integers (`lhs * rhs`) using ``FastLimbCarryKernel``.
    @inline(__always)
    static func multiplyFull(_ lhs: UInt384Limbs, _ rhs: UInt384Limbs) -> UInt768Limbs {
        multiplyFull(lhs, rhs, using: FastLimbCarryKernel.self)
    }

    /// Computes the exact 768-bit square `x * x` using 21 `multipliedFullWidth` operations and `K`.
    @inline(__always)
    static func squareFull<K: LimbCarryKernel>(_ x: UInt384Limbs, using _: K.Type) -> UInt768Limbs {
        // Off-diagonal upper triangle T = sum_{0 <= i < j <= 5} x_i * x_j * 2^(64*(i+j)).
        let (t1, r0c0) = K.mac(0, x.l0, x.l1, 0)
        let (t2, r0c1) = K.mac(0, x.l0, x.l2, r0c0)
        var (t3, r0c2) = K.mac(0, x.l0, x.l3, r0c1)
        var (t4, r0c3) = K.mac(0, x.l0, x.l4, r0c2)
        var (t5, r0c4) = K.mac(0, x.l0, x.l5, r0c3)
        var t6 = r0c4

        let r1c0: UInt64
        let r1c1: UInt64
        let r1c2: UInt64
        let r1c3: UInt64
        (t3, r1c0) = K.mac(t3, x.l1, x.l2, 0)
        (t4, r1c1) = K.mac(t4, x.l1, x.l3, r1c0)
        (t5, r1c2) = K.mac(t5, x.l1, x.l4, r1c1)
        (t6, r1c3) = K.mac(t6, x.l1, x.l5, r1c2)
        var t7 = r1c3

        let r2c0: UInt64
        let r2c1: UInt64
        let r2c2: UInt64
        (t5, r2c0) = K.mac(t5, x.l2, x.l3, 0)
        (t6, r2c1) = K.mac(t6, x.l2, x.l4, r2c0)
        (t7, r2c2) = K.mac(t7, x.l2, x.l5, r2c1)
        var t8 = r2c2

        let r3c0: UInt64
        let r3c1: UInt64
        (t7, r3c0) = K.mac(t7, x.l3, x.l4, 0)
        (t8, r3c1) = K.mac(t8, x.l3, x.l5, r3c0)
        var t9 = r3c1

        let t10: UInt64
        (t9, t10) = K.mac(t9, x.l4, x.l5, 0)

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

        let d0 = x.l0.multipliedFullWidth(by: x.l0)
        let w0 = d0.low
        var carry: UInt64
        (w1, carry) = K.adc(w1, d0.high, 0)

        let d1 = x.l1.multipliedFullWidth(by: x.l1)
        (w2, carry) = K.adc(w2, d1.low, carry)
        (w3, carry) = K.adc(w3, d1.high, carry)

        let d2 = x.l2.multipliedFullWidth(by: x.l2)
        (w4, carry) = K.adc(w4, d2.low, carry)
        (w5, carry) = K.adc(w5, d2.high, carry)

        let d3 = x.l3.multipliedFullWidth(by: x.l3)
        (w6, carry) = K.adc(w6, d3.low, carry)
        (w7, carry) = K.adc(w7, d3.high, carry)

        let d4 = x.l4.multipliedFullWidth(by: x.l4)
        (w8, carry) = K.adc(w8, d4.low, carry)
        (w9, carry) = K.adc(w9, d4.high, carry)

        let d5 = x.l5.multipliedFullWidth(by: x.l5)
        (w10, carry) = K.adc(w10, d5.low, carry)
        (w11, carry) = K.adc(w11, d5.high, carry)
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

    /// Computes the exact 768-bit square `x * x` using ``FastLimbCarryKernel``.
    @inline(__always)
    static func squareFull(_ x: UInt384Limbs) -> UInt768Limbs {
        squareFull(x, using: FastLimbCarryKernel.self)
    }

    @inline(__always)
    private static func accumulateRow<K: LimbCarryKernel>(
        factor: UInt64,
        rhs: UInt384Limbs,
        into w: inout (UInt64, UInt64, UInt64, UInt64, UInt64, UInt64),
        using _: K.Type
    ) -> UInt64 {
        let (n0, c0) = K.mac(w.0, factor, rhs.l0, 0)
        let (n1, c1) = K.mac(w.1, factor, rhs.l1, c0)
        let (n2, c2) = K.mac(w.2, factor, rhs.l2, c1)
        let (n3, c3) = K.mac(w.3, factor, rhs.l3, c2)
        let (n4, c4) = K.mac(w.4, factor, rhs.l4, c3)
        let (n5, c5) = K.mac(w.5, factor, rhs.l5, c4)
        w = (n0, n1, n2, n3, n4, n5)
        return c5
    }
}
