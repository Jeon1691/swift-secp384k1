// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

/// Pure-Swift constant-time bitwise mask and compiler optimization barrier primitives (Stage 5).
///
/// All predicates produce all-`1` (`0xffff_ffff_ffff_ffff`) or all-`0` (`0`) `UInt64` masks without
/// secret-dependent branches. ``barrier(_:)`` is marked `@_optimize(none) @inline(never)` so LLVM
/// under `-O -whole-module-optimization` cannot propagate mask ranges or convert bitwise selects
/// into secret-dependent branches.
enum CTMask {
    /// Compiler optimization barrier preventing LLVM from folding or branching on `value`.
    @_optimize(none)
    @inline(never)
    static func barrier(_ value: UInt64) -> UInt64 {
        value
    }

    /// Returns `0xffff_ffff_ffff_ffff` if `(bit & 1) == 1`, else `0`.
    @inline(__always)
    static func fromBit(_ bit: UInt64) -> UInt64 {
        barrier(0 &- (bit & 1))
    }

    /// Returns `0xffff_ffff_ffff_ffff` if `x != 0`, else `0`, without branches.
    @inline(__always)
    static func fromNonZero(_ x: UInt64) -> UInt64 {
        let nonZeroSign = x | (0 &- x)
        let mask = UInt64(bitPattern: Int64(bitPattern: nonZeroSign) >> 63)
        return barrier(mask)
    }

    /// Returns `0xffff_ffff_ffff_ffff` if `x == 0`, else `0`, without branches.
    @inline(__always)
    static func fromZero(_ x: UInt64) -> UInt64 {
        ~fromNonZero(x)
    }

    /// Returns `0xffff_ffff_ffff_ffff` if `lhs == rhs`, else `0`, without branches.
    @inline(__always)
    static func fromEqual(_ lhs: UInt64, _ rhs: UInt64) -> UInt64 {
        fromZero(lhs ^ rhs)
    }

    /// Branch-free conditional selection on 64-bit words: returns `whenAllOnes` if `mask == ~0`,
    /// else `whenZero` if `mask == 0`.
    @inline(__always)
    static func select(mask: UInt64, _ whenAllOnes: UInt64, _ whenZero: UInt64) -> UInt64 {
        whenZero ^ ((whenAllOnes ^ whenZero) & mask)
    }

    /// Branch-free conditional selection on 6-limb integers.
    @inline(__always)
    static func selectLimbs(
        mask: UInt64,
        _ whenAllOnes: UInt384Limbs,
        _ whenZero: UInt384Limbs
    ) -> UInt384Limbs {
        UInt384Limbs(
            l0: select(mask: mask, whenAllOnes.l0, whenZero.l0),
            l1: select(mask: mask, whenAllOnes.l1, whenZero.l1),
            l2: select(mask: mask, whenAllOnes.l2, whenZero.l2),
            l3: select(mask: mask, whenAllOnes.l3, whenZero.l3),
            l4: select(mask: mask, whenAllOnes.l4, whenZero.l4),
            l5: select(mask: mask, whenAllOnes.l5, whenZero.l5)
        )
    }

    /// Returns `~0` if all six limbs of `x` are zero, else `0`.
    @inline(__always)
    static func limbsIsZeroMask(_ x: UInt384Limbs) -> UInt64 {
        fromZero(x.l0 | x.l1 | x.l2 | x.l3 | x.l4 | x.l5)
    }

    /// Returns `~0` if `lhs == rhs` across all six limbs, else `0`.
    @inline(__always)
    static func limbsEqualMask(_ lhs: UInt384Limbs, _ rhs: UInt384Limbs) -> UInt64 {
        let diff =
            (lhs.l0 ^ rhs.l0)
            | (lhs.l1 ^ rhs.l1)
            | (lhs.l2 ^ rhs.l2)
            | (lhs.l3 ^ rhs.l3)
            | (lhs.l4 ^ rhs.l4)
            | (lhs.l5 ^ rhs.l5)
        return fromZero(diff)
    }

    /// Returns `~0` if `lhs < rhs` as unsigned 384-bit integers, else `0`, without branches.
    @inline(__always)
    static func limbsLessThanMask(_ lhs: UInt384Limbs, _ rhs: UInt384Limbs) -> UInt64 {
        let (_, borrow) = CTLimbArithmetic.subtract(lhs, rhs)
        return fromBit(borrow)
    }

    /// Constant-time equality over equal-length byte buffers (no early exit on mismatch).
    @inline(never)
    static func bytesEqualCT(_ lhs: UnsafeBufferPointer<UInt8>, _ rhs: UnsafeBufferPointer<UInt8>) -> Bool {
        guard lhs.count == rhs.count else {
            return false
        }
        var diff: UInt64 = 0
        for index in 0..<lhs.count {
            diff |= UInt64(lhs[index] ^ rhs[index])
        }
        return fromZero(diff) != 0
    }
}

/// Pure-Swift explicit secret erasure preventing LLVM dead-store elimination without C imports.
enum CTZeroizer {
    /// Overwrites `count` bytes starting at `pointer` with zeros in a non-optimizable byte loop
    /// using raw-memory `storeBytes` (legal across any trivial/POD memory binding under Swift's
    /// strict aliasing model without rebinding typed pointers).
    @_optimize(none)
    @inline(never)
    static func zeroize(_ pointer: UnsafeMutableRawPointer, count: Int) {
        var index = 0
        while index < count {
            pointer.storeBytes(of: UInt8(0), toByteOffset: index, as: UInt8.self)
            index &+= 1
        }
    }

    /// Overwrites every byte in `buffer` with zeros.
    @inline(__always)
    static func zeroize(_ buffer: UnsafeMutableRawBufferPointer) {
        guard let base = buffer.baseAddress, buffer.count > 0 else {
            return
        }
        zeroize(base, count: buffer.count)
    }

    /// Overwrites every byte of a uniquely owned mutable `[UInt8]` buffer in place.
    ///
    /// Note: Swift arrays use copy-on-write; callers must own `bytes` uniquely (never pass a
    /// shared alias of a caller-owned array, which would copy-on-write and leave the original intact).
    @inline(__always)
    static func zeroize(_ bytes: inout [UInt8]) {
        bytes.withUnsafeMutableBytes { raw in
            zeroize(raw)
        }
    }

    /// Overwrites the in-memory representation of a trivial POD value-type variable (`UInt64`,
    /// `UInt384Limbs`, `CTScalar`, `CTFieldElement`, `CTProjectivePoint`, etc.) with zeros.
    @inline(__always)
    static func zeroize<T>(_ value: inout T) {
        precondition(_isPOD(T.self), "CTZeroizer.zeroize<T> requires a trivial POD type")
        withUnsafeMutableBytes(of: &value) { raw in
            zeroize(raw)
        }
    }
}

/// Strictly branch-free 6×64-bit limb arithmetic for Stage 5 constant-time signing.
///
/// Computes carries and borrows via pure bitwise arithmetic (no `Bool` predicates or
/// `addingReportingOverflow` / `subtractingReportingOverflow` that LLVM can convert into
/// data-dependent `tbz`/`cbz` carry branches).
enum CTLimbArithmetic {
    /// Branch-free `a + b + carryIn` (`carryIn in {0, 1}`) returning `(sum, carryOut)`.
    @inline(__always)
    static func adc(_ a: UInt64, _ b: UInt64, _ carryIn: UInt64) -> (sum: UInt64, carryOut: UInt64) {
        let s1 = a &+ b
        let c1 = ((a & b) | ((a | b) & ~s1)) >> 63
        let s2 = s1 &+ carryIn
        let c2 = (s1 & ~s2) >> 63
        return (s2, c1 &+ c2)
    }

    /// Branch-free `a - b - borrowIn` (`borrowIn in {0, 1}`) returning `(diff, borrowOut)`.
    @inline(__always)
    static func sbb(_ a: UInt64, _ b: UInt64, _ borrowIn: UInt64) -> (diff: UInt64, borrowOut: UInt64) {
        let d1 = a &- b
        let b1 = ((~a & b) | (~(a ^ b) & d1)) >> 63
        let d2 = d1 &- borrowIn
        let b2 = (~d1 & d2) >> 63
        return (d2, b1 &+ b2)
    }

    /// Branch-free exact 128-bit `acc + a * b + carryIn` returning `(lo, hi)`.
    @inline(__always)
    static func mac(_ acc: UInt64, _ a: UInt64, _ b: UInt64, _ carryIn: UInt64) -> (lo: UInt64, hi: UInt64) {
        let product = a.multipliedFullWidth(by: b)
        let lo1 = product.low &+ acc
        let c1 = ((product.low & acc) | ((product.low | acc) & ~lo1)) >> 63
        let lo2 = lo1 &+ carryIn
        let c2 = ((lo1 & carryIn) | ((lo1 | carryIn) & ~lo2)) >> 63
        return (lo2, product.high &+ c1 &+ c2)
    }

    /// Branch-free 6-limb addition returning `(sum, carryOut)`.
    @inline(never)
    static func add(_ lhs: UInt384Limbs, _ rhs: UInt384Limbs) -> (sum: UInt384Limbs, carryOut: UInt64) {
        let (r0, c0) = adc(lhs.l0, rhs.l0, 0)
        let (r1, c1) = adc(lhs.l1, rhs.l1, c0)
        let (r2, c2) = adc(lhs.l2, rhs.l2, c1)
        let (r3, c3) = adc(lhs.l3, rhs.l3, c2)
        let (r4, c4) = adc(lhs.l4, rhs.l4, c3)
        let (r5, c5) = adc(lhs.l5, rhs.l5, c4)
        return (UInt384Limbs(l0: r0, l1: r1, l2: r2, l3: r3, l4: r4, l5: r5), c5)
    }

    /// Branch-free 6-limb subtraction returning `(diff, borrowOut)`.
    @inline(never)
    static func subtract(_ lhs: UInt384Limbs, _ rhs: UInt384Limbs) -> (diff: UInt384Limbs, borrowOut: UInt64) {
        let (r0, b0) = sbb(lhs.l0, rhs.l0, 0)
        let (r1, b1) = sbb(lhs.l1, rhs.l1, b0)
        let (r2, b2) = sbb(lhs.l2, rhs.l2, b1)
        let (r3, b3) = sbb(lhs.l3, rhs.l3, b2)
        let (r4, b4) = sbb(lhs.l4, rhs.l4, b3)
        let (r5, b5) = sbb(lhs.l5, rhs.l5, b4)
        return (UInt384Limbs(l0: r0, l1: r1, l2: r2, l3: r3, l4: r4, l5: r5), b5)
    }

    /// Branch-free 6-limb × 1-word multiplication.
    @inline(never)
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

    /// Branch-free exact 768-bit product `lhs * rhs`.
    @inline(__always)
    static func multiplyFull(_ lhs: UInt384Limbs, _ rhs: UInt384Limbs) -> UInt768Limbs {
        var out = UInt768Limbs.zero
        let r0 = multiplyByWord(rhs, lhs.l0)
        out.w0 = r0.low.l0
        out.w1 = r0.low.l1
        out.w2 = r0.low.l2
        out.w3 = r0.low.l3
        out.w4 = r0.low.l4
        out.w5 = r0.low.l5
        out.w6 = r0.highWord

        var row = (out.w1, out.w2, out.w3, out.w4, out.w5, out.w6)
        out.w7 = accumulateRow(factor: lhs.l1, rhs: rhs, into: &row)
        out.w1 = row.0

        row = (row.1, row.2, row.3, row.4, row.5, out.w7)
        out.w8 = accumulateRow(factor: lhs.l2, rhs: rhs, into: &row)
        out.w2 = row.0

        row = (row.1, row.2, row.3, row.4, row.5, out.w8)
        out.w9 = accumulateRow(factor: lhs.l3, rhs: rhs, into: &row)
        out.w3 = row.0

        row = (row.1, row.2, row.3, row.4, row.5, out.w9)
        out.w10 = accumulateRow(factor: lhs.l4, rhs: rhs, into: &row)
        out.w4 = row.0

        row = (row.1, row.2, row.3, row.4, row.5, out.w10)
        out.w11 = accumulateRow(factor: lhs.l5, rhs: rhs, into: &row)
        out.w5 = row.0
        out.w6 = row.1
        out.w7 = row.2
        out.w8 = row.3
        out.w9 = row.4
        out.w10 = row.5
        return out
    }

    /// Branch-free exact 768-bit square `x * x` using 21 `multipliedFullWidth` operations.
    @inline(__always)
    static func squareFull(_ x: UInt384Limbs) -> UInt768Limbs {
        let (t1, r0c0) = mac(0, x.l0, x.l1, 0)
        let (t2, r0c1) = mac(0, x.l0, x.l2, r0c0)
        var (t3, r0c2) = mac(0, x.l0, x.l3, r0c1)
        var (t4, r0c3) = mac(0, x.l0, x.l4, r0c2)
        var (t5, r0c4) = mac(0, x.l0, x.l5, r0c3)
        var t6 = r0c4

        let r1c0: UInt64
        let r1c1: UInt64
        let r1c2: UInt64
        let r1c3: UInt64
        (t3, r1c0) = mac(t3, x.l1, x.l2, 0)
        (t4, r1c1) = mac(t4, x.l1, x.l3, r1c0)
        (t5, r1c2) = mac(t5, x.l1, x.l4, r1c1)
        (t6, r1c3) = mac(t6, x.l1, x.l5, r1c2)
        var t7 = r1c3

        let r2c0: UInt64
        let r2c1: UInt64
        let r2c2: UInt64
        (t5, r2c0) = mac(t5, x.l2, x.l3, 0)
        (t6, r2c1) = mac(t6, x.l2, x.l4, r2c0)
        (t7, r2c2) = mac(t7, x.l2, x.l5, r2c1)
        var t8 = r2c2

        let r3c0: UInt64
        let r3c1: UInt64
        (t7, r3c0) = mac(t7, x.l3, x.l4, 0)
        (t8, r3c1) = mac(t8, x.l3, x.l5, r3c0)
        var t9 = r3c1

        let t10: UInt64
        (t9, t10) = mac(t9, x.l4, x.l5, 0)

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
        into w: inout (UInt64, UInt64, UInt64, UInt64, UInt64, UInt64)
    ) -> UInt64 {
        let (n0, c0) = mac(w.0, factor, rhs.l0, 0)
        let (n1, c1) = mac(w.1, factor, rhs.l1, c0)
        let (n2, c2) = mac(w.2, factor, rhs.l2, c1)
        let (n3, c3) = mac(w.3, factor, rhs.l3, c2)
        let (n4, c4) = mac(w.4, factor, rhs.l4, c3)
        let (n5, c5) = mac(w.5, factor, rhs.l5, c4)
        w = (n0, n1, n2, n3, n4, n5)
        return c5
    }
}

/// Dedicated constant-time canonical prime-field element modulo `p = 2^384 - c` (Stage 5).
///
/// Strictly isolated from Stage 4's variable-time ``FieldElement`` verification paths:
/// - Zero carry/borrow fast-path branches (every reduction unconditionally computes and mask-selects)
/// - Constant-time Fermat inversion (`self^(p - 2) mod p`) driven solely by public curve constants
/// - Intentionally omits `Hashable` and variable-time `==` to prevent accidental secret leakage
struct CTFieldElement<Profile: Secp384k1Profile>: Sendable {
    var limbs: UInt384Limbs

    static var zero: Self {
        Self(canonical: UInt384Limbs(l0: 0, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0))
    }

    static var one: Self {
        Self(canonical: UInt384Limbs(l0: 1, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0))
    }

    static var generatorX: Self {
        Self(canonical: Profile.arithmetic.generatorX)
    }

    static var generatorY: Self {
        Self(canonical: Profile.arithmetic.generatorY)
    }

    private static var foldConstantLimbs: UInt384Limbs {
        UInt384Limbs(l0: Profile.arithmetic.fieldFoldConstant, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)
    }

    init(canonical limbs: UInt384Limbs) {
        assert(CTMask.limbsLessThanMask(limbs, Profile.arithmetic.fieldModulus) != 0)
        self.limbs = limbs
    }

    init(_ small: UInt64) {
        self.limbs = UInt384Limbs(l0: small, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)
    }

    /// Converts to public ``FieldElement`` after secret computation completes (e.g. final `R.x` or `P.x`).
    var publicFieldElement: FieldElement<Profile> {
        FieldElement<Profile>(canonical: limbs)
    }

    /// Returns `~0` if `self` is odd (`(l0 & 1) == 1`), else `0`.
    @inline(__always)
    func isOddMask() -> UInt64 {
        CTMask.fromBit(limbs.l0 & 1)
    }

    /// Returns `~0` if `self == 0`, else `0`.
    @inline(__always)
    func isZeroMask() -> UInt64 {
        CTMask.limbsIsZeroMask(limbs)
    }

    /// Returns `~0` if `self == other`, else `0`.
    @inline(__always)
    func equalsMask(_ other: Self) -> UInt64 {
        CTMask.limbsEqualMask(limbs, other.limbs)
    }

    /// Selects `whenAllOnes` if `mask == ~0`, else `whenZero` if `mask == 0`.
    @inline(__always)
    static func conditionalSelect(mask: UInt64, _ whenAllOnes: Self, _ whenZero: Self) -> Self {
        Self(canonical: CTMask.selectLimbs(mask: mask, whenAllOnes.limbs, whenZero.limbs))
    }

    /// Returns `(-self) mod p` if `mask == ~0`, else `self` if `mask == 0`.
    @inline(__always)
    func conditionalNegate(mask: UInt64) -> Self {
        let neg = negated()
        return Self.conditionalSelect(mask: mask, neg, self)
    }

    /// Constant-time `(self + other) mod p` in canonical `[0, p - 1]`.
    @inline(__always)
    func adding(_ other: Self) -> Self {
        let (sum, carry) = CTLimbArithmetic.add(limbs, other.limbs)
        return Self.reduceCanonicalCT(sum, carry: carry)
    }

    /// Constant-time `(self - other) mod p` in canonical `[0, p - 1]`.
    @inline(__always)
    func subtracting(_ other: Self) -> Self {
        let (diff, borrow) = CTLimbArithmetic.subtract(limbs, other.limbs)
        let (adjusted, _) = CTLimbArithmetic.subtract(diff, Self.foldConstantLimbs)
        let borrowMask = CTMask.fromBit(borrow)
        return Self(canonical: CTMask.selectLimbs(mask: borrowMask, adjusted, diff))
    }

    /// Constant-time `(-self) mod p` in canonical `[0, p - 1]`.
    @inline(__always)
    func negated() -> Self {
        Self.zero.subtracting(self)
    }

    /// Constant-time `(2 * self) mod p` in canonical `[0, p - 1]`.
    @inline(__always)
    func doubled() -> Self {
        let shifted = UInt384Limbs(
            l0: limbs.l0 << 1,
            l1: (limbs.l1 << 1) | (limbs.l0 >> 63),
            l2: (limbs.l2 << 1) | (limbs.l1 >> 63),
            l3: (limbs.l3 << 1) | (limbs.l2 >> 63),
            l4: (limbs.l4 << 1) | (limbs.l3 >> 63),
            l5: (limbs.l5 << 1) | (limbs.l4 >> 63)
        )
        return Self.reduceCanonicalCT(shifted, carry: limbs.l5 >> 63)
    }

    /// Constant-time `(3 * self) mod p`.
    @inline(__always)
    func multipliedBy3() -> Self {
        doubled().adding(self)
    }

    /// Constant-time `(8 * self) mod p` using a single 3-bit shift + branch-free Crandall fold.
    @inline(__always)
    func multipliedBy8() -> Self {
        let shifted = UInt384Limbs(
            l0: limbs.l0 << 3,
            l1: (limbs.l1 << 3) | (limbs.l0 >> 61),
            l2: (limbs.l2 << 3) | (limbs.l1 >> 61),
            l3: (limbs.l3 << 3) | (limbs.l2 >> 61),
            l4: (limbs.l4 << 3) | (limbs.l3 >> 61),
            l5: (limbs.l5 << 3) | (limbs.l4 >> 61)
        )
        let topBits = limbs.l5 >> 61
        let foldConstant = Profile.arithmetic.fieldFoldConstant
        let folded = UInt384Limbs(l0: topBits &* foldConstant, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)
        let (sum, carry) = CTLimbArithmetic.add(shifted, folded)
        return Self.reduceCanonicalCT(sum, carry: carry)
    }

    /// Constant-time `(3 * b * self) mod p` used by Renes-Costello-Batina complete `a = 0` formulas.
    @inline(__always)
    func multipliedBy3B() -> Self {
        let b3 = Profile.arithmetic.b &* 3
        let foldConstant = Profile.arithmetic.fieldFoldConstant
        let (low, highWord) = CTLimbArithmetic.multiplyByWord(limbs, b3)
        // b3 <= 30 and foldConstant < 2^28 => highWord * foldConstant < 2^33 < 2^64.
        let folded = UInt384Limbs(l0: highWord &* foldConstant, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)
        let (sum, carry) = CTLimbArithmetic.add(low, folded)
        return Self.reduceCanonicalCT(sum, carry: carry)
    }

    /// Constant-time `(self * other) mod p`.
    @inline(never)
    func multiplied(by other: Self) -> Self {
        Self.reduceWideCT(CTLimbArithmetic.multiplyFull(limbs, other.limbs))
    }

    /// Constant-time `(self * self) mod p` using dedicated 21-mul squaring.
    @inline(never)
    func squared() -> Self {
        Self.reduceWideCT(CTLimbArithmetic.squareFull(limbs))
    }

    /// Constant-time `self^(2^count) mod p` for public `count >= 0`.
    @inline(__always)
    func repeatedSquare(_ count: Int) -> Self {
        var result = self
        var remaining = count
        while remaining > 0 {
            result = result.squared()
            remaining &-= 1
        }
        return result
    }

    /// Constant-time modular inverse `self^(p - 2) mod p` via Fermat's Little Theorem over
    /// ``CTFieldElement``.
    ///
    /// Loop structure and exponent bits depend exclusively on the public curve profile (`p`).
    /// Naturally maps `0` to `0` without any secret-dependent zero check.
    @inline(never)
    func inverseCT() -> Self {
        let arith = Profile.arithmetic
        let lead = pow2Minus1CT(arith.leadingOneBitCount)
        return lead.powTailCT(
            base: self,
            tail: arith.inverseExponentTail,
            bitCount: arith.inverseExponentTailBits
        )
    }

    private func pow2Minus1CT(_ bitCount: Int) -> Self {
        let highestBit = (Int.bitWidth - 1) - bitCount.leadingZeroBitCount
        var acc = self
        var currentLen = 1
        if highestBit > 0 {
            for shift in stride(from: highestBit - 1, through: 0, by: -1) {
                acc = acc.repeatedSquare(currentLen).multiplied(by: acc)
                currentLen <<= 1
                if ((bitCount >> shift) & 1) == 1 {
                    acc = acc.squared().multiplied(by: self)
                    currentLen += 1
                }
            }
        }
        return acc
    }

    private func powTailCT(base: Self, tail: UInt32, bitCount: Int) -> Self {
        var acc = self
        for shift in stride(from: bitCount - 1, through: 0, by: -1) {
            acc = acc.squared()
            if ((tail >> UInt32(shift)) & 1) == 1 {
                acc = acc.multiplied(by: base)
            }
        }
        return acc
    }

    /// Branch-free Crandall 768-bit wide reduction modulo `p = 2^384 - c`.
    @inline(__always)
    private static func reduceWideCT(_ product: UInt768Limbs) -> Self {
        let foldConstant = Profile.arithmetic.fieldFoldConstant
        let (r0, k0) = CTLimbArithmetic.mac(product.w0, product.w6, foldConstant, 0)
        let (r1, k1) = CTLimbArithmetic.mac(product.w1, product.w7, foldConstant, k0)
        let (r2, k2) = CTLimbArithmetic.mac(product.w2, product.w8, foldConstant, k1)
        let (r3, k3) = CTLimbArithmetic.mac(product.w3, product.w9, foldConstant, k2)
        let (r4, k4) = CTLimbArithmetic.mac(product.w4, product.w10, foldConstant, k3)
        let (r5, k5) = CTLimbArithmetic.mac(product.w5, product.w11, foldConstant, k4)
        let folded1 = UInt384Limbs(l0: r0, l1: r1, l2: r2, l3: r3, l4: r4, l5: r5)
        let carryTerm = UInt384Limbs(l0: k5 &* foldConstant, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)
        let (sum, carryOut) = CTLimbArithmetic.add(folded1, carryTerm)
        return reduceCanonicalCT(sum, carry: carryOut)
    }

    /// Strictly branch-free reduction of `limbs + carry * 2^384 < 2p` into `[0, p - 1]`.
    @inline(__always)
    private static func reduceCanonicalCT(_ limbs: UInt384Limbs, carry: UInt64) -> Self {
        let (plusC, overflow) = CTLimbArithmetic.add(limbs, foldConstantLimbs)
        let shouldReduceMask = CTMask.fromNonZero(carry | overflow)
        return Self(canonical: CTMask.selectLimbs(mask: shouldReduceMask, plusC, limbs))
    }
}

/// Dedicated constant-time canonical scalar modulo group order `n` (Stage 5).
///
/// Uses branch-free `CTMask` selections across all operations and straight-line 4-round `D = 2^384 - n`
/// complement reduction. Intentionally omits `Hashable` and variable-time `==`.
struct CTScalar<Profile: Secp384k1Profile>: Sendable {
    var limbs: UInt384Limbs

    static var zero: Self {
        Self(canonical: UInt384Limbs(l0: 0, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0))
    }

    init(canonical limbs: UInt384Limbs) {
        assert(CTMask.limbsLessThanMask(limbs, Profile.arithmetic.groupOrder) != 0)
        self.limbs = limbs
    }

    /// Reduces a 48-byte big-endian digest modulo `n` in constant time (`< 2^384 < 2n`).
    init(reducing48BigEndianBytes raw: [UInt8]) {
        precondition(Profile.verifiedKind != nil)
        precondition(raw.count == CurveSpec.digestByteCount)
        let parsed = UInt384Limbs(unchecked48BigEndianBytes: raw)
        self = Self.reduceOnceCT(parsed, carry: 0)
    }

    /// Converts to public ``Scalar`` once signing produces the final public signature scalar `s`.
    var publicScalar: Scalar<Profile> {
        Scalar<Profile>(canonical: limbs)
    }

    /// Returns `~0` if `self == 0`, else `0`.
    @inline(__always)
    func isZeroMask() -> UInt64 {
        CTMask.limbsIsZeroMask(limbs)
    }

    /// Selects `whenAllOnes` if `mask == ~0`, else `whenZero` if `mask == 0`.
    @inline(__always)
    static func conditionalSelect(mask: UInt64, _ whenAllOnes: Self, _ whenZero: Self) -> Self {
        Self(canonical: CTMask.selectLimbs(mask: mask, whenAllOnes.limbs, whenZero.limbs))
    }

    /// Returns `(-self) mod n` if `mask == ~0`, else `self` if `mask == 0`.
    @inline(__always)
    func conditionalNegate(mask: UInt64) -> Self {
        let neg = negated()
        return Self.conditionalSelect(mask: mask, neg, self)
    }

    /// Constant-time `(self + other) mod n`.
    @inline(__always)
    func adding(_ other: Self) -> Self {
        let (sum, carry) = CTLimbArithmetic.add(limbs, other.limbs)
        return Self.reduceOnceCT(sum, carry: carry)
    }

    /// Constant-time `(-self) mod n`.
    @inline(__always)
    func negated() -> Self {
        let (diff, borrow) = CTLimbArithmetic.subtract(Profile.arithmetic.groupOrder, limbs)
        assert(borrow == 0)
        let zeroMask = isZeroMask()
        let zeroLimbs = UInt384Limbs(l0: 0, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)
        return Self(canonical: CTMask.selectLimbs(mask: zeroMask, zeroLimbs, diff))
    }

    /// Constant-time `(self - other) mod n`.
    @inline(__always)
    func subtracting(_ other: Self) -> Self {
        adding(other.negated())
    }

    /// Constant-time `(self * other) mod n` via straight-line 4-round complement reduction.
    @inline(__always)
    func multiplied(by other: Self) -> Self {
        Self.reduceWideCT(CTLimbArithmetic.multiplyFull(limbs, other.limbs))
    }

    /// Strictly branch-free reduction of `limbs + carry * 2^384 < 2n` into `[0, n - 1]`.
    @inline(__always)
    private static func reduceOnceCT(_ limbs: UInt384Limbs, carry: UInt64) -> Self {
        let (plusD, overflow) = CTLimbArithmetic.add(limbs, Profile.arithmetic.scalarComplement)
        let reduceMask = CTMask.fromNonZero(carry | overflow)
        return Self(canonical: CTMask.selectLimbs(mask: reduceMask, plusD, limbs))
    }

    @inline(__always)
    private static func ctAdc(_ a: UInt64, _ b: UInt64, _ carryIn: UInt64) -> (sum: UInt64, carryOut: UInt64) {
        let (sum, carryOut) = CTLimbArithmetic.adc(a, b, carryIn)
        return (sum, CTMask.barrier(carryOut))
    }

    @inline(__always)
    private static func macComplement(
        factor: UInt64,
        comp: UInt384Limbs,
        x0: inout UInt64,
        x1: inout UInt64,
        x2: inout UInt64,
        x3: inout UInt64
    ) -> UInt64 {
        let (n0, c0) = CTLimbArithmetic.mac(x0, factor, comp.l0, 0)
        let (n1, c1) = CTLimbArithmetic.mac(x1, factor, comp.l1, c0)
        let (n2, c2) = CTLimbArithmetic.mac(x2, factor, comp.l2, c1)
        let (n3, c3) = CTLimbArithmetic.mac(x3, factor, comp.l3, c2)
        x0 = n0
        x1 = n1
        x2 = n2
        x3 = n3
        return CTMask.barrier(c3)
    }

    @inline(__always)
    private static func addScaledComplement(
        _ base: UInt384Limbs,
        multiplier: UInt64
    ) -> (sum: UInt384Limbs, carryOut: UInt64) {
        let comp = Profile.arithmetic.scalarComplement
        let (r0, c0) = CTLimbArithmetic.mac(base.l0, multiplier, comp.l0, 0)
        let (r1, c1) = CTLimbArithmetic.mac(base.l1, multiplier, comp.l1, c0)
        let (r2, c2) = CTLimbArithmetic.mac(base.l2, multiplier, comp.l2, c1)
        let (r3, c3) = CTLimbArithmetic.mac(base.l3, multiplier, comp.l3, c2)
        let (r4, c4) = ctAdc(base.l4, CTMask.barrier(c3), 0)
        let (r5, c5) = ctAdc(base.l5, 0, c4)
        return (UInt384Limbs(l0: r0, l1: r1, l2: r2, l3: r3, l4: r4, l5: r5), c5)
    }

    @inline(__always)
    private static func reduceWideCT(_ product: UInt768Limbs) -> Self {
        let comp = Profile.arithmetic.scalarComplement
        var a0 = product.w0
        var a1 = product.w1
        var a2 = product.w2
        var a3 = product.w3
        var a4 = product.w4
        var a5 = product.w5
        var a6: UInt64 = 0
        var a7: UInt64 = 0
        var a8: UInt64 = 0
        var a9: UInt64 = 0
        var carry: UInt64

        carry = macComplement(factor: product.w6, comp: comp, x0: &a0, x1: &a1, x2: &a2, x3: &a3)
        (a4, carry) = ctAdc(a4, carry, 0)
        (a5, carry) = ctAdc(a5, carry, 0)
        (a6, carry) = ctAdc(a6, carry, 0)
        (a7, carry) = ctAdc(a7, carry, 0)
        (a8, carry) = ctAdc(a8, carry, 0)
        (a9, carry) = ctAdc(a9, carry, 0)

        carry = macComplement(factor: product.w7, comp: comp, x0: &a1, x1: &a2, x2: &a3, x3: &a4)
        (a5, carry) = ctAdc(a5, carry, 0)
        (a6, carry) = ctAdc(a6, carry, 0)
        (a7, carry) = ctAdc(a7, carry, 0)
        (a8, carry) = ctAdc(a8, carry, 0)
        (a9, carry) = ctAdc(a9, carry, 0)

        carry = macComplement(factor: product.w8, comp: comp, x0: &a2, x1: &a3, x2: &a4, x3: &a5)
        (a6, carry) = ctAdc(a6, carry, 0)
        (a7, carry) = ctAdc(a7, carry, 0)
        (a8, carry) = ctAdc(a8, carry, 0)
        (a9, carry) = ctAdc(a9, carry, 0)

        carry = macComplement(factor: product.w9, comp: comp, x0: &a3, x1: &a4, x2: &a5, x3: &a6)
        (a7, carry) = ctAdc(a7, carry, 0)
        (a8, carry) = ctAdc(a8, carry, 0)
        (a9, carry) = ctAdc(a9, carry, 0)

        carry = macComplement(factor: product.w10, comp: comp, x0: &a4, x1: &a5, x2: &a6, x3: &a7)
        (a8, carry) = ctAdc(a8, carry, 0)
        (a9, carry) = ctAdc(a9, carry, 0)

        carry = macComplement(factor: product.w11, comp: comp, x0: &a5, x1: &a6, x2: &a7, x3: &a8)
        (a9, carry) = ctAdc(a9, carry, 0)

        var b0 = a0
        var b1 = a1
        var b2 = a2
        var b3 = a3
        var b4 = a4
        var b5 = a5
        var b6: UInt64 = 0

        carry = macComplement(factor: a6, comp: comp, x0: &b0, x1: &b1, x2: &b2, x3: &b3)
        (b4, carry) = ctAdc(b4, carry, 0)
        (b5, carry) = ctAdc(b5, carry, 0)
        (b6, carry) = ctAdc(b6, carry, 0)

        carry = macComplement(factor: a7, comp: comp, x0: &b1, x1: &b2, x2: &b3, x3: &b4)
        (b5, carry) = ctAdc(b5, carry, 0)
        (b6, carry) = ctAdc(b6, carry, 0)

        carry = macComplement(factor: a8, comp: comp, x0: &b2, x1: &b3, x2: &b4, x3: &b5)
        (b6, carry) = ctAdc(b6, carry, 0)

        carry = macComplement(factor: a9, comp: comp, x0: &b3, x1: &b4, x2: &b5, x3: &b6)
        _ = carry

        let base6 = UInt384Limbs(l0: b0, l1: b1, l2: b2, l3: b3, l4: b4, l5: b5)
        let (r3, c3) = addScaledComplement(base6, multiplier: b6)
        let (r4, _) = addScaledComplement(r3, multiplier: c3)
        return reduceOnceCT(r4, carry: 0)
    }
}
