// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

/// Canonical prime-field element modulo `p = 2^384 - c` for compile-time curve `Profile`.
///
/// Every instance is maintained in strict canonical form `[0, p - 1]`. Reduction uses only
/// `Profile.arithmetic.fieldFoldConstant` (`c < 2^28`) and is completely separate from
/// `Scalar<Profile>`'s 193-bit complement reduction.
///
/// - Note: Public-input verification only (variable-time carry/borrow fast paths and variable-time
///   `safegcd` inversion; must **not** be used on secret data without a dedicated constant-time layer).
struct FieldElement<Profile: Secp384k1Profile>: Equatable, Hashable, Sendable {
    let limbs: UInt384Limbs

    /// Additive identity `0 mod p`.
    static var zero: Self {
        Self(canonical: UInt384Limbs(l0: 0, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0))
    }

    /// Multiplicative identity `1 mod p`.
    static var one: Self {
        Self(canonical: UInt384Limbs(l0: 1, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0))
    }

    /// Short Weierstrass curve constant `b` for `Profile`.
    static var curveB: Self {
        Self(Profile.arithmetic.b)
    }

    /// Pinned base point x-coordinate `Gx` for `Profile`.
    static var generatorX: Self {
        Self(canonical: Profile.arithmetic.generatorX)
    }

    /// Pinned base point y-coordinate `Gy` for `Profile`.
    static var generatorY: Self {
        Self(canonical: Profile.arithmetic.generatorY)
    }

    /// Endomorphism cube root of unity `beta mod p` (`phi(x, y) = (beta * x, y)`).
    static var glvBeta: Self {
        Self(canonical: Profile.arithmetic.glvBeta)
    }

    private static var foldConstantLimbs: UInt384Limbs {
        UInt384Limbs(l0: Profile.arithmetic.fieldFoldConstant, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)
    }

    /// Creates a field element from limbs already proven to lie in `[0, p - 1]`.
    init(canonical limbs: UInt384Limbs) {
        assert(limbs.isLessThan(Profile.arithmetic.fieldModulus))
        self.limbs = limbs
    }

    /// Creates a field element from a 64-bit unsigned integer (always strictly `< p`).
    init(_ small: UInt64) {
        self.limbs = UInt384Limbs(l0: small, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)
    }

    /// Strictly parses 48 big-endian bytes in `[0, p - 1]` without silent reduction.
    init<Bytes: Collection>(bigEndianBytes bytes: Bytes) throws where Bytes.Element == UInt8 {
        guard let arith = Profile.verifiedArithmetic else {
            throw SwiftSecp384k1Error.unsupportedProfile
        }
        let parsed = try UInt384Limbs(bigEndianBytes: bytes)
        guard parsed.isLessThan(arith.fieldModulus) else {
            throw SwiftSecp384k1Error.fieldElementOutOfRange
        }
        self.limbs = parsed
    }

    /// Creates a field element from already-validated profile-bound canonical bytes.
    init(_ canonicalBytes: CanonicalFieldBytes<Profile>) {
        let parsed = UInt384Limbs(unchecked48BigEndianBytes: canonicalBytes.bytes)
        assert(parsed.isLessThan(Profile.arithmetic.fieldModulus))
        self.limbs = parsed
    }

    /// Canonical 48-byte big-endian serialization.
    var bigEndianBytes: [UInt8] {
        limbs.bigEndianBytes
    }

    var isZero: Bool {
        limbs.isZero
    }

    var isOdd: Bool {
        limbs.isOdd
    }

    /// Returns `(self + other) mod p` in canonical `[0, p - 1]`.
    @inline(__always)
    func adding(_ other: Self) -> Self {
        let (sum, carry) = LimbArithmetic.add(limbs, other.limbs)
        return Self.reduceCanonicalLessThan2P(sum, carry: carry)
    }

    /// Returns `(self - other) mod p` in canonical `[0, p - 1]`.
    @inline(__always)
    func subtracting(_ other: Self) -> Self {
        let (diff, borrow) = LimbArithmetic.subtract(limbs, other.limbs)
        if borrow == 0 {
            return Self(canonical: diff)
        }
        // When borrow == 1, diff == self - other + 2^384 == (self - other + p) + c >= c + 1,
        // so subtracting c cannot borrow and lands strictly in [1, p - 1].
        let (adjusted, adjustBorrow) = LimbArithmetic.subtract(diff, Self.foldConstantLimbs)
        assert(adjustBorrow == 0)
        return Self(canonical: adjusted)
    }

    /// Returns `(-self) mod p` in canonical `[0, p - 1]`.
    @inline(__always)
    func negated() -> Self {
        Self.zero.subtracting(self)
    }

    /// Returns `(2 * self) mod p` in canonical `[0, p - 1]`.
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
        return Self.reduceCanonicalLessThan2P(shifted, carry: limbs.l5 >> 63)
    }

    /// Returns `(8 * self) mod p` in canonical `[0, p - 1]` using a single 3-bit shift + Crandall fold.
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
        // topBits <= 7 and foldConstant < 2^28 => folded < 2^31, shifted + folded < 2^384 + 2^31 < 2p.
        let topBits = limbs.l5 >> 61
        let foldConstant = Profile.arithmetic.fieldFoldConstant
        let folded = UInt384Limbs(l0: topBits &* foldConstant, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)
        let (sum, carry) = LimbArithmetic.add(shifted, folded)
        return Self.reduceCanonicalLessThan2P(sum, carry: carry)
    }

    /// Returns `(self * small) mod p` for small unsigned multipliers (`small <= UInt32.max`, i.e. `< 2^32`).
    func multiplied(bySmall small: UInt32) -> Self {
        let foldConstant = Profile.arithmetic.fieldFoldConstant
        let (low, highWord) = LimbArithmetic.multiplyByWord(limbs, UInt64(small))
        // highWord < 2^32 and foldConstant < 2^28 => highWord * foldConstant < 2^60 < 2^64.
        let folded = UInt384Limbs(l0: highWord * foldConstant, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)
        let (sum, carry) = LimbArithmetic.add(low, folded)
        return Self.reduceCanonicalLessThan2P(sum, carry: carry)
    }

    /// Returns `(self * other) mod p` in canonical `[0, p - 1]`.
    @inline(__always)
    func multiplied(by other: Self) -> Self {
        let product = LimbArithmetic.multiplyFull(limbs, other.limbs)
        return Self.reduceWide(product)
    }

    /// Returns `(self * self) mod p` in canonical `[0, p - 1]` using dedicated 21-mul squaring.
    @inline(__always)
    func squared() -> Self {
        Self.reduceWide(LimbArithmetic.squareFull(limbs))
    }

    /// Returns `self^(2^count) mod p`.
    func repeatedSquare(_ count: Int) -> Self {
        precondition(count >= 0)
        var result = self
        for _ in 0..<count {
            result = result.squared()
        }
        return result
    }

    /// Public-input variable-time modular inverse modulo `p`, returning `nil` for `.zero`.
    ///
    /// Delegates to Bernstein-Yang `safegcd` (`inverseSafeGCDVar()`) and **must only be called on
    /// public verification coordinates** (execution time depends on input bit patterns and iteration
    /// count). See `inverseSafeGCDFixed()` and `inverseFermat()` for fixed-iteration alternatives.
    func inversePublicVarTime() -> Self? {
        inverseSafeGCDVar()
    }

    /// Reference modular inverse via Fermat's Little Theorem: `self^(p - 2) mod p`.
    ///
    /// Returns `nil` for `.zero` so callers (such as Jacobian-to-affine conversion) cannot
    /// accidentally treat `Z == 0` as a finite coordinate.
    func inverseFermat() -> Self? {
        if isZero {
            return nil
        }
        let arith = Profile.arithmetic
        let lead = pow2Minus1(arith.leadingOneBitCount)
        return lead.powTail(
            base: self,
            tail: arith.inverseExponentTail,
            bitCount: arith.inverseExponentTailBits
        )
    }

    /// Computes a square root of `self` modulo `p` using `p == 3 (mod 4)`, or `nil` if non-residue.
    ///
    /// - Note: Returns an arbitrary-parity root (`candidate` or `p - candidate`). Callers such as
    ///   x-only `lift_x` must explicitly normalize parity to even `y`.
    func squareRoot() -> Self? {
        if isZero {
            return .zero
        }
        let arith = Profile.arithmetic
        let lead = pow2Minus1(arith.leadingOneBitCount)
        let candidate = lead.powTail(
            base: self,
            tail: arith.sqrtExponentTail,
            bitCount: arith.sqrtExponentTailBits
        )
        return candidate.squared() == self ? candidate : nil
    }

    /// Computes `self^(2^bitCount - 1) mod p` in exactly `bitCount - 1` squarings (clean-room binary chain).
    private func pow2Minus1(_ bitCount: Int) -> Self {
        precondition(bitCount >= 1)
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

    /// Computes `self^(2^bitCount) * base^tail mod p`.
    private func powTail(base: Self, tail: UInt32, bitCount: Int) -> Self {
        precondition(bitCount >= 1 && bitCount <= UInt32.bitWidth)
        var acc = self
        for shift in stride(from: bitCount - 1, through: 0, by: -1) {
            acc = acc.squared()
            if ((tail >> UInt32(shift)) & 1) == 1 {
                acc = acc.multiplied(by: base)
            }
        }
        return acc
    }

    /// Reduces a 768-bit product modulo `p = 2^384 - c` (`c < 2^28`) into canonical `[0, p - 1]`.
    @inline(__always)
    private static func reduceWide(_ product: UInt768Limbs) -> Self {
        let foldConstant = Profile.arithmetic.fieldFoldConstant

        // Fold 1: lo + c * hi. Carry out k5 <= c < 2^28.
        let (r0, k0) = LimbArithmetic.mac(product.w0, product.w6, foldConstant, 0)
        let (r1, k1) = LimbArithmetic.mac(product.w1, product.w7, foldConstant, k0)
        let (r2, k2) = LimbArithmetic.mac(product.w2, product.w8, foldConstant, k1)
        let (r3, k3) = LimbArithmetic.mac(product.w3, product.w9, foldConstant, k2)
        let (r4, k4) = LimbArithmetic.mac(product.w4, product.w10, foldConstant, k3)
        let (r5, k5) = LimbArithmetic.mac(product.w5, product.w11, foldConstant, k4)
        let folded1 = UInt384Limbs(l0: r0, l1: r1, l2: r2, l3: r3, l4: r4, l5: r5)

        // Fold 2: k5 <= c < 2^28 => k5 * c < 2^56 < 2^64, and folded1 + k5 * c < 2^384 + 2^56 < 2p.
        let carryTerm = UInt384Limbs(l0: k5 * foldConstant, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)
        let (sum, carryOut) = LimbArithmetic.add(folded1, carryTerm)
        return reduceCanonicalLessThan2P(sum, carry: carryOut)
    }

    /// Reduces any 385-bit value `limbs + carry * 2^384 < 2p` into canonical `[0, p - 1]`.
    @inline(__always)
    private static func reduceCanonicalLessThan2P(_ limbs: UInt384Limbs, carry: UInt64) -> Self {
        // Because p = 2^384 - c (c < 2^28), limbs.l5 == UInt64.max occurs with probability 2^-64
        // when carry == 0. Skipping the redundant second 6-limb addition keeps strict [0, p - 1]
        // canonical form while matching non-canonical throughput on public verification inputs.
        if carry == 0 && limbs.l5 != UInt64.max {
            return Self(canonical: limbs)
        }
        let (plusC, overflow) = LimbArithmetic.add(limbs, foldConstantLimbs)
        if (carry | overflow) != 0 {
            return Self(canonical: plusC)
        }
        return Self(canonical: limbs)
    }
}
