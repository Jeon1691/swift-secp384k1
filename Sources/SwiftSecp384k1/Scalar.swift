// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

/// Canonical scalar modulo the prime group order `n` for compile-time curve `Profile`.
///
/// Every instance is maintained in strict canonical form `[0, n - 1]`. Wide multiplication
/// uses `Profile.arithmetic.scalarComplement` (`D = 2^384 - n`, 193 bits across four limbs
/// with `l3 == 1` and `l4 == l5 == 0`) and never shares reduction logic with `FieldElement<Profile>`.
///
/// - Note: Public-input verification only (source-level branch-free add/sub/reduce, not LLVM-audited
///   for secret data; see `docs/security.md`). `Hashable` is intentionally omitted to avoid leaking
///   scalars into hash tables.
struct Scalar<Profile: Secp384k1Profile>: Equatable, Sendable {
    let limbs: UInt384Limbs

    /// Additive identity `0 mod n`.
    static var zero: Self {
        Self(canonical: UInt384Limbs(l0: 0, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0))
    }

    /// Multiplicative identity `1 mod n`.
    static var one: Self {
        Self(canonical: UInt384Limbs(l0: 1, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0))
    }

    /// GLV endomorphism eigenvalue `lambda mod n` (`phi(P) == [lambda]P`).
    static var glvLambda: Self {
        Self(canonical: Profile.arithmetic.glvLambda)
    }

    /// Creates a scalar from limbs already proven to lie in `[0, n - 1]`.
    init(canonical limbs: UInt384Limbs) {
        assert(limbs.isLessThan(Profile.arithmetic.groupOrder))
        self.limbs = limbs
    }

    /// Creates a scalar from a 64-bit unsigned integer (always strictly `< n`).
    init(_ small: UInt64) {
        self.limbs = UInt384Limbs(l0: small, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)
    }

    /// Strictly parses 48 big-endian bytes in `[0, n - 1]` without silent reduction (for external inputs like `sig.s`).
    init<Bytes: Collection>(bigEndianBytes bytes: Bytes) throws where Bytes.Element == UInt8 {
        guard let arith = Profile.verifiedArithmetic else {
            throw SwiftSecp384k1Error.unsupportedProfile
        }
        let parsed = try UInt384Limbs(bigEndianBytes: bytes)
        guard parsed.isLessThan(arith.groupOrder) else {
            throw SwiftSecp384k1Error.scalarOutOfRange
        }
        self.limbs = parsed
    }

    /// Parses 48 big-endian bytes and reduces modulo `n` (dedicated internal path for SHA-384 challenge digests).
    ///
    /// Because `n > 2^383`, every 48-byte unsigned integer is `< 2^384 < 2n`, so a single conditional
    /// subtraction produces the exact canonical residue in `[0, n - 1]`.
    init<Bytes: Collection>(reducingBigEndianBytes bytes: Bytes) throws where Bytes.Element == UInt8 {
        guard Profile.verifiedArithmetic != nil else {
            throw SwiftSecp384k1Error.unsupportedProfile
        }
        let raw = try FixedWidthByteReader.readExact(bytes, expected: CurveSpec.digestByteCount)
        self.init(reducing48BigEndianBytes: raw)
    }

    /// Reduces an internal 48-byte big-endian SHA-384 digest modulo `n`.
    init(reducing48BigEndianBytes raw: [UInt8]) {
        precondition(Profile.verifiedKind != nil)
        precondition(raw.count == CurveSpec.digestByteCount)
        let parsed = UInt384Limbs(unchecked48BigEndianBytes: raw)
        self = Self.reduceOnce(parsed, carry: 0)
    }

    /// Creates a scalar from already-validated profile-bound canonical bytes.
    init(_ canonicalBytes: CanonicalScalarBytes<Profile>) {
        let parsed = UInt384Limbs(unchecked48BigEndianBytes: canonicalBytes.bytes)
        assert(parsed.isLessThan(Profile.arithmetic.groupOrder))
        self.limbs = parsed
    }

    /// Canonical 48-byte big-endian serialization.
    var bigEndianBytes: [UInt8] {
        limbs.bigEndianBytes
    }

    var isZero: Bool {
        limbs.isZero
    }

    /// Returns bit `index` (`0 <= index < UInt384Limbs.bitWidth`, LSB = 0) of the canonical scalar.
    func bit(at index: Int) -> Bool {
        precondition(index >= 0 && index < UInt384Limbs.bitWidth)
        let wordIndex = index >> 6
        let bitOffset = UInt64(index & 63)
        let word: UInt64
        switch wordIndex {
        case 0: word = limbs.l0
        case 1: word = limbs.l1
        case 2: word = limbs.l2
        case 3: word = limbs.l3
        case 4: word = limbs.l4
        default: word = limbs.l5
        }
        return ((word >> bitOffset) & 1) == 1
    }

    /// Returns `(self + other) mod n` in canonical `[0, n - 1]`.
    func adding(_ other: Self) -> Self {
        let (sum, carry) = LimbArithmetic.add(limbs, other.limbs)
        return Self.reduceOnce(sum, carry: carry)
    }

    /// Returns `(-self) mod n` in canonical `[0, n - 1]`.
    func negated() -> Self {
        let (diff, borrow) = LimbArithmetic.subtract(Profile.arithmetic.groupOrder, limbs)
        assert(borrow == 0)
        let zeroLimbs = UInt384Limbs(l0: 0, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)
        return Self(canonical: LimbArithmetic.conditionalSelect(if: isZero, zeroLimbs, diff))
    }

    /// Returns `(self - other) mod n` in canonical `[0, n - 1]`.
    func subtracting(_ other: Self) -> Self {
        adding(other.negated())
    }

    /// Returns `(self * other) mod n` in canonical `[0, n - 1]`.
    func multiplied(by other: Self) -> Self {
        let product = LimbArithmetic.multiplyFull(limbs, other.limbs)
        return Self.reduceWide(product)
    }

    /// Returns `(self * self) mod n` in canonical `[0, n - 1]`.
    func squared() -> Self {
        multiplied(by: self)
    }

    /// Reduces a 385-bit value `limbs + carry * 2^384 < 2n` into canonical `[0, n - 1]`.
    private static func reduceOnce(_ limbs: UInt384Limbs, carry: UInt64) -> Self {
        let (plusD, overflow) = LimbArithmetic.add(limbs, Profile.arithmetic.scalarComplement)
        let shouldSubtractN = (carry | overflow) != 0
        return Self(canonical: LimbArithmetic.conditionalSelect(if: shouldSubtractN, plusD, limbs))
    }

    /// Multiplies `factor` by the 4-limb complement `D` and accumulates into `(x0, x1, x2, x3)`, returning carry out.
    @inline(__always)
    private static func macComplement(
        factor: UInt64,
        comp: UInt384Limbs,
        x0: inout UInt64,
        x1: inout UInt64,
        x2: inout UInt64,
        x3: inout UInt64
    ) -> UInt64 {
        let (n0, c0) = LimbArithmetic.mac(x0, factor, comp.l0, 0)
        let (n1, c1) = LimbArithmetic.mac(x1, factor, comp.l1, c0)
        let (n2, c2) = LimbArithmetic.mac(x2, factor, comp.l2, c1)
        let (n3, c3) = LimbArithmetic.mac(x3, factor, comp.l3, c2)
        x0 = n0
        x1 = n1
        x2 = n2
        x3 = n3
        return c3
    }

    /// Adds `multiplier * D` (where `D = 2^384 - n`, 4 limbs with `d3 = 1, d4 = d5 = 0`) into 6 limbs.
    private static func addScaledComplement(
        _ base: UInt384Limbs,
        multiplier: UInt64
    ) -> (sum: UInt384Limbs, carryOut: UInt64) {
        let comp = Profile.arithmetic.scalarComplement
        let (r0, c0) = LimbArithmetic.mac(base.l0, multiplier, comp.l0, 0)
        let (r1, c1) = LimbArithmetic.mac(base.l1, multiplier, comp.l1, c0)
        let (r2, c2) = LimbArithmetic.mac(base.l2, multiplier, comp.l2, c1)
        let (r3, c3) = LimbArithmetic.mac(base.l3, multiplier, comp.l3, c2)
        let (r4, c4) = LimbArithmetic.adc(base.l4, c3, 0)
        let (r5, c5) = LimbArithmetic.adc(base.l5, 0, c4)
        return (UInt384Limbs(l0: r0, l1: r1, l2: r2, l3: r3, l4: r4, l5: r5), c5)
    }

    /// Reduces a 768-bit product modulo `n` using the 193-bit complement `D = 2^384 - n`.
    private static func reduceWide(_ product: UInt768Limbs) -> Self {
        let comp = Profile.arithmetic.scalarComplement
        assert(comp.l3 == 1 && comp.l4 == 0 && comp.l5 == 0)

        // Round 1: fold top 6 limbs (w6..w11) * D into 10 limbs a[0..9].
        // Since product <= (2^384 - 1)^2 and D < 2^193, lo + hi * D < 2^384 * (D + 1) < 2^578,
        // so all contributions fit in 10 limbs with zero carry out of a9.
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
        (a4, carry) = LimbArithmetic.adc(a4, carry, 0)
        (a5, carry) = LimbArithmetic.adc(a5, carry, 0)
        (a6, carry) = LimbArithmetic.adc(a6, carry, 0)
        (a7, carry) = LimbArithmetic.adc(a7, carry, 0)
        (a8, carry) = LimbArithmetic.adc(a8, carry, 0)
        (a9, carry) = LimbArithmetic.adc(a9, carry, 0)
        assert(carry == 0)

        carry = macComplement(factor: product.w7, comp: comp, x0: &a1, x1: &a2, x2: &a3, x3: &a4)
        (a5, carry) = LimbArithmetic.adc(a5, carry, 0)
        (a6, carry) = LimbArithmetic.adc(a6, carry, 0)
        (a7, carry) = LimbArithmetic.adc(a7, carry, 0)
        (a8, carry) = LimbArithmetic.adc(a8, carry, 0)
        (a9, carry) = LimbArithmetic.adc(a9, carry, 0)
        assert(carry == 0)

        carry = macComplement(factor: product.w8, comp: comp, x0: &a2, x1: &a3, x2: &a4, x3: &a5)
        (a6, carry) = LimbArithmetic.adc(a6, carry, 0)
        (a7, carry) = LimbArithmetic.adc(a7, carry, 0)
        (a8, carry) = LimbArithmetic.adc(a8, carry, 0)
        (a9, carry) = LimbArithmetic.adc(a9, carry, 0)
        assert(carry == 0)

        carry = macComplement(factor: product.w9, comp: comp, x0: &a3, x1: &a4, x2: &a5, x3: &a6)
        (a7, carry) = LimbArithmetic.adc(a7, carry, 0)
        (a8, carry) = LimbArithmetic.adc(a8, carry, 0)
        (a9, carry) = LimbArithmetic.adc(a9, carry, 0)
        assert(carry == 0)

        carry = macComplement(factor: product.w10, comp: comp, x0: &a4, x1: &a5, x2: &a6, x3: &a7)
        (a8, carry) = LimbArithmetic.adc(a8, carry, 0)
        (a9, carry) = LimbArithmetic.adc(a9, carry, 0)
        assert(carry == 0)

        carry = macComplement(factor: product.w11, comp: comp, x0: &a5, x1: &a6, x2: &a7, x3: &a8)
        (a9, carry) = LimbArithmetic.adc(a9, carry, 0)
        assert(carry == 0)

        // Round 2: fold top 4 limbs (a6..a9 <= D < 2^193) * D into 7 limbs b[0..6].
        // Result < 2^384 + D^2 < 5 * 2^384, so b6 <= 4 and carry out of b6 is always zero.
        var b0 = a0
        var b1 = a1
        var b2 = a2
        var b3 = a3
        var b4 = a4
        var b5 = a5
        var b6: UInt64 = 0

        carry = macComplement(factor: a6, comp: comp, x0: &b0, x1: &b1, x2: &b2, x3: &b3)
        (b4, carry) = LimbArithmetic.adc(b4, carry, 0)
        (b5, carry) = LimbArithmetic.adc(b5, carry, 0)
        (b6, carry) = LimbArithmetic.adc(b6, carry, 0)
        assert(carry == 0)

        carry = macComplement(factor: a7, comp: comp, x0: &b1, x1: &b2, x2: &b3, x3: &b4)
        (b5, carry) = LimbArithmetic.adc(b5, carry, 0)
        (b6, carry) = LimbArithmetic.adc(b6, carry, 0)
        assert(carry == 0)

        carry = macComplement(factor: a8, comp: comp, x0: &b2, x1: &b3, x2: &b4, x3: &b5)
        (b6, carry) = LimbArithmetic.adc(b6, carry, 0)
        assert(carry == 0)

        carry = macComplement(factor: a9, comp: comp, x0: &b3, x1: &b4, x2: &b5, x3: &b6)
        assert(carry == 0)

        // Round 3: fold small seventh limb b6 <= 4. Adding b6 * D < 2^196 produces carry c3 in {0, 1}.
        let base6 = UInt384Limbs(l0: b0, l1: b1, l2: b2, l3: b3, l4: b4, l5: b5)
        let (r3, c3) = addScaledComplement(base6, multiplier: b6)
        assert(c3 <= 1)

        // Round 4: if c3 == 1, r3 < b6 * D < 2^196 so adding D cannot carry again and r4 < 2^384 < 2n.
        let (r4, c4) = addScaledComplement(r3, multiplier: c3)
        assert(c4 == 0)
        return reduceOnce(r4, carry: 0)
    }
}
