// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

// Standalone whole-module-optimization (-O -whole-module-optimization) micro-benchmark driver
// compiled directly with `Sources/SwiftSecp384k1/*.swift` to measure each Stage 4 optimization
// individually against the Stage 3 canonical reference implementations.

private func durationSeconds(_ duration: Duration) -> Double {
    let c = duration.components
    return Double(c.seconds) + Double(c.attoseconds) * 1e-18
}

private func fmt(_ secondsPerOp: Double) -> String {
    if secondsPerOp < 1e-6 {
        let ns = secondsPerOp * 1e9
        let tenths = Int((ns * 10.0).rounded())
        return "\(tenths / 10).\(tenths % 10) ns"
    }
    let us = secondsPerOp * 1e6
    let tenths = Int((us * 10.0).rounded())
    return "\(tenths / 10).\(tenths % 10) us"
}

private func formatHundredths(_ ratio: Double) -> String {
    let hundredths = Int((ratio * 100.0).rounded())
    let frac = hundredths % 100
    let fracStr = frac < 10 ? "0\(frac)" : "\(frac)"
    return "\(hundredths / 100).\(fracStr)x"
}

@inline(never)
private func benchMedian(
    _ label: String,
    warmup: Int,
    iterations: Int,
    rounds: Int = 5,
    _ body: (Int) -> UInt64
) -> Double {
    var sink: UInt64 = 0
    for i in 0..<warmup {
        sink ^= body(i)
    }
    var samples: [Double] = []
    samples.reserveCapacity(rounds)
    let clock = ContinuousClock()
    for round in 0..<rounds {
        let base = round * iterations
        let elapsed = clock.measure {
            for i in 0..<iterations {
                sink &+= body(base + i)
            }
        }
        samples.append(durationSeconds(elapsed) / Double(iterations))
    }
    samples.sort()
    let median = samples[samples.count / 2]
    let minVal = samples[0]
    let maxVal = samples[samples.count - 1]
    print(
        "  \(label): median \(fmt(median))/op "
            + "(min \(fmt(minVal)), max \(fmt(maxVal)), \(rounds)x\(iterations), sink=\(sink & 0xff))"
    )
    return median
}

/// Experimental 6 x UInt64 non-canonical `[0, 2^384 - 1]` field element benchmarking
/// deferred canonical `< p` reduction against strict canonical `FieldElement`.
private struct NonCanonical64FieldElement<Profile: Secp384k1Profile> {
    var limbs: UInt384Limbs

    @inline(__always)
    init(_ fe: FieldElement<Profile>) {
        self.limbs = fe.limbs
    }

    @inline(__always)
    private init(raw limbs: UInt384Limbs) {
        self.limbs = limbs
    }

    @inline(__always)
    private static var cLimbs: UInt384Limbs {
        UInt384Limbs(l0: Profile.arithmetic.fieldFoldConstant, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)
    }

    @inline(__always)
    func toCanonical() -> FieldElement<Profile> {
        let (plusC, overflow) = LimbArithmetic.add(limbs, Self.cLimbs)
        let canon = LimbArithmetic.conditionalSelect(if: overflow != 0, plusC, limbs)
        return FieldElement<Profile>(canonical: canon)
    }

    @inline(__always)
    func adding(_ other: Self) -> Self {
        let (sum, carry) = LimbArithmetic.add(limbs, other.limbs)
        if carry == 0 {
            return Self(raw: sum)
        }
        let (s2, c2) = LimbArithmetic.add(sum, Self.cLimbs)
        if c2 == 0 {
            return Self(raw: s2)
        }
        let (s3, _) = LimbArithmetic.add(s2, Self.cLimbs)
        return Self(raw: s3)
    }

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
        if (limbs.l5 >> 63) == 0 {
            return Self(raw: shifted)
        }
        let (s2, c2) = LimbArithmetic.add(shifted, Self.cLimbs)
        if c2 == 0 {
            return Self(raw: s2)
        }
        let (s3, _) = LimbArithmetic.add(s2, Self.cLimbs)
        return Self(raw: s3)
    }

    @inline(__always)
    func subtracting(_ other: Self) -> Self {
        let (diff, borrow) = LimbArithmetic.subtract(limbs, other.limbs)
        if borrow == 0 {
            return Self(raw: diff)
        }
        let (d2, b2) = LimbArithmetic.subtract(diff, Self.cLimbs)
        if b2 == 0 {
            return Self(raw: d2)
        }
        let (d3, _) = LimbArithmetic.subtract(d2, Self.cLimbs)
        return Self(raw: d3)
    }

    @inline(__always)
    private static func reduceWideNonCanonical(_ product: UInt768Limbs) -> Self {
        let foldConstant = Profile.arithmetic.fieldFoldConstant
        let (r0, k0) = LimbArithmetic.mac(product.w0, product.w6, foldConstant, 0)
        let (r1, k1) = LimbArithmetic.mac(product.w1, product.w7, foldConstant, k0)
        let (r2, k2) = LimbArithmetic.mac(product.w2, product.w8, foldConstant, k1)
        let (r3, k3) = LimbArithmetic.mac(product.w3, product.w9, foldConstant, k2)
        let (r4, k4) = LimbArithmetic.mac(product.w4, product.w10, foldConstant, k3)
        let (r5, k5) = LimbArithmetic.mac(product.w5, product.w11, foldConstant, k4)
        let folded1 = UInt384Limbs(l0: r0, l1: r1, l2: r2, l3: r3, l4: r4, l5: r5)
        let carryTerm = UInt384Limbs(l0: k5 * foldConstant, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)
        let (sum, carryOut) = LimbArithmetic.add(folded1, carryTerm)
        if carryOut == 0 {
            return Self(raw: sum)
        }
        let (s2, _) = LimbArithmetic.add(sum, cLimbs)
        return Self(raw: s2)
    }

    @inline(__always)
    func multiplied(by other: Self) -> Self {
        Self.reduceWideNonCanonical(LimbArithmetic.multiplyFull(limbs, other.limbs))
    }

    @inline(__always)
    func squared() -> Self {
        Self.reduceWideNonCanonical(LimbArithmetic.squareFull(limbs))
    }

    @inline(__always)
    static func jacobianDouble(x: Self, y: Self, z: Self) -> (Self, Self, Self) {
        let a = x.squared()
        let b = y.squared()
        let c = b.squared()
        let d = x.adding(b).squared().subtracting(a).subtracting(c).doubled()
        let e = a.doubled().adding(a)
        let f = e.squared()
        let x3 = f.subtracting(d.doubled())
        let c8 = c.doubled().doubled().doubled()
        let y3 = e.multiplied(by: d.subtracting(x3)).subtracting(c8)
        let z3 = y.multiplied(by: z).doubled()
        return (x3, y3, z3)
    }
}

/// Experimental mathematically exact 7 x 56-bit redundant-limb field element benchmarking
/// carry-free additions against canonical 6 x 64-bit `FieldElement`.
private struct Lazy56FieldElement<Profile: Secp384k1Profile> {
    static var mask56: UInt64 { (UInt64(1) << 56) - 1 }
    static var mask48: UInt64 { (UInt64(1) << 48) - 1 }

    var l0: UInt64
    var l1: UInt64
    var l2: UInt64
    var l3: UInt64
    var l4: UInt64
    var l5: UInt64
    var l6: UInt64

    init(_ fe: FieldElement<Profile>) {
        let u = fe.limbs
        let m56 = Self.mask56
        self.l0 = u.l0 & m56
        self.l1 = ((u.l0 >> 56) | (u.l1 << 8)) & m56
        self.l2 = ((u.l1 >> 48) | (u.l2 << 16)) & m56
        self.l3 = ((u.l2 >> 40) | (u.l3 << 24)) & m56
        self.l4 = ((u.l3 >> 32) | (u.l4 << 32)) & m56
        self.l5 = ((u.l4 >> 24) | (u.l5 << 40)) & m56
        self.l6 = u.l5 >> 16
    }

    private init(l0: UInt64, l1: UInt64, l2: UInt64, l3: UInt64, l4: UInt64, l5: UInt64, l6: UInt64) {
        self.l0 = l0
        self.l1 = l1
        self.l2 = l2
        self.l3 = l3
        self.l4 = l4
        self.l5 = l5
        self.l6 = l6
    }

    /// Normalizes limbs and converts back to canonical `FieldElement` to prove mathematical equivalence.
    func toCanonical() -> FieldElement<Profile> {
        let m56 = Self.mask56
        let m48 = Self.mask48
        let c = Profile.arithmetic.fieldFoldConstant
        var r0 = l0
        var r1 = l1 &+ (r0 >> 56)
        r0 &= m56
        var r2 = l2 &+ (r1 >> 56)
        r1 &= m56
        var r3 = l3 &+ (r2 >> 56)
        r2 &= m56
        var r4 = l4 &+ (r3 >> 56)
        r3 &= m56
        var r5 = l5 &+ (r4 >> 56)
        r4 &= m56
        var r6 = l6 &+ (r5 >> 56)
        r5 &= m56
        let topCarry = r6 >> 48
        r6 &= m48
        r0 &+= topCarry &* c
        r1 &+= r0 >> 56
        r0 &= m56
        r2 &+= r1 >> 56
        r1 &= m56
        r3 &+= r2 >> 56
        r2 &= m56
        r4 &+= r3 >> 56
        r3 &= m56
        r5 &+= r4 >> 56
        r4 &= m56
        r6 &+= r5 >> 56
        r5 &= m56
        let topCarry2 = r6 >> 48
        r6 &= m48
        if topCarry2 != 0 {
            r0 &+= topCarry2 &* c
            r1 &+= r0 >> 56
            r0 &= m56
        }
        let u = UInt384Limbs(
            l0: r0 | (r1 << 56),
            l1: (r1 >> 8) | (r2 << 48),
            l2: (r2 >> 16) | (r3 << 40),
            l3: (r3 >> 24) | (r4 << 32),
            l4: (r4 >> 32) | (r5 << 24),
            l5: (r5 >> 40) | (r6 << 16)
        )
        let cLimbs = UInt384Limbs(l0: c, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)
        let (plusC, ovf) = LimbArithmetic.add(u, cLimbs)
        return FieldElement<Profile>(canonical: LimbArithmetic.conditionalSelect(if: ovf != 0, plusC, u))
    }

    @inline(__always)
    func addingLazy(_ other: Self) -> Self {
        Self(
            l0: l0 &+ other.l0,
            l1: l1 &+ other.l1,
            l2: l2 &+ other.l2,
            l3: l3 &+ other.l3,
            l4: l4 &+ other.l4,
            l5: l5 &+ other.l5,
            l6: l6 &+ other.l6
        )
    }

    @inline(__always)
    func doubledLazy() -> Self {
        Self(l0: l0 << 1, l1: l1 << 1, l2: l2 << 1, l3: l3 << 1, l4: l4 << 1, l5: l5 << 1, l6: l6 << 1)
    }

    @inline(__always)
    func carryWeak() -> Self {
        let m56 = Self.mask56
        let m48 = Self.mask48
        let c = Profile.arithmetic.fieldFoldConstant
        var r0 = l0
        var r1 = l1 &+ (r0 >> 56)
        r0 &= m56
        var r2 = l2 &+ (r1 >> 56)
        r1 &= m56
        var r3 = l3 &+ (r2 >> 56)
        r2 &= m56
        var r4 = l4 &+ (r3 >> 56)
        r3 &= m56
        var r5 = l5 &+ (r4 >> 56)
        r4 &= m56
        var r6 = l6 &+ (r5 >> 56)
        r5 &= m56
        let top = r6 >> 48
        r6 &= m48
        r0 &+= top &* c
        r1 &+= r0 >> 56
        r0 &= m56
        return Self(l0: r0, l1: r1, l2: r2, l3: r3, l4: r4, l5: r5, l6: r6)
    }

    @inline(__always)
    func subtractingLazy(_ other: Self, biasMultiple: UInt64) -> Self {
        let c = Profile.arithmetic.fieldFoldConstant
        // Exact representation of p = 2^384 - c in 7 x 56-bit limbs (with l6 in 48 bits):
        // p0 = 2^56 - c, p1..p5 = 2^56 - 1, p6 = 2^48 - 1.
        // Note: (2^56 - c) + sum_{i=1..5} (2^56 - 1)*2^(56i) + (2^48 - 1)*2^336 = 2^384 - c = p.
        let p0 = (UInt64(1) << 56) &- c
        let pMid = Self.mask56
        let pTop = Self.mask48
        return Self(
            l0: l0 &+ biasMultiple &* p0 &- other.l0,
            l1: l1 &+ biasMultiple &* pMid &- other.l1,
            l2: l2 &+ biasMultiple &* pMid &- other.l2,
            l3: l3 &+ biasMultiple &* pMid &- other.l3,
            l4: l4 &+ biasMultiple &* pMid &- other.l4,
            l5: l5 &+ biasMultiple &* pMid &- other.l5,
            l6: l6 &+ biasMultiple &* pTop &- other.l6
        )
    }

    /// Exact 7 x 7 schoolbook product followed by Crandall reduction modulo `2^384 - c`.
    @inline(__always)
    func multiplied(by o: Self) -> Self {
        @inline(__always)
        func accProd(_ a: UInt64, _ b: UInt64, lo: inout UInt64, hi: inout UInt64) {
            let p = a.multipliedFullWidth(by: b)
            let (nLo, carry) = lo.addingReportingOverflow(p.low)
            lo = nLo
            hi &+= p.high &+ (carry ? 1 : 0)
        }
        @inline(__always)
        func pop56(lo: inout UInt64, hi: inout UInt64) -> UInt64 {
            let limb = lo & Self.mask56
            lo = (lo >> 56) | (hi << 8)
            hi >>= 56
            return limb
        }

        // Compute exact 14-limb product in base 2^56 (t0..t13).
        var lo: UInt64 = 0
        var hi: UInt64 = 0

        accProd(l0, o.l0, lo: &lo, hi: &hi)
        let t0 = pop56(lo: &lo, hi: &hi)

        accProd(l0, o.l1, lo: &lo, hi: &hi)
        accProd(l1, o.l0, lo: &lo, hi: &hi)
        let t1 = pop56(lo: &lo, hi: &hi)

        accProd(l0, o.l2, lo: &lo, hi: &hi)
        accProd(l1, o.l1, lo: &lo, hi: &hi)
        accProd(l2, o.l0, lo: &lo, hi: &hi)
        let t2 = pop56(lo: &lo, hi: &hi)

        accProd(l0, o.l3, lo: &lo, hi: &hi)
        accProd(l1, o.l2, lo: &lo, hi: &hi)
        accProd(l2, o.l1, lo: &lo, hi: &hi)
        accProd(l3, o.l0, lo: &lo, hi: &hi)
        let t3 = pop56(lo: &lo, hi: &hi)

        accProd(l0, o.l4, lo: &lo, hi: &hi)
        accProd(l1, o.l3, lo: &lo, hi: &hi)
        accProd(l2, o.l2, lo: &lo, hi: &hi)
        accProd(l3, o.l1, lo: &lo, hi: &hi)
        accProd(l4, o.l0, lo: &lo, hi: &hi)
        let t4 = pop56(lo: &lo, hi: &hi)

        accProd(l0, o.l5, lo: &lo, hi: &hi)
        accProd(l1, o.l4, lo: &lo, hi: &hi)
        accProd(l2, o.l3, lo: &lo, hi: &hi)
        accProd(l3, o.l2, lo: &lo, hi: &hi)
        accProd(l4, o.l1, lo: &lo, hi: &hi)
        accProd(l5, o.l0, lo: &lo, hi: &hi)
        let t5 = pop56(lo: &lo, hi: &hi)

        accProd(l0, o.l6, lo: &lo, hi: &hi)
        accProd(l1, o.l5, lo: &lo, hi: &hi)
        accProd(l2, o.l4, lo: &lo, hi: &hi)
        accProd(l3, o.l3, lo: &lo, hi: &hi)
        accProd(l4, o.l2, lo: &lo, hi: &hi)
        accProd(l5, o.l1, lo: &lo, hi: &hi)
        accProd(l6, o.l0, lo: &lo, hi: &hi)
        let t6 = pop56(lo: &lo, hi: &hi)

        accProd(l1, o.l6, lo: &lo, hi: &hi)
        accProd(l2, o.l5, lo: &lo, hi: &hi)
        accProd(l3, o.l4, lo: &lo, hi: &hi)
        accProd(l4, o.l3, lo: &lo, hi: &hi)
        accProd(l5, o.l2, lo: &lo, hi: &hi)
        accProd(l6, o.l1, lo: &lo, hi: &hi)
        let t7 = pop56(lo: &lo, hi: &hi)

        accProd(l2, o.l6, lo: &lo, hi: &hi)
        accProd(l3, o.l5, lo: &lo, hi: &hi)
        accProd(l4, o.l4, lo: &lo, hi: &hi)
        accProd(l5, o.l3, lo: &lo, hi: &hi)
        accProd(l6, o.l2, lo: &lo, hi: &hi)
        let t8 = pop56(lo: &lo, hi: &hi)

        accProd(l3, o.l6, lo: &lo, hi: &hi)
        accProd(l4, o.l5, lo: &lo, hi: &hi)
        accProd(l5, o.l4, lo: &lo, hi: &hi)
        accProd(l6, o.l3, lo: &lo, hi: &hi)
        let t9 = pop56(lo: &lo, hi: &hi)

        accProd(l4, o.l6, lo: &lo, hi: &hi)
        accProd(l5, o.l5, lo: &lo, hi: &hi)
        accProd(l6, o.l4, lo: &lo, hi: &hi)
        let t10 = pop56(lo: &lo, hi: &hi)

        accProd(l5, o.l6, lo: &lo, hi: &hi)
        accProd(l6, o.l5, lo: &lo, hi: &hi)
        let t11 = pop56(lo: &lo, hi: &hi)

        accProd(l6, o.l6, lo: &lo, hi: &hi)
        let t12 = pop56(lo: &lo, hi: &hi)
        let t13 = lo

        // Fold upper limbs (starting at 2^384 = 2^336 * 2^48) using 2^384 == c (mod p).
        // Extract high limbs aligned to 2^384 (shift right 48 bits from t6..t13):
        let m56 = Self.mask56
        let h0 = (t6 >> 48) | ((t7 << 8) & m56)
        let h1 = (t7 >> 48) | ((t8 << 8) & m56)
        let h2 = (t8 >> 48) | ((t9 << 8) & m56)
        let h3 = (t9 >> 48) | ((t10 << 8) & m56)
        let h4 = (t10 >> 48) | ((t11 << 8) & m56)
        let h5 = (t11 >> 48) | ((t12 << 8) & m56)
        let h6 = (t12 >> 48) | (t13 << 8)

        let c = Profile.arithmetic.fieldFoldConstant
        lo = t0
        hi = 0
        accProd(h0, c, lo: &lo, hi: &hi)
        var r0 = pop56(lo: &lo, hi: &hi)

        let (s1, c1) = lo.addingReportingOverflow(t1)
        lo = s1
        hi &+= c1 ? 1 : 0
        accProd(h1, c, lo: &lo, hi: &hi)
        var r1 = pop56(lo: &lo, hi: &hi)

        let (s2, c2) = lo.addingReportingOverflow(t2)
        lo = s2
        hi &+= c2 ? 1 : 0
        accProd(h2, c, lo: &lo, hi: &hi)
        let r2 = pop56(lo: &lo, hi: &hi)

        let (s3, c3) = lo.addingReportingOverflow(t3)
        lo = s3
        hi &+= c3 ? 1 : 0
        accProd(h3, c, lo: &lo, hi: &hi)
        let r3 = pop56(lo: &lo, hi: &hi)

        let (s4, c4) = lo.addingReportingOverflow(t4)
        lo = s4
        hi &+= c4 ? 1 : 0
        accProd(h4, c, lo: &lo, hi: &hi)
        let r4 = pop56(lo: &lo, hi: &hi)

        let (s5, c5) = lo.addingReportingOverflow(t5)
        lo = s5
        hi &+= c5 ? 1 : 0
        accProd(h5, c, lo: &lo, hi: &hi)
        let r5 = pop56(lo: &lo, hi: &hi)

        let (s6, c6) = lo.addingReportingOverflow(t6 & Self.mask48)
        lo = s6
        hi &+= c6 ? 1 : 0
        accProd(h6, c, lo: &lo, hi: &hi)
        let r6 = lo & Self.mask48
        let carryTopLo = (lo >> 48) | (hi << 16)
        let carryTopHi = hi >> 48
        // carryTop * c = (carryTopLo * c) + (carryTopHi * c) * 2^64
        let foldLo = carryTopLo.multipliedFullWidth(by: c)
        let foldHi = carryTopHi &* c
        let sum0 = r0 &+ (foldLo.low & m56)
        r0 = sum0 & m56
        let c01 = (sum0 >> 56) &+ (foldLo.low >> 56) &+ ((foldLo.high & Self.mask48) << 8)
        let sum1 = r1 &+ (c01 & m56)
        r1 = sum1 & m56
        let r2New = r2 &+ (sum1 >> 56) &+ (c01 >> 56) &+ (foldLo.high >> 48) &+ (foldHi << 16)
        return Self(l0: r0, l1: r1, l2: r2New, l3: r3, l4: r4, l5: r5, l6: r6)
    }

    @inline(__always)
    static func jacobianDouble(x: Self, y: Self, z: Self) -> (Self, Self, Self) {
        let a = x.multiplied(by: x)
        let b = y.multiplied(by: y)
        let c = b.multiplied(by: b)
        let xb = x.addingLazy(b)
        let d = xb.multiplied(by: xb)
            .subtractingLazy(a, biasMultiple: 2)
            .subtractingLazy(c, biasMultiple: 2)
            .doubledLazy()
            .carryWeak()
        let e = a.doubledLazy().addingLazy(a)
        let f = e.multiplied(by: e)
        let x3 = f.subtractingLazy(d.doubledLazy(), biasMultiple: 4).carryWeak()
        let c8 = c.doubledLazy().doubledLazy().doubledLazy()
        let y3 = e.multiplied(by: d.subtractingLazy(x3, biasMultiple: 4))
            .subtractingLazy(c8, biasMultiple: 16)
            .carryWeak()
        let z3 = y.multiplied(by: z).doubledLazy().carryWeak()
        return (x3, y3, z3)
    }
}

/// Shamir + Fermat Schnorr verifier running on the current Stage 4 field layer
/// (isolates the algorithmic GLV-Strauss + SafeGCD gain; compare against commit `92f14bb`
/// for the full Stage 3 -> Stage 4 end-to-end speedup).
private func verifyShamirFermatOnStage4Field<Profile: Secp384k1Profile>(
    _ signature: SchnorrSignature<Profile>,
    for message: [UInt8],
    publicKey: XOnlyPublicKey<Profile>
) -> Bool {
    guard let kind = Profile.verifiedKind else {
        return false
    }
    var hasher = SchnorrChallengePrefixCache.makeChallengeHasher(for: kind)
    hasher.update(signature.rBytes)
    hasher.update(publicKey.xBytes)
    hasher.update(message)
    let digest = hasher.finalize()
    let challenge = Scalar<Profile>(reducing48BigEndianBytes: digest)
    let rPoint = JacobianPoint<Profile>.linearCombinationGeneratorAndPoint(
        generatorScalar: signature.s,
        pointScalar: challenge.negated(),
        point: publicKey.point
    )
    guard !rPoint.isInfinity, rPoint.hasAffineX(signature.r) else {
        return false
    }
    guard let zInv = rPoint.z.inverseFermat() else {
        return false
    }
    let zInvSq = zInv.squared()
    let zInvCu = zInvSq.multiplied(by: zInv)
    let ax = rPoint.x.multiplied(by: zInvSq)
    let ay = rPoint.y.multiplied(by: zInvCu)
    let affineR = AffinePoint(verifiedOnCurveX: ax, y: ay)
    return affineR.hasEvenY && affineR.x == signature.r
}

private struct RawMicroVector {
    let pkHex: String
    let sigHex: String
    let msgHex: String
}

private func decodeHex(_ hex: String) -> [UInt8] {
    let chars = Array(hex.utf8)
    var out: [UInt8] = []
    out.reserveCapacity(chars.count / 2)
    func nibble(_ b: UInt8) -> UInt8 {
        switch b {
        case UInt8(ascii: "0")...UInt8(ascii: "9"): return b - UInt8(ascii: "0")
        case UInt8(ascii: "a")...UInt8(ascii: "f"): return b - UInt8(ascii: "a") + 10
        case UInt8(ascii: "A")...UInt8(ascii: "F"): return b - UInt8(ascii: "A") + 10
        default: preconditionFailure("Bad hex")
        }
    }
    var idx = 0
    while idx < chars.count {
        out.append((nibble(chars[idx]) << 4) | nibble(chars[idx + 1]))
        idx += 2
    }
    return out
}

private func runProfileMicrobenchmarks<Profile: Secp384k1Profile>(
    for _: Profile.Type,
    name: String,
    vectors: [RawMicroVector]
) throws {
    precondition(vectors.count == 4)
    print("\n================ \(name) ================")
    let pks = try vectors.map { try XOnlyPublicKey<Profile>(rawRepresentation: decodeHex($0.pkHex)) }
    let sigs = try vectors.map { try SchnorrSignature<Profile>(rawRepresentation: decodeHex($0.sigHex)) }
    let msgs = vectors.map { decodeHex($0.msgHex) }

    // Pre-warm static GLV generator tables and verify all 4 vectors.
    for i in 0..<4 {
        precondition(Schnorr<Profile>.verify(sigs[i], for: msgs[i], publicKey: pks[i]))
        precondition(verifyShamirFermatOnStage4Field(sigs[i], for: msgs[i], publicKey: pks[i]))
    }

    let fieldInputs = pks.map { $0.point.x } + pks.map { $0.point.y }
    let sScalars = sigs.map { $0.s }
    let uScalars: [Scalar<Profile>] = (0..<4).map { i in
        var hasher = SchnorrChallengePrefixCache.makeChallengeHasher(for: Profile.verifiedKind!)
        hasher.update(sigs[i].rBytes)
        hasher.update(pks[i].xBytes)
        hasher.update(msgs[i])
        return Scalar<Profile>(reducing48BigEndianBytes: hasher.finalize()).negated()
    }

    // 1. Dedicated squaring vs general multiplication (chained so each iteration depends on the prior output)
    print("[1] Field Squaring (multiplyFull vs squareFull)")
    var accMul = fieldInputs[0]
    let tMul = benchMedian("FieldElement.multiplied(by: self)", warmup: 2_000, iterations: 100_000) { _ in
        accMul = accMul.multiplied(by: accMul)
        return accMul.limbs.l0
    }
    var accSq = fieldInputs[0]
    let tSq = benchMedian("FieldElement.squared() [squareFull]", warmup: 2_000, iterations: 100_000) { _ in
        accSq = accSq.squared()
        return accSq.limbs.l0
    }
    precondition(accMul == accSq)
    print("  -> Speedup: \(formatHundredths(tMul / tSq))")

    // 2. Modular inversion across 8 rotated public field elements
    print("[2] Field Modular Inversion (8 rotated public inputs)")
    for fe in fieldInputs {
        let invF = fe.inverseFermat()!
        let invFixed = fe.inverseSafeGCDFixed()!
        let invVar = fe.inverseSafeGCDVar()!
        precondition(invF == invFixed && invF == invVar && fe.multiplied(by: invF) == .one)
    }
    let tFermat = benchMedian("inverseFermat() [384 sq + tail]", warmup: 16, iterations: 400) { i in
        fieldInputs[i & 7].inverseFermat()!.limbs.l0
    }
    let tSGCDFixed = benchMedian("inverseSafeGCDFixed() [15x60=900]", warmup: 32, iterations: 1_200) { i in
        fieldInputs[i & 7].inverseSafeGCDFixed()!.limbs.l0
    }
    let tSGCDVar = benchMedian("inverseSafeGCDVar() [ctz + early exit]", warmup: 32, iterations: 1_200) { i in
        fieldInputs[i & 7].inverseSafeGCDVar()!.limbs.l0
    }
    print(
        "  -> SafeGCDFixed vs Fermat: \(formatHundredths(tFermat / tSGCDFixed)) | "
            + "SafeGCDVar vs Fermat: \(formatHundredths(tFermat / tSGCDVar)) | "
            + "Var vs Fixed: \(formatHundredths(tSGCDFixed / tSGCDVar))"
    )

    // 3. Deferred normalization & combined 7x56 representation probe (chained dbl-2009-l)
    print("[3] Deferred Normalization & Representation Probe (verified dbl-2009-l Jacobian doubling)")
    let startJac = pks[0].point.jacobian
    var jCanon = startJac
    let tDblCanon = benchMedian("Canonical FieldElement (6x64) doubled()", warmup: 2_000, iterations: 50_000) { _ in
        jCanon = jCanon.doubled()
        return jCanon.x.limbs.l0
    }
    var ncx = NonCanonical64FieldElement<Profile>(startJac.x)
    var ncy = NonCanonical64FieldElement<Profile>(startJac.y)
    var ncz = NonCanonical64FieldElement<Profile>(startJac.z)
    let tDblNonCanon = benchMedian(
        "NonCanonical64 (6x64 [0,2^384-1], deferred <p) dbl-2009-l",
        warmup: 2_000,
        iterations: 50_000
    ) { _ in
        (ncx, ncy, ncz) = NonCanonical64FieldElement.jacobianDouble(x: ncx, y: ncy, z: ncz)
        return ncx.limbs.l0
    }
    let ncCheck = JacobianPoint<Profile>(
        uncheckedX: ncx.toCanonical(),
        y: ncy.toCanonical(),
        z: ncz.toCanonical()
    )
    precondition(ncCheck == jCanon, "NonCanonical64 diverged from canonical doubling!")

    var lx = Lazy56FieldElement<Profile>(startJac.x)
    var ly = Lazy56FieldElement<Profile>(startJac.y)
    var lz = Lazy56FieldElement<Profile>(startJac.z)
    let tDblLazy = benchMedian(
        "Combined 7x56 + lazy-normalization probe (49-mul Comba) dbl-2009-l",
        warmup: 2_000,
        iterations: 50_000
    ) { _ in
        (lx, ly, lz) = Lazy56FieldElement.jacobianDouble(x: lx, y: ly, z: lz)
        return lx.l0
    }
    let lazyCheck = JacobianPoint<Profile>(
        uncheckedX: lx.toCanonical(),
        y: ly.toCanonical(),
        z: lz.toCanonical()
    )
    precondition(lazyCheck == jCanon, "Lazy56FieldElement diverged from canonical doubling!")
    print(
        "  -> NonCanonical64 vs Canonical: \(formatHundredths(tDblCanon / tDblNonCanon)) | "
            + "Combined 7x56+lazy vs Canonical: \(formatHundredths(tDblCanon / tDblLazy))"
    )

    // 4. Multi-scalar multiplication across 4 rotated real Schnorr (s, -e, P) tuples
    print("[4] Multi-Scalar Multiplication ([s]G + [-e]P, 4 rotated vectors)")
    for i in 0..<4 {
        let pRef = JacobianPoint<Profile>.linearCombinationGeneratorAndPoint(
            generatorScalar: sScalars[i],
            pointScalar: uScalars[i],
            point: pks[i].point
        )
        for wP in 3...6 {
            let pOpt = JacobianPoint<Profile>.linearCombinationGLVStrauss(
                generatorScalar: sScalars[i],
                pointScalar: uScalars[i],
                point: pks[i].point,
                pointWindowWidth: wP
            )
            precondition(pRef == pOpt)
        }
    }
    let t2x = benchMedian("2x scalarMultiply (separate)", warmup: 8, iterations: 60) { i in
        let idx = i & 3
        let pt = JacobianPoint<Profile>.scalarMultiplyGenerator(sScalars[idx])
            .adding(JacobianPoint<Profile>.scalarMultiply(uScalars[idx], pks[idx].point))
        return pt.x.limbs.l0
    }
    let tShamir = benchMedian("1-bit Shamir (on Stage 4 field)", warmup: 12, iterations: 120) { i in
        let idx = i & 3
        let pt = JacobianPoint<Profile>.linearCombinationGeneratorAndPoint(
            generatorScalar: sScalars[idx],
            pointScalar: uScalars[idx],
            point: pks[idx].point
        )
        return pt.x.limbs.l0
    }
    let tGLV3 = benchMedian("4-way GLV-Strauss (wG=6, wP=3)", warmup: 20, iterations: 240) { i in
        let idx = i & 3
        return JacobianPoint<Profile>.linearCombinationGLVStrauss(
            generatorScalar: sScalars[idx],
            pointScalar: uScalars[idx],
            point: pks[idx].point,
            pointWindowWidth: 3
        ).x.limbs.l0
    }
    let tGLV4 = benchMedian("4-way GLV-Strauss (wG=6, wP=4)", warmup: 20, iterations: 240) { i in
        let idx = i & 3
        return JacobianPoint<Profile>.linearCombinationGLVStrauss(
            generatorScalar: sScalars[idx],
            pointScalar: uScalars[idx],
            point: pks[idx].point,
            pointWindowWidth: 4
        ).x.limbs.l0
    }
    let tGLV5 = benchMedian("4-way GLV-Strauss (wG=6, wP=5)", warmup: 20, iterations: 240) { i in
        let idx = i & 3
        return JacobianPoint<Profile>.linearCombinationGLVStrauss(
            generatorScalar: sScalars[idx],
            pointScalar: uScalars[idx],
            point: pks[idx].point,
            pointWindowWidth: 5
        ).x.limbs.l0
    }
    let tGLV6 = benchMedian("4-way GLV-Strauss (wG=6, wP=6)", warmup: 20, iterations: 240) { i in
        let idx = i & 3
        return JacobianPoint<Profile>.linearCombinationGLVStrauss(
            generatorScalar: sScalars[idx],
            pointScalar: uScalars[idx],
            point: pks[idx].point,
            pointWindowWidth: 6
        ).x.limbs.l0
    }
    let tBestGLV = min(min(tGLV3, tGLV4), min(tGLV5, tGLV6))
    print(
        "  -> Best GLV-Strauss vs Shamir (Stage 4 field): \(formatHundredths(tShamir / tBestGLV)) | "
            + "vs 2x scalarMultiply: \(formatHundredths(t2x / tBestGLV))"
    )

    // 5. End-to-end Schnorr.verify: Shamir+Fermat on Stage 4 field vs Stage 4 GLV-Strauss+SafeGCD
    print("[5] End-to-End Schnorr.verify (parsed valid, 4 rotated vectors)")
    let tVBase = benchMedian("Shamir + Fermat (on Stage 4 field)", warmup: 12, iterations: 120) { i in
        let idx = i & 3
        return verifyShamirFermatOnStage4Field(sigs[idx], for: msgs[idx], publicKey: pks[idx]) ? 1 : 0
    }
    let tV4 = benchMedian("Stage 4 optimized (GLV-Strauss wP=5 + SafeGCD)", warmup: 20, iterations: 240) { i in
        let idx = i & 3
        return Schnorr<Profile>.verify(sigs[idx], for: msgs[idx], publicKey: pks[idx]) ? 1 : 0
    }
    print(
        "  -> Algorithmic Speedup (GLV+SafeGCD over Shamir+Fermat on Stage 4 field): "
            + "\(formatHundredths(tVBase / tV4))"
    )
}

private let roasbeefMicroVectors: [RawMicroVector] = [
    RawMicroVector(
        pkHex:
            "7bd885affcadac37f6ff15ca4f18dbe9813d3baea6236b74a70c0719194db23c60d2faaf252effc26adc14b3a8502472",
        sigHex:
            "82a7797430c7c55728518aac75e6d7d89e09dddef450281ad8541919d92515cc503e685ca551ba4e8fde259ff3ee28be"
            + "a813964c962c2c9f8a082dc3dfcfc71864b89286909e29817735180cccb889aaf560cb03c870b535b2aa9febf1ea5a3b",
        msgHex:
            "1114171a1d202326292c2f3235383b3e4144474a4d505356595c5f6265686b6e7174777a7d"
    ),
    RawMicroVector(
        pkHex:
            "2715cfebf115cf7770d096fbf6c652e6661f588014012dbc0a4930627f4823e99533ee814a84ec0fce82c567071f48d0",
        sigHex:
            "863dff4c0ca1e33fda69690196b40d3acbc92c1c5300520cc0d181c67ebab0e0f295a8fe992b2b2bddde6b97b6304fcc"
            + "711d23ce76e8a8d9b003e4579a62d096a2402aa329d56d31008356503afa93043e34616536c335a70aabeac552f1806a",
        msgHex:
            "1115191d2125292d3135393d4145494d5155595d6165696d7175797d8185898d9195999da1a5a9adb1b5b9bdc1c5c9cd"
            + "d1d5d9dde1e5e9edf1f5f9fd0105090d1115191d2125292d3135"
    ),
    RawMicroVector(
        pkHex:
            "c438d617c95dfc6fbaba954c5a61002f1e1a6e32481ee846b80224567e16c189049f7491bb8276d23b4b48197e66bfd5",
        sigHex:
            "4df5f8f6abac2a4ba360df7de5cf9ca269d85f4c3ee6033ea9d8d0111387863acd84b164b711f0b8c3bb21c0c356e787"
            + "cd73f12979d211de55a290799480f2f336e39e35459830e6568b7cdff8610b65ec0b10045b01491a50f4b9f0bd00c78a",
        msgHex:
            "11161b20252a2f34393e43484d52575c61666b70757a7f84898e93989da2a7acb1b6bbc0c5cacfd4d9dee3e8edf2f7fc"
            + "01060b10151a1f24292e33383d42474c51565b60656a6f74797e83888d92979ca1a6abb0b5babfc4c9ced3d8dde2e7ec"
            + "f1f6fb00050a0f14191e23282d3237"
    ),
    RawMicroVector(
        pkHex:
            "204b0805bb56593d11cceab9a419ecd2bbe5998b411f4aa959c74c27114cdde47946246d62af342c3fc721746b4d0bb2",
        sigHex:
            "cb11b266df149bf701168ed51fe5794246d93394854d3616b38f43f7e982ac3264af865406c2d2dab442bbb99e177d31"
            + "c0210803e1dea8d430a0be9f169d8116236a0cba4b758f54c8b8c3830bb8db91a9f04e7c1da10549bd7f366d0e5cc96d",
        msgHex:
            "11171d23292f353b41474d53595f656b71777d83898f959ba1a7adb3b9bfc5cbd1d7dde3e9eff5fb01070d13191f252b"
            + "31373d43494f555b61676d73797f858b91979da3a9afb5bbc1c7cdd3d9dfe5ebf1f7fd03090f151b21272d33393f454b"
            + "51575d63696f757b81878d93999fa5abb1b7bdc3c9cfd5dbe1e7edf3f9ff050b11171d23292f353b41474d53595f656b"
            + "71777d83"
    ),
]

private let callebtcMicroVectors: [RawMicroVector] = [
    RawMicroVector(
        pkHex:
            "04bfef3785e4c3dd1069c7f0d981dcadafab5f46fc4489f99417f003b024d6887472234564b95e6224ec7ead1318f9ec",
        sigHex:
            "7a14f0e88a27c1530eb7763a2c050b8c996895e33e47bc50f2fbb0896488d144243af72a2f4452ac403405c8c03ef144"
            + "564edbc6ad16e164e13c2b688394de69895f00dbc0d0546371cfc7d17548f50972b87ef95c6c14506e1e350829315439",
        msgHex:
            "1114171a1d202326292c2f3235383b3e4144474a4d505356595c5f6265686b6e7174777a7d"
    ),
    RawMicroVector(
        pkHex:
            "88c228edb027f7cf835162a054dd78490953dc59d7b49335fda663949add5469b237fa8fb324a9f6aa72bc4e133be905",
        sigHex:
            "1dfb0f07484a93fe8b6b87d0f2d3e0aca4975bc01cb77c4bb07f30ea482d7ea5cee5e5a0b642a9d67c5c045720e048a4"
            + "4edce47a89c61ce0d4fdee27143d04a94476d33313800bcbc8f7607c08a1127fd48e4352698dad1cef5d985a70e354f0",
        msgHex:
            "1115191d2125292d3135393d4145494d5155595d6165696d7175797d8185898d9195999da1a5a9adb1b5b9bdc1c5c9cd"
            + "d1d5d9dde1e5e9edf1f5f9fd0105090d1115191d2125292d3135"
    ),
    RawMicroVector(
        pkHex:
            "52b1fb0eaddcd0bb7224225c48ea015d873e147522bdf45be666839757484548c3ef871b11af4e7372bfc487d413fee0",
        sigHex:
            "7dc71eac914df4ae9c6b8daeedeaacbbbcc52a550cde5010a48d051b1a247a2683c5ab24909fb916136608db49a695bd"
            + "2a2b7c8b6f10ac2d0291b696ac039769351c7092d135f58a90ab0c470c45c5ff81120c21fe07bdb53d239a495495a60f",
        msgHex:
            "11161b20252a2f34393e43484d52575c61666b70757a7f84898e93989da2a7acb1b6bbc0c5cacfd4d9dee3e8edf2f7fc"
            + "01060b10151a1f24292e33383d42474c51565b60656a6f74797e83888d92979ca1a6abb0b5babfc4c9ced3d8dde2e7ec"
            + "f1f6fb00050a0f14191e23282d3237"
    ),
    RawMicroVector(
        pkHex:
            "a75369779655f5663fa3de2c89158190fc6a95be9370501d92108e40b2f97ac81cde6e963f7581a9c9c9eaec392be9f2",
        sigHex:
            "baac316234ef0ce0875620487de080552c646361e2031edb2c5bbcdd2bae1e9041d13f7351220edfaa774c335b8ad5a7"
            + "f0830565d14d8c904b1bc4bec93042b8ed6d97c4c12bd1d9d594fafe12aa1fc9dc6a1af56371c8316cc37e50cd13ceb9",
        msgHex:
            "11171d23292f353b41474d53595f656b71777d83898f959ba1a7adb3b9bfc5cbd1d7dde3e9eff5fb01070d13191f252b"
            + "31373d43494f555b61676d73797f858b91979da3a9afb5bbc1c7cdd3d9dfe5ebf1f7fd03090f151b21272d33393f454b"
            + "51575d63696f757b81878d93999fa5abb1b7bdc3c9cfd5dbe1e7edf3f9ff050b11171d23292f353b41474d53595f656b"
            + "71777d83"
    ),
]

do {
    // Warm up CPU P-core clocks thoroughly before timing both profiles so comparisons are balanced.
    var warm = FieldElement<RoasbeefSecp384k1>.generatorX
    for _ in 0..<2_000_000 {
        warm = warm.squared().adding(.one)
    }
    precondition(!warm.isZero)

    try runProfileMicrobenchmarks(for: RoasbeefSecp384k1.self, name: "RoasbeefSecp384k1", vectors: roasbeefMicroVectors)
    try runProfileMicrobenchmarks(for: CallebtcSecp384k1.self, name: "CallebtcSecp384k1", vectors: callebtcMicroVectors)
} catch {
    fatalError("Microbenchmark failed: \(error)")
}
