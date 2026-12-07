// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

/// Pure Swift 5.9 signed 128-bit two's complement accumulator (`hi * 2^64 + lo`).
///
/// Avoids Swift 6-only `Int128` so the package stays strictly compatible with Swift 5.9+.
struct Int128Acc: Sendable {
    var lo: UInt64
    var hi: Int64

    @inline(__always)
    init() {
        self.lo = 0
        self.hi = 0
    }

    /// Accumulates the exact signed 128-bit product `a * b` into `self`.
    @inline(__always)
    mutating func addProduct(_ a: Int64, _ b: Int64) {
        let product = a.multipliedFullWidth(by: b)
        let (newLo, carry) = lo.addingReportingOverflow(product.low)
        lo = newLo
        hi = hi &+ product.high &+ (carry ? 1 : 0)
    }

    /// Discards the bottom 60 zero bits and performs an arithmetic right shift by 60 bits.
    @inline(__always)
    mutating func discardZeroLimb60() {
        assert((lo & Signed60Limbs.mask60UInt) == 0)
        lo = (lo >> 60) | (UInt64(bitPattern: hi) << 4)
        hi >>= 60
    }

    /// Extracts the bottom unsigned 60-bit limb (`[0, 2^60 - 1]`) and performs an arithmetic
    /// right shift by 60 bits.
    @inline(__always)
    mutating func popLimb60() -> Int64 {
        let limb = Int64(bitPattern: lo & Signed60Limbs.mask60UInt)
        lo = (lo >> 60) | (UInt64(bitPattern: hi) << 4)
        hi >>= 60
        return limb
    }

    /// Returns the remaining value as `Int64` (caller guarantees it fits in signed 64-bit range).
    @inline(__always)
    var asInt64: Int64 {
        assert(
            (hi == 0 && lo < (UInt64(1) << 63))
                || (hi == -1 && lo >= (UInt64(1) << 63))
        )
        return Int64(bitPattern: lo)
    }
}

/// Signed 420-bit integer stored as seven 60-bit limbs (`l0..l5 in [0, 2^60 - 1]`, `l6` signed).
///
/// Limb width `60` matches the 60-step Bernstein-Yang `divsteps2` batch size so dividing by `2^60`
/// is an exact one-limb shift.
struct Signed60Limbs: Equatable, Sendable {
    static let mask60UInt: UInt64 = (UInt64(1) << 60) - 1
    static let mask60: Int64 = (Int64(1) << 60) - 1

    var l0: Int64
    var l1: Int64
    var l2: Int64
    var l3: Int64
    var l4: Int64
    var l5: Int64
    var l6: Int64

    static let zero = Self(l0: 0, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0, l6: 0)
    static let one = Self(l0: 1, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0, l6: 0)

    init(
        l0: Int64,
        l1: Int64,
        l2: Int64,
        l3: Int64,
        l4: Int64,
        l5: Int64,
        l6: Int64
    ) {
        self.l0 = l0
        self.l1 = l1
        self.l2 = l2
        self.l3 = l3
        self.l4 = l4
        self.l5 = l5
        self.l6 = l6
    }

    /// Converts an unsigned 384-bit value (`6 x UInt64`) to exact canonical `7 x 60`-bit limbs.
    init(_ value: UInt384Limbs) {
        let mask = Self.mask60UInt
        self.l0 = Int64(bitPattern: value.l0 & mask)
        self.l1 = Int64(bitPattern: ((value.l0 >> 60) | (value.l1 << 4)) & mask)
        self.l2 = Int64(bitPattern: ((value.l1 >> 56) | (value.l2 << 8)) & mask)
        self.l3 = Int64(bitPattern: ((value.l2 >> 52) | (value.l3 << 12)) & mask)
        self.l4 = Int64(bitPattern: ((value.l3 >> 48) | (value.l4 << 16)) & mask)
        self.l5 = Int64(bitPattern: ((value.l4 >> 44) | (value.l5 << 20)) & mask)
        self.l6 = Int64(bitPattern: value.l5 >> 40)
    }

    /// Converts a non-negative 384-bit value (`0 <= self < 2^384`, `l0..l5 in [0, 2^60 - 1]`)
    /// back to `6 x UInt64` limbs.
    func toUInt384Limbs() -> UInt384Limbs {
        assert(l6 >= 0 && l6 < (Int64(1) << 24))
        let u0 = UInt64(bitPattern: l0)
        let u1 = UInt64(bitPattern: l1)
        let u2 = UInt64(bitPattern: l2)
        let u3 = UInt64(bitPattern: l3)
        let u4 = UInt64(bitPattern: l4)
        let u5 = UInt64(bitPattern: l5)
        let u6 = UInt64(bitPattern: l6)
        return UInt384Limbs(
            l0: u0 | (u1 << 60),
            l1: (u1 >> 4) | (u2 << 56),
            l2: (u2 >> 8) | (u3 << 52),
            l3: (u3 >> 12) | (u4 << 48),
            l4: (u4 >> 16) | (u5 << 44),
            l5: (u5 >> 20) | (u6 << 40)
        )
    }

    @inline(__always)
    var isZero: Bool {
        (l0 | l1 | l2 | l3 | l4 | l5 | l6) == 0
    }

    @inline(__always)
    var isOne: Bool {
        l0 == 1 && (l1 | l2 | l3 | l4 | l5 | l6) == 0
    }

    @inline(__always)
    var isMinusOne: Bool {
        l0 == Self.mask60
            && l1 == Self.mask60
            && l2 == Self.mask60
            && l3 == Self.mask60
            && l4 == Self.mask60
            && l5 == Self.mask60
            && l6 == -1
    }

    /// Exact limb-wise addition keeping `l0..l5 in [0, 2^60 - 1]`.
    @inline(__always)
    func adding(_ other: Self) -> Self {
        let mask = Self.mask60
        var c = l0 &+ other.l0
        let r0 = c & mask
        c = (c >> 60) &+ l1 &+ other.l1
        let r1 = c & mask
        c = (c >> 60) &+ l2 &+ other.l2
        let r2 = c & mask
        c = (c >> 60) &+ l3 &+ other.l3
        let r3 = c & mask
        c = (c >> 60) &+ l4 &+ other.l4
        let r4 = c & mask
        c = (c >> 60) &+ l5 &+ other.l5
        let r5 = c & mask
        let r6 = (c >> 60) &+ l6 &+ other.l6
        return Self(l0: r0, l1: r1, l2: r2, l3: r3, l4: r4, l5: r5, l6: r6)
    }

    /// Exact limb-wise subtraction keeping `l0..l5 in [0, 2^60 - 1]`.
    @inline(__always)
    func subtracting(_ other: Self) -> Self {
        let mask = Self.mask60
        var c = l0 &- other.l0
        let r0 = c & mask
        c = (c >> 60) &+ l1 &- other.l1
        let r1 = c & mask
        c = (c >> 60) &+ l2 &- other.l2
        let r2 = c & mask
        c = (c >> 60) &+ l3 &- other.l3
        let r3 = c & mask
        c = (c >> 60) &+ l4 &- other.l4
        let r4 = c & mask
        c = (c >> 60) &+ l5 &- other.l5
        let r5 = c & mask
        let r6 = (c >> 60) &+ l6 &- other.l6
        return Self(l0: r0, l1: r1, l2: r2, l3: r3, l4: r4, l5: r5, l6: r6)
    }

    /// Bitwise mask selection: returns `whenAllOnes` if `mask == -1`, `whenZero` if `mask == 0`.
    @inline(__always)
    static func select(mask: Int64, _ whenAllOnes: Self, _ whenZero: Self) -> Self {
        let invMask = ~mask
        return Self(
            l0: (whenAllOnes.l0 & mask) | (whenZero.l0 & invMask),
            l1: (whenAllOnes.l1 & mask) | (whenZero.l1 & invMask),
            l2: (whenAllOnes.l2 & mask) | (whenZero.l2 & invMask),
            l3: (whenAllOnes.l3 & mask) | (whenZero.l3 & invMask),
            l4: (whenAllOnes.l4 & mask) | (whenZero.l4 & invMask),
            l5: (whenAllOnes.l5 & mask) | (whenZero.l5 & invMask),
            l6: (whenAllOnes.l6 & mask) | (whenZero.l6 & invMask)
        )
    }

    /// Normalizes a value strictly in `(-p, 2p)` into canonical `[0, p - 1]` with zero branches.
    @inline(__always)
    func normalizedModulo(_ modulus: Self) -> Self {
        let negMask = l6 >> 63
        let added = adding(modulus)
        let subbed = subtracting(modulus)
        let geModMask = (~negMask) & (~(subbed.l6 >> 63))
        let nonNegative = Self.select(mask: negMask, added, self)
        let canonical = Self.select(mask: geModMask, subbed, nonNegative)
        assert(canonical.l6 >= 0 && canonical.subtracting(modulus).l6 < 0)
        return canonical
    }
}

/// 2x2 transition matrix produced by 60 batched Bernstein-Yang `divsteps2` iterations.
///
/// Satisfies `|u| + |v| <= 2^60` and `|q| + |r| <= 2^60`.
struct SafeGCDTransition: Sendable {
    let u: Int64
    let v: Int64
    let q: Int64
    let r: Int64
}

/// Pure Swift 5.9 Bernstein-Yang `safegcd` modular inversion over `7 x 60`-bit signed limbs
/// using the `delta = 1/2` (`divsteps2`) transition sequence.
///
/// Implements both:
/// - ``invertFixed(_:modulus:modulusInv2Pow60:)``: fixed `15 * 60 = 900` `divsteps2` iterations
///   with a source-level branch-free inner step (`>= 885` Wuille half-delta bound for 384-bit moduli:
///   `floor((45907 * 384 + 26313) / 19929) = 885`, per Bernstein-Yang 2019 & `libsecp256k1`
///   `doc/safegcd_implementation.md` / `safegcd-bounds`). Fixed-iteration only, not CT-audited.
/// - ``invertVar(_:modulus:modulusInv2Pow60:)``: public-input variable-time variant computing the
///   exact same `divsteps2` transition sequence while collapsing trailing-zero runs via
///   `trailingZeroBitCount` and exiting early once `g == 0` (typically 12-13 batches).
enum SafeGCD {
    /// Fixed batch count: `15 * 60 = 900 >= 885 = floor((45907 * 384 + 26313) / 19929)`
    /// (proven tight bound for `delta = 1/2` `divsteps2` on 384-bit moduli).
    static let fixedBatchCount = 15

    /// Upper batch cap for the variable-time loop. Because ``divsteps60Var`` computes the exact
    /// same transition sequence as ``divsteps60Fixed``, `g` must reach `0` within ``fixedBatchCount``
    /// batches (15 x 60 = 900 >= 885); exceeding 15 batches indicates an internal invariant failure.
    static let maxVarBatchCount = fixedBatchCount

    /// Computes 60 `divsteps2` iterations (`delta = 1/2`, represented as `k = delta + 1/2` starting at `1`)
    /// using source-level branchless masks on the bottom 60 bits of `f` and `g`.
    @inline(__always)
    static func divsteps60Fixed(
        k: inout Int64,
        f0: Int64,
        g0: Int64
    ) -> SafeGCDTransition {
        var u: Int64 = 1
        var v: Int64 = 0
        var q: Int64 = 0
        var r: Int64 = 1
        var f = UInt64(bitPattern: f0)
        var g = UInt64(bitPattern: g0)
        var curK = k

        for _ in 0..<60 {
            let gOddMask: Int64 = 0 &- Int64(bitPattern: g & 1)
            let kPosMask: Int64 = (0 &- curK) >> 63
            let swapMask: Int64 = gOddMask & kPosMask
            let swapUMask = UInt64(bitPattern: swapMask)

            // Conditional swap-and-negate when g is odd and k > 0:
            // k <- 1 - k, (f, g) <- (g, -f), (u, v, q, r) <- (q, r, -u, -v).
            let negF = 0 &- f
            let nextF = (g & swapUMask) | (f & ~swapUMask)
            let nextG = (negF & swapUMask) | (g & ~swapUMask)
            f = nextF
            g = nextG

            let nextU = (q & swapMask) | (u & ~swapMask)
            let nextV = (r & swapMask) | (v & ~swapMask)
            let nextQ = ((0 &- u) & swapMask) | (q & ~swapMask)
            let nextR = ((0 &- v) & swapMask) | (r & ~swapMask)
            u = nextU
            v = nextV
            q = nextQ
            r = nextR

            curK = ((1 &- curK) & swapMask) | (curK & ~swapMask)

            // Conditional add when g is odd: g <- g + f, q <- q + u, r <- r + v.
            let gOddUMask = UInt64(bitPattern: gOddMask)
            g = g &+ (f & gOddUMask)
            q = q &+ (u & gOddMask)
            r = r &+ (v & gOddMask)

            // Always shift: g <- g / 2, u <- 2u, v <- 2v, k <- k + 1.
            g >>= 1
            u &<<= 1
            v &<<= 1
            curK &+= 1
        }

        k = curK
        return SafeGCDTransition(u: u, v: v, q: q, r: r)
    }

    /// Computes the exact same 60 `divsteps2` transition as ``divsteps60Fixed`` for public inputs,
    /// collapsing consecutive even `g` steps via `trailingZeroBitCount`.
    @inline(__always)
    static func divsteps60Var(
        k: inout Int64,
        f0: Int64,
        g0: Int64
    ) -> SafeGCDTransition {
        var u: Int64 = 1
        var v: Int64 = 0
        var q: Int64 = 0
        var r: Int64 = 1
        var f = UInt64(bitPattern: f0)
        var g = UInt64(bitPattern: g0)
        var curK = k
        var remaining = 60

        while remaining > 0 {
            let zeros = min(remaining, g.trailingZeroBitCount)
            if zeros > 0 {
                g >>= zeros
                u &<<= zeros
                v &<<= zeros
                curK &+= Int64(zeros)
                remaining -= zeros
                if remaining == 0 {
                    break
                }
            }
            // Now g is odd and remaining > 0.
            if curK > 0 {
                curK = 1 &- curK
                let oldF = f
                f = g
                g = (g &- oldF) >> 1
                let oldU = u
                let oldV = v
                u = q &<< 1
                v = r &<< 1
                q = q &- oldU
                r = r &- oldV
            } else {
                g = (g &+ f) >> 1
                q = q &+ u
                r = r &+ v
                u &<<= 1
                v &<<= 1
            }
            curK &+= 1
            remaining -= 1
        }

        k = curK
        return SafeGCDTransition(u: u, v: v, q: q, r: r)
    }

    /// Updates `(f, g) <- ((u*f + v*g) / 2^60, (q*f + r*g) / 2^60)`.
    @inline(__always)
    static func updateFG(
        f: inout Signed60Limbs,
        g: inout Signed60Limbs,
        transition t: SafeGCDTransition
    ) {
        var cf = Int128Acc()
        var cg = Int128Acc()

        cf.addProduct(t.u, f.l0)
        cf.addProduct(t.v, g.l0)
        cf.discardZeroLimb60()

        cg.addProduct(t.q, f.l0)
        cg.addProduct(t.r, g.l0)
        cg.discardZeroLimb60()

        cf.addProduct(t.u, f.l1)
        cf.addProduct(t.v, g.l1)
        let nf0 = cf.popLimb60()

        cg.addProduct(t.q, f.l1)
        cg.addProduct(t.r, g.l1)
        let ng0 = cg.popLimb60()

        cf.addProduct(t.u, f.l2)
        cf.addProduct(t.v, g.l2)
        let nf1 = cf.popLimb60()

        cg.addProduct(t.q, f.l2)
        cg.addProduct(t.r, g.l2)
        let ng1 = cg.popLimb60()

        cf.addProduct(t.u, f.l3)
        cf.addProduct(t.v, g.l3)
        let nf2 = cf.popLimb60()

        cg.addProduct(t.q, f.l3)
        cg.addProduct(t.r, g.l3)
        let ng2 = cg.popLimb60()

        cf.addProduct(t.u, f.l4)
        cf.addProduct(t.v, g.l4)
        let nf3 = cf.popLimb60()

        cg.addProduct(t.q, f.l4)
        cg.addProduct(t.r, g.l4)
        let ng3 = cg.popLimb60()

        cf.addProduct(t.u, f.l5)
        cf.addProduct(t.v, g.l5)
        let nf4 = cf.popLimb60()

        cg.addProduct(t.q, f.l5)
        cg.addProduct(t.r, g.l5)
        let ng4 = cg.popLimb60()

        cf.addProduct(t.u, f.l6)
        cf.addProduct(t.v, g.l6)
        let nf5 = cf.popLimb60()
        let nf6 = cf.asInt64

        cg.addProduct(t.q, f.l6)
        cg.addProduct(t.r, g.l6)
        let ng5 = cg.popLimb60()
        let ng6 = cg.asInt64

        f = Signed60Limbs(l0: nf0, l1: nf1, l2: nf2, l3: nf3, l4: nf4, l5: nf5, l6: nf6)
        g = Signed60Limbs(l0: ng0, l1: ng1, l2: ng2, l3: ng3, l4: ng4, l5: ng5, l6: ng6)
    }

    /// Updates `(d, e) <- ((u*d + v*e) / 2^60 mod p, (q*d + r*e) / 2^60 mod p)` maintaining `0 <= d, e < p`.
    @inline(__always)
    static func updateDE(
        d: inout Signed60Limbs,
        e: inout Signed60Limbs,
        modulus p: Signed60Limbs,
        modulusInv2Pow60 pInv60: UInt64,
        transition t: SafeGCDTransition
    ) {
        let maskUInt = Signed60Limbs.mask60UInt

        var cd = Int128Acc()
        cd.addProduct(t.u, d.l0)
        cd.addProduct(t.v, e.l0)
        let md = Int64(bitPattern: ((0 &- (cd.lo & maskUInt)) &* pInv60) & maskUInt)
        cd.addProduct(md, p.l0)
        cd.discardZeroLimb60()

        var ce = Int128Acc()
        ce.addProduct(t.q, d.l0)
        ce.addProduct(t.r, e.l0)
        let me = Int64(bitPattern: ((0 &- (ce.lo & maskUInt)) &* pInv60) & maskUInt)
        ce.addProduct(me, p.l0)
        ce.discardZeroLimb60()

        cd.addProduct(t.u, d.l1)
        cd.addProduct(t.v, e.l1)
        cd.addProduct(md, p.l1)
        let nd0 = cd.popLimb60()

        ce.addProduct(t.q, d.l1)
        ce.addProduct(t.r, e.l1)
        ce.addProduct(me, p.l1)
        let ne0 = ce.popLimb60()

        cd.addProduct(t.u, d.l2)
        cd.addProduct(t.v, e.l2)
        cd.addProduct(md, p.l2)
        let nd1 = cd.popLimb60()

        ce.addProduct(t.q, d.l2)
        ce.addProduct(t.r, e.l2)
        ce.addProduct(me, p.l2)
        let ne1 = ce.popLimb60()

        cd.addProduct(t.u, d.l3)
        cd.addProduct(t.v, e.l3)
        cd.addProduct(md, p.l3)
        let nd2 = cd.popLimb60()

        ce.addProduct(t.q, d.l3)
        ce.addProduct(t.r, e.l3)
        ce.addProduct(me, p.l3)
        let ne2 = ce.popLimb60()

        cd.addProduct(t.u, d.l4)
        cd.addProduct(t.v, e.l4)
        cd.addProduct(md, p.l4)
        let nd3 = cd.popLimb60()

        ce.addProduct(t.q, d.l4)
        ce.addProduct(t.r, e.l4)
        ce.addProduct(me, p.l4)
        let ne3 = ce.popLimb60()

        cd.addProduct(t.u, d.l5)
        cd.addProduct(t.v, e.l5)
        cd.addProduct(md, p.l5)
        let nd4 = cd.popLimb60()

        ce.addProduct(t.q, d.l5)
        ce.addProduct(t.r, e.l5)
        ce.addProduct(me, p.l5)
        let ne4 = ce.popLimb60()

        cd.addProduct(t.u, d.l6)
        cd.addProduct(t.v, e.l6)
        cd.addProduct(md, p.l6)
        let nd5 = cd.popLimb60()
        let nd6 = cd.asInt64

        ce.addProduct(t.q, d.l6)
        ce.addProduct(t.r, e.l6)
        ce.addProduct(me, p.l6)
        let ne5 = ce.popLimb60()
        let ne6 = ce.asInt64

        d = Signed60Limbs(l0: nd0, l1: nd1, l2: nd2, l3: nd3, l4: nd4, l5: nd5, l6: nd6)
            .normalizedModulo(p)
        e = Signed60Limbs(l0: ne0, l1: ne1, l2: ne2, l3: ne3, l4: ne4, l5: ne5, l6: ne6)
            .normalizedModulo(p)
    }

    /// Fixed-iteration 900-divstep `safegcd` inversion for non-zero `0 < x < modulus`.
    static func invertFixed(
        _ value: UInt384Limbs,
        modulus: UInt384Limbs,
        modulusInv2Pow60: UInt64
    ) -> UInt384Limbs {
        precondition(!value.isZero && value.isLessThan(modulus))
        let pLimbs = Signed60Limbs(modulus)
        var f = pLimbs
        var g = Signed60Limbs(value)
        var d = Signed60Limbs.zero
        var e = Signed60Limbs.one
        var k: Int64 = 1

        for _ in 0..<fixedBatchCount {
            let transition = divsteps60Fixed(k: &k, f0: f.l0, g0: g.l0)
            updateFG(f: &f, g: &g, transition: transition)
            updateDE(d: &d, e: &e, modulus: pLimbs, modulusInv2Pow60: modulusInv2Pow60, transition: transition)
        }

        precondition(g.isZero && (f.isOne || f.isMinusOne), "SafeGCD fixed iteration did not converge")
        let negateMask = f.l6 >> 63
        let negatedD = pLimbs.subtracting(d)
        let result = Signed60Limbs.select(mask: negateMask, negatedD, d).toUInt384Limbs()
        assert(result.isLessThan(modulus))
        return result
    }

    /// Public-input variable-time `safegcd` inversion with ctz jumps and early exit on `g == 0`.
    static func invertVar(
        _ value: UInt384Limbs,
        modulus: UInt384Limbs,
        modulusInv2Pow60: UInt64
    ) -> UInt384Limbs {
        precondition(!value.isZero && value.isLessThan(modulus))
        let pLimbs = Signed60Limbs(modulus)
        var f = pLimbs
        var g = Signed60Limbs(value)
        var d = Signed60Limbs.zero
        var e = Signed60Limbs.one
        var k: Int64 = 1
        var batches = 0

        while !g.isZero {
            precondition(batches < maxVarBatchCount, "SafeGCD var exceeded batch bound")
            batches += 1
            let transition = divsteps60Var(k: &k, f0: f.l0, g0: g.l0)
            updateFG(f: &f, g: &g, transition: transition)
            updateDE(d: &d, e: &e, modulus: pLimbs, modulusInv2Pow60: modulusInv2Pow60, transition: transition)
        }

        precondition(f.isOne || f.isMinusOne, "SafeGCD var reached non-unit gcd")
        let result: UInt384Limbs
        if f.l6 < 0 {
            result = pLimbs.subtracting(d).toUInt384Limbs()
        } else {
            result = d.toUInt384Limbs()
        }
        assert(result.isLessThan(modulus))
        return result
    }
}

extension FieldElement {
    /// Fixed-iteration 900-divstep Bernstein-Yang `safegcd` modular inverse modulo `p`, returning `nil` for `.zero`.
    ///
    /// - Note: Fixed-iteration (`15 * 60 = 900` divsteps) with source-level branch-free inner loop;
    ///   entry/exit validation checks branch and LLVM codegen has not been formally audited for
    ///   secret-input constant-time execution (public verification only; see `docs/security.md`).
    func inverseSafeGCDFixed() -> Self? {
        if isZero {
            return nil
        }
        let arith = Profile.arithmetic
        let invLimbs = SafeGCD.invertFixed(
            limbs,
            modulus: arith.fieldModulus,
            modulusInv2Pow60: arith.fieldModInv2Pow60
        )
        return Self(canonical: invLimbs)
    }

    /// Public-input variable-time Bernstein-Yang `safegcd` modular inverse modulo `p`, returning `nil` for `.zero`.
    ///
    /// **Public verification inputs only**: execution time depends on trailing zeros and bit length of `self`.
    func inverseSafeGCDVar() -> Self? {
        if isZero {
            return nil
        }
        let arith = Profile.arithmetic
        let invLimbs = SafeGCD.invertVar(
            limbs,
            modulus: arith.fieldModulus,
            modulusInv2Pow60: arith.fieldModInv2Pow60
        )
        return Self(canonical: invLimbs)
    }
}
