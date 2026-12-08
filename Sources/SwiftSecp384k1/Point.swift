// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

/// Finite affine point `(x, y)` proven to lie on `y^2 = x^3 + b (mod p)` for curve `Profile`.
///
/// Every initializer validates the short Weierstrass curve equation (enforcing the
/// Biehl-Meyer-Muller invalid-curve invariant for `a = 0` curves). Because `b != 0` and
/// `#E(Fp) = n` is an odd prime, neither `(0, 0)` nor any `y == 0` 2-torsion point exists on `E`.
///
/// - Note: Public-input verification only (variable-time; not constant-time for secret data).
struct AffinePoint<Profile: Secp384k1Profile>: Equatable, Hashable, Sendable {
    let x: FieldElement<Profile>
    let y: FieldElement<Profile>

    /// Pinned base point `G` for `Profile` (`RoasbeefSecp384k1` has odd `Gy`; `CallebtcSecp384k1` has even `Gy`).
    static var generator: Self {
        let gx = FieldElement<Profile>.generatorX
        let gy = FieldElement<Profile>.generatorY
        assert(satisfiesCurveEquation(x: gx, y: gy))
        return Self(uncheckedOnCurveX: gx, y: gy)
    }

    /// Returns `true` iff `y^2 == x^3 + b (mod p)` for `Profile`.
    static func satisfiesCurveEquation(
        x: FieldElement<Profile>,
        y: FieldElement<Profile>
    ) -> Bool {
        let rhs = x.squared().multiplied(by: x).adding(.curveB)
        return y.squared() == rhs
    }

    /// Creates a finite affine point after verifying `y^2 == x^3 + b (mod p)`.
    init(x: FieldElement<Profile>, y: FieldElement<Profile>) throws {
        guard Self.satisfiesCurveEquation(x: x, y: y) else {
            throw SwiftSecp384k1Error.publicKeyNotOnCurve
        }
        self.x = x
        self.y = y
    }

    /// Internal constructor enforcing the curve equation via `precondition` so internal arithmetic bugs
    /// can never silently masquerade as infinity in Release builds.
    init(verifiedOnCurveX x: FieldElement<Profile>, y: FieldElement<Profile>) {
        precondition(Self.satisfiesCurveEquation(x: x, y: y), "Internal point left curve invariant")
        self.x = x
        self.y = y
    }

    /// Internal fast path for coordinates already algebraically proven to satisfy the curve equation.
    init(uncheckedOnCurveX x: FieldElement<Profile>, y: FieldElement<Profile>) {
        assert(Self.satisfiesCurveEquation(x: x, y: y))
        self.x = x
        self.y = y
    }

    /// Lifts a canonical x-coordinate to the unique on-curve point `(x, y)` matching `hasOddY`,
    /// or returns `nil` if `x^3 + b` is a quadratic non-residue modulo `p`.
    static func liftX(_ x: FieldElement<Profile>, hasOddY: Bool) -> Self? {
        let rhs = x.squared().multiplied(by: x).adding(.curveB)
        guard let root = rhs.squareRoot() else {
            return nil
        }
        let chosenY = (root.isOdd == hasOddY) ? root : root.negated()
        assert(chosenY.isOdd == hasOddY)
        return Self(uncheckedOnCurveX: x, y: chosenY)
    }

    /// Lifts a canonical x-coordinate to the unique on-curve point `(x, y)` with **even** `y`,
    /// or returns `nil` if `x^3 + b` is a quadratic non-residue modulo `p`.
    ///
    /// - Important: On `RoasbeefSecp384k1`, `liftX(Gx)` returns `-G` because `RoasbeefSecp384k1`'s
    ///   pinned `Gy` is odd. On `CallebtcSecp384k1`, `liftX(Gx)` returns `G`.
    static func liftX(_ x: FieldElement<Profile>) -> Self? {
        liftX(x, hasOddY: false)
    }

    /// Dispatches `liftX` to compile-time specialized concrete profile code inside `SwiftSecp384k1`
    /// so external SwiftPM modules avoid unspecialized generic witness-table dispatch, using checked
    /// type casts so a profile-dispatch mismatch can never silently re-tag coordinates in Release.
    static func liftXSpecialized(
        _ xLimbs: UInt384Limbs,
        hasOddY: Bool,
        kind: CurveProfileKind
    ) -> Self? {
        switch kind {
        case .roasbeef:
            guard
                let lifted = AffinePoint<RoasbeefSecp384k1>.liftX(
                    FieldElement(canonical: xLimbs),
                    hasOddY: hasOddY
                )
            else {
                return nil
            }
            guard let typed = lifted as? Self else {
                preconditionFailure("Profile specialization mismatch for RoasbeefSecp384k1")
            }
            return typed
        case .callebtc:
            guard
                let lifted = AffinePoint<CallebtcSecp384k1>.liftX(
                    FieldElement(canonical: xLimbs),
                    hasOddY: hasOddY
                )
            else {
                return nil
            }
            guard let typed = lifted as? Self else {
                preconditionFailure("Profile specialization mismatch for CallebtcSecp384k1")
            }
            return typed
        }
    }

    /// Returns `true` iff the canonical `y`-coordinate is even (`(y & 1) == 0`).
    var hasEvenY: Bool {
        !y.isOdd
    }

    /// Returns the additive inverse `-P = (x, -y mod p)` on the curve.
    func negated() -> Self {
        Self(uncheckedOnCurveX: x, y: y.negated())
    }

    /// Converts this finite affine point to Jacobian projective coordinates `(x : y : 1)`.
    var jacobian: JacobianPoint<Profile> {
        JacobianPoint(affine: self)
    }
}

/// Projective Jacobian point `(X : Y : Z)` representing affine `(X / Z^2, Y / Z^3)` on `y^2 = x^3 + b (mod p)`.
///
/// The point at infinity is represented canonically by `Z == 0` (`isInfinity == z.isZero`), so
/// infinity state and zero `Z` can never desynchronize. Equality (`==`) compares true projective
/// equivalence classes without modular inversion.
///
/// - Note: Public-input verification only (variable-time; not constant-time for secret data).
struct JacobianPoint<Profile: Secp384k1Profile>: Equatable, Sendable {
    let x: FieldElement<Profile>
    let y: FieldElement<Profile>
    let z: FieldElement<Profile>

    /// Canonical point at infinity (`Z == 0`).
    static var infinity: Self {
        Self(uncheckedX: .one, y: .one, z: .zero)
    }

    /// Pinned base point `G` in Jacobian coordinates `(Gx : Gy : 1)`.
    static var generator: Self {
        Self(affine: .generator)
    }

    /// Creates a Jacobian point `(point.x : point.y : 1)` from a proven on-curve affine point.
    init(affine point: AffinePoint<Profile>) {
        self.x = point.x
        self.y = point.y
        self.z = .one
    }

    /// Internal constructor for projective coordinates produced by group formulas.
    init(uncheckedX x: FieldElement<Profile>, y: FieldElement<Profile>, z: FieldElement<Profile>) {
        self.x = x
        self.y = y
        self.z = z
    }

    /// Returns a projectively equivalent triple `(X * lambda^2 : Y * lambda^3 : Z * lambda)` for non-zero `lambda`.
    func rescaled(by lambda: FieldElement<Profile>) -> Self {
        precondition(!lambda.isZero)
        if isInfinity {
            return .infinity
        }
        let l2 = lambda.squared()
        let l3 = l2.multiplied(by: lambda)
        let result = Self(
            uncheckedX: x.multiplied(by: l2),
            y: y.multiplied(by: l3),
            z: z.multiplied(by: lambda)
        )
        assert(result.isOnCurve)
        return result
    }

    /// Returns `true` iff this point is the point at infinity (`Z == 0`).
    var isInfinity: Bool {
        z.isZero
    }

    /// Checks the homogenized Jacobian curve equation `Y^2 == X^3 + b * Z^6 (mod p)` (or `Z == 0`).
    var isOnCurve: Bool {
        if isInfinity {
            return true
        }
        let z2 = z.squared()
        let z6 = z2.squared().multiplied(by: z2)
        let rhs = x.squared().multiplied(by: x).adding(FieldElement<Profile>.curveB.multiplied(by: z6))
        return y.squared() == rhs
    }

    /// Projective equality without inversion: `(X1 : Y1 : Z1) == (X2 : Y2 : Z2)`.
    static func == (lhs: Self, rhs: Self) -> Bool {
        if lhs.isInfinity && rhs.isInfinity {
            return true
        }
        if lhs.isInfinity || rhs.isInfinity {
            return false
        }
        let z1Sq = lhs.z.squared()
        let z2Sq = rhs.z.squared()
        if lhs.x.multiplied(by: z2Sq) != rhs.x.multiplied(by: z1Sq) {
            return false
        }
        let z1Cu = z1Sq.multiplied(by: lhs.z)
        let z2Cu = z2Sq.multiplied(by: rhs.z)
        return lhs.y.multiplied(by: z2Cu) == rhs.y.multiplied(by: z1Cu)
    }

    /// Returns the additive inverse `-P = (X : -Y : Z)`, preserving infinity.
    func negated() -> Self {
        if isInfinity {
            return .infinity
        }
        return Self(uncheckedX: x, y: y.negated(), z: z)
    }

    /// Returns `[2]P` using the `a = 0` Jacobian doubling formula (`EFD dbl-2009-l`: `2M + 5S`).
    func doubled() -> Self {
        // Note: `y.isZero` is defensive and mathematically unreachable on odd-prime-order built-in curves.
        if isInfinity || y.isZero {
            return .infinity
        }
        let a = x.squared()
        let b = y.squared()
        let c = b.squared()
        // d = 2 * ((X + Y^2)^2 - X^2 - Y^4) = 4 * X * Y^2
        let d = x.adding(b).squared().subtracting(a).subtracting(c).doubled()
        // e = 3 * X^2
        let e = a.doubled().adding(a)
        let f = e.squared()
        let x3 = f.subtracting(d.doubled())
        let c8 = c.multipliedBy8()
        let y3 = e.multiplied(by: d.subtracting(x3)).subtracting(c8)
        let z3 = y.multiplied(by: z).doubled()
        let result = Self(uncheckedX: x3, y: y3, z: z3)
        assert(result.isOnCurve)
        return result
    }

    /// Mixed addition `self + affine` (`Z2 == 1`, `EFD add-1998-cmo-2` mixed specialization),
    /// handling infinity, doubling, and inverse cases.
    func adding(_ affine: AffinePoint<Profile>) -> Self {
        if isInfinity {
            return Self(affine: affine)
        }
        let z1Sq = z.squared()
        let z1Cu = z1Sq.multiplied(by: z)
        let u2 = affine.x.multiplied(by: z1Sq)
        let s2 = affine.y.multiplied(by: z1Cu)
        let h = u2.subtracting(x)
        let r = s2.subtracting(y)

        if h.isZero {
            return r.isZero ? doubled() : .infinity
        }

        let hh = h.squared()
        let hhh = h.multiplied(by: hh)
        let v = x.multiplied(by: hh)

        let x3 = r.squared().subtracting(hhh).subtracting(v.doubled())
        let y3 = r.multiplied(by: v.subtracting(x3)).subtracting(y.multiplied(by: hhh))
        let z3 = z.multiplied(by: h)
        let result = Self(uncheckedX: x3, y: y3, z: z3)
        assert(result.isOnCurve)
        return result
    }

    /// Full Jacobian addition `self + other` (`EFD add-1998-cmo-2`),
    /// handling infinity, doubling, and inverse cases.
    func adding(_ other: Self) -> Self {
        if isInfinity {
            return other
        }
        if other.isInfinity {
            return self
        }
        let z1Sq = z.squared()
        let z2Sq = other.z.squared()
        let u1 = x.multiplied(by: z2Sq)
        let u2 = other.x.multiplied(by: z1Sq)
        let s1 = y.multiplied(by: z2Sq.multiplied(by: other.z))
        let s2 = other.y.multiplied(by: z1Sq.multiplied(by: z))
        let h = u2.subtracting(u1)
        let r = s2.subtracting(s1)

        if h.isZero {
            return r.isZero ? doubled() : .infinity
        }

        let hh = h.squared()
        let hhh = h.multiplied(by: hh)
        let v = u1.multiplied(by: hh)

        let x3 = r.squared().subtracting(hhh).subtracting(v.doubled())
        let y3 = r.multiplied(by: v.subtracting(x3)).subtracting(s1.multiplied(by: hhh))
        let z3 = z.multiplied(by: other.z).multiplied(by: h)
        let result = Self(uncheckedX: x3, y: y3, z: z3)
        assert(result.isOnCurve)
        return result
    }

    /// Fast inversion-free Jacobian x-coordinate equality test: returns `true` iff finite and `X == targetX * Z^2`.
    ///
    /// - Note: This check is parity-blind (matches both `R` and `-R`). BIP-340-style Schnorr
    ///   verification must still verify even affine `y` via ``toAffine()`` after passing this early check.
    func hasAffineX(_ targetX: FieldElement<Profile>) -> Bool {
        guard !isInfinity else {
            return false
        }
        return x == targetX.multiplied(by: z.squared())
    }

    /// Converts to a verified finite affine point `(X / Z^2, Y / Z^3)`, returning `nil` solely at infinity.
    func toAffine() -> AffinePoint<Profile>? {
        guard !isInfinity, let zInv = z.inversePublicVarTime() else {
            return nil
        }
        let zInvSq = zInv.squared()
        let zInvCu = zInvSq.multiplied(by: zInv)
        let ax = x.multiplied(by: zInvSq)
        let ay = y.multiplied(by: zInvCu)
        return AffinePoint(verifiedOnCurveX: ax, y: ay)
    }

    /// Reference MSB-to-LSB public scalar multiplication `[scalar]point` using mixed addition.
    static func scalarMultiply(
        _ scalar: Scalar<Profile>,
        _ point: AffinePoint<Profile>
    ) -> Self {
        if scalar.isZero {
            return .infinity
        }
        var acc = Self.infinity
        for bitIndex in stride(from: UInt384Limbs.bitWidth - 1, through: 0, by: -1) {
            if !acc.isInfinity {
                acc = acc.doubled()
            }
            if scalar.bit(at: bitIndex) {
                acc = acc.adding(point)
            }
        }
        return acc
    }

    /// Reference MSB-to-LSB public scalar multiplication `[scalar]point` over Jacobian coordinates.
    static func scalarMultiply(
        _ scalar: Scalar<Profile>,
        _ point: Self
    ) -> Self {
        if scalar.isZero || point.isInfinity {
            return .infinity
        }
        var acc = Self.infinity
        for bitIndex in stride(from: UInt384Limbs.bitWidth - 1, through: 0, by: -1) {
            if !acc.isInfinity {
                acc = acc.doubled()
            }
            if scalar.bit(at: bitIndex) {
                acc = acc.adding(point)
            }
        }
        return acc
    }

    /// Reference public scalar multiplication `[scalar]G` of the profile's pinned generator `G`.
    static func scalarMultiplyGenerator(_ scalar: Scalar<Profile>) -> Self {
        scalarMultiply(scalar, AffinePoint<Profile>.generator)
    }

    /// Reference 1-bit Shamir joint double-and-add computing `[generatorScalar]G + [pointScalar]point`.
    ///
    /// Handles `generatorScalar == 0`, `pointScalar == 0`, `point == G`, `point == -G` (`G + P == infinity`),
    /// and results equal to infinity cleanly without exceptions.
    static func linearCombinationGeneratorAndPoint(
        generatorScalar: Scalar<Profile>,
        pointScalar: Scalar<Profile>,
        point: AffinePoint<Profile>
    ) -> Self {
        if generatorScalar.isZero {
            return scalarMultiply(pointScalar, point)
        }
        if pointScalar.isZero {
            return scalarMultiplyGenerator(generatorScalar)
        }
        let generator = AffinePoint<Profile>.generator
        let combined = generator.jacobian.adding(point)
        var acc = Self.infinity
        for bitIndex in stride(from: UInt384Limbs.bitWidth - 1, through: 0, by: -1) {
            if !acc.isInfinity {
                acc = acc.doubled()
            }
            let sBit = generatorScalar.bit(at: bitIndex)
            let uBit = pointScalar.bit(at: bitIndex)
            if sBit && uBit {
                acc = acc.adding(combined)
            } else if sBit {
                acc = acc.adding(generator)
            } else if uBit {
                acc = acc.adding(point)
            }
        }
        return acc
    }
}
