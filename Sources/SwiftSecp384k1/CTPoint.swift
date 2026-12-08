// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

/// Homogeneous projective point `(X : Y : Z)` on `y^2 = x^3 + b (mod p)` using Renes-Costello-Batina
/// (2015, ePrint 2015/1060) complete exception-free addition and doubling formulas for `a = 0` (Stage 5).
///
/// Because both ``RoasbeefSecp384k1`` (`b = 7`) and ``CallebtcSecp384k1`` (`b = 10`) have prime order
/// `n` (cofactor `h = 1`, no points of order 2), `x^3 + b` has no roots in `F_p`, so Algorithm 7
/// (``addingCT(_:)``) and Algorithm 9 (``doubledCT()``) are mathematically complete with **zero
/// exceptional cases** for all `(P, Q)` including `O + O`, `O + P`, `P + O`, `P + P`, and `P + (-P) = O`
/// (`O = (0 : 1 : 0)`).
struct CTProjectivePoint<Profile: Secp384k1Profile>: Sendable {
    var x: CTFieldElement<Profile>
    var y: CTFieldElement<Profile>
    var z: CTFieldElement<Profile>

    /// Canonical point at infinity `(0 : 1 : 0)`.
    static var infinity: Self {
        Self(x: .zero, y: .one, z: .zero)
    }

    /// Pinned base point `G` in projective form `(Gx : Gy : 1)`.
    static var generator: Self {
        Self(x: .generatorX, y: .generatorY, z: .one)
    }

    /// Branch-free conditional selection between two projective points.
    @inline(__always)
    static func conditionalSelect(mask: UInt64, _ whenAllOnes: Self, _ whenZero: Self) -> Self {
        Self(
            x: CTFieldElement.conditionalSelect(mask: mask, whenAllOnes.x, whenZero.x),
            y: CTFieldElement.conditionalSelect(mask: mask, whenAllOnes.y, whenZero.y),
            z: CTFieldElement.conditionalSelect(mask: mask, whenAllOnes.z, whenZero.z)
        )
    }

    /// Renes-Costello-Batina (2015) Algorithm 9: complete projective doubling for `a = 0` (`b3 = 3b`).
    ///
    /// Executes in strictly constant time (`6M + 2S + 1m_{3b}`) with zero branches and preserves
    /// `(0 : 1 : 0)` cleanly.
    @inline(never)
    func doubledCT() -> Self {
        var t0 = y.squared()
        var z3 = t0.multipliedBy8()
        var t1 = y.multiplied(by: z)
        var t2 = z.squared().multipliedBy3B()
        var x3 = t2.multiplied(by: z3)
        var y3 = t0.adding(t2)
        z3 = t1.multiplied(by: z3)
        t1 = t2.doubled()
        t2 = t1.adding(t2)
        t0 = t0.subtracting(t2)
        y3 = t0.multiplied(by: y3)
        y3 = x3.adding(y3)
        t1 = x.multiplied(by: y)
        x3 = t0.multiplied(by: t1).doubled()
        return Self(x: x3, y: y3, z: z3)
    }

    /// Renes-Costello-Batina (2015) Algorithm 7: complete projective addition for `a = 0` (`b3 = 3b`).
    ///
    /// Executes in strictly constant time (`12M + 2m_{3b}`) with zero exceptional branches across all
    /// pairs `(self, other)` on `E(F_p) x E(F_p)`.
    @inline(never)
    func addingCT(_ other: Self) -> Self {
        var t0 = x.multiplied(by: other.x)
        var t1 = y.multiplied(by: other.y)
        var t2 = z.multiplied(by: other.z)
        var t3 = x.adding(y)
        var t4 = other.x.adding(other.y)
        t3 = t3.multiplied(by: t4)
        t4 = t0.adding(t1)
        t3 = t3.subtracting(t4)
        t4 = y.adding(z)
        var x3 = other.y.adding(other.z)
        t4 = t4.multiplied(by: x3)
        x3 = t1.adding(t2)
        t4 = t4.subtracting(x3)
        x3 = x.adding(z)
        var y3 = other.x.adding(other.z)
        x3 = x3.multiplied(by: y3)
        y3 = t0.adding(t2)
        y3 = x3.subtracting(y3)
        x3 = t0.doubled()
        t0 = x3.adding(t0)
        t2 = t2.multipliedBy3B()
        var z3 = t1.adding(t2)
        t1 = t1.subtracting(t2)
        y3 = y3.multipliedBy3B()
        x3 = t4.multiplied(by: y3)
        t2 = t3.multiplied(by: t1)
        x3 = t2.subtracting(x3)
        y3 = y3.multiplied(by: t0)
        t1 = t1.multiplied(by: z3)
        y3 = t1.adding(y3)
        t0 = t0.multiplied(by: t3)
        z3 = z3.multiplied(by: t4)
        z3 = z3.adding(t0)
        return Self(x: x3, y: y3, z: z3)
    }

    /// Constant-time projective-to-affine conversion via branch-free Fermat inversion (`z^(p - 2)`).
    ///
    /// When `self` is infinity (`z == 0`), `zInv == 0`, `(x, y) == (0, 0)`, and `isInfinityMask == ~0`.
    @inline(never)
    func toAffineCT() -> (x: CTFieldElement<Profile>, y: CTFieldElement<Profile>, isInfinityMask: UInt64) {
        let zInv = z.inverseCT()
        let ax = x.multiplied(by: zInv)
        let ay = y.multiplied(by: zInv)
        return (ax, ay, z.isZeroMask())
    }

    /// Constant-time fixed-table-scan scalar multiplication `[scalar]G` using 4×16 strided comb tables
    /// (`[j * 2^(96*m)]G` for `m in 0..<4`, `j in 0..<16`).
    ///
    /// Dispatches to concrete `RoasbeefSecp384k1` / `CallebtcSecp384k1` specializations so WMO calls
    /// the zero-branch specialized `doubledCT` and `addingCT` kernels directly with zero generic
    /// witness dispatch. Splits the 384-bit scalar into four 96-bit chunks `(top32, low64)` with zero
    /// `switch` dispatch, executes exactly 92 complete doublings (`23 * 4`) and 96 complete additions
    /// (`24 * 4`), and scans all 16 entries of every table sequentially via `CTMask.fromEqual`.
    static func scalarMultiplyGeneratorCT(_ scalar: CTScalar<Profile>) -> Self {
        guard let kind = Profile.verifiedKind else {
            preconditionFailure("Unsupported Secp384k1Profile in scalarMultiplyGeneratorCT")
        }
        switch kind {
        case .roasbeef:
            let table = CTGeneratorTableCache.roasbeefTable
            precondition(table.count == 64)
            let res: CTProjectivePoint<RoasbeefSecp384k1> = table.withUnsafeBufferPointer { buf in
                guard let basePtr = buf.baseAddress else {
                    preconditionFailure("Empty CT generator table")
                }
                return CTGeneratorTableCache.scalarMultiplyFromTableRoasbeefCT(
                    scalar.limbs,
                    basePtr: basePtr
                )
            }
            guard let typed = res as? Self else {
                preconditionFailure("CT scalar multiply profile cast mismatch for RoasbeefSecp384k1")
            }
            return typed
        case .callebtc:
            let table = CTGeneratorTableCache.callebtcTable
            precondition(table.count == 64)
            let res: CTProjectivePoint<CallebtcSecp384k1> = table.withUnsafeBufferPointer { buf in
                guard let basePtr = buf.baseAddress else {
                    preconditionFailure("Empty CT generator table")
                }
                return CTGeneratorTableCache.scalarMultiplyFromTableCallebtcCT(
                    scalar.limbs,
                    basePtr: basePtr
                )
            }
            guard let typed = res as? Self else {
                preconditionFailure("CT scalar multiply profile cast mismatch for CallebtcSecp384k1")
            }
            return typed
        }
    }

    @inline(__always)
    static func scalarMultiplyFromTableCT(
        _ limbs: UInt384Limbs,
        basePtr: UnsafePointer<RawCTProjectivePoint>
    ) -> Self {
        var hi0 = limbs.l1 & 0xffff_ffff
        var lo0 = limbs.l0
        var hi1 = limbs.l2 >> 32
        var lo1 = (limbs.l2 << 32) | (limbs.l1 >> 32)
        var hi2 = limbs.l4 & 0xffff_ffff
        var lo2 = limbs.l3
        var hi3 = limbs.l5 >> 32
        var lo3 = (limbs.l5 << 32) | (limbs.l4 >> 32)
        defer {
            CTZeroizer.zeroize(&hi0)
            CTZeroizer.zeroize(&lo0)
            CTZeroizer.zeroize(&hi1)
            CTZeroizer.zeroize(&lo1)
            CTZeroizer.zeroize(&hi2)
            CTZeroizer.zeroize(&lo2)
            CTZeroizer.zeroize(&hi3)
            CTZeroizer.zeroize(&lo3)
        }

        var acc = Self.infinity

        // Phase 1: top 32 bits of each 96-bit chunk (8 nibbles, step 7 down to 0).
        var shift: UInt64 = 28
        for step in 0..<8 {
            if step > 0 {
                acc = acc.doubledCT()
                acc = acc.doubledCT()
                acc = acc.doubledCT()
                acc = acc.doubledCT()
            }
            acc = acc.addingCT(scanTable16CT(basePtr: basePtr, tableOffset: 0, nibble: (hi0 >> shift) & 0xF))
            acc = acc.addingCT(scanTable16CT(basePtr: basePtr, tableOffset: 16, nibble: (hi1 >> shift) & 0xF))
            acc = acc.addingCT(scanTable16CT(basePtr: basePtr, tableOffset: 32, nibble: (hi2 >> shift) & 0xF))
            acc = acc.addingCT(scanTable16CT(basePtr: basePtr, tableOffset: 48, nibble: (hi3 >> shift) & 0xF))
            shift &-= 4
        }

        // Phase 2: bottom 64 bits of each 96-bit chunk (16 nibbles, step 15 down to 0).
        shift = 60
        for _ in 0..<16 {
            acc = acc.doubledCT()
            acc = acc.doubledCT()
            acc = acc.doubledCT()
            acc = acc.doubledCT()
            acc = acc.addingCT(scanTable16CT(basePtr: basePtr, tableOffset: 0, nibble: (lo0 >> shift) & 0xF))
            acc = acc.addingCT(scanTable16CT(basePtr: basePtr, tableOffset: 16, nibble: (lo1 >> shift) & 0xF))
            acc = acc.addingCT(scanTable16CT(basePtr: basePtr, tableOffset: 32, nibble: (lo2 >> shift) & 0xF))
            acc = acc.addingCT(scanTable16CT(basePtr: basePtr, tableOffset: 48, nibble: (lo3 >> shift) & 0xF))
            shift &-= 4
        }
        return acc
    }

    /// Full linear scan over 16 projective table entries at public `tableOffset`, selecting `nibble`
    /// with zero secret-indexed loads and zero per-element bounds-check branches.
    @inline(never)
    private static func scanTable16CT(
        basePtr: UnsafePointer<RawCTProjectivePoint>,
        tableOffset: Int,
        nibble: UInt64
    ) -> Self {
        let ptr = basePtr.advanced(by: tableOffset)
        var selected = ptr.pointee.projective(as: Profile.self)
        var idx = 1
        while idx < 16 {
            let candidate = ptr.advanced(by: idx).pointee.projective(as: Profile.self)
            let matchMask = CTMask.fromEqual(nibble, UInt64(idx))
            selected = Self.conditionalSelect(mask: matchMask, candidate, selected)
            idx &+= 1
        }
        return selected
    }

    /// Constant-time arbitrary-point scalar multiplication `[scalar]point` using a stack-allocated
    /// 16-entry projective table `[0]P ... [15]P` and full 16-entry linear scan (`scanTable16CT`).
    ///
    /// Dispatches to concrete `RoasbeefSecp384k1` / `CallebtcSecp384k1` specializations so WMO calls
    /// the zero-branch specialized `doubledCT` and `addingCT` kernels directly with zero generic
    /// witness dispatch, and wipes the stack table and scalar limbs in `defer` via `CTZeroizer`.
    static func scalarMultiplyPointCT(
        _ scalar: CTScalar<Profile>,
        point: AffinePoint<Profile>
    ) -> Self {
        guard let kind = Profile.verifiedKind else {
            preconditionFailure("Unsupported Secp384k1Profile in scalarMultiplyPointCT")
        }
        switch kind {
        case .roasbeef:
            let res = CTVariableBaseCore.scalarMultiplyPointRoasbeefCT(
                scalar.limbs,
                x: point.x.limbs,
                y: point.y.limbs
            )
            guard let typed = res as? Self else {
                preconditionFailure("CT variable-base multiply profile cast mismatch for RoasbeefSecp384k1")
            }
            return typed
        case .callebtc:
            let res = CTVariableBaseCore.scalarMultiplyPointCallebtcCT(
                scalar.limbs,
                x: point.x.limbs,
                y: point.y.limbs
            )
            guard let typed = res as? Self else {
                preconditionFailure("CT variable-base multiply profile cast mismatch for CallebtcSecp384k1")
            }
            return typed
        }
    }

    @inline(__always)
    static func scalarMultiplyPointImpl(
        _ limbs: UInt384Limbs,
        x: UInt384Limbs,
        y: UInt384Limbs
    ) -> Self {
        var secretLimbs = limbs
        defer { CTZeroizer.zeroize(&secretLimbs) }

        return withUnsafeTemporaryAllocation(of: RawCTProjectivePoint.self, capacity: 16) { table in
            defer {
                if let base = table.baseAddress {
                    CTZeroizer.zeroize(
                        UnsafeMutableRawPointer(base),
                        count: 16 * MemoryLayout<RawCTProjectivePoint>.stride
                    )
                }
            }
            buildVariableBaseTable(table, x: x, y: y)
            guard let basePtr = table.baseAddress else {
                preconditionFailure("Empty CT variable-base table")
            }
            return runVariableBaseLadder(secretLimbs, basePtr: UnsafePointer(basePtr))
        }
    }

    @inline(__always)
    private static func buildVariableBaseTable(
        _ table: UnsafeMutableBufferPointer<RawCTProjectivePoint>,
        x: UInt384Limbs,
        y: UInt384Limbs
    ) {
        let inf = Self.infinity
        let pProj = Self(
            x: CTFieldElement<Profile>(canonical: x),
            y: CTFieldElement<Profile>(canonical: y),
            z: .one
        )
        table.initializeElement(
            at: 0,
            to: RawCTProjectivePoint(x: inf.x.limbs, y: inf.y.limbs, z: inf.z.limbs)
        )
        table.initializeElement(
            at: 1,
            to: RawCTProjectivePoint(x: pProj.x.limbs, y: pProj.y.limbs, z: pProj.z.limbs)
        )
        var multiple = pProj
        for idx in 2..<16 {
            multiple = multiple.addingCT(pProj)
            table.initializeElement(
                at: idx,
                to: RawCTProjectivePoint(
                    x: multiple.x.limbs,
                    y: multiple.y.limbs,
                    z: multiple.z.limbs
                )
            )
        }
        CTZeroizer.zeroize(&multiple)
    }

    @inline(__always)
    private static func runVariableBaseLadder(
        _ secretLimbs: UInt384Limbs,
        basePtr: UnsafePointer<RawCTProjectivePoint>
    ) -> Self {
        var acc = Self.infinity
        withUnsafeTemporaryAllocation(of: UInt64.self, capacity: 6) { words in
            defer {
                if let wordBase = words.baseAddress {
                    CTZeroizer.zeroize(
                        UnsafeMutableRawPointer(wordBase),
                        count: 6 * MemoryLayout<UInt64>.stride
                    )
                }
            }
            words.initializeElement(at: 0, to: secretLimbs.l5)
            words.initializeElement(at: 1, to: secretLimbs.l4)
            words.initializeElement(at: 2, to: secretLimbs.l3)
            words.initializeElement(at: 3, to: secretLimbs.l2)
            words.initializeElement(at: 4, to: secretLimbs.l1)
            words.initializeElement(at: 5, to: secretLimbs.l0)
            for limbIndex in 0..<6 {
                var word = words[limbIndex]
                defer { CTZeroizer.zeroize(&word) }
                var shift: UInt64 = 60
                for step in 0..<16 {
                    if limbIndex > 0 || step > 0 {
                        acc = acc.doubledCT()
                        acc = acc.doubledCT()
                        acc = acc.doubledCT()
                        acc = acc.doubledCT()
                    }
                    let nibble = (word >> shift) & 0xF
                    acc = acc.addingCT(scanTable16CT(basePtr: basePtr, tableOffset: 0, nibble: nibble))
                    shift &-= 4
                }
            }
        }
        return acc
    }
}

/// Concrete `@inline(never)` variable-base CT scalar multiplication entry points for both profiles.
enum CTVariableBaseCore {
    @inline(never)
    static func scalarMultiplyPointRoasbeefCT(
        _ limbs: UInt384Limbs,
        x: UInt384Limbs,
        y: UInt384Limbs
    ) -> CTProjectivePoint<RoasbeefSecp384k1> {
        CTProjectivePoint<RoasbeefSecp384k1>.scalarMultiplyPointImpl(limbs, x: x, y: y)
    }

    @inline(never)
    static func scalarMultiplyPointCallebtcCT(
        _ limbs: UInt384Limbs,
        x: UInt384Limbs,
        y: UInt384Limbs
    ) -> CTProjectivePoint<CallebtcSecp384k1> {
        CTProjectivePoint<CallebtcSecp384k1>.scalarMultiplyPointImpl(limbs, x: x, y: y)
    }
}

/// Profile-neutral raw storage for cached CT projective generator table entries (`x`, `y`, `z` limbs).
struct RawCTProjectivePoint: Sendable {
    let x: UInt384Limbs
    let y: UInt384Limbs
    let z: UInt384Limbs

    @inline(__always)
    func projective<Profile: Secp384k1Profile>(as _: Profile.Type) -> CTProjectivePoint<Profile> {
        CTProjectivePoint<Profile>(
            x: CTFieldElement<Profile>(canonical: x),
            y: CTFieldElement<Profile>(canonical: y),
            z: CTFieldElement<Profile>(canonical: z)
        )
    }
}

/// Thread-safe lazy static cache of 4×16 strided projective generator tables (`64` points, ~9 KiB per
/// profile), initialized once from public curve parameters via `dispatch_once`.
enum CTGeneratorTableCache {
    static let roasbeefTable: ContiguousArray<RawCTProjectivePoint> = buildTable(
        for: RoasbeefSecp384k1.self
    )
    static let callebtcTable: ContiguousArray<RawCTProjectivePoint> = buildTable(
        for: CallebtcSecp384k1.self
    )

    @inline(never)
    static func scalarMultiplyFromTableRoasbeefCT(
        _ limbs: UInt384Limbs,
        basePtr: UnsafePointer<RawCTProjectivePoint>
    ) -> CTProjectivePoint<RoasbeefSecp384k1> {
        CTProjectivePoint<RoasbeefSecp384k1>.scalarMultiplyFromTableCT(limbs, basePtr: basePtr)
    }

    @inline(never)
    static func scalarMultiplyFromTableCallebtcCT(
        _ limbs: UInt384Limbs,
        basePtr: UnsafePointer<RawCTProjectivePoint>
    ) -> CTProjectivePoint<CallebtcSecp384k1> {
        CTProjectivePoint<CallebtcSecp384k1>.scalarMultiplyFromTableCT(limbs, basePtr: basePtr)
    }

    /// Builds `[j * 2^(96*m)]G` for `m in 0..<4`, `j in 0..<16`, normalizing non-zero entries to `z = 1`.
    private static func buildTable<Profile: Secp384k1Profile>(
        for _: Profile.Type
    ) -> ContiguousArray<RawCTProjectivePoint> {
        var result = ContiguousArray<RawCTProjectivePoint>()
        result.reserveCapacity(64)

        var strideBase = CTProjectivePoint<Profile>.generator
        for limb in 0..<4 {
            if limb > 0 {
                for _ in 0..<96 {
                    strideBase = strideBase.doubledCT()
                }
            }
            // Normalize strideBase to affine z = 1 once per limb.
            let baseAff = strideBase.toAffineCT()
            precondition(baseAff.isInfinityMask == 0)
            let normBase = CTProjectivePoint<Profile>(x: baseAff.x, y: baseAff.y, z: .one)

            let inf = CTProjectivePoint<Profile>.infinity
            result.append(RawCTProjectivePoint(x: inf.x.limbs, y: inf.y.limbs, z: inf.z.limbs))
            var multiple = normBase
            for j in 1..<16 {
                if j > 1 {
                    multiple = multiple.addingCT(normBase)
                }
                let aff = multiple.toAffineCT()
                precondition(aff.isInfinityMask == 0)
                result.append(
                    RawCTProjectivePoint(
                        x: aff.x.limbs,
                        y: aff.y.limbs,
                        z: CTFieldElement<Profile>.one.limbs
                    )
                )
            }
        }
        return result
    }
}
