// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

/// Cached 96-byte domain-separation prefix for batch verification transcript hashing.
enum SchnorrBatchTranscriptCache {
    static let prefix96 = SHA384.taggedPrefix96(forTag: "swift-secp384k1/batch-v1")
}

/// Single entry in a compile-time profile-bound Schnorr batch verification call.
public struct SchnorrBatchItem<Profile: Secp384k1Profile>: Equatable, Sendable {
    public let signature: SchnorrSignature<Profile>
    public let message: [UInt8]
    public let publicKey: XOnlyPublicKey<Profile>

    /// Creates a batch verification item from a parsed signature, arbitrary message bytes, and public key.
    public init(
        signature: SchnorrSignature<Profile>,
        message: [UInt8],
        publicKey: XOnlyPublicKey<Profile>
    ) {
        self.signature = signature
        self.message = message
        self.publicKey = publicKey
    }
}

/// 192-bit unsigned scalar paired with an affine curve point for Pippenger bucket MSM.
struct PippengerTerm<Profile: Secp384k1Profile>: Sendable {
    let scalar: UInt192Limbs
    let point: AffinePoint<Profile>
}

/// Signed-digit Pippenger bucket multi-scalar multiplication over 192-bit scalars for public batch verification.
///
/// Uses signed buckets (`digit in [-(2^(c-1) - 1), 2^(c-1)]`) to halve bucket memory and bucket
/// reduction additions relative to unsigned Pippenger, with mixed Jacobian-affine additions.
///
/// **Public verification inputs only** (variable-time bucket indexing and zero-digit skipping).
enum PippengerMSM<Profile: Secp384k1Profile> {
    /// Selects a near-optimal signed-bucket window width `c in 3...8` balancing `termCount`
    /// mixed additions against `2 * (2^(c - 1) - 1)` full Jacobian bucket-reduction additions.
    static func windowWidth(forTermCount termCount: Int) -> Int {
        switch termCount {
        case ...24:
            return 3
        case 25...56:
            return 4
        case 57...130:
            return 5
        case 131...300:
            return 6
        case 301...700:
            return 7
        default:
            return 8
        }
    }

    /// Extracts unsigned `width`-bit window starting at bit offset `bitOffset` (`0 <= bitOffset < 192`)
    /// from a 192-bit unsigned integer (`width in 4...8`).
    @inline(__always)
    static func unsignedWindow(
        _ value: UInt192Limbs,
        bitOffset: Int,
        width: Int
    ) -> Int {
        let mask = (UInt64(1) << width) - 1
        let wordIdx = bitOffset >> 6
        let bitInWord = bitOffset & 63

        let loWord: UInt64
        let hiWord: UInt64
        switch wordIdx {
        case 0:
            loWord = value.l0
            hiWord = value.l1
        case 1:
            loWord = value.l1
            hiWord = value.l2
        default:
            loWord = value.l2
            hiWord = 0
        }

        if bitInWord + width <= 64 {
            return Int((loWord >> bitInWord) & mask)
        }
        let lowPart = loWord >> bitInWord
        let highPart = hiWord << (64 - bitInWord)
        return Int((lowPart | highPart) & mask)
    }

    /// Computes `sum_{t} [terms[t].scalar] * terms[t].point` using signed-digit Pippenger bucket MSM.
    static func sum(
        _ terms: [PippengerTerm<Profile>],
        windowWidth explicitWidth: Int? = nil
    ) -> JacobianPoint<Profile> {
        guard !terms.isEmpty else {
            return .infinity
        }
        let c = explicitWidth ?? windowWidth(forTermCount: terms.count)
        precondition(c >= 3 && c <= 8)

        let numWindows = (192 + c - 1) / c
        let half = 1 << (c - 1)  // Signed digits in [-(half - 1), +half]; `half` buckets (1...half).
        let fullWindow = 1 << c

        // Pre-encode signed digits for every term: digits[t * numWindows + w] in [-(half-1), +half].
        // Any top carry (possible when 192 % c == 0) is accumulated directly into `acc` before the loop.
        var acc = JacobianPoint<Profile>.infinity
        var digits = [Int16](repeating: 0, count: terms.count * numWindows)

        for termIdx in 0..<terms.count {
            let scalar = terms[termIdx].scalar
            let baseOffset = termIdx * numWindows
            var carry = 0
            for w in 0..<numWindows {
                let raw = unsignedWindow(scalar, bitOffset: w * c, width: c)
                let val = raw + carry
                if val > half {
                    digits[baseOffset + w] = Int16(val - fullWindow)
                    carry = 1
                } else {
                    digits[baseOffset + w] = Int16(val)
                    carry = 0
                }
            }
            if carry != 0 {
                assert(carry == 1)
                acc = acc.adding(terms[termIdx].point)
            }
        }

        var buckets = [JacobianPoint<Profile>](repeating: .infinity, count: half)

        for w in stride(from: numWindows - 1, through: 0, by: -1) {
            if !acc.isInfinity {
                for _ in 0..<c {
                    acc = acc.doubled()
                }
            }

            for b in 0..<half {
                buckets[b] = .infinity
            }

            for termIdx in 0..<terms.count {
                let d = Int(digits[termIdx * numWindows + w])
                if d > 0 {
                    let bucketIdx = d - 1
                    buckets[bucketIdx] = buckets[bucketIdx].adding(terms[termIdx].point)
                } else if d < 0 {
                    let bucketIdx = (-d) - 1
                    buckets[bucketIdx] = buckets[bucketIdx].adding(terms[termIdx].point.negated())
                }
            }

            var running = JacobianPoint<Profile>.infinity
            var windowSum = JacobianPoint<Profile>.infinity
            for b in stride(from: half - 1, through: 0, by: -1) {
                if !buckets[b].isInfinity {
                    running = running.adding(buckets[b])
                }
                if !running.isInfinity {
                    windowSum = windowSum.adding(running)
                }
            }
            if !windowSum.isInfinity {
                acc = acc.adding(windowSum)
            }
        }

        return acc
    }
}

extension Schnorr {
    /// Batches at or below this count delegate directly to single-signature GLV-Strauss
    /// verification, where avoiding `liftX(r)` and Pippenger bucket overhead is faster.
    private static var batchDelegationThreshold: Int { 4 }

    /// Verifies a batch of experimental Schnorr signatures under `Profile` using randomized
    /// 192-bit linear combination, GLV endomorphism splitting, and signed-digit Pippenger MSM.
    ///
    /// - Valid batches always return `true` (vacuously `true` for an empty array on a supported
    ///   profile; always `false` on any unsupported custom profile).
    /// - Invalid batches are rejected with overwhelming probability: randomizer weights
    ///   `a_1, ..., a_{k-1}` (`a_0 = 1`) are rejection-sampled uniformly from `[1, 2^192 - 1]`
    ///   using 48 bytes of system CSPRNG entropy (`SystemRandomNumberGenerator`, Swift stdlib)
    ///   bound to the complete batch transcript (`r_i || s_i || P_i.x || challengeDigest_i`),
    ///   yielding `<= 1 / (2^192 - 1)` idealized forgery soundness error matching the 384-bit
    ///   curve's classical security level.
    ///
    /// - Important: Public verification inputs only (variable-time Pippenger bucket MSM for
    ///   `items.count > 4`; delegates smaller batches `1...4` to single-signature GLV-Strauss
    ///   verification).
    /// - Important: Transient Pippenger digit and point storage scales linearly with `items.count`
    ///   (roughly 0.5–1 KiB per item). Callers accepting untrusted batches should cap batch size
    ///   and total message bytes before invoking `verifyBatch`.
    public static func verifyBatch(_ items: [SchnorrBatchItem<Profile>]) -> Bool {
        guard let kind = Profile.verifiedKind else {
            return false
        }
        if items.isEmpty {
            return true
        }
        if items.count <= batchDelegationThreshold {
            for item in items {
                if !verify(item.signature, for: item.message, publicKey: item.publicKey) {
                    return false
                }
            }
            return true
        }

        var rng = SystemRandomNumberGenerator()
        var entropy = [UInt8](repeating: 0, count: CurveSpec.digestByteCount)
        for wordIdx in 0..<6 {
            let word = rng.next()
            let base = wordIdx * 8
            entropy[base] = UInt8(truncatingIfNeeded: word >> 56)
            entropy[base + 1] = UInt8(truncatingIfNeeded: word >> 48)
            entropy[base + 2] = UInt8(truncatingIfNeeded: word >> 40)
            entropy[base + 3] = UInt8(truncatingIfNeeded: word >> 32)
            entropy[base + 4] = UInt8(truncatingIfNeeded: word >> 24)
            entropy[base + 5] = UInt8(truncatingIfNeeded: word >> 16)
            entropy[base + 6] = UInt8(truncatingIfNeeded: word >> 8)
            entropy[base + 7] = UInt8(truncatingIfNeeded: word)
        }
        return verifyBatchWithEntropy(items, kind: kind, seedEntropy: entropy)
    }

    /// Internal deterministic-seed entry point used by tests and differential verification.
    static func verifyBatchDeterministic(
        _ items: [SchnorrBatchItem<Profile>],
        seedEntropy: [UInt8]
    ) -> Bool {
        precondition(seedEntropy.count == CurveSpec.digestByteCount)
        guard let kind = Profile.verifiedKind else {
            return false
        }
        if items.isEmpty {
            return true
        }
        if items.count == 1 {
            return verify(items[0].signature, for: items[0].message, publicKey: items[0].publicKey)
        }
        return verifyBatchWithEntropy(items, kind: kind, seedEntropy: seedEntropy)
    }

    private static func verifyBatchWithEntropy(
        _ items: [SchnorrBatchItem<Profile>],
        kind: CurveProfileKind,
        seedEntropy: [UInt8]
    ) -> Bool {
        switch kind {
        case .roasbeef:
            return verifyBatchSpecialized(
                items,
                kind: kind,
                seedEntropy: seedEntropy,
                as: RoasbeefSecp384k1.self
            )
        case .callebtc:
            return verifyBatchSpecialized(
                items,
                kind: kind,
                seedEntropy: seedEntropy,
                as: CallebtcSecp384k1.self
            )
        }
    }

    private static func verifyBatchSpecialized<ConcreteProfile: Secp384k1Profile>(
        _ items: [SchnorrBatchItem<Profile>],
        kind: CurveProfileKind,
        seedEntropy: [UInt8],
        as _: ConcreteProfile.Type
    ) -> Bool {
        precondition(ConcreteProfile.self == Profile.self, "Batch profile specialization mismatch")
        let count = items.count

        // Phase 1: Lift every R.x to even-y AffinePoint, compute every challenge e_i,
        // and bind the full transcript + entropy into a 384-bit seed.
        var rPoints: [AffinePoint<ConcreteProfile>] = []
        rPoints.reserveCapacity(count)
        var sScalars: [Scalar<ConcreteProfile>] = []
        sScalars.reserveCapacity(count)
        var challenges: [Scalar<ConcreteProfile>] = []
        challenges.reserveCapacity(count)
        var pPoints: [AffinePoint<ConcreteProfile>] = []
        pPoints.reserveCapacity(count)

        var transcriptHasher = SHA384(preloadedPrefix96: SchnorrBatchTranscriptCache.prefix96)
        transcriptHasher.update([kind.rawValue])
        transcriptHasher.update(seedEntropy)
        transcriptHasher.update(bigEndianBytes(UInt64(count)))

        for item in items {
            guard
                let r = item.signature.r as? FieldElement<ConcreteProfile>,
                let s = item.signature.s as? Scalar<ConcreteProfile>,
                let pointP = item.publicKey.point as? AffinePoint<ConcreteProfile>
            else {
                preconditionFailure("Batch profile specialization type cast failed")
            }

            // Reject immediately if R.x is not on the curve; liftX guarantees even R.y.
            guard let pointR = AffinePoint<ConcreteProfile>.liftX(r) else {
                return false
            }

            var challengeHasher = SchnorrChallengePrefixCache.makeChallengeHasher(for: kind)
            challengeHasher.update(item.signature.rBytes)
            challengeHasher.update(item.publicKey.xBytes)
            challengeHasher.update(item.message)
            let digest = challengeHasher.finalize()

            transcriptHasher.update(item.signature.rBytes)
            transcriptHasher.update(s.bigEndianBytes)
            transcriptHasher.update(item.publicKey.xBytes)
            transcriptHasher.update(digest)

            rPoints.append(pointR)
            sScalars.append(s)
            challenges.append(Scalar<ConcreteProfile>(reducing48BigEndianBytes: digest))
            pPoints.append(pointP)
        }

        let batchSeed = transcriptHasher.finalize()

        // Phase 2: Derive independent non-zero 192-bit randomizers a_0 = 1, a_1..a_{k-1} in [1, 2^192 - 1]
        // and accumulate:
        //   totalS = sum_i (a_i * s_i) mod n
        //   pAcc[P] = sum_{i: P_i == P} (a_i * e_i) mod n   (deduplicating repeated public keys)
        var totalS = sScalars[0]
        var terms: [PippengerTerm<ConcreteProfile>] = []
        terms.reserveCapacity(count * 3 + 2)
        // a_0 = 1 -> [1]R_0
        terms.append(PippengerTerm(scalar: UInt192Limbs(l0: 1, l1: 0, l2: 0), point: rPoints[0]))

        var uniquePoints: [AffinePoint<ConcreteProfile>] = [pPoints[0]]
        var uniqueScalars: [Scalar<ConcreteProfile>] = [challenges[0]]
        var pointIndexByX: [UInt384Limbs: Int] = [pPoints[0].x.limbs: 0]
        uniquePoints.reserveCapacity(count)
        uniqueScalars.reserveCapacity(count)
        pointIndexByX.reserveCapacity(count)

        var randBlock: [UInt8] = []
        var blockCounter: UInt64 = 0
        var nextHalf = 2  // Triggers initial block expansion on first draw.

        func drawUniformNonZero192() -> UInt192Limbs {
            // Rejection-sample uniformly from [1, 2^192 - 1] (zero probability is 2^-192).
            while true {
                if nextHalf >= 2 {
                    var expandHasher = SHA384()
                    expandHasher.update(batchSeed)
                    expandHasher.update(bigEndianBytes(blockCounter))
                    randBlock = expandHasher.finalize()
                    blockCounter &+= 1
                    nextHalf = 0
                }
                let candidate = loadUInt192BigEndian(randBlock, offset: nextHalf * 24)
                nextHalf += 1
                if !candidate.isZero {
                    return candidate
                }
            }
        }

        for idx in 1..<count {
            let a192 = drawUniformNonZero192()

            let aScalar = Scalar<ConcreteProfile>(
                canonical: UInt384Limbs(l0: a192.l0, l1: a192.l1, l2: a192.l2, l3: 0, l4: 0, l5: 0)
            )
            totalS = totalS.adding(aScalar.multiplied(by: sScalars[idx]))
            terms.append(PippengerTerm(scalar: a192, point: rPoints[idx]))

            let weightedChallenge = aScalar.multiplied(by: challenges[idx])
            let xKey = pPoints[idx].x.limbs
            if let existingIdx = pointIndexByX[xKey] {
                uniqueScalars[existingIdx] = uniqueScalars[existingIdx].adding(weightedChallenge)
            } else {
                pointIndexByX[xKey] = uniquePoints.count
                uniquePoints.append(pPoints[idx])
                uniqueScalars.append(weightedChallenge)
            }
        }

        // Phase 3: GLV-split [-totalS mod n]G and each deduplicated [u_j]P_j into 192-bit terms.
        let negTotalS = totalS.negated()
        if !negTotalS.isZero {
            let gen = AffinePoint<ConcreteProfile>.generator
            let phiGen = gen.endomorphism()
            let (s1, s2) = GLV<ConcreteProfile>.split(negTotalS)
            if !s1.isZero {
                terms.append(
                    PippengerTerm(
                        scalar: s1.magnitude,
                        point: s1.isNegative ? gen.negated() : gen
                    )
                )
            }
            if !s2.isZero {
                terms.append(
                    PippengerTerm(
                        scalar: s2.magnitude,
                        point: s2.isNegative ? phiGen.negated() : phiGen
                    )
                )
            }
        }

        for idx in 0..<uniquePoints.count {
            let scalarU = uniqueScalars[idx]
            if scalarU.isZero {
                continue
            }
            let pt = uniquePoints[idx]
            let phiPt = pt.endomorphism()
            let (u1, u2) = GLV<ConcreteProfile>.split(scalarU)
            if !u1.isZero {
                terms.append(
                    PippengerTerm(
                        scalar: u1.magnitude,
                        point: u1.isNegative ? pt.negated() : pt
                    )
                )
            }
            if !u2.isZero {
                terms.append(
                    PippengerTerm(
                        scalar: u2.magnitude,
                        point: u2.isNegative ? phiPt.negated() : phiPt
                    )
                )
            }
        }

        // Phase 4: Evaluate [-S]G + sum(a_i * R_i) + sum(a_i * e_i * P_i) == infinity (zero inversions!).
        return PippengerMSM<ConcreteProfile>.sum(terms).isInfinity
    }

    @inline(__always)
    private static func bigEndianBytes(_ value: UInt64) -> [UInt8] {
        [
            UInt8(truncatingIfNeeded: value >> 56),
            UInt8(truncatingIfNeeded: value >> 48),
            UInt8(truncatingIfNeeded: value >> 40),
            UInt8(truncatingIfNeeded: value >> 32),
            UInt8(truncatingIfNeeded: value >> 24),
            UInt8(truncatingIfNeeded: value >> 16),
            UInt8(truncatingIfNeeded: value >> 8),
            UInt8(truncatingIfNeeded: value),
        ]
    }

    @inline(__always)
    private static func loadUInt192BigEndian(_ bytes: [UInt8], offset: Int) -> UInt192Limbs {
        func load64(_ start: Int) -> UInt64 {
            var v: UInt64 = 0
            for i in 0..<8 {
                v = (v << 8) | UInt64(bytes[start + i])
            }
            return v
        }
        return UInt192Limbs(
            l0: load64(offset + 16),
            l1: load64(offset + 8),
            l2: load64(offset)
        )
    }
}
