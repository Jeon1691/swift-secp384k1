// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

// Release (-O -whole-module-optimization) dudect-style statistical timing audit (Welch's two-sample
// t-test) for Stage 5 constant-time arithmetic and signing primitives.
//
// Compares interleaved timing distributions of fixed adversarial secrets (e.g., 0/1 field elements,
// low-Hamming-weight d = 1..128 and high-boundary d = n - 256..n - 129) against uniform random
// 384-bit secrets across 3,000-4,000 interleaved samples per test case (34,000 total across both
// profiles), gating standard dudect percentile-cropped (95% and 99%) |t| < 4.5 while also printing
// uncropped t_raw for diagnostic visibility.
//
// Run directly via WMO:
//   find Sources/SwiftSecp384k1 -name '*.swift' -print0 | sort -z | xargs -0 \
//     swiftc -O -whole-module-optimization -parse-as-library -enable-testing \
//     -module-name SwiftSecp384k1 \
//     -emit-module -emit-module-path /tmp/ct/SwiftSecp384k1.swiftmodule \
//     -emit-object -o /tmp/ct/SwiftSecp384k1.o
//   swiftc -O -I /tmp/ct Benchmarks/CTTimingAudit/main.swift /tmp/ct/SwiftSecp384k1.o -o /tmp/ct/audit
//   /tmp/ct/audit

@testable import SwiftSecp384k1

private struct SplitMix64 {
    var state: UInt64

    mutating func next() -> UInt64 {
        state &+= 0x9e37_79b9_7f4a_7c15
        var z = state
        z = (z ^ (z >> 30)) &* 0xbf58_476d_1ce4_e5b9
        z = (z ^ (z >> 27)) &* 0x94d0_49bb_1331_11eb
        return z ^ (z >> 31)
    }

    mutating func nextLimbs() -> UInt384Limbs {
        UInt384Limbs(l0: next(), l1: next(), l2: next(), l3: next(), l4: next(), l5: next())
    }

    mutating func nextBytes48() -> [UInt8] {
        var out = [UInt8](repeating: 0, count: 48)
        for w in 0..<6 {
            let word = next()
            let base = w * 8
            out[base] = UInt8(truncatingIfNeeded: word >> 56)
            out[base + 1] = UInt8(truncatingIfNeeded: word >> 48)
            out[base + 2] = UInt8(truncatingIfNeeded: word >> 40)
            out[base + 3] = UInt8(truncatingIfNeeded: word >> 32)
            out[base + 4] = UInt8(truncatingIfNeeded: word >> 24)
            out[base + 5] = UInt8(truncatingIfNeeded: word >> 16)
            out[base + 6] = UInt8(truncatingIfNeeded: word >> 8)
            out[base + 7] = UInt8(truncatingIfNeeded: word)
        }
        return out
    }
}

private func durationNanos(_ d: Duration) -> Double {
    let c = d.components
    return Double(c.seconds) * 1e9 + Double(c.attoseconds) * 1e-9
}

private func welchT(_ a: [Double], _ b: [Double]) -> (t: Double, meanA: Double, meanB: Double) {
    let nA = Double(a.count)
    let nB = Double(b.count)
    var sumA = 0.0
    for x in a { sumA += x }
    var sumB = 0.0
    for x in b { sumB += x }
    let meanA = sumA / nA
    let meanB = sumB / nB

    var varA = 0.0
    for x in a {
        let d = x - meanA
        varA += d * d
    }
    varA /= (nA - 1.0)

    var varB = 0.0
    for x in b {
        let d = x - meanB
        varB += d * d
    }
    varB /= (nB - 1.0)

    let denom = (varA / nA + varB / nB).squareRoot()
    if denom == 0.0 {
        return (0.0, meanA, meanB)
    }
    return ((meanA - meanB) / denom, meanA, meanB)
}

private func format2(_ value: Double) -> String {
    let neg = value < 0
    let mag = neg ? -value : value
    let scaled = Int((mag * 100.0).rounded())
    let frac = scaled % 100
    let fracStr = frac < 10 ? "0\(frac)" : "\(frac)"
    return "\(neg ? "-" : "")\(scaled / 100).\(fracStr)"
}

@inline(never)
private func runDudectCase(
    label: String,
    samplesPerClass: Int,
    warmup: Int,
    seed: UInt64,
    threshold: Double = 4.5,
    runClass0: (Int) throws -> UInt64,
    runClass1: (Int) throws -> UInt64
) throws -> Bool {
    var rng = SplitMix64(state: seed)
    var sink: UInt64 = 0
    for i in 0..<warmup {
        sink ^= try runClass0(i)
        sink ^= try runClass1(i)
    }

    // Build randomized interleaved schedule with equal counts per class to eliminate drift bias.
    var classes = [UInt8](repeating: 0, count: samplesPerClass) + [UInt8](repeating: 1, count: samplesPerClass)
    for i in stride(from: classes.count - 1, through: 1, by: -1) {
        let j = Int(rng.next() % UInt64(i + 1))
        classes.swapAt(i, j)
    }

    var t0: [Double] = []
    var t1: [Double] = []
    t0.reserveCapacity(samplesPerClass)
    t1.reserveCapacity(samplesPerClass)
    let clock = ContinuousClock()
    var idx0 = 0
    var idx1 = 0

    for cls in classes {
        if cls == 0 {
            let cur = idx0
            idx0 += 1
            let elapsed = try clock.measure {
                sink &+= try runClass0(cur)
            }
            t0.append(durationNanos(elapsed))
        } else {
            let cur = idx1
            idx1 += 1
            let elapsed = try clock.measure {
                sink &+= try runClass1(cur)
            }
            t1.append(durationNanos(elapsed))
        }
    }

    // Compute uncropped, 99%-cropped, and 95%-cropped Welch t-statistics (standard dudect method).
    let combined = (t0 + t1).sorted()
    let p95 = combined[Int(Double(combined.count) * 0.95)]
    let p99 = combined[Int(Double(combined.count) * 0.99)]

    let rawStats = welchT(t0, t1)
    let crop99 = welchT(t0.filter { $0 <= p99 }, t1.filter { $0 <= p99 })
    let crop95 = welchT(t0.filter { $0 <= p95 }, t1.filter { $0 <= p95 })

    let maxAbsT = max(abs(crop95.t), abs(crop99.t))
    let passed = maxAbsT < threshold
    print(
        "  [\(passed ? "PASS" : "FAIL")] \(label): "
            + "mean0=\(format2(crop95.meanA / 1000.0)) us, mean1=\(format2(crop95.meanB / 1000.0)) us, "
            + "t_raw=\(format2(rawStats.t)), t_p99=\(format2(crop99.t)), t_p95=\(format2(crop95.t)) "
            + "(n=2x\(samplesPerClass), sink=\(sink & 0xff))"
    )
    return passed
}

private func randomCanonicalScalar<Profile: Secp384k1Profile>(
    _ rng: inout SplitMix64,
    for _: Profile.Type
) -> CTScalar<Profile> {
    let n = Profile.arithmetic.groupOrder
    while true {
        let candidate = rng.nextLimbs()
        if !candidate.isZero && candidate.isLessThan(n) {
            return CTScalar<Profile>(canonical: candidate)
        }
    }
}

private func randomCanonicalField<Profile: Secp384k1Profile>(
    _ rng: inout SplitMix64,
    for _: Profile.Type
) -> CTFieldElement<Profile> {
    let p = Profile.arithmetic.fieldModulus
    while true {
        let candidate = rng.nextLimbs()
        if candidate.isLessThan(p) {
            return CTFieldElement<Profile>(canonical: candidate)
        }
    }
}

private func auditProfile<Profile: Secp384k1Profile>(
    for _: Profile.Type,
    name: String,
    kind: CurveProfileKind,
    seed: UInt64
) throws -> Bool {
    var rng = SplitMix64(state: seed)
    let poolSize = 256
    let fixedFields: [CTFieldElement<Profile>] = (0..<poolSize).map { i in
        (i & 1) == 0 ? CTFieldElement<Profile>.zero : CTFieldElement<Profile>.one
    }
    let randomFields = (0..<poolSize).map { _ in randomCanonicalField(&rng, for: Profile.self) }

    let fixedScalarOne = CTScalar<Profile>(canonical: UInt384Limbs(l0: 1, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0))
    let nMinus1 = LimbArithmetic.subtract(
        Profile.arithmetic.groupOrder,
        UInt384Limbs(l0: 1, l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)
    ).diff
    let fixedScalarHigh = CTScalar<Profile>(canonical: nMinus1)
    let fixedScalars: [CTScalar<Profile>] = (0..<poolSize).map { i in
        (i & 1) == 0 ? fixedScalarOne : fixedScalarHigh
    }
    let randomScalars = (0..<poolSize).map { _ in randomCanonicalScalar(&rng, for: Profile.self) }

    var fixedSkBytes = [UInt8](repeating: 0, count: 48)
    fixedSkBytes[47] = 1
    let fixedSkPool = try (0..<poolSize).map { _ in try SecretKey<Profile>(rawRepresentation: fixedSkBytes) }

    // 256 distinct adversarial secret keys (low-Hamming-weight d = 1..128 and non-negation high
    // boundary d = n - 256..n - 129) so all 256 keys derive 256 distinct x-only public keys P,
    // matching the 256-pubkey cache/branch-predictor footprint of randomSks during public self-verify.
    var adversarialSkBytesList: [[UInt8]] = []
    adversarialSkBytesList.reserveCapacity(poolSize)
    for offset in 1...128 {
        var low = [UInt8](repeating: 0, count: 48)
        low[47] = UInt8(offset)
        adversarialSkBytesList.append(low)
        let highLimbs = LimbArithmetic.subtract(
            Profile.arithmetic.groupOrder,
            UInt384Limbs(l0: UInt64(offset + 128), l1: 0, l2: 0, l3: 0, l4: 0, l5: 0)
        ).diff
        adversarialSkBytesList.append(highLimbs.bigEndianBytes)
    }
    let adversarialSks = try adversarialSkBytesList.map { try SecretKey<Profile>(rawRepresentation: $0) }
    precondition(Set(adversarialSks.map(\.publicKey)).count == poolSize)
    let randomSks = try (0..<poolSize).map { _ in try SecretKey<Profile>() }
    let randomSkBytesList = randomSks.map { sk in sk.withUnsafeBytes { Array($0) } }
    let fixedMsg = Array("swift-secp384k1-stage5-dudect-fixed-message".utf8)
    let fixedAux = [UInt8](repeating: 0x5a, count: 48)
    let randomAuxPool = (0..<poolSize).map { _ in rng.nextBytes48() }

    print("[\(name)] Stage 5 dudect-style Welch t-test (threshold |t_p95|, |t_p99| < 4.5)")
    var allPassed = true

    // 1. CTFieldElement.inverseCT: identical measured kernel over matched 256-slot pools (0/1 vs random).
    @inline(never)
    func runInverseBatch(_ pool: [CTFieldElement<Profile>], start: Int) -> UInt64 {
        var acc: UInt64 = 0
        for j in 0..<10 {
            acc &+= pool[(start &+ j) & (poolSize - 1)].inverseCT().limbs.l0
        }
        return acc
    }
    allPassed =
        try runDudectCase(
            label: "CTFieldElement.inverseCT (0/1 vs random, x10)",
            samplesPerClass: 1_500,
            warmup: 100,
            seed: seed ^ 0x1111,
            runClass0: { i in runInverseBatch(fixedFields, start: i) },
            runClass1: { i in runInverseBatch(randomFields, start: i) }
        ) && allPassed

    // 2. CTProjectivePoint.scalarMultiplyGeneratorCT: identical kernel over matched 256-slot pools.
    @inline(never)
    func runScalarMul(_ pool: [CTScalar<Profile>], index: Int) -> UInt64 {
        CTProjectivePoint<Profile>.scalarMultiplyGeneratorCT(pool[index & (poolSize - 1)]).x.limbs.l0
    }
    allPassed =
        try runDudectCase(
            label: "CTPoint.scalarMultiplyGeneratorCT (k=1/n-1 vs random)",
            samplesPerClass: 2_000,
            warmup: 100,
            seed: seed ^ 0x2222,
            runClass0: { i in runScalarMul(fixedScalars, index: i) },
            runClass1: { i in runScalarMul(randomScalars, index: i) }
        ) && allPassed

    // 3. Schnorr.signRawCT (pure secret-input CT signing core): fixed sk=1 vs random sk, fixed msg & aux.
    allPassed =
        try runDudectCase(
            label: "Schnorr.signRawCT (fixed sk=1 vs random sk)",
            samplesPerClass: 2_000,
            warmup: 100,
            seed: seed ^ 0x3333,
            runClass0: { i in
                let sk = fixedSkPool[i & (poolSize - 1)]
                let sig = try Schnorr<Profile>.signRawCT(fixedMsg, with: sk, aux48: fixedAux, kind: kind)
                return sig.r.limbs.l0 ^ sig.s.limbs.l0
            },
            runClass1: { i in
                let sk = randomSks[i & (poolSize - 1)]
                let sig = try Schnorr<Profile>.signRawCT(fixedMsg, with: sk, aux48: fixedAux, kind: kind)
                return sig.r.limbs.l0 ^ sig.s.limbs.l0
            }
        ) && allPassed

    // 4. SecretKey.init(rawRepresentation:): adversarial (d=1..128, n-256..n-129) vs random d.
    allPassed =
        try runDudectCase(
            label: "SecretKey.init (d=1..128/n-256..n-129 vs random)",
            samplesPerClass: 1_500,
            warmup: 100,
            seed: seed ^ 0x4444,
            runClass0: { i in
                let sk = try SecretKey<Profile>(rawRepresentation: adversarialSkBytesList[i & (poolSize - 1)])
                return UInt64(sk.publicKey.xBytes[0])
            },
            runClass1: { i in
                let sk = try SecretKey<Profile>(rawRepresentation: randomSkBytesList[i & (poolSize - 1)])
                return UInt64(sk.publicKey.xBytes[0])
            }
        ) && allPassed

    // 5. Full Schnorr.sign (with public fault-injection verify): 256 adversarial secret keys vs 256
    //    random secret keys with varying aux (matched 256-pubkey footprint for public verify).
    allPassed =
        try runDudectCase(
            label: "Schnorr.sign full (adversarial vs random sks, varying aux)",
            samplesPerClass: 1_500,
            warmup: 100,
            seed: seed ^ 0x5555,
            runClass0: { i in
                let sk = adversarialSks[i & (poolSize - 1)]
                let aux = randomAuxPool[i & (poolSize - 1)]
                let sig = try Schnorr<Profile>.sign(fixedMsg, with: sk, auxiliaryRandomness: aux)
                return sig.r.limbs.l0 ^ sig.s.limbs.l0
            },
            runClass1: { i in
                let sk = randomSks[i & (poolSize - 1)]
                let aux = randomAuxPool[i & (poolSize - 1)]
                let sig = try Schnorr<Profile>.sign(fixedMsg, with: sk, auxiliaryRandomness: aux)
                return sig.r.limbs.l0 ^ sig.s.limbs.l0
            }
        ) && allPassed

    // 6. Stage 6 ECDH.sharedSecret (CT variable-base [d]P + SHA-384): adversarial vs random secret keys.
    let peerPub = try SecretKey<Profile>().compressedPublicKey
    allPassed =
        try runDudectCase(
            label: "ECDH.sharedSecret (adversarial vs random sks)",
            samplesPerClass: 1_000,
            warmup: 80,
            seed: seed ^ 0x6666,
            runClass0: { i in
                let ss = try ECDH<Profile>.sharedSecret(
                    secretKey: adversarialSks[i & (poolSize - 1)],
                    publicKey: peerPub
                )
                return ss.withUnsafeBytes { UInt64($0[0]) ^ UInt64($0[47]) }
            },
            runClass1: { i in
                let ss = try ECDH<Profile>.sharedSecret(
                    secretKey: randomSks[i & (poolSize - 1)],
                    publicKey: peerPub
                )
                return ss.withUnsafeBytes { UInt64($0[0]) ^ UInt64($0[47]) }
            }
        ) && allPassed

    // 7. Stage 6 CTSigningCore.muSig2PartialSign (CT scalar kernel, x10 batch):
    //    adversarial (d, k1, k2) = 1/n-1 vs uniform random (d, k1, k2), identical public session inputs.
    let anchorPub = try SecretKey<Profile>().compressedPublicKey
    let sharedKeyAgg = try MuSig2<Profile>.KeyAggContext(publicKeys: [
        peerPub,
        anchorPub,
        randomSks[0].compressedPublicKey,
    ])
    var warmRand = fixedAux
    let (_, warmPN) = try MuSig2<Profile>.generateNonce(
        sessionRandomness: &warmRand,
        publicKey: randomSks[0].compressedPublicKey
    )
    let sharedAggN = try MuSig2<Profile>.aggregateNonces([warmPN])
    let sharedSession = try MuSig2<Profile>.Session(
        aggregatedNonce: sharedAggN,
        message: fixedMsg,
        keyAggContext: sharedKeyAgg
    )
    let sharedCoef = sharedKeyAgg.coefficientScalar(for: randomSks[0].compressedPublicKey)!
    let negateNonceMask = CTMask.fromBit(sharedSession.finNonceHasOddY ? 1 : 0)
    let negateSecretMask = CTMask.fromBit(
        (sharedKeyAgg.aggregatedPoint.y.isOdd != sharedKeyAgg.parityAcc) ? 1 : 0
    )
    @inline(never)
    func runMuSig2CoreBatch(_ pool: [CTScalar<Profile>], start: Int) -> UInt64 {
        var acc: UInt64 = 0
        for j in 0..<10 {
            let k1 = pool[(start &+ j) & (poolSize - 1)].limbs
            let k2 = pool[(start &+ j &+ 1) & (poolSize - 1)].limbs
            let sk = pool[(start &+ j &+ 2) & (poolSize - 1)].limbs
            switch kind {
            case .roasbeef:
                let inputs = MuSig2PartialSignInputs<RoasbeefSecp384k1>(
                    b: CTScalar(canonical: sharedSession.nonceCoefB.limbs),
                    e: CTScalar(canonical: sharedSession.challengeE.limbs),
                    keyAggCoef: CTScalar(canonical: sharedCoef.limbs),
                    negateNonceMask: negateNonceMask,
                    negateSecretMask: negateSecretMask
                )
                acc &+=
                    CTSigningCore.muSig2PartialSignRoasbeef(
                        k1: CTScalar(canonical: k1),
                        k2: CTScalar(canonical: k2),
                        rawSecret: CTScalar(canonical: sk),
                        inputs: inputs
                    ).limbs.l0
            case .callebtc:
                let inputs = MuSig2PartialSignInputs<CallebtcSecp384k1>(
                    b: CTScalar(canonical: sharedSession.nonceCoefB.limbs),
                    e: CTScalar(canonical: sharedSession.challengeE.limbs),
                    keyAggCoef: CTScalar(canonical: sharedCoef.limbs),
                    negateNonceMask: negateNonceMask,
                    negateSecretMask: negateSecretMask
                )
                acc &+=
                    CTSigningCore.muSig2PartialSignCallebtc(
                        k1: CTScalar(canonical: k1),
                        k2: CTScalar(canonical: k2),
                        rawSecret: CTScalar(canonical: sk),
                        inputs: inputs
                    ).limbs.l0
            }
        }
        return acc
    }
    allPassed =
        try runDudectCase(
            label: "CTSigningCore.muSig2PartialSign (d,k1,k2=1/n-1 vs random, x10)",
            samplesPerClass: 2_000,
            warmup: 100,
            seed: seed ^ 0x7777,
            runClass0: { i in runMuSig2CoreBatch(fixedScalars, start: i) },
            runClass1: { i in runMuSig2CoreBatch(randomScalars, start: i) }
        ) && allPassed

    // 8. Stage 6 MuSig2.partialSign full API (shared key/context/session): adversarial vs random nonces.
    let musigSamples = 2_000
    let musigWarmup = 100
    let musigTotal = musigSamples + musigWarmup
    var advNonces: [MuSig2<Profile>.SecretNonce] = []
    var randNonces: [MuSig2<Profile>.SecretNonce] = []
    advNonces.reserveCapacity(musigTotal)
    randNonces.reserveCapacity(musigTotal)
    for idx in 0..<musigTotal {
        let kAdv1 = fixedScalars[idx & (poolSize - 1)].limbs
        let kAdv2 = fixedScalars[(idx &+ 1) & (poolSize - 1)].limbs
        advNonces.append(
            MuSig2<Profile>.SecretNonce(
                k1: kAdv1,
                k2: kAdv2,
                publicKey: randomSks[0].compressedPublicKey
            )
        )
        let kRand1 = randomScalars[idx & (poolSize - 1)].limbs
        let kRand2 = randomScalars[(idx &+ 1) & (poolSize - 1)].limbs
        randNonces.append(
            MuSig2<Profile>.SecretNonce(
                k1: kRand1,
                k2: kRand2,
                publicKey: randomSks[0].compressedPublicKey
            )
        )
    }
    var advWarmIdx = 0
    var randWarmIdx = 0
    var advRunIdx = musigWarmup
    var randRunIdx = musigWarmup
    allPassed =
        try runDudectCase(
            label: "MuSig2.partialSign (shared key/session, adversarial vs random nonces)",
            samplesPerClass: musigSamples,
            warmup: musigWarmup,
            seed: seed ^ 0x8888,
            runClass0: { i in
                let slot: Int
                if advWarmIdx < musigWarmup {
                    slot = advWarmIdx
                    advWarmIdx += 1
                } else {
                    slot = advRunIdx
                    advRunIdx += 1
                }
                _ = i
                let psig = try MuSig2<Profile>.partialSign(
                    secretNonce: &advNonces[slot],
                    secretKey: randomSks[0],
                    keyAggContext: sharedKeyAgg,
                    session: sharedSession
                )
                return psig.scalar.limbs.l0
            },
            runClass1: { i in
                let slot: Int
                if randWarmIdx < musigWarmup {
                    slot = randWarmIdx
                    randWarmIdx += 1
                } else {
                    slot = randRunIdx
                    randRunIdx += 1
                }
                _ = i
                let psig = try MuSig2<Profile>.partialSign(
                    secretNonce: &randNonces[slot],
                    secretKey: randomSks[0],
                    keyAggContext: sharedKeyAgg,
                    session: sharedSession
                )
                return psig.scalar.limbs.l0
            }
        ) && allPassed

    return allPassed
}

do {
    // Warm up P-cores and static CT comb tables before auditing either profile.
    let warmSkR = try SecretKey<RoasbeefSecp384k1>()
    let warmSkC = try SecretKey<CallebtcSecp384k1>()
    let msg = Array("warmup".utf8)
    for _ in 0..<200 {
        _ = try Schnorr<RoasbeefSecp384k1>.signDeterministic(msg, with: warmSkR)
        _ = try Schnorr<CallebtcSecp384k1>.signDeterministic(msg, with: warmSkC)
    }

    let okR = try auditProfile(
        for: RoasbeefSecp384k1.self,
        name: "RoasbeefSecp384k1",
        kind: .roasbeef,
        seed: 0x51a9_cafe_0001
    )
    let okC = try auditProfile(
        for: CallebtcSecp384k1.self,
        name: "CallebtcSecp384k1",
        kind: .callebtc,
        seed: 0x51a9_cafe_0002
    )
    if !okR || !okC {
        fatalError("CT timing audit detected |t| >= 4.5")
    }
    print("Stage 5-6 CT statistical timing audit PASSED across both profiles (all |t| < 4.5).")
} catch {
    fatalError("CT timing audit failed: \(error)")
}
