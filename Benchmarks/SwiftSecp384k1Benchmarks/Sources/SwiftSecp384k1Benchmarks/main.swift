// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

import SwiftSecp384k1

private struct RawVector {
    let publicKeyHex: String
    let signatureHex: String
    let messageHex: String
}

private func decodeHex(_ hex: String) -> [UInt8] {
    let chars = Array(hex.utf8)
    precondition(chars.count % 2 == 0)
    var out: [UInt8] = []
    out.reserveCapacity(chars.count / 2)
    func nibble(_ byte: UInt8) -> UInt8 {
        switch byte {
        case UInt8(ascii: "0")...UInt8(ascii: "9"):
            return byte - UInt8(ascii: "0")
        case UInt8(ascii: "a")...UInt8(ascii: "f"):
            return byte - UInt8(ascii: "a") + 10
        case UInt8(ascii: "A")...UInt8(ascii: "F"):
            return byte - UInt8(ascii: "A") + 10
        default:
            preconditionFailure("Invalid hex byte")
        }
    }
    var idx = 0
    while idx < chars.count {
        out.append((nibble(chars[idx]) << 4) | nibble(chars[idx + 1]))
        idx += 2
    }
    return out
}

private func durationSeconds(_ duration: Duration) -> Double {
    let c = duration.components
    return Double(c.seconds) + Double(c.attoseconds) * 1e-18
}

private func formatMicros(_ secondsPerOp: Double) -> String {
    let us = secondsPerOp * 1e6
    let tenths = Int((us * 10.0).rounded())
    return "\(tenths / 10).\(tenths % 10) us"
}

@inline(never)
private func measureMedian(
    label: String,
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
    let opsPerSec = Int((1.0 / median).rounded())
    print(
        "  \(label): median \(formatMicros(median))/op "
            + "(min \(formatMicros(minVal)), max \(formatMicros(maxVal)); "
            + "\(opsPerSec) ops/s, \(rounds)x\(iterations), sink=\(sink & 0xff))"
    )
    return median
}

private func runProfileBenchmarks<Profile: Secp384k1Profile>(
    for _: Profile.Type,
    name: String,
    vectors: [RawVector]
) throws {
    precondition(vectors.count == 12)
    let pkBytesList = vectors.map { decodeHex($0.publicKeyHex) }
    let sigBytesList = vectors.map { decodeHex($0.signatureHex) }
    let msgBytesList = vectors.map { decodeHex($0.messageHex) }

    let pks = try pkBytesList.map { try XOnlyPublicKey<Profile>(rawRepresentation: $0) }
    let sigs = try sigBytesList.map { try SchnorrSignature<Profile>(rawRepresentation: $0) }
    precondition(Set(pks).count == 12)
    let tamperedSigs: [SchnorrSignature<Profile>] = try sigBytesList.prefix(4).map { raw in
        var copy = raw
        copy[95] ^= 0x01
        return try SchnorrSignature<Profile>(rawRepresentation: copy)
    }

    for i in 0..<12 {
        precondition(Schnorr<Profile>.verify(sigs[i], for: msgBytesList[i], publicKey: pks[i]))
    }
    for i in 0..<4 {
        precondition(!Schnorr<Profile>.verify(tamperedSigs[i], for: msgBytesList[i], publicKey: pks[i]))
    }

    print("[\(name)] Public API Release Benchmarks (4 rotated Stage 3 vectors, 5 rounds)")
    _ = measureMedian(label: "XOnlyPublicKey.init (liftX + sqrt)", warmup: 40, iterations: 400) { i in
        let ok = (try? XOnlyPublicKey<Profile>(rawRepresentation: pkBytesList[i & 3])) != nil
        return ok ? 1 : 0
    }
    _ = measureMedian(label: "SchnorrSignature.init (parse 96B)", warmup: 200, iterations: 40_000) { i in
        let ok = (try? SchnorrSignature<Profile>(rawRepresentation: sigBytesList[i & 3])) != nil
        return ok ? 1 : 0
    }
    let singleValid = measureMedian(label: "Schnorr.verify (parsed valid)", warmup: 40, iterations: 400) { i in
        let idx = i & 3
        return Schnorr<Profile>.verify(sigs[idx], for: msgBytesList[idx], publicKey: pks[idx]) ? 1 : 0
    }
    _ = measureMedian(label: "Schnorr.verify (parsed invalid / early reject)", warmup: 40, iterations: 400) { i in
        let idx = i & 3
        return Schnorr<Profile>.verify(tamperedSigs[idx], for: msgBytesList[idx], publicKey: pks[idx]) ? 1 : 0
    }
    _ = measureMedian(label: "Schnorr.verify (one-shot raw/raw valid)", warmup: 40, iterations: 400) { i in
        let idx = i & 3
        return Schnorr<Profile>.verify(
            signature: sigBytesList[idx],
            for: msgBytesList[idx],
            publicKeyBytes: pkBytesList[idx]
        ) ? 1 : 0
    }

    // Batch verification benchmarks covering zero-dedup distinct-key batches (n = 4, 5, 8, 12),
    // mixed distinct-key batch (n = 64, 12 unique keys), and same-key dedup (n = 64, 1 unique key).
    let baseItems: [SchnorrBatchItem<Profile>] = (0..<12).map { i in
        SchnorrBatchItem(signature: sigs[i], message: msgBytesList[i], publicKey: pks[i])
    }
    let batchCases: [(size: Int, uniqueKeys: Int, desc: String)] = [
        (4, 4, "n=4, 4 unique keys, single-verify fast path"),
        (5, 5, "n=5, 5 unique keys, Pippenger crossover"),
        (8, 8, "n=8, 8 unique keys, zero dedup"),
        (12, 12, "n=12, 12 unique keys, zero dedup"),
        (64, 12, "n=64, 12 unique keys, mixed"),
        (64, 1, "n=64, 1 unique key, same-key dedup"),
    ]
    for spec in batchCases {
        var batch: [SchnorrBatchItem<Profile>] = []
        batch.reserveCapacity(spec.size)
        for i in 0..<spec.size {
            batch.append(baseItems[i % spec.uniqueKeys])
        }
        precondition(Schnorr<Profile>.verifyBatch(batch))
        let iters = max(10, 160 / spec.size)
        let batchTime = measureMedian(
            label: "Schnorr.verifyBatch (\(spec.desc))",
            warmup: 4,
            iterations: iters
        ) { _ in
            Schnorr<Profile>.verifyBatch(batch) ? 1 : 0
        }
        let perSig = batchTime / Double(spec.size)
        let ratio = Int(((singleValid / perSig) * 100.0).rounded())
        let frac = ratio % 100
        let fracStr = frac < 10 ? "0\(frac)" : "\(frac)"
        print(
            "    -> per-sig: \(formatMicros(perSig))/sig "
                + "(\(Int((1.0 / perSig).rounded())) sigs/s, \(ratio / 100).\(fracStr)x vs single verify)"
        )
    }

    // Stage 5 constant-time SecretKey derivation and Schnorr signing benchmarks.
    let sks = try (0..<4).map { _ in try SecretKey<Profile>() }
    let skRawList: [[UInt8]] = sks.map { sk in
        sk.withUnsafeBytes { Array($0) }
    }
    _ = measureMedian(label: "SecretKey.init (CT [d]G + pubkey)", warmup: 20, iterations: 200) { i in
        let ok = (try? SecretKey<Profile>(rawRepresentation: skRawList[i & 3])) != nil
        return ok ? 1 : 0
    }
    _ = measureMedian(label: "Schnorr.signDeterministic (CT + self-verify)", warmup: 20, iterations: 200) { i in
        let idx = i & 3
        let sig = try? Schnorr<Profile>.signDeterministic(msgBytesList[idx], with: sks[idx])
        return sig != nil ? 1 : 0
    }
    _ = measureMedian(label: "Schnorr.sign (CT hedged CSPRNG + self-verify)", warmup: 20, iterations: 200) { i in
        let idx = i & 3
        let sig = try? Schnorr<Profile>.sign(msgBytesList[idx], with: sks[idx])
        return sig != nil ? 1 : 0
    }

    // Stage 6 compressed PublicKey, CT ECDH, and 384-bit MuSig2 benchmarks.
    let compPkRawList = sks.map { $0.compressedPublicKey.rawRepresentation }
    _ = measureMedian(label: "PublicKey.init (compressed 49B + sqrt)", warmup: 40, iterations: 400) { i in
        let ok = (try? PublicKey<Profile>(rawRepresentation: compPkRawList[i & 3])) != nil
        return ok ? 1 : 0
    }
    _ = measureMedian(label: "ECDH.sharedSecret (CT [d]P + SHA-384)", warmup: 10, iterations: 80) { i in
        let idx = i & 3
        let peer = sks[(idx + 1) & 3].compressedPublicKey
        let sec = try? ECDH<Profile>.sharedSecret(secretKey: sks[idx], publicKey: peer)
        return sec != nil ? 1 : 0
    }
    let keyAgg = try MuSig2<Profile>.KeyAggContext(publicKeys: [
        sks[0].compressedPublicKey, sks[1].compressedPublicKey,
    ])
    let fixedRand48 = [UInt8](repeating: 0x42, count: CurveSpec.fieldByteCount)
    _ = measureMedian(label: "MuSig2.generateNonce (CT 2x[k]G)", warmup: 10, iterations: 100) { i in
        let idx = i & 1
        var randCopy = fixedRand48
        let pair = try? MuSig2<Profile>.generateNonce(
            sessionRandomness: &randCopy,
            secretKey: sks[idx],
            publicKey: sks[idx].compressedPublicKey,
            aggregatedPublicKey: keyAgg.aggregatedXOnlyPublicKey,
            message: msgBytesList[0]
        )
        return pair != nil ? 1 : 0
    }
    var randBench0 = fixedRand48
    let (snBench0Init, pnBench0) = try MuSig2<Profile>.generateNonce(
        sessionRandomness: &randBench0,
        secretKey: sks[0],
        publicKey: sks[0].compressedPublicKey
    )
    var snBench0 = snBench0Init
    var randBench1 = [UInt8](repeating: 0x43, count: CurveSpec.fieldByteCount)
    let (_, pnBench1) = try MuSig2<Profile>.generateNonce(
        sessionRandomness: &randBench1,
        secretKey: sks[1],
        publicKey: sks[1].compressedPublicKey
    )
    let aggNonceBench = try MuSig2<Profile>.aggregateNonces([pnBench0, pnBench1])
    let sessionBench = try MuSig2<Profile>.Session(
        aggregatedNonce: aggNonceBench,
        message: msgBytesList[0],
        keyAggContext: keyAgg
    )
    let psigBench0 = try MuSig2<Profile>.partialSign(
        secretNonce: &snBench0,
        secretKey: sks[0],
        keyAggContext: keyAgg,
        session: sessionBench
    )
    precondition(
        MuSig2<Profile>.verifyPartialSignature(
            psigBench0,
            publicNonce: pnBench0,
            publicKey: sks[0].compressedPublicKey,
            keyAggContext: keyAgg,
            session: sessionBench
        )
    )
    _ = measureMedian(label: "MuSig2.verifyPartialSignature (GLV-Strauss)", warmup: 20, iterations: 200) { _ in
        MuSig2<Profile>.verifyPartialSignature(
            psigBench0,
            publicNonce: pnBench0,
            publicKey: sks[0].compressedPublicKey,
            keyAggContext: keyAgg,
            session: sessionBench
        ) ? 1 : 0
    }
}

// All 12 unique-key valid vectors from Tests/SwiftSecp384k1Tests/Vectors/stage3-{roasbeef,callebtc}.json
// (indices 0...3 are deterministic-0..3 so single-verify matches Stage 3 baseline apples-to-apples).
private let roasbeefVectors: [RawVector] = [
    RawVector(
        publicKeyHex:
            "7bd885affcadac37f6ff15ca4f18dbe9813d3baea6236b74a70c0719194db23c60d2faaf252effc26adc14b3a8502472",
        signatureHex:
            "82a7797430c7c55728518aac75e6d7d89e09dddef450281ad8541919d92515cc503e685ca551ba4e8fde259ff3ee28be"
            + "a813964c962c2c9f8a082dc3dfcfc71864b89286909e29817735180cccb889aaf560cb03c870b535b2aa9febf1ea5a3b",
        messageHex:
            "1114171a1d202326292c2f3235383b3e4144474a4d505356595c5f6265686b6e7174777a7d"
    ),
    RawVector(
        publicKeyHex:
            "2715cfebf115cf7770d096fbf6c652e6661f588014012dbc0a4930627f4823e99533ee814a84ec0fce82c567071f48d0",
        signatureHex:
            "863dff4c0ca1e33fda69690196b40d3acbc92c1c5300520cc0d181c67ebab0e0f295a8fe992b2b2bddde6b97b6304fcc"
            + "711d23ce76e8a8d9b003e4579a62d096a2402aa329d56d31008356503afa93043e34616536c335a70aabeac552f1806a",
        messageHex:
            "1115191d2125292d3135393d4145494d5155595d6165696d7175797d8185898d9195999da1a5a9adb1b5b9bdc1c5c9cd"
            + "d1d5d9dde1e5e9edf1f5f9fd0105090d1115191d2125292d3135"
    ),
    RawVector(
        publicKeyHex:
            "c438d617c95dfc6fbaba954c5a61002f1e1a6e32481ee846b80224567e16c189049f7491bb8276d23b4b48197e66bfd5",
        signatureHex:
            "4df5f8f6abac2a4ba360df7de5cf9ca269d85f4c3ee6033ea9d8d0111387863acd84b164b711f0b8c3bb21c0c356e787"
            + "cd73f12979d211de55a290799480f2f336e39e35459830e6568b7cdff8610b65ec0b10045b01491a50f4b9f0bd00c78a",
        messageHex:
            "11161b20252a2f34393e43484d52575c61666b70757a7f84898e93989da2a7acb1b6bbc0c5cacfd4d9dee3e8edf2f7fc"
            + "01060b10151a1f24292e33383d42474c51565b60656a6f74797e83888d92979ca1a6abb0b5babfc4c9ced3d8dde2e7ec"
            + "f1f6fb00050a0f14191e23282d3237"
    ),
    RawVector(
        publicKeyHex:
            "204b0805bb56593d11cceab9a419ecd2bbe5998b411f4aa959c74c27114cdde47946246d62af342c3fc721746b4d0bb2",
        signatureHex:
            "cb11b266df149bf701168ed51fe5794246d93394854d3616b38f43f7e982ac3264af865406c2d2dab442bbb99e177d31"
            + "c0210803e1dea8d430a0be9f169d8116236a0cba4b758f54c8b8c3830bb8db91a9f04e7c1da10549bd7f366d0e5cc96d",
        messageHex:
            "11171d23292f353b41474d53595f656b71777d83898f959ba1a7adb3b9bfc5cbd1d7dde3e9eff5fb01070d13191f252b"
            + "31373d43494f555b61676d73797f858b91979da3a9afb5bbc1c7cdd3d9dfe5ebf1f7fd03090f151b21272d33393f454b"
            + "51575d63696f757b81878d93999fa5abb1b7bdc3c9cfd5dbe1e7edf3f9ff050b11171d23292f353b41474d53595f656b"
            + "71777d83"
    ),
    RawVector(
        publicKeyHex:
            "40aa6bef0b8d159d53ef009eea73b88051c8f3b538a2d6d0d00115b76c11dd7d961da7a9f6bbe5c697a1be87ce26d430",
        signatureHex:
            "b70e23a47d928cb770131cb413017c3fc0384f6ab2e3e3406a7aa6b0f45625f0570675df4917641d905ab5a44fbc2f8d"
            + "94cabed58a1c3628ea2e13d6d3f479df1f233f7dfb1f672690f638fa304b6f8d86bbf20719be2881d03a51216b650b21",
        messageHex:
            "11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a"
            + "61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aa"
            + "b1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa"
            + "01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b1219"
    ),
    RawVector(
        publicKeyHex:
            "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
        signatureHex:
            "5c89284898692ba6daf82da859cd5de721672f787b865d286422e9d522cb68aaa2d893b082a05853cd36f63db9aac54a"
            + "5563bf3f9f2cd8951147445963f41f0bf9248620adf7992f055784a938efe14fbc099c1419a6b5a2a097d087c59c191b",
        messageHex:
            ""
    ),
    RawVector(
        publicKeyHex:
            "47fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc39e9f6",
        signatureHex:
            "af80946e547f02908e655179bef316d23915a4d434526d19a1a6f9a566830281268962eaac64dd7c91b93cebcf28870b"
            + "a3160933e9a3af29e9737c05d0a8220b1ec4833ed56dbc9f5a0ff9abd45999b272952e7d724643068d21bf45712968ba",
        messageHex:
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
    ),
    RawVector(
        publicKeyHex:
            "16c327671fb0fdcd32f85286ae0c83a2c93dedab1b3a129a2954a829f0826b14bba538a6f23c0022a2475d620bba1db0",
        signatureHex:
            "d63711e5d44aae7c22c1e54da04a21c0ec0d2e7b883f44af8154e211e9282a308dc6adfa9b451dc2a3e46953608323c8"
            + "d9fe91bddde60a8002b59f831646c0bd469f6d374dccc897659cfad0a8325ccbab41e7705fab97b629d05dd61e02b91d",
        messageHex:
            "030e19242f3a45505b66717c87929da8b3bec9d4dfeaf5000b16212c37424d58636e79848f9aa5b0bbc6d1dce7f2fd08"
            + "131e29343f4a55606b76818c97a2adb8c3ced9e4effa05101b26313c47525d68737e89949faab5c0cbd6e1ecf7020d18"
            + "232e39444f5a65707b86919ca7b2bd"
    ),
    RawVector(
        publicKeyHex:
            "c2588692f26a0bf41048203d827e3e7069fa0ce5be81b21940a08f2d642faf9e74818fbf23c10b9db49f60e2aef0e929",
        signatureHex:
            "ae31315376d6bcac0c8f5ef593a644b263d3fb596256787eb85c78c08d235f7e4119d53f91516ced4e3c69349714716b"
            + "6ab80e65f200721aff7b48352e369c162e6dfcdcf773da570980b4b86365856262e151e73cec4466f12ccee7d2180687",
        messageHex:
            "0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9aa7b4c1cedbe8f5020f1c293643505d6a"
            + "7784919eabb8c5d2dfecf90613202d3a4754616e7b8895a2afbcc9d6e3f0fd0a1724313e4b5865727f8c99a6b3c0cdda"
            + "e7f4010e1b2835424f5c697683909daa"
    ),
    RawVector(
        publicKeyHex:
            "8398703bb4d1381f4c0b9d7fb070a162bd1367dbcba729333fd92ecb5bff008f46dedbbd4c25b24d720afa4fbe2dd18a",
        signatureHex:
            "287af7e2df54435446cbba99313597d3627a5aa9a9d4797350a84e927fba0222d5f2324566228ef80a45eced508382a0"
            + "5493329e5682666723105bebfaaaf423d71dd0c96cf7ece0922cd5652a764900d98951535638989586b7d629ddfb22a9",
        messageHex:
            "091a2b3c4d5e6f8091a2b3c4d5e6f708192a3b4c5d6e7f90a1b2c3d4e5f60718293a4b5c6d7e8fa0b1c2d3e4f5061728"
            + "394a5b6c7d8e9fb0c1d2e3f405162738495a6b7c8d9eafc0d1e2f30415263748596a7b8c9daebfd0e1f2031425364758"
            + "697a8b9cadbecfe0f102132435465768798a9bacbdcedff001122334455667"
    ),
    RawVector(
        publicKeyHex:
            "ff33d2019bbcb95068dec6307886e0a26f1583dff549172b04797567dbc1d0ffbabbe7cd8c69f090099fc7049b9ed8e9",
        signatureHex:
            "c5f100d51c79358729efee5310e3e1c2a4ef20c680b9347b43fe7949cd896a5c4c2a52d7accda61342a670beb527c776"
            + "7e9a657904e412cc8ab11b3ef908a62607430fe8191f54244cc769f641b3a0ba023eb90402828238c21e7e14e926a3cf",
        messageHex:
            "01182f465d748ba2b9d0e7fe152c435a71889fb6cde4fb122940576e859cb3cae1f80f263d546b8299b0c7def50c233a"
            + "51687f96adc4dbf20920374e657c93aac1d8ef061d344b627990a7bed5ec031a31485f768da4bbd2e900172e455c738a"
            + "a1b8cfe6fd142b425970879eb5cce3fa11283f566d849bb2c9e0f70e253c536a"
    ),
    RawVector(
        publicKeyHex:
            "93d0d594afcd9d7f3e72088dbbb158315c9d08c9a3d9381e5b314a27d76ddc57f515883a7fe8b7a4e4852be0d6048a23",
        signatureHex:
            "f8e6c79cc43f606bac3c987119b44b8ad9b19b5665176ebb2d2d89d2883d349800647634e81e38303e7612bb9ad074cd"
            + "a37b7dd52d28f9007451869edecf837802694ed18cf614bb89592f68635dccec0802c9d4abd031fafcca60c8d8a7af53",
        messageHex:
            "052e5780a9d2fb244d769fc8f11a436c95bee71039628bb4dd062f5881aad3fc254e77a0c9f21b446d96bfe8113a638c"
            + "b5de07305982abd4fd264f78a1caf31c456e97c0e9123b648db6df08315a83acd5fe275079a2cbf41d466f98c1ea133c"
            + "658eb7e009325b84add6ff28517aa3ccf51e477099c2eb143d668fb8e10a335c85aed70029527ba4cdf61f48719ac3ec"
            + "153e6790b9e20b345d86afd8012a537ca5cef72049729bc4ed163f6891bae30c355e87b0d9022b547da6cff8214a739c"
            + "c5ee17406992bbe40d365f88b1da032c557ea7d0f9224b749dc6ef18416a93bce50e376089b2db042d567fa8d1fa234c"
            + "759ec7f019426b94bde60f38618ab3dc"
    ),
]

private let callebtcVectors: [RawVector] = [
    RawVector(
        publicKeyHex:
            "04bfef3785e4c3dd1069c7f0d981dcadafab5f46fc4489f99417f003b024d6887472234564b95e6224ec7ead1318f9ec",
        signatureHex:
            "7a14f0e88a27c1530eb7763a2c050b8c996895e33e47bc50f2fbb0896488d144243af72a2f4452ac403405c8c03ef144"
            + "564edbc6ad16e164e13c2b688394de69895f00dbc0d0546371cfc7d17548f50972b87ef95c6c14506e1e350829315439",
        messageHex:
            "1114171a1d202326292c2f3235383b3e4144474a4d505356595c5f6265686b6e7174777a7d"
    ),
    RawVector(
        publicKeyHex:
            "88c228edb027f7cf835162a054dd78490953dc59d7b49335fda663949add5469b237fa8fb324a9f6aa72bc4e133be905",
        signatureHex:
            "1dfb0f07484a93fe8b6b87d0f2d3e0aca4975bc01cb77c4bb07f30ea482d7ea5cee5e5a0b642a9d67c5c045720e048a4"
            + "4edce47a89c61ce0d4fdee27143d04a94476d33313800bcbc8f7607c08a1127fd48e4352698dad1cef5d985a70e354f0",
        messageHex:
            "1115191d2125292d3135393d4145494d5155595d6165696d7175797d8185898d9195999da1a5a9adb1b5b9bdc1c5c9cd"
            + "d1d5d9dde1e5e9edf1f5f9fd0105090d1115191d2125292d3135"
    ),
    RawVector(
        publicKeyHex:
            "52b1fb0eaddcd0bb7224225c48ea015d873e147522bdf45be666839757484548c3ef871b11af4e7372bfc487d413fee0",
        signatureHex:
            "7dc71eac914df4ae9c6b8daeedeaacbbbcc52a550cde5010a48d051b1a247a2683c5ab24909fb916136608db49a695bd"
            + "2a2b7c8b6f10ac2d0291b696ac039769351c7092d135f58a90ab0c470c45c5ff81120c21fe07bdb53d239a495495a60f",
        messageHex:
            "11161b20252a2f34393e43484d52575c61666b70757a7f84898e93989da2a7acb1b6bbc0c5cacfd4d9dee3e8edf2f7fc"
            + "01060b10151a1f24292e33383d42474c51565b60656a6f74797e83888d92979ca1a6abb0b5babfc4c9ced3d8dde2e7ec"
            + "f1f6fb00050a0f14191e23282d3237"
    ),
    RawVector(
        publicKeyHex:
            "a75369779655f5663fa3de2c89158190fc6a95be9370501d92108e40b2f97ac81cde6e963f7581a9c9c9eaec392be9f2",
        signatureHex:
            "baac316234ef0ce0875620487de080552c646361e2031edb2c5bbcdd2bae1e9041d13f7351220edfaa774c335b8ad5a7"
            + "f0830565d14d8c904b1bc4bec93042b8ed6d97c4c12bd1d9d594fafe12aa1fc9dc6a1af56371c8316cc37e50cd13ceb9",
        messageHex:
            "11171d23292f353b41474d53595f656b71777d83898f959ba1a7adb3b9bfc5cbd1d7dde3e9eff5fb01070d13191f252b"
            + "31373d43494f555b61676d73797f858b91979da3a9afb5bbc1c7cdd3d9dfe5ebf1f7fd03090f151b21272d33393f454b"
            + "51575d63696f757b81878d93999fa5abb1b7bdc3c9cfd5dbe1e7edf3f9ff050b11171d23292f353b41474d53595f656b"
            + "71777d83"
    ),
    RawVector(
        publicKeyHex:
            "eaa2445608490162e535142f9f65515cbc7c13f5bfc1b2a07bc1704b239b622d6ee0f9d03533da0ce96faafbef33048d",
        signatureHex:
            "8f2eea6d31f25ba19a0b7aea47077595fdeb6e5a96d6c96e944f118c1ede51dbbd60895ac1f6f2cb4dcd2a9f997a92f4"
            + "547858bda7bb6754e03d3e78e10f7b41136c5ce228dc746d51fbe97ddc4ca488d0548269f961f54618ea2abb24327156",
        messageHex:
            "11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a"
            + "61686f767d848b9299a0a7aeb5bcc3cad1d8dfe6edf4fb020910171e252c333a41484f565d646b727980878e959ca3aa"
            + "b1b8bfc6cdd4dbe2e9f0f7fe050c131a21282f363d444b525960676e757c838a91989fa6adb4bbc2c9d0d7dee5ecf3fa"
            + "01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b1219"
    ),
    RawVector(
        publicKeyHex:
            "a7b1e206f9d3d7f8a4f19de3de57a6692a6877201701c7af742de371bcbba9c4e77634f3ff4ad0c4a2ba9c395c21b3b7",
        signatureHex:
            "ad8a033bec7a0fe561598020da05e6a87762096dbc145ed8fb44216032dc06331718137b8b9da249b5d01020df007181"
            + "a69b91f0db41bc38c90272b1105b08418ef232e60609e3e4a7a8fc7a2748e521b794a3917ea3b7a3af5de89f46b10ea1",
        messageHex:
            ""
    ),
    RawVector(
        publicKeyHex:
            "b668b9d0f48c7bee6c17de4da7600a5754b4e02e4b6145734ef8e9bef9d65489480ad94f86c65cd1f01ba04bab68c6aa",
        signatureHex:
            "764ee98261e610178319477d5e6903b0b7ae098480e49ac5e336d423412d503182e44b221f7605a95eedc8373e700fa6"
            + "e248470d8b494d61d1a348812cd1deca7a75db3083b8f487da93b621788470a0d230e3024edb4090a4779d8eb375b041",
        messageHex:
            "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
    ),
    RawVector(
        publicKeyHex:
            "7a60d06ffc5a21add1eced25b24068473493c192c0aaa1651ffb2d81c6162cc4115618f9da55fbbdaaa04b9db9715155",
        signatureHex:
            "b427d856f5ae7398c5345b06e46cc03e277524efe9390d282053e2b7d2144c8eb640e19d11aaf8caa119f5c6d02bbbc4"
            + "258ccbe33980468103c4bf616ad00caa4f7cbbe46ef470aca248a20236ab5f7f14eb5546fe971a64092ce0ea01271c41",
        messageHex:
            "030e19242f3a45505b66717c87929da8b3bec9d4dfeaf5000b16212c37424d58636e79848f9aa5b0bbc6d1dce7f2fd08"
            + "131e29343f4a55606b76818c97a2adb8c3ced9e4effa05101b26313c47525d68737e89949faab5c0cbd6e1ecf7020d18"
            + "232e39444f5a65707b86919ca7b2bd"
    ),
    RawVector(
        publicKeyHex:
            "c919d3ab2cbce840ac051aaa3320ca632532b177b7059ac7aa71f7517e9753a1b652d7c6767d149364ee9eca4c31b564",
        signatureHex:
            "768a69bb22e91798a65f795b4e442d19dd64333839ade883ebdf410fda0bd7fda2ae8de26d59758b95b3882ccf51f820"
            + "90780d495ad7166a41dce41d50a3896657e43e7ed065934fdc51802e83499184a2f94c3ea273fe8f9fad1ba85daa8224",
        messageHex:
            "0714212e3b4855626f7c8996a3b0bdcad7e4f1fe0b1825323f4c596673808d9aa7b4c1cedbe8f5020f1c293643505d6a"
            + "7784919eabb8c5d2dfecf90613202d3a4754616e7b8895a2afbcc9d6e3f0fd0a1724313e4b5865727f8c99a6b3c0cdda"
            + "e7f4010e1b2835424f5c697683909daa"
    ),
    RawVector(
        publicKeyHex:
            "c8417ce69734ffeae54e3864f74ea30d0769095c7a86222f977fd112bd3658a07543ec66fd0baa6bb12857dd792f128c",
        signatureHex:
            "d78a7c46acf9bd0f5bf67616a2fb579eec0c4f383fc6c7c1998a180dcdf9667a739a17423f46dcf4846a054572270015"
            + "c7949a46c34b523ae87f90fac4ca9468f6c46f97567316d2e829e5a32a107ed91dbb7a36e3767394bfc6ff8ac2c3fa1b",
        messageHex:
            "091a2b3c4d5e6f8091a2b3c4d5e6f708192a3b4c5d6e7f90a1b2c3d4e5f60718293a4b5c6d7e8fa0b1c2d3e4f5061728"
            + "394a5b6c7d8e9fb0c1d2e3f405162738495a6b7c8d9eafc0d1e2f30415263748596a7b8c9daebfd0e1f2031425364758"
            + "697a8b9cadbecfe0f102132435465768798a9bacbdcedff001122334455667"
    ),
    RawVector(
        publicKeyHex:
            "963376bbd016af3b5c8bf6566e293b1f70f48d3241f364393f54d2c7b7799defdecf89f71c1e1f4bc32435d4c47330ea",
        signatureHex:
            "489ea75dbeaff049f6a7d3efcd51f2662100f7949d329e122895c09342afa4c0d94582f517eac3aa2680088872e9d341"
            + "bc414d45a451df58f32f154cbad012d01ab1cd1432876c9124881cc88260d7c375fc6096c431151113f4aa6c81a7381d",
        messageHex:
            "01182f465d748ba2b9d0e7fe152c435a71889fb6cde4fb122940576e859cb3cae1f80f263d546b8299b0c7def50c233a"
            + "51687f96adc4dbf20920374e657c93aac1d8ef061d344b627990a7bed5ec031a31485f768da4bbd2e900172e455c738a"
            + "a1b8cfe6fd142b425970879eb5cce3fa11283f566d849bb2c9e0f70e253c536a"
    ),
    RawVector(
        publicKeyHex:
            "6a15b82fea53e2d2425620d6f218e81bd3ee6ff6fa94720b04c3cb844565302f6bf7970f21731c0718601f7c4946670f",
        signatureHex:
            "0904dcc38d35100c9213f842e479e591d24dbdee44bfb9facc72fabde7cb1123b5bebc203a264ea086e632940c343ded"
            + "4fbcbe752d927252b6ab9a62ac5daf1e171826393dd6b22b34a886e3279d517443b7b727b29b2e005bddb714af93f39b",
        messageHex:
            "052e5780a9d2fb244d769fc8f11a436c95bee71039628bb4dd062f5881aad3fc254e77a0c9f21b446d96bfe8113a638c"
            + "b5de07305982abd4fd264f78a1caf31c456e97c0e9123b648db6df08315a83acd5fe275079a2cbf41d466f98c1ea133c"
            + "658eb7e009325b84add6ff28517aa3ccf51e477099c2eb143d668fb8e10a335c85aed70029527ba4cdf61f48719ac3ec"
            + "153e6790b9e20b345d86afd8012a537ca5cef72049729bc4ed163f6891bae30c355e87b0d9022b547da6cff8214a739c"
            + "c5ee17406992bbe40d365f88b1da032c557ea7d0f9224b749dc6ef18416a93bce50e376089b2db042d567fa8d1fa234c"
            + "759ec7f019426b94bde60f38618ab3dc"
    ),
]

do {
    // Warm up CPU clocks and static generator tables before timing either profile.
    let warmPk = try XOnlyPublicKey<RoasbeefSecp384k1>(rawRepresentation: decodeHex(roasbeefVectors[0].publicKeyHex))
    let warmSig = try SchnorrSignature<RoasbeefSecp384k1>(rawRepresentation: decodeHex(roasbeefVectors[0].signatureHex))
    let warmMsg = decodeHex(roasbeefVectors[0].messageHex)
    var warmCount = 0
    for _ in 0..<200 {
        if Schnorr<RoasbeefSecp384k1>.verify(warmSig, for: warmMsg, publicKey: warmPk) {
            warmCount += 1
        }
    }
    precondition(warmCount == 200)

    try runProfileBenchmarks(for: RoasbeefSecp384k1.self, name: "RoasbeefSecp384k1", vectors: roasbeefVectors)
    try runProfileBenchmarks(for: CallebtcSecp384k1.self, name: "CallebtcSecp384k1", vectors: callebtcVectors)
} catch {
    fatalError("Benchmark failed: \(error)")
}
