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
    precondition(vectors.count == 4)
    let pkBytesList = vectors.map { decodeHex($0.publicKeyHex) }
    let sigBytesList = vectors.map { decodeHex($0.signatureHex) }
    let msgBytesList = vectors.map { decodeHex($0.messageHex) }

    let pks = try pkBytesList.map { try XOnlyPublicKey<Profile>(rawRepresentation: $0) }
    let sigs = try sigBytesList.map { try SchnorrSignature<Profile>(rawRepresentation: $0) }
    let tamperedSigs: [SchnorrSignature<Profile>] = try sigBytesList.map { raw in
        var copy = raw
        copy[95] ^= 0x01
        return try SchnorrSignature<Profile>(rawRepresentation: copy)
    }

    for i in 0..<4 {
        precondition(Schnorr<Profile>.verify(sigs[i], for: msgBytesList[i], publicKey: pks[i]))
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
    _ = measureMedian(label: "Schnorr.verify (parsed valid)", warmup: 40, iterations: 400) { i in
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
}

// Vectors from Tests/SwiftSecp384k1Tests/Vectors/stage3-{roasbeef,callebtc}.json (deterministic-0..3)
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
