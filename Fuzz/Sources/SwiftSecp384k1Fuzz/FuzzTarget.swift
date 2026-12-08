// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

import SwiftSecp384k1

// Stage 3 libFuzzer entry point exercising profile-bound canonical field/scalar validation,
// XOnlyPublicKey<Profile> lifting, SchnorrSignature<Profile> parsing, and full
// Schnorr<Profile>.verify for both RoasbeefSecp384k1 and CallebtcSecp384k1 without crashing or trapping.
@_cdecl("LLVMFuzzerTestOneInput")
public func fuzzOneInput(_ start: UnsafePointer<UInt8>, _ count: Int) -> CInt {
    guard count > 0 else {
        return 0
    }
    let buffer = UnsafeBufferPointer(start: start, count: count)
    let selector = buffer[0] & 0x0f
    let payload = Array(buffer.dropFirst())

    switch selector {
    case 0:
        if let valid = try? CanonicalFieldBytes<RoasbeefSecp384k1>(payload) {
            precondition(valid.bytes == payload, "Roasbeef canonical field bytes round-trip mismatch")
        }
    case 1:
        if let valid = try? CanonicalScalarBytes<RoasbeefSecp384k1>(payload) {
            precondition(valid.bytes == payload, "Roasbeef canonical scalar bytes round-trip mismatch")
        }
    case 2:
        if let valid = try? CanonicalFieldBytes<CallebtcSecp384k1>(payload) {
            precondition(valid.bytes == payload, "Callebtc canonical field bytes round-trip mismatch")
        }
    case 3:
        if let valid = try? CanonicalScalarBytes<CallebtcSecp384k1>(payload) {
            precondition(valid.bytes == payload, "Callebtc canonical scalar bytes round-trip mismatch")
        }
    case 4:
        // Full untruncated payload for Roasbeef XOnlyPublicKey.
        if let key = try? XOnlyPublicKey<RoasbeefSecp384k1>(rawRepresentation: payload) {
            precondition(payload.count == CurveSpec.publicKeyByteCount)
            precondition(key.rawRepresentation == payload)
            precondition(key.xCoordinate.bytes == payload)
            let fromCanonical = try? XOnlyPublicKey<RoasbeefSecp384k1>(xCoordinate: key.xCoordinate)
            precondition(fromCanonical == key)
        }
    case 5:
        // Full untruncated payload for Callebtc XOnlyPublicKey.
        if let key = try? XOnlyPublicKey<CallebtcSecp384k1>(rawRepresentation: payload) {
            precondition(payload.count == CurveSpec.publicKeyByteCount)
            precondition(key.rawRepresentation == payload)
            precondition(key.xCoordinate.bytes == payload)
            let fromCanonical = try? XOnlyPublicKey<CallebtcSecp384k1>(xCoordinate: key.xCoordinate)
            precondition(fromCanonical == key)
        }
    case 6:
        // Full untruncated payload for Roasbeef SchnorrSignature parsing.
        if let sig = try? SchnorrSignature<RoasbeefSecp384k1>(rawRepresentation: payload) {
            precondition(payload.count == CurveSpec.signatureByteCount)
            precondition(sig.rawRepresentation == payload)
        }
    case 7:
        // Full untruncated payload for Callebtc SchnorrSignature parsing.
        if let sig = try? SchnorrSignature<CallebtcSecp384k1>(rawRepresentation: payload) {
            precondition(payload.count == CurveSpec.signatureByteCount)
            precondition(sig.rawRepresentation == payload)
        }
    case 8:
        // End-to-end Roasbeef Schnorr verification: pubkey(48) || signature(96) || arbitrary message.
        let pkEnd = min(payload.count, CurveSpec.publicKeyByteCount)
        let sigEnd = min(payload.count, pkEnd + CurveSpec.signatureByteCount)
        let pk = payload[0..<pkEnd]
        let sig = payload[pkEnd..<sigEnd]
        let msg = payload[sigEnd..<payload.count]
        let okOneShot = Schnorr<RoasbeefSecp384k1>.verify(signature: sig, for: msg, publicKeyBytes: pk)
        if let parsedKey = try? XOnlyPublicKey<RoasbeefSecp384k1>(rawRepresentation: pk) {
            let okParsed = Schnorr<RoasbeefSecp384k1>.verify(signature: sig, for: msg, publicKey: parsedKey)
            precondition(okOneShot == okParsed)
            if let parsedSig = try? SchnorrSignature<RoasbeefSecp384k1>(rawRepresentation: sig) {
                let item = SchnorrBatchItem(signature: parsedSig, message: Array(msg), publicKey: parsedKey)
                var distinctBatch: [SchnorrBatchItem<RoasbeefSecp384k1>] = [item]
                for step in UInt8(1)...4 {
                    var mutatedMsg = Array(msg)
                    mutatedMsg.append(step)
                    distinctBatch.append(
                        SchnorrBatchItem(signature: parsedSig, message: mutatedMsg, publicKey: parsedKey)
                    )
                }
                let expectedAll = distinctBatch.allSatisfy {
                    Schnorr<RoasbeefSecp384k1>.verify($0.signature, for: $0.message, publicKey: $0.publicKey)
                }
                precondition(Schnorr<RoasbeefSecp384k1>.verifyBatch(distinctBatch) == expectedAll)
                precondition(
                    Schnorr<RoasbeefSecp384k1>.verifyBatch(
                        [SchnorrBatchItem<RoasbeefSecp384k1>](repeating: item, count: 5)
                    ) == okOneShot
                )
            }
            if okOneShot {
                var tamperedSig = Array(sig)
                tamperedSig[CurveSpec.signatureByteCount - 1] ^= 0x01
                precondition(!Schnorr<RoasbeefSecp384k1>.verify(signature: tamperedSig, for: msg, publicKey: parsedKey))
                var tamperedR = Array(sig)
                tamperedR[0] ^= 0x01
                precondition(!Schnorr<RoasbeefSecp384k1>.verify(signature: tamperedR, for: msg, publicKey: parsedKey))
                let tamperedMsg = Array(msg) + [0x00]
                precondition(!Schnorr<RoasbeefSecp384k1>.verify(signature: sig, for: tamperedMsg, publicKey: parsedKey))
            }
        } else {
            precondition(!okOneShot)
        }
    case 9:
        // Stage 6 Roasbeef PublicKey (49B compressed / 97B uncompressed) + MuSig2 wire parsing.
        fuzzStage6WireParsing(payload: payload, as: RoasbeefSecp384k1.self)
    case 10:
        // Stage 6 Callebtc PublicKey (49B compressed / 97B uncompressed) + MuSig2 wire parsing.
        fuzzStage6WireParsing(payload: payload, as: CallebtcSecp384k1.self)
    case 11:
        // Stage 5 Roasbeef CT SecretKey parsing + deterministic/aux Schnorr.sign round-trip.
        fuzzSignRoundTrip(payload: payload, as: RoasbeefSecp384k1.self)
    case 13:
        // Stage 6 Roasbeef CT ECDH + MuSig2 end-to-end round-trip.
        fuzzStage6Protocols(payload: payload, as: RoasbeefSecp384k1.self)
    case 14:
        // Stage 6 Callebtc CT ECDH + MuSig2 end-to-end round-trip.
        fuzzStage6Protocols(payload: payload, as: CallebtcSecp384k1.self)
    case 15:
        // Stage 5 Callebtc CT SecretKey parsing + deterministic/aux Schnorr.sign round-trip.
        fuzzSignRoundTrip(payload: payload, as: CallebtcSecp384k1.self)
    default:
        // End-to-end Callebtc Schnorr verification: pubkey(48) || signature(96) || arbitrary message.
        let pkEnd = min(payload.count, CurveSpec.publicKeyByteCount)
        let sigEnd = min(payload.count, pkEnd + CurveSpec.signatureByteCount)
        let pk = payload[0..<pkEnd]
        let sig = payload[pkEnd..<sigEnd]
        let msg = payload[sigEnd..<payload.count]
        let okOneShot = Schnorr<CallebtcSecp384k1>.verify(signature: sig, for: msg, publicKeyBytes: pk)
        if let parsedKey = try? XOnlyPublicKey<CallebtcSecp384k1>(rawRepresentation: pk) {
            let okParsed = Schnorr<CallebtcSecp384k1>.verify(signature: sig, for: msg, publicKey: parsedKey)
            precondition(okOneShot == okParsed)
            if let parsedSig = try? SchnorrSignature<CallebtcSecp384k1>(rawRepresentation: sig) {
                let item = SchnorrBatchItem(signature: parsedSig, message: Array(msg), publicKey: parsedKey)
                var distinctBatch: [SchnorrBatchItem<CallebtcSecp384k1>] = [item]
                for step in UInt8(1)...4 {
                    var mutatedMsg = Array(msg)
                    mutatedMsg.append(step)
                    distinctBatch.append(
                        SchnorrBatchItem(signature: parsedSig, message: mutatedMsg, publicKey: parsedKey)
                    )
                }
                let expectedAll = distinctBatch.allSatisfy {
                    Schnorr<CallebtcSecp384k1>.verify($0.signature, for: $0.message, publicKey: $0.publicKey)
                }
                precondition(Schnorr<CallebtcSecp384k1>.verifyBatch(distinctBatch) == expectedAll)
                precondition(
                    Schnorr<CallebtcSecp384k1>.verifyBatch(
                        [SchnorrBatchItem<CallebtcSecp384k1>](repeating: item, count: 5)
                    ) == okOneShot
                )
            }
            if okOneShot {
                var tamperedSig = Array(sig)
                tamperedSig[CurveSpec.signatureByteCount - 1] ^= 0x01
                precondition(!Schnorr<CallebtcSecp384k1>.verify(signature: tamperedSig, for: msg, publicKey: parsedKey))
                var tamperedR = Array(sig)
                tamperedR[0] ^= 0x01
                precondition(!Schnorr<CallebtcSecp384k1>.verify(signature: tamperedR, for: msg, publicKey: parsedKey))
                let tamperedMsg = Array(msg) + [0x00]
                precondition(!Schnorr<CallebtcSecp384k1>.verify(signature: sig, for: tamperedMsg, publicKey: parsedKey))
            }
        } else {
            precondition(!okOneShot)
        }
    }

    return 0
}

private func fuzzSignRoundTrip<Profile: Secp384k1Profile>(
    payload: [UInt8],
    as _: Profile.Type
) {
    let skEnd = min(payload.count, CurveSpec.scalarByteCount)
    let auxEnd = min(payload.count, skEnd + CurveSpec.fieldByteCount)
    let skBytes = payload[0..<skEnd]
    let auxBytes = payload[skEnd..<auxEnd]
    let msg = payload[auxEnd..<payload.count]

    let canonicalScalar = try? CanonicalScalarBytes<Profile>(skBytes)
    let isValidSecret = canonicalScalar != nil && skBytes.contains(where: { $0 != 0 })
    do {
        let sk = try SecretKey<Profile>(rawRepresentation: skBytes)
        precondition(isValidSecret, "SecretKey accepted an invalid secret scalar")
        let detSig = try Schnorr<Profile>.signDeterministic(msg, with: sk)
        precondition(Schnorr<Profile>.verify(detSig, for: msg, publicKey: sk.publicKey))
        if auxBytes.count == CurveSpec.fieldByteCount {
            let auxSig = try Schnorr<Profile>.sign(msg, with: sk, auxiliaryRandomness: auxBytes)
            precondition(Schnorr<Profile>.verify(auxSig, for: msg, publicKey: sk.publicKey))
        } else {
            do {
                _ = try Schnorr<Profile>.sign(msg, with: sk, auxiliaryRandomness: auxBytes)
                preconditionFailure("Schnorr.sign accepted wrong-length auxiliaryRandomness")
            } catch SwiftSecp384k1Error.invalidByteLength {
                // Expected length rejection.
            }
        }
    } catch SwiftSecp384k1Error.invalidByteLength {
        precondition(skBytes.count != CurveSpec.scalarByteCount)
    } catch SwiftSecp384k1Error.scalarOutOfRange {
        precondition(skBytes.count == CurveSpec.scalarByteCount && !isValidSecret)
    } catch SwiftSecp384k1Error.signingFailed {
        // Negligible probability (k == 0), permitted only as explicit signingFailed.
    } catch {
        preconditionFailure("Unexpected error in Stage 5 fuzzSignRoundTrip: \(error)")
    }
}

private func fuzzStage6WireParsing<Profile: Secp384k1Profile>(
    payload: [UInt8],
    as _: Profile.Type
) {
    if let pkComp = try? PublicKey<Profile>(rawRepresentation: payload) {
        precondition(payload.count == CurveSpec.compressedPublicKeyByteCount)
        precondition(pkComp.rawRepresentation == payload)
        let uncomp = pkComp.uncompressedRepresentation
        precondition(uncomp.count == CurveSpec.uncompressedPublicKeyByteCount)
        let reparsed = try? PublicKey<Profile>(uncompressedRepresentation: uncomp)
        precondition(reparsed == pkComp)
    }
    if let pkUncomp = try? PublicKey<Profile>(uncompressedRepresentation: payload) {
        precondition(payload.count == CurveSpec.uncompressedPublicKeyByteCount)
        precondition(pkUncomp.uncompressedRepresentation == payload)
        let reparsed = try? PublicKey<Profile>(rawRepresentation: pkUncomp.rawRepresentation)
        precondition(reparsed == pkUncomp)
    }
    if let pn = try? MuSig2<Profile>.PublicNonce(rawRepresentation: payload) {
        precondition(payload.count == CurveSpec.muSig2PublicNonceByteCount)
        precondition(pn.rawRepresentation == payload)
    }
    if let agg = try? MuSig2<Profile>.AggregatedNonce(rawRepresentation: payload) {
        precondition(payload.count == CurveSpec.muSig2PublicNonceByteCount)
        precondition(agg.rawRepresentation == payload)
    }
    if let ps = try? MuSig2<Profile>.PartialSignature(rawRepresentation: payload) {
        precondition(payload.count == CurveSpec.muSig2PartialSignatureByteCount)
        precondition(ps.rawRepresentation == payload)
    }
}

private func fuzzStage6Protocols<Profile: Secp384k1Profile>(
    payload: [UInt8],
    as _: Profile.Type
) {
    let s1End = min(payload.count, CurveSpec.scalarByteCount)
    let s2End = min(payload.count, s1End + CurveSpec.scalarByteCount)
    let rEnd = min(payload.count, s2End + CurveSpec.fieldByteCount)
    let msg = Array(payload[rEnd..<payload.count])
    guard
        let sk1 = try? SecretKey<Profile>(rawRepresentation: payload[0..<s1End]),
        let sk2 = try? SecretKey<Profile>(rawRepresentation: payload[s1End..<s2End])
    else {
        return
    }
    guard
        let ss12 = try? ECDH<Profile>.sharedSecret(secretKey: sk1, publicKey: sk2.compressedPublicKey),
        let ss21 = try? ECDH<Profile>.sharedSecret(secretKey: sk2, publicKey: sk1.compressedPublicKey)
    else {
        preconditionFailure("ECDH failed on valid SecretKeys")
    }
    precondition(ss12 == ss21, "ECDH symmetry violated")

    guard
        let keyAgg = try? MuSig2<Profile>.KeyAggContext(publicKeys: [
            sk1.compressedPublicKey, sk2.compressedPublicKey,
        ])
    else {
        return
    }
    var rand1 = Array(payload[s2End..<rEnd])
    guard
        let (sn1Init, pn1) = try? MuSig2<Profile>.generateNonce(
            sessionRandomness: &rand1,
            secretKey: sk1,
            publicKey: sk1.compressedPublicKey
        )
    else {
        return
    }
    precondition(rand1.allSatisfy { $0 == 0 }, "generateNonce failed to wipe sessionRandomness in place")
    var sn1 = sn1Init
    var rand2 = Array(payload[s2End..<rEnd])
    rand2[0] ^= 0x55
    guard
        let (sn2Init, pn2) = try? MuSig2<Profile>.generateNonce(
            sessionRandomness: &rand2,
            secretKey: sk2,
            publicKey: sk2.compressedPublicKey
        ),
        let agg = try? MuSig2<Profile>.aggregateNonces([pn1, pn2]),
        let session = try? MuSig2<Profile>.Session(aggregatedNonce: agg, message: msg, keyAggContext: keyAgg)
    else {
        return
    }
    precondition(rand2.allSatisfy { $0 == 0 }, "generateNonce failed to wipe rand2 in place")
    var sn2 = sn2Init
    do {
        let ps1 = try MuSig2<Profile>.partialSign(
            secretNonce: &sn1,
            secretKey: sk1,
            keyAggContext: keyAgg,
            session: session
        )
        precondition(sn1.isConsumed, "SecretNonce must be marked consumed after partialSign")
        do {
            _ = try MuSig2<Profile>.partialSign(
                secretNonce: &sn1,
                secretKey: sk1,
                keyAggContext: keyAgg,
                session: session
            )
            preconditionFailure("Consumed SecretNonce accepted a second partialSign")
        } catch SwiftSecp384k1Error.nonceAlreadyUsed {
            // Expected single-use consumption guard.
        }
        let ps2 = try MuSig2<Profile>.partialSign(
            secretNonce: &sn2,
            secretKey: sk2,
            keyAggContext: keyAgg,
            session: session
        )
        let finalSig = try MuSig2<Profile>.aggregatePartialSignatures([ps1, ps2], session: session)
        precondition(
            MuSig2<Profile>.verifyPartialSignature(
                ps1,
                publicNonce: pn1,
                publicKey: sk1.compressedPublicKey,
                keyAggContext: keyAgg,
                session: session
            )
        )
        precondition(
            MuSig2<Profile>.verifyPartialSignature(
                ps2,
                publicNonce: pn2,
                publicKey: sk2.compressedPublicKey,
                keyAggContext: keyAgg,
                session: session
            )
        )
        precondition(Schnorr<Profile>.verify(finalSig, for: msg, publicKey: keyAgg.aggregatedXOnlyPublicKey))
    } catch {
        preconditionFailure("Unexpected failure in Stage 6 fuzzStage6Protocols: \(error)")
    }
}
