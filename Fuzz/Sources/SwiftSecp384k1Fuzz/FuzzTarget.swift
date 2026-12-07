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
    case 8, 9, 10, 11:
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
