// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

import SwiftSecp384k1

// Stage 2 libFuzzer entry point exercising profile-bound canonical field/scalar validation and
// XOnlyPublicKey<Profile> lifting (including full untruncated payloads) for both RoasbeefSecp384k1
// and CallebtcSecp384k1 without crashing or trapping.
// Stage 3 will extend selector dispatch to Schnorr<Profile>.verify.
@_cdecl("LLVMFuzzerTestOneInput")
public func fuzzOneInput(_ start: UnsafePointer<UInt8>, _ count: Int) -> CInt {
    guard count > 0 else {
        return 0
    }
    let buffer = UnsafeBufferPointer(start: start, count: count)
    let selector = buffer[0] & 0x07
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
        // Full untruncated payload to exercise oversized/undersized XOnlyPublicKey rejection + agreement.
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
        let head = Array(payload.prefix(CurveSpec.publicKeyByteCount))
        let tail = Array(payload.dropFirst(head.count).prefix(CurveSpec.scalarByteCount))
        if let key = try? XOnlyPublicKey<RoasbeefSecp384k1>(rawRepresentation: head) {
            precondition(key.rawRepresentation == head)
        }
        if let scalar = try? CanonicalScalarBytes<RoasbeefSecp384k1>(tail) {
            precondition(scalar.bytes.count == CurveSpec.scalarByteCount)
        }
    default:
        let head = Array(payload.prefix(CurveSpec.publicKeyByteCount))
        let tail = Array(payload.dropFirst(head.count).prefix(CurveSpec.scalarByteCount))
        if let key = try? XOnlyPublicKey<CallebtcSecp384k1>(rawRepresentation: head) {
            precondition(key.rawRepresentation == head)
        }
        if let scalar = try? CanonicalScalarBytes<CallebtcSecp384k1>(tail) {
            precondition(scalar.bytes.count == CurveSpec.scalarByteCount)
        }
    }

    return 0
}
