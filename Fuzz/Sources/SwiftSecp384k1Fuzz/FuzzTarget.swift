// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

import SwiftSecp384k1

// Stage 0 libFuzzer entry point exercising profile-bound canonical field and scalar validation
// for both RoasbeefSecp384k1 and CallebtcSecp384k1 without crashing or trapping.
// Stages 2-3 will extend selector dispatch to XOnlyPublicKey<Profile> and Schnorr<Profile>.verify.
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
    case 4, 5:
        let head = Array(payload.prefix(CurveSpec.publicKeyByteCount))
        let tail = Array(payload.dropFirst(head.count).prefix(CurveSpec.scalarByteCount))
        if let field = try? CanonicalFieldBytes<RoasbeefSecp384k1>(head) {
            precondition(field.bytes.count == CurveSpec.fieldByteCount)
        }
        if let scalar = try? CanonicalScalarBytes<RoasbeefSecp384k1>(tail) {
            precondition(scalar.bytes.count == CurveSpec.scalarByteCount)
        }
    default:
        let head = Array(payload.prefix(CurveSpec.publicKeyByteCount))
        let tail = Array(payload.dropFirst(head.count).prefix(CurveSpec.scalarByteCount))
        if let field = try? CanonicalFieldBytes<CallebtcSecp384k1>(head) {
            precondition(field.bytes.count == CurveSpec.fieldByteCount)
        }
        if let scalar = try? CanonicalScalarBytes<CallebtcSecp384k1>(tail) {
            precondition(scalar.bytes.count == CurveSpec.scalarByteCount)
        }
    }

    return 0
}
