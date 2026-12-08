// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

import SwiftSecp384k1

@main
struct SwiftSecp384k1Consumer {
    private static func decodeHex(_ hex: String) -> [UInt8] {
        let chars = Array(hex)
        precondition(chars.count % 2 == 0)
        var out: [UInt8] = []
        out.reserveCapacity(chars.count / 2)
        var index = 0
        while index < chars.count {
            let pair = String(chars[index..<(index + 2)])
            out.append(UInt8(pair, radix: 16)!)
            index += 2
        }
        return out
    }

    static func main() throws {
        let roasbeefGx = try CanonicalFieldBytes<RoasbeefSecp384k1>(RoasbeefSecp384k1.generatorXBytes)
        precondition(roasbeefGx.bytes == RoasbeefSecp384k1.generatorXBytes, "Roasbeef Gx mismatch")
        precondition(RoasbeefSecp384k1.generatorHasOddY, "Expected Roasbeef Gy to be odd")

        let callebtcGx = try CanonicalFieldBytes<CallebtcSecp384k1>(CallebtcSecp384k1.generatorXBytes)
        precondition(callebtcGx.bytes == CallebtcSecp384k1.generatorXBytes, "Callebtc Gx mismatch")
        precondition(!CallebtcSecp384k1.generatorHasOddY, "Expected Callebtc Gy to be even")

        // Verify x-only public-key lifting and compile-time profile isolation end-to-end.
        let roasbeefGenKey = try XOnlyPublicKey<RoasbeefSecp384k1>(xCoordinate: roasbeefGx)
        let callebtcGenKey = try XOnlyPublicKey<CallebtcSecp384k1>(xCoordinate: callebtcGx)

        var xEquals4 = [UInt8](repeating: 0, count: CurveSpec.publicKeyByteCount)
        xEquals4[CurveSpec.publicKeyByteCount - 1] = 4
        let roasbeefX4 = try XOnlyPublicKey<RoasbeefSecp384k1>(rawRepresentation: xEquals4)
        let callebtcX4 = try XOnlyPublicKey<CallebtcSecp384k1>(rawRepresentation: xEquals4)
        precondition(roasbeefX4.rawRepresentation == xEquals4)
        precondition(callebtcX4.rawRepresentation == xEquals4)

        // End-to-end Stage 3 Schnorr verification for both profiles (synthetic d=1, msg="abc" clean-room vectors).
        let msgABC = Array("abc".utf8)
        let roasbeefSigBytes = decodeHex(
            "5962f9a248b438b80dbed3dea65ee234f1b3f775006dd8ceaaceab3aa0fbeb18"
                + "44d7f7362d64e0f4b628804cdf5a3b6a1b12f2208d9e8a56b3007d74865aaffa"
                + "88626e19bf240919faf2a0d1a46d9567bfcf15da948d79915e3a255177c8a73e"
        )
        let roasbeefSig = try SchnorrSignature<RoasbeefSecp384k1>(rawRepresentation: roasbeefSigBytes)
        precondition(Schnorr<RoasbeefSecp384k1>.verify(roasbeefSig, for: msgABC, publicKey: roasbeefGenKey))
        precondition(!Schnorr<RoasbeefSecp384k1>.verify(roasbeefSig, for: [UInt8](), publicKey: roasbeefGenKey))
        let roasbeefBatchItem = SchnorrBatchItem(
            signature: roasbeefSig,
            message: msgABC,
            publicKey: roasbeefGenKey
        )
        precondition(
            Schnorr<RoasbeefSecp384k1>.verifyBatch(
                [SchnorrBatchItem<RoasbeefSecp384k1>](repeating: roasbeefBatchItem, count: 5)
            )
        )

        let callebtcSigBytes = decodeHex(
            "038822bc1447eef59ba961e77c6d284e0c149e65f4665f09d7594a1e0ac3f836"
                + "9e2945d3ee9049b83b393b945948abbb9c24c49d4ccec8f5025bbf170305d045"
                + "872db0cb85982009b294a61b4bfa17942a9161be008972809b7ff861baf76eb9"
        )
        let callebtcSig = try SchnorrSignature<CallebtcSecp384k1>(rawRepresentation: callebtcSigBytes)
        precondition(Schnorr<CallebtcSecp384k1>.verify(callebtcSig, for: msgABC, publicKey: callebtcGenKey))
        precondition(!Schnorr<CallebtcSecp384k1>.verify(callebtcSig, for: [UInt8](), publicKey: callebtcGenKey))
        let callebtcBatchItem = SchnorrBatchItem(
            signature: callebtcSig,
            message: msgABC,
            publicKey: callebtcGenKey
        )
        precondition(
            Schnorr<CallebtcSecp384k1>.verifyBatch(
                [SchnorrBatchItem<CallebtcSecp384k1>](repeating: callebtcBatchItem, count: 5)
            )
        )

        // End-to-end Stage 5 constant-time signing & deterministic parity check for both profiles.
        var secretOne = [UInt8](repeating: 0, count: CurveSpec.scalarByteCount)
        secretOne[CurveSpec.scalarByteCount - 1] = 1
        let roasbeefSk = try SecretKey<RoasbeefSecp384k1>(rawRepresentation: secretOne)
        let roasbeefSigned = try Schnorr<RoasbeefSecp384k1>.signDeterministic(msgABC, with: roasbeefSk)
        precondition(roasbeefSigned == roasbeefSig)

        let callebtcSk = try SecretKey<CallebtcSecp384k1>(rawRepresentation: secretOne)
        let callebtcSigned = try Schnorr<CallebtcSecp384k1>.signDeterministic(msgABC, with: callebtcSk)
        precondition(callebtcSigned == callebtcSig)

        let randomSk = try SecretKey<RoasbeefSecp384k1>()
        let randomSig = try Schnorr<RoasbeefSecp384k1>.sign(msgABC, with: randomSk)
        precondition(Schnorr<RoasbeefSecp384k1>.verify(randomSig, for: msgABC, publicKey: randomSk.publicKey))

        print(
            "SwiftSecp384k1Consumer: verified compile-time profiles, XOnlyPublicKey, Schnorr verify/batch, and CT sign "
                + "(\(RoasbeefSecp384k1.curveIdentifier), \(CallebtcSecp384k1.curveIdentifier))."
        )
    }
}
