// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT

import SwiftSecp384k1

@main
struct SwiftSecp384k1Consumer {
    static func main() throws {
        let roasbeefGx = try CanonicalFieldBytes<RoasbeefSecp384k1>(RoasbeefSecp384k1.generatorXBytes)
        precondition(roasbeefGx.bytes == RoasbeefSecp384k1.generatorXBytes, "Roasbeef Gx mismatch")
        precondition(RoasbeefSecp384k1.generatorHasOddY, "Expected Roasbeef Gy to be odd")

        let callebtcGx = try CanonicalFieldBytes<CallebtcSecp384k1>(CallebtcSecp384k1.generatorXBytes)
        precondition(callebtcGx.bytes == CallebtcSecp384k1.generatorXBytes, "Callebtc Gx mismatch")
        precondition(!CallebtcSecp384k1.generatorHasOddY, "Expected Callebtc Gy to be even")

        // Verify x-only public-key lifting and compile-time profile isolation end-to-end.
        let roasbeefGenKey = try XOnlyPublicKey<RoasbeefSecp384k1>(xCoordinate: roasbeefGx)
        precondition(roasbeefGenKey.rawRepresentation == RoasbeefSecp384k1.generatorXBytes)

        let callebtcGenKey = try XOnlyPublicKey<CallebtcSecp384k1>(xCoordinate: callebtcGx)
        precondition(callebtcGenKey.rawRepresentation == CallebtcSecp384k1.generatorXBytes)

        var xEquals4 = [UInt8](repeating: 0, count: CurveSpec.publicKeyByteCount)
        xEquals4[CurveSpec.publicKeyByteCount - 1] = 4
        let roasbeefX4 = try XOnlyPublicKey<RoasbeefSecp384k1>(rawRepresentation: xEquals4)
        let callebtcX4 = try XOnlyPublicKey<CallebtcSecp384k1>(rawRepresentation: xEquals4)
        precondition(roasbeefX4.rawRepresentation == xEquals4)
        precondition(callebtcX4.rawRepresentation == xEquals4)

        print(
            "SwiftSecp384k1Consumer: verified compile-time profiles and XOnlyPublicKey "
                + "(\(RoasbeefSecp384k1.curveIdentifier), \(CallebtcSecp384k1.curveIdentifier))."
        )
    }
}
