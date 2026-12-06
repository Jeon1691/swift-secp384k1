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

        print(
            "SwiftSecp384k1Consumer: verified compile-time profiles "
                + "(\(RoasbeefSecp384k1.curveIdentifier), \(CallebtcSecp384k1.curveIdentifier))."
        )
    }
}
