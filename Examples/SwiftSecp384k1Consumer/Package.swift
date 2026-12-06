// swift-tools-version: 5.9
// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT
import PackageDescription

let rootPackageIdentity = String(
    #filePath.split(separator: "/").dropLast(3).last ?? "swift-secp384k1"
).lowercased()

let package = Package(
    name: "SwiftSecp384k1Consumer",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    dependencies: [
        .package(path: "../..")
    ],
    targets: [
        .executableTarget(
            name: "SwiftSecp384k1Consumer",
            dependencies: [
                .product(name: "SwiftSecp384k1", package: rootPackageIdentity)
            ]
        )
    ]
)
