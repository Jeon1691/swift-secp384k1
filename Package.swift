// swift-tools-version: 5.9
// Copyright the SwiftSecp384k1 contributors.
// SPDX-License-Identifier: MIT
import PackageDescription

let package = Package(
    name: "SwiftSecp384k1",
    platforms: [
        .iOS(.v16),
        .macOS(.v13),
    ],
    products: [
        .library(
            name: "SwiftSecp384k1",
            targets: ["SwiftSecp384k1"]
        ),
    ],
    dependencies: [],
    targets: [
        .target(
            name: "SwiftSecp384k1",
            dependencies: []
        ),
        .testTarget(
            name: "SwiftSecp384k1Tests",
            dependencies: ["SwiftSecp384k1"],
            resources: [
                .copy("Vectors"),
            ]
        ),
    ]
)
