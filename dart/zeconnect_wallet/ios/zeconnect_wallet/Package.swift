// swift-tools-version: 5.9

import PackageDescription

let package = Package(
    name: "zeconnect_wallet",
    platforms: [
        .iOS("15.0")
    ],
    products: [
        .library(name: "zeconnect-wallet", targets: ["zeconnect_wallet"])
    ],
    dependencies: [],
    targets: [
        .target(
            name: "zeconnect_wallet",
            dependencies: [],
            resources: [
                .process("PrivacyInfo.xcprivacy")
            ]
        )
    ]
)
