// swift-tools-version: 5.9

import Foundation
import PackageDescription

// ZeconnectFfi.xcframework, a dynamic framework the app loads at launch, in
// which Dart finds zeconnect_ffi's functions (DynamicLibrary.process()).
//
// By default: zeconnect-native-ios-<nativeVersion>.zip of the GitHub release
// `zeconnect_wallet-v<nativeVersion>`, which SwiftPM accepts only when its
// SHA-256 is nativeChecksum. ZECONNECT_NATIVE_BASE_URL (https) fetches the
// same archive from another location. ZECONNECT_NATIVE_DIR takes
// <dir>/ZeconnectFfi.xcframework instead (no download, no hash), as
// `ffi/tools/build-native.sh release` stages it.
//
// nativeVersion and nativeChecksum are pubspec.yaml's version and the
// archive's line of ../../native/SHA256SUMS, written here by
// `build-native.sh release` (test/native_pins_test.dart holds them equal).
// They are literals because SwiftPM reuses an evaluated manifest until the
// manifest's own text or the environment changes.
let nativeVersion = "0.2.0"
let nativeChecksum = "3900c4470a0af9ff7d65c0e2df114d484fb12ac913aa1a19e7761d8efd32a924"

let environment = Context.environment

/// The path from this package's directory to `target`, both absolute.
func relative(to target: String) -> String {
    let from = URL(fileURLWithPath: Context.packageDirectory).standardizedFileURL.pathComponents
    let to = URL(fileURLWithPath: target).standardizedFileURL.pathComponents
    var common = 0
    while common < min(from.count, to.count), from[common] == to[common] { common += 1 }
    return (Array(repeating: "..", count: from.count - common) + to[common...]).joined(separator: "/")
}

func nativeTarget() -> Target {
    let local = environment["ZECONNECT_NATIVE_DIR"] ?? ""
    if !local.isEmpty {
        return .binaryTarget(name: "ZeconnectFfi", path: relative(to: local + "/ZeconnectFfi.xcframework"))
    }
    var base = environment["ZECONNECT_NATIVE_BASE_URL"] ?? ""
    if base.isEmpty {
        base = "https://github.com/zeconnect/zeconnect/releases/download/zeconnect_wallet-v\(nativeVersion)"
    }
    while base.hasSuffix("/") { base.removeLast() }
    return .binaryTarget(
        name: "ZeconnectFfi",
        url: "\(base)/zeconnect-native-ios-\(nativeVersion).zip",
        checksum: nativeChecksum
    )
}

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
            dependencies: ["ZeconnectFfi"],
            resources: [
                .process("PrivacyInfo.xcprivacy")
            ]
        ),
        nativeTarget(),
    ]
)
