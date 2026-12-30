// swift-tools-version: 5.9

import Foundation
import PackageDescription

// ZeconnectFfi.xcframework, a dynamic framework embedded in the app, which
// lib/src/native.dart opens.
//
// By default: zeconnect-native-macos-<nativeVersion>.zip of the GitHub release
// `zeconnect_wallet-v<nativeVersion>`, which SwiftPM accepts only when its
// SHA-256 is nativeChecksum. ZECONNECT_NATIVE_BASE_URL (https) fetches the
// same archive from another location. ZECONNECT_NATIVE_DIR takes
// <dir>/macos/ZeconnectFfi.xcframework instead (no download, no hash), as
// `ffi/tools/build-native.sh release` stages it.
//
// nativeVersion and nativeChecksum are pubspec.yaml's version and the
// archive's line of ../../native/SHA256SUMS, written here by
// `build-native.sh release` (test/native_pins_test.dart holds them equal).
// They are literals because SwiftPM reuses an evaluated manifest until the
// manifest's own text or the environment changes. Both are empty while this
// version has no macOS library to download.
let nativeVersion = "0.3.0"
let nativeChecksum = "65e544e2446bff20e1b771b182a8f8015dff61150aeb9c716a8fecd412a38903"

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
        return .binaryTarget(name: "ZeconnectFfi", path: relative(to: local + "/macos/ZeconnectFfi.xcframework"))
    }
    guard !nativeChecksum.isEmpty else {
        fatalError("zeconnect_wallet: this version has no macOS library to download: build it from source (REFERENCE.md) and set ZECONNECT_NATIVE_DIR")
    }
    var base = environment["ZECONNECT_NATIVE_BASE_URL"] ?? ""
    if base.isEmpty {
        base = "https://github.com/zeconnect/zeconnect/releases/download/zeconnect_wallet-v\(nativeVersion)"
    }
    while base.hasSuffix("/") { base.removeLast() }
    return .binaryTarget(
        name: "ZeconnectFfi",
        url: "\(base)/zeconnect-native-macos-\(nativeVersion).zip",
        checksum: nativeChecksum
    )
}

let package = Package(
    name: "zeconnect_wallet",
    platforms: [
        .macOS("12.0")
    ],
    products: [
        .library(name: "zeconnect-wallet", targets: ["zeconnect_wallet"])
    ],
    dependencies: [],
    targets: [
        .target(
            name: "zeconnect_wallet",
            dependencies: ["ZeconnectFfi"]
        ),
        nativeTarget(),
    ]
)
