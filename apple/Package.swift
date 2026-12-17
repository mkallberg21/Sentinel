// swift-tools-version:5.9
// SentinelKit: the Sentinel engine for iOS and macOS apps.
// Build the XCFramework and bindings first: scripts/build-apple.sh (macOS).
import PackageDescription

let package = Package(
    name: "SentinelKit",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [
        .library(name: "SentinelKit", targets: ["SentinelKit"]),
    ],
    targets: [
        .binaryTarget(name: "sentinel_ffiFFI", path: "SentinelFFI.xcframework"),
        .target(name: "SentinelKit", dependencies: ["sentinel_ffiFFI"], path: "Sources/SentinelKit",
                resources: [.copy("PrivacyInfo.xcprivacy")]),
        .testTarget(name: "SentinelKitTests", dependencies: ["SentinelKit"], path: "Tests/SentinelKitTests"),
    ]
)
