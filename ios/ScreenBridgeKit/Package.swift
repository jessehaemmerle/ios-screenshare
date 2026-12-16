// swift-tools-version:5.9
import PackageDescription

// On Apple platforms the kit uses only CryptoKit and Foundation. swift-crypto
// (Apple's API-compatible CryptoKit for Linux) is pulled in only to run the
// tests on Linux CI.
var dependencies: [Package.Dependency] = []
var kitDependencies: [Target.Dependency] = []
#if os(Linux)
dependencies.append(.package(url: "https://github.com/apple/swift-crypto.git", "3.0.0"..<"6.0.0"))
kitDependencies.append(.product(name: "Crypto", package: "swift-crypto"))
#endif

let package = Package(
    name: "ScreenBridgeKit",
    platforms: [.iOS(.v16), .macOS(.v13)],
    products: [.library(name: "ScreenBridgeKit", targets: ["ScreenBridgeKit"])],
    dependencies: dependencies,
    targets: [
        .target(name: "ScreenBridgeKit", dependencies: kitDependencies),
        // Command-line iPhone used by the cross-language interop test.
        .executableTarget(name: "sbphone", dependencies: ["ScreenBridgeKit"]),
        .testTarget(name: "ScreenBridgeKitTests", dependencies: ["ScreenBridgeKit"]),
    ]
)
