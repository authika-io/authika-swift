// swift-tools-version: 6.0
import PackageDescription

// No third-party dependencies. Apple platforms supply the cryptography,
// the system browser and the Keychain.
let package = Package(
    name: "Authika",
    platforms: [.iOS(.v17), .macOS(.v14)],
    products: [
        .library(name: "Authika", targets: ["Authika"]),
        .library(name: "AuthikaUI", targets: ["AuthikaUI"]),
    ],
    targets: [
        .target(name: "Authika"),
        .target(name: "AuthikaUI", dependencies: ["Authika"]),
        .testTarget(name: "AuthikaTests", dependencies: ["Authika", "AuthikaUI"]),
    ]
)
