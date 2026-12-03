// swift-tools-version: 6.4
// The swift-tools-version declares the minimum version of Swift required to build this package.

import PackageDescription

let package = Package(
    name: "SwiftCryptEngine",
    platforms: [
        .macOS(.v14),
        .iOS(.v17),
        .tvOS(.v17),
        .watchOS(.v10),
        .visionOS(.v1),
    ],
    products: [
        .library(
            name: "SwiftCryptEngine",
            targets: ["SwiftCryptEngine"]
        ),
        .executable(
            name: "swift-crypt",
            targets: ["SwiftCryptEngineCLI"]
        ),
    ],
    targets: [
        .target(
            name: "SwiftCryptEngine"
        ),
        .executableTarget(
            name: "SwiftCryptEngineCLI",
            dependencies: ["SwiftCryptEngine"]
        ),
        .testTarget(
            name: "SwiftCryptEngineTests",
            dependencies: ["SwiftCryptEngine"]
        ),
    ],
    swiftLanguageModes: [.v6]
)
