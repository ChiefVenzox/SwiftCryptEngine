// swift-tools-version: 6.4
import PackageDescription

// Build this package with Xcode to compile and bundle MLX's Metal shaders.
let package = Package(
    name: "MetalRunner",
    platforms: [.macOS(.v26)],
    dependencies: [
        .package(name: "SwiftCryptEngine", path: "../..", traits: ["MLXText"])
    ],
    targets: [
        .executableTarget(name: "MetalRunner", dependencies: [
            .product(name: "SwiftCryptEngine", package: "SwiftCryptEngine")
        ])
    ]
)
