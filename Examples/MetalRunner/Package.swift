// swift-tools-version: 6.4
import PackageDescription

// Build this package with Xcode to compile and bundle MLX's Metal shaders.
let package = Package(
    name: "MetalRunner",
    platforms: [.macOS(.v14)],
    dependencies: [
        .package(name: "SwiftCryptEngine", path: "../..", traits: ["MLXText"]),
        .package(url: "https://github.com/ml-explore/mlx-swift.git", exact: "0.33.1", traits: [])
    ],
    targets: [
        .executableTarget(name: "MetalRunner", dependencies: [
            .product(name: "SwiftCryptEngine", package: "SwiftCryptEngine"),
            .product(name: "MLX", package: "mlx-swift")
        ])
    ]
)
