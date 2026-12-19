// swift-tools-version: 6.4
// The swift-tools-version declares the minimum version of Swift required to build this package.

import PackageDescription

let mlx: Target.Dependency = .product(
    name: "MLX", package: "mlx-swift", condition: .when(traits: ["MLXBackend"])
)

let tokenizers: Target.Dependency = .product(
    name: "Tokenizers", package: "swift-transformers", condition: .when(traits: ["MLXText"])
)

let package = Package(
    name: "SwiftCryptEngine",
    platforms: [
        .macOS(.v26),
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
    traits: [
        .trait(name: "MLXBackend", description: "Enable MLX Swift embedding search and language model inference."),
        .trait(name: "MLXText", description: "Enable local Hugging Face tokenizers.", enabledTraits: ["MLXBackend"])
    ],
    dependencies: [
        .package(url: "https://github.com/ml-explore/mlx-swift.git", exact: "0.33.1", traits: []),
        .package(url: "https://github.com/huggingface/swift-transformers.git", exact: "1.4.0")
    ],
    targets: [
        .target(
            name: "SwiftCryptEngine",
            dependencies: [mlx, tokenizers]
        ),
        .executableTarget(
            name: "SwiftCryptEngineCLI",
            dependencies: ["SwiftCryptEngine", mlx]
        ),
        .testTarget(
            name: "SwiftCryptEngineTests",
            dependencies: ["SwiftCryptEngine", mlx]
        ),
    ],
    swiftLanguageModes: [.v6]
)
