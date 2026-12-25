# Getting Started

## Requirements

- Swift 6.4 or newer
- Xcode 27.0 or newer on Apple platforms
- Linux, macOS 14+, iOS 17+, tvOS 17+, watchOS 10+, or visionOS 1+

Foundation Models recipe generation needs macOS 26+ and an available on-device model. Manual `--lab` recipes work on other systems.

## Clone and build

```bash
git clone https://github.com/ChiefVenzox/SwiftCryptEngine.git
cd SwiftCryptEngine
swift build -c release
swift test
```

If you are on macOS 26 with Xcode 27, the package's declared macOS 14 deployment target can fail availability checks. Build and test with:

```bash
swift build --triple arm64-apple-macosx26.0
swift test --triple arm64-apple-macosx26.0
```

## Add the library to another package

```swift
dependencies: [
    .package(url: "https://github.com/ChiefVenzox/SwiftCryptEngine.git", from: "3.0.0")
],
targets: [
    .target(name: "YourTarget", dependencies: ["SwiftCryptEngine"])
]
```

## First encryption example

```swift
import SwiftCryptEngine

let key = CryptoRandom.bytes(count: AsconAEAD.keyByteCount)
let context = Array("sensor:node-07".utf8)
let box = try AsconAEAD.seal(
    plaintext: Array("Telemetry".utf8),
    key: key,
    associatedData: context
)
let plaintext = try AsconAEAD.open(box, key: key, associatedData: context)
```

Never reuse a caller-supplied Ascon nonce with the same key. The high-level `seal` API generates a fresh nonce for you.

## Next pages

- [Library API](Library-API.md)
- [CLI](CLI.md)
- [Testing](Testing.md)
