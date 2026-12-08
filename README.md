# SwiftCryptEngine

[![Swift 6.4](https://img.shields.io/badge/Swift-6.4-F05138?logo=swift&logoColor=white)](https://www.swift.org)
[![Platforms](https://img.shields.io/badge/Platforms-macOS_14%2B_%7C_Linux_%7C_iOS_17%2B_%7C_visionOS-blue)](https://www.swift.org/platform-support/)
[![NIST SP 800-232](https://img.shields.io/badge/AEAD-NIST_SP_800--232_Ascon-0A66C2)](docs/CRYPTOGRAPHIC_RESEARCH.md)
[![Swift CI](https://github.com/ChiefVenzox/SwiftCryptEngine/actions/workflows/swift.yml/badge.svg)](https://github.com/ChiefVenzox/SwiftCryptEngine/actions/workflows/swift.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**SwiftCryptEngine** is a zero-dependency, pure-Swift package for cryptography, lossless compression, and interactive demonstrations. The README separates three areas:

| Area | Contents |
| :--- | :--- |
| [Library](#library) | Ascon-AEAD128, SHA-256/HMAC, HKDF, PBKDF2, key handling, Huffman, and LZW. |
| [Experimental Lab](#experimental-lab) | `CryptVault`/`SCE1` and the `--lab`/`SCL1` recipe sandbox. `SCE1` is **experimental, not independently audited**. |
| [Learning Demos](#learning-demos) | Classical ciphers and the interactive `swift-crypt` showcase. |

The [cryptographic research notes](docs/CRYPTOGRAPHIC_RESEARCH.md) discuss the designs and implementation. They are not an independent security audit.

## Library

### Cryptography and key handling

- **[`AsconAEAD`](Sources/SwiftCryptEngine/AsconAEAD.swift):** Pure-Swift implementation of the NIST SP 800-232 Ascon-AEAD128 algorithm with associated data. The high-level `seal` API generates a fresh nonce; callers supplying their own nonce must never reuse it with the same key.
- **[`SHA256`](Sources/SwiftCryptEngine/SHA256.swift):** SHA-256 digests and HMAC-SHA256. A plain digest does not authenticate its sender; HMAC requires a shared secret key.
- **[`HKDF` and `PBKDF2`](Sources/SwiftCryptEngine/KeyDerivation.swift):** RFC 5869 key derivation and RFC 8018 passphrase stretching, both using HMAC-SHA256.
- **[`CryptoSecurity`](Sources/SwiftCryptEngine/CryptoSecurity.swift):** OS-backed random bytes, `SymmetricKey`, and comparison and memory-hygiene helpers. Applications remain responsible for storing keys securely.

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

let digest = SHA256.hashHex("Verify artifact integrity")
let mac = SHA256.hmac(message: "Payload", key: "shared-key")
let subkey = try HKDF.deriveKey(
    inputKeyMaterial: Array("master-secret".utf8),
    salt: CryptoRandom.bytes(count: 16),
    info: Array("domain:subkey".utf8),
    outputByteCount: 32
)
```

### Lossless compression

- **[`HuffmanCoding` and `HuffmanArchive`](Sources/SwiftCryptEngine/HuffmanCoding.swift):** Canonical prefix coding and self-contained bit-packed archives.
- **[`LZW`](Sources/SwiftCryptEngine/LZW.swift):** UTF-8 byte-level dictionary compression.

```swift
let archive = HuffmanCoding.compressToArchive("the quick brown fox")
let decoded = try HuffmanCoding.decompressArchive(archive)

let codes = LZW.compress("TOBEORNOTTOBEORNOT — Unicode 🔒")
let restored = try LZW.decompressThrowing(codes)
```

Compression does not encrypt or authenticate data. Avoid compressing secrets together with attacker-controlled text before encryption because output length can reveal information.

## Experimental Lab

### `CryptVault` / `SCE1`

**`SCE1` is experimental, not independently audited.** `CryptVault` combines a 256-bit master key or a PBKDF2-stretched passphrase with HKDF-SHA256 and Ascon-AEAD128. Its envelope stores parameters needed for opening and authenticates the header and caller-supplied associated data. Its key-commitment design and security claims have not been independently validated; passing the test vectors is not a security proof.

```swift
import SwiftCryptEngine

let masterKey = SymmetricKey(size: .bits256)
let context = "tenant:acme|record:9041"
let token = try CryptVault.sealToBase64(
    "Example record",
    using: masterKey,
    associatedData: context
)
let opened = try CryptVault.openFromBase64(
    token,
    using: masterKey,
    associatedData: context
)
```

Passphrase mode is also available through `CryptVault.sealToBase64(_:passphrase:associatedData:iterations:)`. Obtain a strong passphrase from the user and retain the complete envelope. Associated data is authenticated but **not encrypted**; use identifiers and context there, not secrets.

### `--lab` / `SCL1`

The `swift-crypt --lab` command composes one to three reversible byte transforms (`reverse`, `rotate1`, `swap-nibbles`, `xor-a5`), then encrypts with Ascon-AEAD128. The `SCL1` envelope stores the recipe and fresh nonce. The recipe and supplied associated data are authenticated. Opening requires the same 128-bit key and associated data.

On macOS 26 or newer, when Apple Foundation Models is available, the local model proposes a recipe from a short, non-secret description. Its output must match the allowed vocabulary. The model is not given plaintext, keys, or associated data. On other systems, or when the model is unavailable, enter a recipe manually.

```bash
swift run swift-crypt --lab
```

This lab path does not call SHA-256, HMAC, HKDF, PBKDF2, or `CryptVault`. The reversible transforms add no proven cryptographic strength. `SCL1` is an experimental sandbox, not a validated replacement for SHA-256 or the `SCE1` format. A generated key is displayed once for later decryption; keep it private.

## Learning Demos

- **[`CaesarCipher` and `VigenereCipher`](Sources/SwiftCryptEngine/Ciphers.swift):** Classical substitution examples.
- **[`XORCipher`](Sources/SwiftCryptEngine/XORCipher.swift):** Repeating-key XOR with Base64 and Hex examples.
- **`swift-crypt`:** Interactive menu for the library, lab, classical ciphers, and compression; `--demo` runs a scripted showcase.

```bash
swift run                     # Interactive menu
swift run swift-crypt --demo  # Scripted showcase
swift run swift-crypt --help
```

The classical ciphers are for learning and must not be used to protect sensitive data. The interactive menu adds color when the terminal supports it; set `NO_COLOR=1` to disable ANSI colors.

## Requirements and Installation

- **Swift:** 6.4 or newer (`Xcode 27.0+` on Apple platforms).
- **Platforms:** Linux, macOS 14+, iOS 17+, tvOS 17+, watchOS 10+, and visionOS 1+. Foundation Models recipe generation requires macOS 26+ and an available model; manual `--lab` recipes work elsewhere.

```bash
git clone https://github.com/ChiefVenzox/SwiftCryptEngine.git
cd SwiftCryptEngine
swift build -c release
swift test
```

To add the library with Swift Package Manager:

```swift
dependencies: [
    .package(url: "https://github.com/ChiefVenzox/SwiftCryptEngine.git", from: "3.0.0")
],
targets: [
    .target(name: "YourTarget", dependencies: ["SwiftCryptEngine"])
]
```

## Testing

The Swift Testing suite covers official Ascon-AEAD128 known-answer vectors, SHA-256/HMAC and KDF vectors, `SCE1` round trips and tamper rejection, `SCL1` recipe and envelope validation, compression, and classical ciphers. CLI smoke checks cover argument and input handling. These checks establish behavior against the tested cases; they do not constitute an independent audit.

## Project Structure

```text
SwiftCryptEngine/
├── Package.swift
├── README.md
├── SECURITY.md
├── docs/CRYPTOGRAPHIC_RESEARCH.md
├── Sources/
│   ├── SwiftCryptEngine/
│   │   ├── AsconAEAD.swift
│   │   ├── CryptVault.swift                  # Experimental SCE1 envelope
│   │   ├── LabCipher.swift                   # Experimental SCL1 envelope
│   │   ├── SHA256.swift
│   │   ├── KeyDerivation.swift
│   │   ├── CryptoSecurity.swift
│   │   ├── HuffmanCoding.swift
│   │   ├── LZW.swift
│   │   ├── Ciphers.swift
│   │   └── XORCipher.swift
│   └── SwiftCryptEngineCLI/SwiftCryptEngineCLI.swift
└── Tests/
    ├── SwiftCryptEngineTests/
    │   ├── SwiftCryptEngineTests.swift
    │   └── LabCipherTests.swift
    └── CLISmoke.py
```

## Security Guidance

Read the [Security Policy](SECURITY.md) for reporting and scope. Treat serialized envelopes, compressed data, and other external input as untrusted. Keep keys separately from ciphertext, bind records to their context through associated data, and remember that these APIs process complete values in memory rather than streaming files. Review the implementation and your threat model before using any cryptographic API for sensitive data; `SCE1` remains **experimental, not independently audited**.

## Contributing

Contributions, security audits, bug reports, and feature proposals are welcome. Use [GitHub Issues](https://github.com/ChiefVenzox/SwiftCryptEngine/issues) for non-sensitive topics. For a potential vulnerability, follow the [Security Policy](SECURITY.md) and keep technical details private.

## License

This project is licensed under the **MIT License**; see [LICENSE](LICENSE).
