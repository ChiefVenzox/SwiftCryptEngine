# SwiftCryptEngine

[![Swift 6.4](https://img.shields.io/badge/Swift-6.4-F05138?logo=swift&logoColor=white)](https://www.swift.org)
[![Platforms](https://img.shields.io/badge/Platforms-macOS_14%2B_%7C_Linux_%7C_iOS_17%2B_%7C_visionOS-blue)](https://www.swift.org/platform-support/)
[![NIST SP 800-232](https://img.shields.io/badge/AEAD-NIST_SP_800--232_Ascon-0A66C2)](docs/CRYPTOGRAPHIC_RESEARCH.md)
[![Swift CI](https://github.com/ChiefVenzox/SwiftCryptEngine/actions/workflows/swift.yml/badge.svg)](https://github.com/ChiefVenzox/SwiftCryptEngine/actions/workflows/swift.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**SwiftCryptEngine** is a zero-dependency, pure-Swift package for authenticated encryption, hashing, key derivation, lossless compression, and interactive CLI demonstrations.

Use the library when you need in-process crypto and compression APIs. Use `swift-crypt` when you want a local sandbox for the same algorithms. Classical ciphers are included for learning and must not protect sensitive data.

| Area | Contents |
| :--- | :--- |
| [Library](#library) | Ascon-AEAD128, SHA-256/HMAC, HKDF, PBKDF2, key handling, Huffman, LZW, AI Optimizer, and SCUE envelopes. |
| [Experimental Lab](#experimental-lab) | `CryptVault`/`SCE1` and the `--lab`/`SCL1`/`SCL2` recipe sandbox. `SCE1` is **experimental, not independently audited**. |
| [Learning Demos](#learning-demos) | Classical ciphers and the interactive `swift-crypt` showcase. |
| [Documentation](#documentation) | README, security policy, research notes, and wiki-style guides in [`docs/wiki`](docs/wiki/Home.md). |

The [cryptographic research notes](docs/CRYPTOGRAPHIC_RESEARCH.md) discuss the designs and implementation. They are not an independent security audit.

## Features

- Pure-Swift **NIST SP 800-232 Ascon-AEAD128** with associated data
- **SHA-256**, **HMAC-SHA256**, **HKDF**, and **PBKDF2**
- OS-backed random bytes and `SymmetricKey` helpers
- Deterministic **Huffman** archives and UTF-8 **LZW** compression
- **AI Optimizer** codec selection for size and estimated LLM tokens
- Versioned **SCUE** envelopes for integrity-checked context payloads
- Experimental **CryptVault** (`SCE1`) and **`--lab`** (`SCL1`/`SCL2`) workflows
- Interactive `swift-crypt` CLI with `--demo`, `--lab`, `--help`, and `--version`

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

- **[`HuffmanCoding` and `HuffmanArchive`](Sources/SwiftCryptEngine/HuffmanCoding.swift):** Deterministic Huffman prefix coding and self-contained bit-packed archives.
- **[`LZW`](Sources/SwiftCryptEngine/LZW.swift):** UTF-8 byte-level dictionary compression.

Both codecs can also be selected explicitly before encryption in the Experimental Lab. The default is `none`.

```swift
let archive = HuffmanCoding.compressToArchive("the quick brown fox")
let decoded = try HuffmanCoding.decompressArchive(archive)

let codes = LZW.compress("TOBEORNOTTOBEORNOT — Unicode 🔒")
let restored = try LZW.decompressThrowing(codes)
```

Compression does not encrypt or authenticate data. Avoid compressing secrets together with attacker-controlled text before encryption because ciphertext length can reveal information.

### AI Optimizer

[`AIOptimizer`](Sources/SwiftCryptEngine/AIOptimizer.swift) measures byte size, Shannon entropy, repetition, UTF-8 validity, and a deterministic LLM token estimate, then selects `.none`, `.huffman`, or `.lzw`. It keeps the original bytes when compression would expand a small or high-entropy payload. Metrics include original size, optimized size, savings ratio, estimated token impact, chosen codec, and a rationale that does not include payload contents.

```swift
let sample = Array(String(repeating: "context window payload ", count: 64).utf8)
let optimized = try AIOptimizer.optimize(
    sample,
    configuration: AIOptimizerConfiguration(contextTokenBudget: 2_048)
)
let restored = try AIOptimizer.restore(
    optimized.encodedPayload,
    codec: optimized.metrics.chosenCodec
)
```

### Encode/Decode Understanding Engine

[`UnderstandingEngine`](Sources/SwiftCryptEngine/UnderstandingEngine.swift) wraps a payload in a versioned `SCUE` envelope with role, schema, tags, codec, and a SHA-256 digest over the header and encoded bytes. The same envelope is available as compact binary or as an LLM-friendly Base64 text block. `schemaDescription()` explains the layout so other models can parse it. Decoding rejects truncated input, unknown versions, checksum mismatches, malformed headers, and oversized payloads.

```swift
let encoded = try UnderstandingEngine.encode(
    payload: Array("Retrieve the tenant record.".utf8),
    metadata: UnderstandingMetadata(
        role: .user,
        schema: "chat.turn",
        tags: [try UnderstandingTag(key: "turn", value: "4")]
    )
)
let decoded = try UnderstandingEngine.decodeText(encoded.textEnvelope)
let summary = UnderstandingEngine.describe(decoded)
```

`SCUE` envelopes are integrity-checked, not encrypted. Use `AsconAEAD` or `CryptVault` when confidentiality or keyed authentication is required.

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

// Explicit opt-in; opening detects the authenticated compression mode.
let compressedToken = try CryptVault.sealToBase64(
    "Repeated example record",
    using: masterKey,
    associatedData: context,
    compression: .lzw
)
let openedCompressed = try CryptVault.openFromBase64(
    compressedToken,
    using: masterKey,
    associatedData: context
)
```

Passphrase mode is also available through `CryptVault.sealToBase64(_:passphrase:associatedData:iterations:)`. Obtain a strong passphrase from the user and retain the complete envelope. Associated data is authenticated but **not encrypted**; use identifiers and context there, not secrets.

Compression is opt-in for both key and passphrase sealing: pass `compression: .huffman` or `.lzw` to `seal` or `sealToBase64`. Omit the argument for `.none`. Uncompressed envelopes retain `SCE1` wire version 1; compressed envelopes use version 2 with the compression choice authenticated in the header. `open` detects the version and decompresses only after authentication, so existing version 1 envelopes remain readable.

### `--lab` / `SCL1`

The `swift-crypt --lab` command can compress bytes with Huffman or LZW, compose one to three reversible byte transforms (`reverse`, `rotate1`, `swap-nibbles`, `xor-a5`, `triplet128`), then encrypt with Ascon-AEAD128. Compression defaults to `none`. Uncompressed messages keep the `SCL1` format; compressed messages use `SCL2`, which authenticates the compression choice alongside the recipe and supplied associated data. Opening detects the format and decompresses only after authentication. It requires the same 128-bit key and associated data.

`triplet128` divides bytes into independent 16-byte (128-bit) windows, reads each window as most-significant-bit-first 3-bit values, and substitutes `y = (5x + 5) mod 8`. The inverse table recovers `x`, so `111` encodes as `000` and `000` decodes as `111`. Any trailing bits that do not form a full triplet stay unchanged. The recipe engine runs its encode and decode steps in place, avoiding an extra full-byte-array allocation for each step. This is a reversible encoding example; the 128-bit window size does not imply 128-bit security. Ascon-AEAD128 supplies the authenticated encryption.

On macOS 26 or newer, when Apple Foundation Models is available, the local model proposes a recipe from a short, non-secret description. Its output must match the allowed vocabulary. The model is not given plaintext, keys, or associated data. On other systems, or when the model is unavailable, enter a recipe manually.

```bash
swift run swift-crypt --lab
```

This lab path does not call SHA-256, HMAC, HKDF, PBKDF2, or `CryptVault`. The reversible transforms add no proven cryptographic strength. The lab is an experimental sandbox, not a validated replacement for SHA-256 or the `SCE1` format. A generated key is displayed once for later decryption; keep it private.

Both experimental envelopes accept at most **1 MiB of plaintext when compression is enabled**. Uncompressed encryption keeps its existing input behavior. Choose compression only when the plaintext does not combine secrets with attacker-controlled content; the encrypted length can still disclose information. Compression can also increase the envelope size for some inputs.

## Learning Demos

- **[`CaesarCipher` and `VigenereCipher`](Sources/SwiftCryptEngine/Ciphers.swift):** Classical substitution examples.
- **[`XORCipher`](Sources/SwiftCryptEngine/XORCipher.swift):** Repeating-key XOR with Base64 and Hex examples.
- **`swift-crypt`:** Interactive menu for the library, lab, classical ciphers, and compression; `--demo` runs a scripted showcase.

```bash
swift run                     # Interactive menu
swift run swift-crypt --demo  # Scripted showcase
swift run swift-crypt --help
swift run swift-crypt --version
```

The classical ciphers are for learning and must not be used to protect sensitive data. The interactive menu adds color when the terminal supports it; set `NO_COLOR=1` to disable ANSI colors.

## Requirements and Installation

- **Swift:** 6.4 or newer (`Xcode 27.0+` on Apple platforms).
- **Platforms:** Linux, macOS 14+, iOS 17+, tvOS 17+, watchOS 10+, and visionOS 1+. Foundation Models recipe generation requires macOS 26+ and an available model; manual `--lab` recipes work elsewhere.

`String(validating:as:)` requires macOS 15 or newer, and the package currently declares macOS 14. On a macOS 26 host with the Xcode 27 SDK, build and test with an explicit triple:

```bash
git clone https://github.com/ChiefVenzox/SwiftCryptEngine.git
cd SwiftCryptEngine
swift build -c release
swift test
```

On macOS 26 with Xcode 27:

```bash
swift build --triple arm64-apple-macosx26.0
swift test --triple arm64-apple-macosx26.0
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

The Swift Testing suite covers official Ascon-AEAD128 known-answer vectors, SHA-256/HMAC and KDF vectors, `SCE1` and `SCL1` round trips and tamper rejection, optional compression and format compatibility, AI Optimizer codec selection, `SCUE` envelope round trips and rejection cases, and classical ciphers. CLI smoke checks cover argument and input handling. These checks establish behavior against the tested cases; they do not constitute an independent audit.

```bash
swift test
python3 Tests/CLISmoke.py "$(swift build --show-bin-path)/swift-crypt"
swift run swift-crypt --demo
```

## Documentation

- [Wiki-style guides](docs/wiki/Home.md): getting started, library API, experimental lab, CLI, testing, and security notes
- [Security Policy](SECURITY.md): reporting and scope
- [Cryptographic research notes](docs/CRYPTOGRAPHIC_RESEARCH.md): design discussion, not an audit

## Project Structure

```text
SwiftCryptEngine/
├── Package.swift
├── README.md
├── SECURITY.md
├── docs/
│   ├── CRYPTOGRAPHIC_RESEARCH.md
│   └── wiki/                                 # Guides mirrored for the GitHub wiki
├── Sources/
│   ├── SwiftCryptEngine/
│   │   ├── AsconAEAD.swift
│   │   ├── CryptVault.swift                  # Experimental SCE1 envelope
│   │   ├── LabCipher.swift                   # Experimental SCL1/SCL2 envelopes
│   │   ├── PreEncryptionCompression.swift    # Optional Huffman/LZW envelope payloads
│   │   ├── SHA256.swift
│   │   ├── KeyDerivation.swift
│   │   ├── CryptoSecurity.swift
│   │   ├── HuffmanCoding.swift
│   │   ├── LZW.swift
│   │   ├── AIOptimizer.swift                 # Payload analysis and codec selection
│   │   ├── UnderstandingEngine.swift         # SCUE LLM context envelopes
│   │   ├── Ciphers.swift
│   │   └── XORCipher.swift
│   └── SwiftCryptEngineCLI/SwiftCryptEngineCLI.swift
└── Tests/
    ├── SwiftCryptEngineTests/
    │   ├── SwiftCryptEngineTests.swift
    │   ├── LabCipherTests.swift
    │   ├── PreEncryptionCompressionTests.swift
    │   ├── AIOptimizerTests.swift
    │   └── UnderstandingEngineTests.swift
    └── CLISmoke.py
```

## Security Guidance

Read the [Security Policy](SECURITY.md) for reporting and scope. Treat serialized envelopes, compressed data, and other external input as untrusted. Keep keys separately from ciphertext, bind records to their context through associated data, and remember that these APIs process complete values in memory rather than streaming files. Review the implementation and your threat model before using any cryptographic API for sensitive data; `SCE1` remains **experimental, not independently audited**.

## Contributing

Contributions, security audits, bug reports, and feature proposals are welcome. Use [GitHub Issues](https://github.com/ChiefVenzox/SwiftCryptEngine/issues) for non-sensitive topics. For a potential vulnerability, follow the [Security Policy](SECURITY.md) and keep technical details private.

## License

This project is licensed under the **MIT License**; see [LICENSE](LICENSE).
