# SwiftCryptEngine

[![Swift 6.4](https://img.shields.io/badge/Swift-6.4-F05138?logo=swift&logoColor=white)](https://www.swift.org)
[![Platforms](https://img.shields.io/badge/Platforms-macOS_14%2B_%7C_Linux_%7C_iOS_17%2B_%7C_visionOS-blue)](https://www.swift.org/platform-support/)
[![NIST SP 800-232](https://img.shields.io/badge/AEAD-NIST_SP_800--232_Ascon-0A66C2)](docs/CRYPTOGRAPHIC_RESEARCH.md)
[![Swift CI](https://github.com/ChiefVenzox/SwiftCryptEngine/actions/workflows/swift.yml/badge.svg)](https://github.com/ChiefVenzox/SwiftCryptEngine/actions/workflows/swift.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**SwiftCryptEngine** is a zero-dependency, pure-Swift cryptographic and lossless compression engine engineered for **Swift 6.4**.

At its core, v3.0 introduces a high-assurance, misuse-resistant encryption stack built on a fundamentally distinct cryptographic paradigm from traditional block ciphers and Merkle–Damgård hashes: the **320-bit Bit-Sliced MonkeyDuplex Sponge (`Ascon-AEAD128`, NIST SP 800-232)** paired with a **256-bit Key-Committing Sealed Envelope System (`CryptVault` / `SCE1`)**, alongside pure-Swift `SHA-256`, `HMAC-SHA256`, `HKDF`, `PBKDF2`, classical educational ciphers, and lossless data compression (`HuffmanCoding` and `LZW`).

> **Cryptographic Research Paper:** Read [**`docs/CRYPTOGRAPHIC_RESEARCH.md`**](docs/CRYPTOGRAPHIC_RESEARCH.md) for a code-level mathematical analysis of [`SHA256.swift`](Sources/SwiftCryptEngine/SHA256.swift) (Merkle–Damgård / Davies–Meyer ARX compression) versus [`AsconAEAD.swift`](Sources/SwiftCryptEngine/AsconAEAD.swift) (320-bit MonkeyDuplex Sponge & 64×5-bit algebraic S-boxes) and how [`CryptVault.swift`](Sources/SwiftCryptEngine/CryptVault.swift) achieves **IND-CCA2**, **INT-CTXT**, and **CMT-4 Key Commitment**.

---

## Architecture Overview

```mermaid
flowchart LR
    subgraph Vault["Modern AEAD & Key-Schedule Stack"]
        direction TB
        CV["CryptVault (SCE1 Envelope)<br/>256-bit Master Key • CMT-4 Commitment"]
        Ascon["Ascon-AEAD128 (NIST SP 800-232)<br/>320-bit MonkeyDuplex Sponge • Bit-Sliced S-Box"]
        KDF["KeyDerivation (RFC 5869 & RFC 8018)<br/>HKDF-SHA256 • PBKDF2-HMAC-SHA256"]
        SHA["SHA256 & CryptoSecurity<br/>FIPS 180-4 • ConstantTime • CSPRNG"]
        CV --> KDF
        CV --> Ascon
        KDF --> SHA
        Ascon --> SHA
    end

    subgraph ClassicAndCompress["Classical Ciphers & Lossless Compression"]
        direction TB
        Classic["Classical Ciphers<br/>Caesar • Vigenère • XOR"]
        Comp["Lossless Compression<br/>Huffman Tree/Archive • UTF-8 LZW"]
    end

    CLI["swift-crypt CLI<br/>(Interactive Sandbox & --demo)"] --> Vault
    CLI --> ClassicAndCompress
    Apps["SwiftPM Consumers<br/>(macOS • Linux • iOS • visionOS)"] --> Vault
    Apps --> ClassicAndCompress
```

---

## Cryptographic & Compression Modules

### 1. Modern Authenticated Encryption & Key Schedule (Production Architecture)
* **`CryptVault` (`SCE1` 256-Bit Key-Committing Envelope):** Misuse-resistant envelope encryption supporting both 256-bit [`SymmetricKey`](Sources/SwiftCryptEngine/CryptoSecurity.swift) instances and `PBKDF2`-stretched passphrases. Derives a unique per-message 128-bit subkey and a 128-bit **CMT-4 key commitment** via `HKDF-SHA256`, authenticates the entire 58-byte binary header + length-framed Associated Data (`AAD`), and verifies tags in constant time before releasing any plaintext.
* **`AsconAEAD` (NIST SP 800-232 `Ascon-AEAD128`):** Pure-Swift 320-bit **MonkeyDuplex Sponge** ($r = 128\text{-bit rate}, c = 192\text{-bit hidden capacity}$) using 64 parallel 5-bit bit-sliced S-boxes (`Keccak-χ` core). Uses **zero lookup tables** and **zero modular additions (`&+`)**, eliminating CPU cache-timing leaks in pure software.
* **`HKDF` & `PBKDF2` (`KeyDerivation`):** Standards-compliant **RFC 5869 `HKDF-SHA256`** extract-and-expand subkey derivation and **RFC 8018 `PBKDF2-HMAC-SHA256`** password stretching with precomputed HMAC pads.
* **`SHA256` & `CryptoSecurity`:** Pure-Swift **FIPS 180-4 `SHA-256`** and **RFC 2104 `HMAC-SHA256`**, backed by [`ConstantTime`](Sources/SwiftCryptEngine/CryptoSecurity.swift) comparison/zeroization, OS CSPRNG [`CryptoRandom`](Sources/SwiftCryptEngine/CryptoSecurity.swift), and log-redacted [`SymmetricKey`](Sources/SwiftCryptEngine/CryptoSecurity.swift).

### 2. Lossless Data Compression
* **`HuffmanCoding` & `HuffmanArchive`:** Deterministic canonical optimal prefix-tree encoder supporting single-symbol edge cases, full Unicode, bit-level `CompressionStats`, and self-contained bit-packed binary archives (8 variable-length prefix bits per `UInt8`).
* **`LZW` (Lempel-Ziv-Welch):** Byte-level UTF-8 dynamic dictionary compressor handling arbitrary Unicode, emojis, CRLF grapheme clusters, `KwKwK` sequences, and raw byte buffers.

### 3. Classical & Educational Ciphers
* **`CaesarCipher`:** Overflow-safe modular ASCII shift cipher (`Int.min...Int.max`) with `rot13` and 25-candidate `bruteForce` cryptanalysis.
* **`VigenereCipher`:** Single-pass ASCII polyalphabetic shift cipher immune to locale case-folding anomalies.
* **`XORCipher`:** Symmetric repeating-key bitwise stream cipher with Swift 6.4 `Span<UInt8>` fast paths, Base64/Hex codecs, and typed error validation.

---

## Algorithm Complexity & Security Matrix

| Module | Paradigm / Standard | Security Class | Time Complexity | Space Complexity |
| :--- | :--- | :--- | :--- | :--- |
| **`CryptVault`** | `HKDF`/`PBKDF2` + `Ascon-AEAD128` (`SCE1`) | **IND-CCA2 • INT-CTXT • CMT-4 (256-bit key)** | `O(n + iterations)` | `O(n)` |
| **`AsconAEAD`** | **NIST SP 800-232** MonkeyDuplex Sponge | **IND-CCA2 • INT-CTXT (128-bit single-key)** | `O(n + \|AAD\|)` | `O(n)` (`O(1)` sponge state) |
| **`SHA256` / `HKDF`** | **FIPS 180-4 / RFC 2104 / RFC 5869** | **128-bit Collision • 256-bit Preimage** | `O(n)` | `O(1)` auxiliary |
| **`PBKDF2`** | **RFC 8018** Iterated HMAC Stretching | **Configurable Work Factor** | `O(iterations × blocks)` | `O(1)` auxiliary |
| **`HuffmanCoding`** | Canonical Optimal Prefix Tree | Lossless Statistical Compression | `O(n + k² log k)` | `O(n + k)` |
| **`LZW`** | Dynamic Byte-Stream Dictionary | Lossless Dictionary Compression | `O(n)` expected | `O(d)` dictionary |
| **`Caesar` / `Vigenère` / `XOR`** | Classical Substitution & Bitwise XOR | Educational / Non-AEAD | `O(n)` | `O(n)` |

---

## Requirements & Installation

* **Swift:** `6.4+` (`Xcode 27.0+` on Apple platforms; unified **Swift Build** system)
* **Platforms:** Linux (`Ubuntu 22.04+ / 24.04+`, `x86_64` & `aarch64`), `macOS 14.0+`, `iOS 17.0+`, `tvOS 17.0+`, `watchOS 10.0+`, `visionOS 1.0+`

### Clone & Build CLI
```bash
git clone https://github.com/ChiefVenzox/SwiftCryptEngine.git
cd SwiftCryptEngine
swift build -c release
```

### Add via Swift Package Manager
```swift
dependencies: [
    .package(url: "https://github.com/ChiefVenzox/SwiftCryptEngine.git", from: "3.0.0")
],
targets: [
    .target(
        name: "YourTarget",
        dependencies: ["SwiftCryptEngine"]
    )
]
```

---

## Usage

### 1. Command-Line Interface (`swift-crypt`)
```bash
# Launch the interactive 8-module CLI sandbox
swift run

# Run an automated showcase of CryptVault, Ascon-AEAD128, SHA-256/HKDF, Ciphers & Compression
swift run swift-crypt --demo

# Open the experimental encryption lab
swift run swift-crypt --lab

# Display help and version
swift run swift-crypt --help
```

The interactive CLI opens with a grouped module menu. It adds color when the terminal supports it; set `NO_COLOR=1` to keep the same layout without ANSI colors.

### Experimental `--lab` encryption

`--lab` composes one to three reversible byte transforms (`reverse`, `rotate1`,
`swap-nibbles`, `xor-a5`) and encrypts the result with **Ascon-AEAD128**. The
`SCL1` Base64 envelope stores the recipe and a fresh nonce; both the recipe
and the supplied associated data are authenticated. Decryption needs the
same 128-bit key and associated data. This path does not call SHA-256, HMAC,
HKDF, PBKDF2, or `CryptVault`.

On macOS 26 or newer, if Apple Foundation Models is available, the local
model proposes a recipe from a short, non-secret description. The response
must match the small allowed vocabulary. The model never receives plaintext,
keys, or associated data. Other systems, or an unavailable/invalid model,
can enter a recipe manually. A generated key is shown once for later
decryption; store it privately.

This is a research sandbox, **not a new validated cipher or a security
replacement for SHA-256**. The transforms themselves add no cryptographic
strength; authenticated encryption comes from Ascon-AEAD128. `SCL1` is
separate from the production `SCE1` envelope and its key derivation.

### 2. Modern Authenticated Encryption (`CryptVault` & `AsconAEAD`)

```swift
import SwiftCryptEngine

// A. 256-Bit SymmetricKey Sealed Vault (IND-CCA2 + CMT-4 Key Commitment)
let masterKey = SymmetricKey(size: .bits256) // CSPRNG-generated, log-redacted
let sealedToken = try CryptVault.sealToBase64(
    "Classified financial ledger entry 🔒",
    using: masterKey,
    associatedData: "tenant:acme|record:9041"
)
let restoredText = try CryptVault.openFromBase64(
    sealedToken,
    using: masterKey,
    associatedData: "tenant:acme|record:9041"
)

// B. Passphrase-Protected Vault (PBKDF2-HMAC-SHA256 -> HKDF -> Ascon-AEAD128)
// Demo passphrase only; obtain a strong passphrase from the user in an application.
let backupEnvelope = try CryptVault.sealToBase64(
    "Sovereign recovery seed phrase",
    passphrase: "correct-horse-battery-staple",
    associatedData: "vault:cold-storage",
    iterations: 100_000
)
let unlockedSeed = try CryptVault.openFromBase64(
    backupEnvelope,
    passphrase: "correct-horse-battery-staple",
    associatedData: "vault:cold-storage"
)

// C. Direct NIST SP 800-232 Ascon-AEAD128 MonkeyDuplex Sponge
let asconKey = CryptoRandom.bytes(count: AsconAEAD.keyByteCount)
let box = try AsconAEAD.seal(
    plaintext: Array("Low-latency IoT telemetry".utf8),
    key: asconKey,
    associatedData: Array("sensor:node-07".utf8)
)
let decryptedTelemetry = try AsconAEAD.open(
    box,
    key: asconKey,
    associatedData: Array("sensor:node-07".utf8)
)
```

#### Choosing a cryptographic API

| Use case | API | What to keep in mind |
| :--- | :--- | :--- |
| Encrypt application records tied to a tenant or record ID | `CryptVault` with a 256-bit `SymmetricKey` | Put the tenant and record ID in associated data. Keep the master key in a trusted key store, separate from the encrypted record. |
| Protect a user-exported backup with a passphrase | `CryptVault` passphrase mode | Obtain a strong passphrase from the user and retain the complete envelope. Opening it requires the same passphrase and associated data. |
| Exchange encrypted packets with an Ascon-compatible device | `AsconAEAD` | Use a shared 16-byte key and transmit `SealedBox.combined`. The high-level `seal` API generates a nonce; never reuse a nonce with the same key. |
| Verify a message without encrypting it | `SHA256.hmac` | HMAC provides authenticity when both parties share a secret key. A plain SHA-256 digest does not authenticate its sender. |

**Example: encrypt a tenant-scoped invoice.** The invoice ID and tenant are authenticated as context, so an envelope cannot be moved to a different record and opened with that record's context.

```swift
import Foundation
import SwiftCryptEngine

struct Invoice: Codable, Equatable {
    let id: String
    let amountCents: Int
}

// Demo setup: provision this key once and keep it in a trusted key store.
let masterKey = SymmetricKey(size: .bits256)
let invoice = Invoice(id: "inv-1042", amountCents: 2_500)
let context = "tenant:acme|invoice:\(invoice.id)"

let envelope = try CryptVault.seal(
    plaintext: JSONEncoder().encode(invoice),
    using: masterKey,
    associatedData: context.utf8
)
// Store the envelope with the invoice; keep the master key separately.

let openedBytes = try CryptVault.open(
    envelope: envelope,
    using: masterKey,
    associatedData: context.utf8
)
let openedInvoice = try JSONDecoder().decode(Invoice.self, from: Data(openedBytes))
precondition(openedInvoice == invoice)
```

Associated data is authenticated but **not encrypted**; use identifiers and context there, not secrets. Keep the same context when opening an envelope. These APIs process a complete value in memory, so use a streaming design for large files.

### 3. Hashing, Key Derivation & Lossless Compression

```swift
import SwiftCryptEngine

// SHA-256, HMAC-SHA256 & HKDF-SHA256
let digestHex = SHA256.hashHex("Verify artifact integrity")
let macHex    = SHA256.hmac(message: "Payload", key: "shared-key")
let subkey    = try HKDF.deriveKey(
    inputKeyMaterial: Array("master-secret".utf8),
    salt: CryptoRandom.bytes(count: 16),
    info: Array("domain:subkey".utf8),
    outputByteCount: 32
)

// Self-Contained Bit-Packed Huffman Archive & UTF-8 LZW
let archive = HuffmanCoding.compressToArchive("the quick brown fox jumps over the lazy dog")
let decoded = try HuffmanCoding.decompressArchive(archive)

let lzwCodes = LZW.compress("TOBEORNOTTOBEORTOBEORNOT — Unicode 🔒")
let lzwPlain = try LZW.decompressThrowing(lzwCodes)
```

---

## Testing & Standards Verification

Run the complete **Swift Testing** suite:

```bash
swift test
```

Verified test vectors include:
* **NIST SP 800-232 (`Ascon-AEAD128`):** 14 official `LWC_AEAD_KAT_128_128` vectors across 0B, 1B, 6B, 8B, 9B, 16B, 17B, and 32B rate/word boundaries + bit-flip forgery rejection across ciphertext, tag, nonce, and AAD.
* **NIST FIPS 180-4 & IETF RFC 4231:** Single-block and multi-block `SHA-256` and `HMAC-SHA256` vectors.
* **IETF RFC 5869 & RFC 6070 / RFC 7914:** `HKDF-SHA256` extract/expand and `PBKDF2-HMAC-SHA256` multi-block stretching vectors.
* **Envelope Security (`CryptVault`):** IND-CPA ciphertext uniqueness, AAD transplant defense, CMT-4 commitment tamper rejection, and KDF mode-confusion rejection.

---

## Project Structure

```text
SwiftCryptEngine/
├── Package.swift                                      # Swift 6.4 manifest (library + CLI + tests)
├── SECURITY.md                                       # Vulnerability reporting and security scope
├── docs/
│   └── CRYPTOGRAPHIC_RESEARCH.md                      # Research paper: SHA-256 vs. Ascon Duplex Sponge & CryptVault
├── Sources/
│   ├── SwiftCryptEngine/                              # Core library module (Swift 6 strict Sendable)
│   │   ├── SwiftCryptEngine.swift                     # Version metadata, typed SwiftCryptError & CompressionStats
│   │   ├── CryptoSecurity.swift                       # ConstantTime, OS CSPRNG CryptoRandom & SymmetricKey
│   │   ├── AsconAEAD.swift                            # NIST SP 800-232 Ascon-AEAD128 MonkeyDuplex Sponge
│   │   ├── CryptVault.swift                           # 256-bit Key-Committing SCE1 Sealed Envelope System
│   │   ├── KeyDerivation.swift                        # RFC 5869 HKDF-SHA256 & RFC 8018 PBKDF2-HMAC-SHA256
│   │   ├── SHA256.swift                               # Pure-Swift FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256
│   │   ├── Ciphers.swift                              # Classical CaesarCipher & VigenereCipher
│   │   ├── XORCipher.swift                            # Classical XOR stream cipher (Span<UInt8>, Base64, Hex)
│   │   ├── HuffmanCoding.swift                        # Deterministic Huffman tree & bit-packed HuffmanArchive
│   │   └── LZW.swift                                  # UTF-8 byte-level Lempel-Ziv-Welch codec
│   └── SwiftCryptEngineCLI/                           # Executable CLI target (swift-crypt)
│       └── SwiftCryptEngineCLI.swift                  # Interactive sandbox & automated --demo showcase
├── Tests/
│   └── SwiftCryptEngineTests/
│       └── SwiftCryptEngineTests.swift                # Parameterized Swift Testing suite & NIST/IETF KAT vectors
├── .github/workflows/swift.yml                        # GitHub Actions CI for Swift 6.4
└── LICENSE                                            # MIT License
```

---

## Security Guidance

See the [Security Policy](SECURITY.md) for private vulnerability reporting and
the security properties expected of this package.

* **Use `CryptVault` or `AsconAEAD` for Encryption:** Always prefer [`CryptVault`](Sources/SwiftCryptEngine/CryptVault.swift) (for 256-bit keys, passphrases, and CMT-4 key commitment) or [`AsconAEAD`](Sources/SwiftCryptEngine/AsconAEAD.swift) (for direct 128-bit NIST SP 800-232 interoperability). Never use classical educational ciphers (`CaesarCipher`, `VigenereCipher`, `XORCipher`) to protect sensitive data.
* **Compression Side Channels:** Do not compress payloads combining secret tokens and untrusted attacker-controlled strings prior to encryption (`CRIME`/`BREACH` length-oracle risk); see [`docs/CRYPTOGRAPHIC_RESEARCH.md`](docs/CRYPTOGRAPHIC_RESEARCH.md) §4.

---

## Contributing

Contributions, security audits, bug reports, and feature proposals are welcome! Open an issue or pull request on the [GitHub Issues page](https://github.com/ChiefVenzox/SwiftCryptEngine/issues) for non-sensitive topics. For a potential vulnerability, follow the [Security Policy](SECURITY.md) and keep technical details private.

## License

This project is licensed under the **MIT License** — see the [LICENSE](LICENSE) file for details.
