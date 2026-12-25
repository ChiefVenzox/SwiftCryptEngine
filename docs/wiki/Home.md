# SwiftCryptEngine Wiki

SwiftCryptEngine is a zero-dependency, pure-Swift package for cryptography, lossless compression, and interactive demonstrations.

These pages expand the repository [README](https://github.com/ChiefVenzox/SwiftCryptEngine/blob/main/README.md). They describe how to build, call, and test the current `main` branch. They are not an independent security audit.

## Pages

- [Getting Started](Getting-Started.md)
- [Library API](Library-API.md)
- [Experimental Lab](Experimental-Lab.md)
- [CLI](CLI.md)
- [Testing](Testing.md)
- [Security Notes](Security-Notes.md)

## What the package contains

| Area | What it is for |
| :--- | :--- |
| Library | Ascon-AEAD128, SHA-256/HMAC, HKDF, PBKDF2, Huffman, LZW, AI Optimizer, and SCUE envelopes |
| Experimental lab | `CryptVault` / `SCE1` and `swift-crypt --lab` / `SCL1` / `SCL2` |
| Learning demos | Caesar, Vigenère, XOR, and the interactive `swift-crypt` menu |

`SCE1` is experimental and has not been independently audited. Classical ciphers are for education only.

## Quick commands

```bash
git clone https://github.com/ChiefVenzox/SwiftCryptEngine.git
cd SwiftCryptEngine
swift build -c release
swift test
swift run swift-crypt --demo
```

On macOS 26 with the Xcode 27 SDK, use:

```bash
swift build --triple arm64-apple-macosx26.0
swift test --triple arm64-apple-macosx26.0
```
