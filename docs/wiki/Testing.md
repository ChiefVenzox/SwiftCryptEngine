# Testing

## Swift Testing suite

```bash
swift test
```

On macOS 26 with Xcode 27:

```bash
swift test --triple arm64-apple-macosx26.0
```

The suite covers:

- Official Ascon-AEAD128 known-answer vectors
- SHA-256, HMAC, HKDF, and PBKDF2 vectors
- `SCE1` and `SCL1`/`SCL2` round trips and tamper rejection
- Optional pre-encryption compression
- AI Optimizer codec selection
- `SCUE` envelope round trips and rejection cases
- Classical ciphers and compression edge cases

## CLI smoke checks

```bash
swift build
python3 Tests/CLISmoke.py "$(swift build --show-bin-path)/swift-crypt"
```

These checks cover argument handling, interactive input, secret redaction, `--demo`, and lab compression modes.

## Continuous integration

GitHub Actions runs the Linux Swift 6.4.3 workflow in [`.github/workflows/swift.yml`](https://github.com/ChiefVenzox/SwiftCryptEngine/blob/main/.github/workflows/swift.yml):

- debug and release builds
- `swift test`
- `swift run swift-crypt --demo`
- CLI smoke checks

Passing tests establishes behavior against the tested cases. It is not an independent audit.
