# Experimental Lab

This page covers experimental formats. Passing tests is not a security proof.

## CryptVault / SCE1

**`SCE1` is experimental and not independently audited.**

`CryptVault` combines a 256-bit master key, or a PBKDF2-stretched passphrase, with HKDF-SHA256 and Ascon-AEAD128. The envelope authenticates the header and caller-supplied associated data.

```swift
let masterKey = SymmetricKey(size: .bits256)
let token = try CryptVault.sealToBase64(
    "Example record",
    using: masterKey,
    associatedData: "tenant:acme|record:9041"
)
let opened = try CryptVault.openFromBase64(
    token,
    using: masterKey,
    associatedData: "tenant:acme|record:9041"
)
```

Optional compression is explicit: pass `compression: .huffman` or `.lzw`. Uncompressed envelopes stay on wire version 1. Compressed envelopes use version 2. `open` decompresses only after authentication.

Associated data is authenticated and not encrypted. Put identifiers there, not secrets.

## swift-crypt --lab / SCL1 and SCL2

```bash
swift run swift-crypt --lab
```

The lab can:

1. Optionally compress with Huffman or LZW
2. Apply one to three reversible transforms: `reverse`, `rotate1`, `swap-nibbles`, `xor-a5`, `triplet128`
3. Encrypt with Ascon-AEAD128

Uncompressed lab messages use `SCL1`. Compressed lab messages use `SCL2`. Opening needs the same 128-bit key and associated data.

The reversible transforms add no proven cryptographic strength. Ascon-AEAD128 supplies authenticated encryption.

On macOS 26+, if Foundation Models is available, the local model may propose a recipe from a short non-secret description. The model is not given plaintext, keys, or associated data.

## Limits

When compression is enabled, experimental envelopes accept at most 1 MiB of plaintext. Ciphertext length can still leak information.
