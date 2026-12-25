# Library API

Import the module with `import SwiftCryptEngine`.

## Authenticated encryption

`AsconAEAD` implements NIST SP 800-232 Ascon-AEAD128.

- Key, nonce, and tag sizes are 16 bytes.
- `seal` returns a `SealedBox` with nonce, ciphertext, and tag.
- Associated data is authenticated and not encrypted.
- `open` throws `authenticationFailed` when the tag, key, nonce, or associated data does not match.

## Hashing and key derivation

- `SHA256.hash` / `SHA256.hashHex` compute digests. A digest does not authenticate a sender.
- `SHA256.hmac` computes HMAC-SHA256 with a shared secret.
- `HKDF.deriveKey` implements RFC 5869 with HMAC-SHA256.
- `PBKDF2` stretches passphrases with HMAC-SHA256.

## Key helpers

`CryptoRandom.bytes(count:)` uses the operating system CSPRNG. `SymmetricKey` stores key bytes and can export hex. Applications remain responsible for storing keys securely.

## Compression

- `HuffmanCoding.compressToArchive` / `decompressArchive` produce self-contained Huffman archives.
- `LZW.compress` / `LZW.decompressThrowing` operate on UTF-8 text.

Compression is not encryption. Do not compress secrets together with attacker-controlled text before encryption.

## AI Optimizer

`AIOptimizer.optimize` measures size, entropy, repetition, UTF-8 validity, and a deterministic token estimate, then chooses `.none`, `.huffman`, or `.lzw`. Restore with `AIOptimizer.restore`.

## Understanding envelopes

`UnderstandingEngine.encode` wraps a payload in a versioned `SCUE` envelope with role, schema, tags, codec, and a SHA-256 digest. `encodeText` / `decodeText` use a Base64 text block. These envelopes are integrity-checked, not encrypted.

## Learning ciphers

`CaesarCipher`, `VigenereCipher`, and `XORCipher` are educational examples. They must not protect sensitive data.
