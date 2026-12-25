# CLI

The executable product is `swift-crypt`.

```bash
swift run                     # Interactive menu
swift run swift-crypt --demo  # Scripted showcase
swift run swift-crypt --lab   # Experimental recipe lab
swift run swift-crypt --help
swift run swift-crypt --version
```

## Interactive menu

The menu covers:

1. CryptVault SCE1
2. Ascon-AEAD128
3. SHA-256 / HMAC / HKDF
4. Caesar cipher
5. Vigenère cipher
6. XOR cipher
7. Huffman coding
8. LZW compression

Passphrases and modern secret keys are hidden when the terminal supports it. Set `NO_COLOR=1` to disable ANSI colors.

## Demo

`--demo` runs a scripted showcase of CryptVault, Ascon-AEAD128, hashing/KDF, classical ciphers, Huffman, and LZW. A successful run exits with status 0.

## Lab

`--lab` is documented on [Experimental Lab](Experimental-Lab.md). Generated lab keys are displayed once. Keep them private.
