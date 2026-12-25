# Security Notes

Read the repository [Security Policy](https://github.com/ChiefVenzox/SwiftCryptEngine/blob/main/SECURITY.md) before reporting a vulnerability.

## Scope

SwiftCryptEngine is a local Swift package and CLI. It does not run a hosted service, user accounts, or a network endpoint.

Modern APIs include `AsconAEAD`, `SHA256`/HMAC, `HKDF`, `PBKDF2`, `CryptVault`, and OS-backed random bytes. Compression, AI Optimizer, SCUE envelopes, and classical ciphers are also included.

## Properties to preserve

- Authentication failures must not return plaintext.
- Envelope and compressed-data parsers must reject malformed input.
- Generated keys, salts, and nonces must use the OS CSPRNG.
- Caller-supplied Ascon nonces must never be reused with the same key.
- The CLI must not print passphrases or modern secret keys.

## Limitations

- `SCE1` is experimental and not independently audited.
- Classical ciphers are educational and not secure.
- Compression is not encryption or authentication.
- Associated data is authenticated and not encrypted.
- APIs process complete values in memory; they do not stream files.
- `SCUE` envelopes are integrity-checked, not encrypted.

## Reporting

Do not publish vulnerability details, proof-of-concept code, keys, or production data in a public issue. Follow [SECURITY.md](https://github.com/ChiefVenzox/SwiftCryptEngine/blob/main/SECURITY.md).
