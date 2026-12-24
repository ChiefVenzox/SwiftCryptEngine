# Security Policy

## Reporting a Vulnerability

Please do not publish vulnerability details, proof-of-concept code, keys, or
production data in a public issue or pull request.

GitHub private vulnerability reporting is not currently enabled for this
repository. To request a private reporting channel, [open an issue](https://github.com/ChiefVenzox/SwiftCryptEngine/issues/new)
with the title **Request private security contact** and no technical details.
The maintainers can then arrange a private way to receive the report. If the
repository later offers **Report a vulnerability** on its Security tab, use
that private form instead.

When reporting privately, include the affected version or commit, the API or
CLI path, a minimal reproduction using test data, the expected and observed
behavior, and the likely impact. Please give maintainers a chance to assess and
address the issue before public disclosure. No response-time or fix-time
guarantee is currently published.

## Version Support

Security reports should identify the version or commit in use. The current
development target is `main`; there is no published backport schedule for
older versions. This does not exclude reports affecting older versions,
especially when the issue also affects current code.

## System and Scope

SwiftCryptEngine is a Swift package with a library and a local interactive CLI.
Its modern cryptographic APIs include `CryptVault`, `AsconAEAD`, `SHA256`/HMAC,
`HKDF`, `PBKDF2`, key handling, and random byte generation. The package also
contains Huffman and LZW compression, the `AIOptimizer` codec selector, `SCUE`
understanding envelopes, and classical ciphers for education. It does not
operate a hosted service, user accounts, or a network endpoint.

Applications using the library are responsible for key storage, access
control, and the data they place in associated data. The package processes
caller-supplied plaintext, ciphertext, envelopes, keys, passphrases, metadata,
and CLI input. Treat serialized envelopes, compressed data, and other data
received from outside an application as untrusted.

## Security Properties to Preserve

- `CryptVault` and `AsconAEAD` must reject invalid authentication tags,
  commitments, keys, nonces, or associated data without returning plaintext.
- Envelope and compressed-data parsing must reject malformed or inconsistent
  input without trapping or reading out of bounds. Untrusted envelope
  iteration counts must stay within the documented limit.
- Automatically generated keys, salts, and nonces must use the operating
  system's cryptographic random source. Callers using explicit Ascon nonces
  must not reuse a nonce with the same key.
- The CLI must hide passphrases and modern cryptographic secret keys when a
  terminal supports it, and must not print them in output or error messages.

Potentially reportable issues include plaintext disclosure, authentication
bypass, key or nonce misuse caused by the library, cryptographic result
deviations from the documented standards, secret leakage, and reachable
crashes or resource exhaustion on untrusted input. Include a realistic path
from the affected API or CLI input to the impact when reporting a finding.

## Scope Notes and Known Limitations

`CaesarCipher`, `VigenereCipher`, and `XORCipher` are educational classical
ciphers and are not intended to protect sensitive data. Their expected lack of
modern cryptographic security is not itself a vulnerability; implementation
bugs with separate security impact remain in scope.

Compression is not an encryption or authentication mechanism. Compressing
secrets together with attacker-controlled text before encryption can expose
information through output length; callers must avoid that pattern. The
optional `SCE1` and `SCL2` pre-encryption compression paths are disabled by
default and cap decompressed payloads at 1 MiB. Their ciphertext lengths are
still observable. The standalone
decompression APIs do not offer a universal decoded-size limit, so applications
handling untrusted compressed data need resource limits at their own boundary.
`AIOptimizer` and `UnderstandingEngine` reuse that 1 MiB bound. `SCUE` envelopes
carry a SHA-256 digest for integrity checking; the digest does not authenticate
a sender and does not provide confidentiality.
Associated data is authenticated but not encrypted. The encryption APIs process
complete values in memory and do not provide streaming file encryption.

Passing test vectors does not establish resistance to every timing or
side-channel attack. Reports of practical, reproducible side channels in the
supported APIs are welcome.
