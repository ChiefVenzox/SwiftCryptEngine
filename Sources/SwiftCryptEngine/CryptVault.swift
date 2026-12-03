import Foundation

/// High-assurance, misuse-resistant **256-bit Key-Committing Authenticated Encryption System (`SCE1`)**
/// synthesizing `SHA256`-based key derivation (`PBKDF2-HMAC-SHA256` + `HKDF-SHA256`) with
/// `AsconAEAD` (`NIST SP 800-232` 320-bit MonkeyDuplex Sponge).
///
/// ### Security Guarantees
/// - **256-Bit Master Key Space:** Preserves $2^{256}$ classical ($2^{128}$ Grover quantum) brute-force resistance
///   while deriving a fresh 128-bit per-message `Ascon-AEAD128` subkey via `HKDF-SHA256`.
/// - **Per-Envelope Key Isolation:** Unique 128-bit CSPRNG `salt` and 128-bit CSPRNG `nonce` ensure every
///   encryption call derives an independent ephemeral key, eliminating nonce-collision key wear-out.
/// - **CMT-4 Key Commitment:** Embeds and verifies a 128-bit HKDF key-commitment tag alongside Ascon's
///   128-bit AEAD tag, preventing multi-key collision ("invisible salamander") attacks.
/// - **Bijective Header & AAD Authentication:** Authenticates the complete binary header, KDF parameters,
///   and length-framed caller Associated Data (`AAD`) in constant time before releasing plaintext.
public struct CryptVault: Sendable {

    /// 4-byte ASCII magic header `"SCE1"` (`0x53, 0x43, 0x45, 0x31`).
    public static let magicBytes: [UInt8] = [0x53, 0x43, 0x45, 0x31]
    /// Current binary wire format version (`1`).
    public static let currentVersion: UInt8 = 0x01
    /// Upper bound on PBKDF2 iteration count accepted during envelope parsing to prevent CPU DoS attacks.
    public static let maxAllowedIterations: Int = 5_000_000

    private static let rawKeyModeFlag: UInt8 = 0x01
    private static let passphraseModeFlag: UInt8 = 0x02
    private static let saltByteCount = 16
    private static let nonceByteCount = 16
    private static let commitmentByteCount = 16
    private static let headerByteCount = 4 + 1 + 1 + 4 + 16 + 16 + 16 // 58 bytes
    private static let domainInfo: [UInt8] = Array("SwiftCryptEngine.CryptVault.SCE1.Subkey+CMT4".utf8)

    // MARK: - 256-Bit SymmetricKey Sealing & Opening

    /// Seals raw `plaintext` bytes under a 256-bit `SymmetricKey` into an authenticated `SCE1` binary envelope.
    public static func seal(
        plaintext: some Collection<UInt8>,
        using key: SymmetricKey,
        associatedData: some Collection<UInt8> = []
    ) throws(SwiftCryptError) -> [UInt8] {
        guard key.byteCount == SymmetricKey.Size.bits256.byteCount else {
            throw .invalidKeyLength(expected: SymmetricKey.Size.bits256.byteCount, actual: key.byteCount)
        }

        let salt = CryptoRandom.bytes(count: saltByteCount)
        let nonce = CryptoRandom.bytes(count: nonceByteCount)

        return try sealInternal(
            plaintext: Array(plaintext),
            masterKey: key.rawBytes,
            modeFlag: rawKeyModeFlag,
            iterations: 0,
            salt: salt,
            nonce: nonce,
            associatedData: Array(associatedData)
        )
    }

    /// Authenticates and decrypts an `SCE1` binary envelope sealed with a 256-bit `SymmetricKey`.
    public static func open(
        envelope: some Collection<UInt8>,
        using key: SymmetricKey,
        associatedData: some Collection<UInt8> = []
    ) throws(SwiftCryptError) -> [UInt8] {
        guard key.byteCount == SymmetricKey.Size.bits256.byteCount else {
            throw .invalidKeyLength(expected: SymmetricKey.Size.bits256.byteCount, actual: key.byteCount)
        }

        let parsed = try parseEnvelope(Array(envelope), expectedMode: rawKeyModeFlag)
        guard parsed.iterations == 0 else {
            throw .malformedEnvelope
        }

        return try openInternal(
            parsed: parsed,
            masterKey: key.rawBytes,
            associatedData: Array(associatedData)
        )
    }

    /// Seals a UTF-8 `String` under a 256-bit `SymmetricKey` and encodes the `SCE1` envelope as Base64.
    public static func sealToBase64(
        _ text: String,
        using key: SymmetricKey,
        associatedData: String = ""
    ) throws(SwiftCryptError) -> String {
        let envelope = try seal(
            plaintext: text.utf8,
            using: key,
            associatedData: associatedData.utf8
        )
        return Data(envelope).base64EncodedString()
    }

    /// Authenticates and decrypts a Base64-encoded `SCE1` envelope back into a validated UTF-8 `String`.
    public static func openFromBase64(
        _ base64Envelope: String,
        using key: SymmetricKey,
        associatedData: String = ""
    ) throws(SwiftCryptError) -> String {
        guard let rawData = Data(base64Encoded: base64Envelope) else {
            throw .invalidBase64
        }
        let decryptedBytes = try open(
            envelope: rawData,
            using: key,
            associatedData: associatedData.utf8
        )
        guard let decoded = String(validating: decryptedBytes, as: UTF8.self) else {
            throw .invalidUTF8Data
        }
        return decoded
    }

    // MARK: - Passphrase-Stretched Sealing & Opening (PBKDF2-HMAC-SHA256 -> HKDF -> AsconAEAD)

    /// Stretches `passphrase` via `PBKDF2-HMAC-SHA256` and seals `plaintext` into an `SCE1` binary envelope.
    public static func seal(
        plaintext: some Collection<UInt8>,
        passphrase: String,
        associatedData: some Collection<UInt8> = [],
        iterations: Int = PBKDF2.defaultIterations
    ) throws(SwiftCryptError) -> [UInt8] {
        guard iterations >= 1, iterations <= maxAllowedIterations else {
            throw .invalidKeyDerivationParameters
        }

        let salt = CryptoRandom.bytes(count: saltByteCount)
        let nonce = CryptoRandom.bytes(count: nonceByteCount)

        var stretchedMasterKey = try PBKDF2.deriveKey(
            passphrase: passphrase,
            salt: salt,
            iterations: iterations,
            keyByteCount: SymmetricKey.Size.bits256.byteCount
        )
        defer { ConstantTime.zeroize(&stretchedMasterKey) }

        return try sealInternal(
            plaintext: Array(plaintext),
            masterKey: stretchedMasterKey,
            modeFlag: passphraseModeFlag,
            iterations: UInt32(iterations),
            salt: salt,
            nonce: nonce,
            associatedData: Array(associatedData)
        )
    }

    /// Stretches `passphrase` and opens a passphrase-protected `SCE1` binary envelope in constant time.
    public static func open(
        envelope: some Collection<UInt8>,
        passphrase: String,
        associatedData: some Collection<UInt8> = []
    ) throws(SwiftCryptError) -> [UInt8] {
        let parsed = try parseEnvelope(Array(envelope), expectedMode: passphraseModeFlag)
        let iterations = Int(parsed.iterations)
        guard iterations >= 1, iterations <= maxAllowedIterations else {
            throw .invalidKeyDerivationParameters
        }

        var stretchedMasterKey = try PBKDF2.deriveKey(
            passphrase: passphrase,
            salt: parsed.salt,
            iterations: iterations,
            keyByteCount: SymmetricKey.Size.bits256.byteCount
        )
        defer { ConstantTime.zeroize(&stretchedMasterKey) }

        return try openInternal(
            parsed: parsed,
            masterKey: stretchedMasterKey,
            associatedData: Array(associatedData)
        )
    }

    /// Seals a UTF-8 `String` with `passphrase` and returns a Base64-encoded `SCE1` envelope.
    public static func sealToBase64(
        _ text: String,
        passphrase: String,
        associatedData: String = "",
        iterations: Int = PBKDF2.defaultIterations
    ) throws(SwiftCryptError) -> String {
        let envelope = try seal(
            plaintext: text.utf8,
            passphrase: passphrase,
            associatedData: associatedData.utf8,
            iterations: iterations
        )
        return Data(envelope).base64EncodedString()
    }

    /// Opens a Base64-encoded passphrase-protected `SCE1` envelope into a validated UTF-8 `String`.
    public static func openFromBase64(
        _ base64Envelope: String,
        passphrase: String,
        associatedData: String = ""
    ) throws(SwiftCryptError) -> String {
        guard let rawData = Data(base64Encoded: base64Envelope) else {
            throw .invalidBase64
        }
        let decryptedBytes = try open(
            envelope: rawData,
            passphrase: passphrase,
            associatedData: associatedData.utf8
        )
        guard let decoded = String(validating: decryptedBytes, as: UTF8.self) else {
            throw .invalidUTF8Data
        }
        return decoded
    }

    // MARK: - Internal Envelope Construction & Verification

    private struct ParsedEnvelope {
        let header: [UInt8]
        let iterations: UInt32
        let salt: [UInt8]
        let nonce: [UInt8]
        let commitment: [UInt8]
        let ciphertext: [UInt8]
        let tag: [UInt8]
    }

    private static func deriveSubkeyAndCommitment(
        masterKey: [UInt8],
        salt: [UInt8],
        nonce: [UInt8]
    ) throws(SwiftCryptError) -> (ephemeralKey: [UInt8], commitment: [UInt8]) {
        var hkdfSalt: [UInt8] = []
        hkdfSalt.reserveCapacity(salt.count + nonce.count)
        hkdfSalt.append(contentsOf: salt)
        hkdfSalt.append(contentsOf: nonce)

        var derived = try HKDF.deriveKey(
            inputKeyMaterial: masterKey,
            salt: hkdfSalt,
            info: domainInfo,
            outputByteCount: AsconAEAD.keyByteCount + commitmentByteCount
        )
        defer { ConstantTime.zeroize(&derived) }

        let ephemeralKey = Array(derived[0..<AsconAEAD.keyByteCount])
        let commitment = Array(derived[AsconAEAD.keyByteCount..<(AsconAEAD.keyByteCount + commitmentByteCount)])
        return (ephemeralKey, commitment)
    }

    private static func sealInternal(
        plaintext: [UInt8],
        masterKey: [UInt8],
        modeFlag: UInt8,
        iterations: UInt32,
        salt: [UInt8],
        nonce: [UInt8],
        associatedData: [UInt8]
    ) throws(SwiftCryptError) -> [UInt8] {
        var (ephemeralKey, commitment) = try deriveSubkeyAndCommitment(
            masterKey: masterKey,
            salt: salt,
            nonce: nonce
        )
        defer {
            ConstantTime.zeroize(&ephemeralKey)
            ConstantTime.zeroize(&commitment)
        }

        var header: [UInt8] = []
        header.reserveCapacity(headerByteCount)
        header.append(contentsOf: magicBytes)
        header.append(currentVersion)
        header.append(modeFlag)
        header.append(UInt8(truncatingIfNeeded: iterations >> 24))
        header.append(UInt8(truncatingIfNeeded: iterations >> 16))
        header.append(UInt8(truncatingIfNeeded: iterations >> 8))
        header.append(UInt8(truncatingIfNeeded: iterations))
        header.append(contentsOf: salt)
        header.append(contentsOf: nonce)
        header.append(contentsOf: commitment)

        let canonicalAAD = buildCanonicalAAD(header: header, callerAAD: associatedData)
        let (ciphertext, tag) = try AsconAEAD.encryptDetached(
            plaintext: plaintext,
            key: ephemeralKey,
            nonce: nonce,
            associatedData: canonicalAAD
        )

        var envelope: [UInt8] = []
        envelope.reserveCapacity(header.count + ciphertext.count + tag.count)
        envelope.append(contentsOf: header)
        envelope.append(contentsOf: ciphertext)
        envelope.append(contentsOf: tag)
        return envelope
    }

    private static func openInternal(
        parsed: ParsedEnvelope,
        masterKey: [UInt8],
        associatedData: [UInt8]
    ) throws(SwiftCryptError) -> [UInt8] {
        var (ephemeralKey, expectedCommitment) = try deriveSubkeyAndCommitment(
            masterKey: masterKey,
            salt: parsed.salt,
            nonce: parsed.nonce
        )
        defer {
            ConstantTime.zeroize(&ephemeralKey)
            ConstantTime.zeroize(&expectedCommitment)
        }

        let commitmentMatches = ConstantTime.equals(parsed.commitment, expectedCommitment)
        let canonicalAAD = buildCanonicalAAD(header: parsed.header, callerAAD: associatedData)

        // Always execute AEAD decryption before checking commitmentMatches so failure latency is uniform.
        do {
            var plaintext = try AsconAEAD.decryptDetached(
                ciphertext: parsed.ciphertext,
                tag: parsed.tag,
                key: ephemeralKey,
                nonce: parsed.nonce,
                associatedData: canonicalAAD
            )
            guard commitmentMatches else {
                ConstantTime.zeroize(&plaintext)
                throw SwiftCryptError.authenticationFailed
            }
            return plaintext
        } catch {
            throw .authenticationFailed
        }
    }

    private static func parseEnvelope(
        _ bytes: [UInt8],
        expectedMode: UInt8
    ) throws(SwiftCryptError) -> ParsedEnvelope {
        let minimumLength = headerByteCount + AsconAEAD.tagByteCount
        guard bytes.count >= minimumLength else {
            throw .malformedEnvelope
        }
        guard Array(bytes[0..<4]) == magicBytes else {
            throw .malformedEnvelope
        }

        let version = bytes[4]
        guard version == currentVersion else {
            throw .unsupportedEnvelopeVersion(version)
        }

        let mode = bytes[5]
        guard mode == expectedMode else {
            throw .malformedEnvelope
        }

        let iterations = (UInt32(bytes[6]) << 24)
            | (UInt32(bytes[7]) << 16)
            | (UInt32(bytes[8]) << 8)
            | UInt32(bytes[9])

        let header = Array(bytes[0..<headerByteCount])
        let salt = Array(bytes[10..<26])
        let nonce = Array(bytes[26..<42])
        let commitment = Array(bytes[42..<58])

        let tagStart = bytes.count - AsconAEAD.tagByteCount
        let ciphertext = Array(bytes[headerByteCount..<tagStart])
        let tag = Array(bytes[tagStart..<bytes.count])

        return ParsedEnvelope(
            header: header,
            iterations: iterations,
            salt: salt,
            nonce: nonce,
            commitment: commitment,
            ciphertext: ciphertext,
            tag: tag
        )
    }

    /// Injectively encodes `header || UInt64_LE(callerAAD.count) || callerAAD` to eliminate boundary ambiguity.
    private static func buildCanonicalAAD(header: [UInt8], callerAAD: [UInt8]) -> [UInt8] {
        var framed: [UInt8] = []
        framed.reserveCapacity(header.count + 8 + callerAAD.count)
        framed.append(contentsOf: header)

        let length = UInt64(callerAAD.count)
        for shift in stride(from: 0, through: 56, by: 8) {
            framed.append(UInt8(truncatingIfNeeded: length >> shift))
        }
        framed.append(contentsOf: callerAAD)
        return framed
    }
}
