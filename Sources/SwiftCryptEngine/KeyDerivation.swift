import Foundation

/// RFC 5869 HMAC-based Extract-and-Expand Key Derivation Function (`HKDF-SHA256`)
/// built upon `SHA256.hmacBytes`.
public struct HKDF: Sendable {

    /// SHA-256 digest length in bytes (`32`).
    public static let hashByteCount = 32

    /// RFC 5869 §2.2 `HKDF-Extract(salt, IKM) -> PRK` (32-byte pseudorandom key).
    public static func extract(
        inputKeyMaterial: some Sequence<UInt8>,
        salt: [UInt8] = []
    ) -> [UInt8] {
        let effectiveSalt = salt.isEmpty ? [UInt8](repeating: 0, count: hashByteCount) : salt
        return SHA256.hmacBytes(message: inputKeyMaterial, key: effectiveSalt)
    }

    /// RFC 5869 §2.3 `HKDF-Expand(PRK, info, L) -> OKM`.
    public static func expand(
        pseudoRandomKey: some Sequence<UInt8>,
        info: some Sequence<UInt8> = [],
        outputByteCount: Int
    ) throws(SwiftCryptError) -> [UInt8] {
        let prk = Array(pseudoRandomKey)
        let maxOutput = 255 * hashByteCount
        guard prk.count >= hashByteCount,
              outputByteCount > 0,
              outputByteCount <= maxOutput else {
            throw .invalidKeyDerivationParameters
        }

        let infoBytes = Array(info)
        let blockCount = (outputByteCount + hashByteCount - 1) / hashByteCount

        var okm: [UInt8] = []
        okm.reserveCapacity(blockCount * hashByteCount)

        var previousBlock: [UInt8] = []
        for counter in 1...blockCount {
            var input: [UInt8] = []
            input.reserveCapacity(previousBlock.count + infoBytes.count + 1)
            input.append(contentsOf: previousBlock)
            input.append(contentsOf: infoBytes)
            input.append(UInt8(counter))

            let currentBlock = SHA256.hmacBytes(message: input, key: prk)
            okm.append(contentsOf: currentBlock)
            previousBlock = currentBlock
        }

        if okm.count > outputByteCount {
            okm.removeLast(okm.count - outputByteCount)
        }
        ConstantTime.zeroize(&previousBlock)
        return okm
    }

    /// Performs full `HKDF-Extract` followed by `HKDF-Expand` to derive cryptographically isolated subkeys.
    public static func deriveKey(
        inputKeyMaterial: some Sequence<UInt8>,
        salt: [UInt8] = [],
        info: some Sequence<UInt8> = [],
        outputByteCount: Int
    ) throws(SwiftCryptError) -> [UInt8] {
        var prk = extract(inputKeyMaterial: inputKeyMaterial, salt: salt)
        defer { ConstantTime.zeroize(&prk) }
        return try expand(
            pseudoRandomKey: prk,
            info: info,
            outputByteCount: outputByteCount
        )
    }
}

/// RFC 8018 Password-Based Key Derivation Function 2 (`PBKDF2-HMAC-SHA256`)
/// built upon `SHA256.hmacBytes`.
public struct PBKDF2: Sendable {

    /// Default iteration count aligned with modern password-stretching guidance.
    public static let defaultIterations = 100_000

    /// Derives a cryptographic key of `keyByteCount` bytes from `password` and `salt` over `iterations` rounds.
    public static func deriveKey(
        password: some Sequence<UInt8>,
        salt: some Sequence<UInt8>,
        iterations: Int = defaultIterations,
        keyByteCount: Int = 32
    ) throws(SwiftCryptError) -> [UInt8] {
        let hashLength = 32
        guard iterations >= 1, keyByteCount >= 1 else {
            throw .invalidKeyDerivationParameters
        }

        // RFC 8018 uses a 32-bit block index. Check the rounded length before
        // arithmetic or allocation so oversized public inputs cannot trap.
        let (roundedLength, overflow) = keyByteCount.addingReportingOverflow(hashLength - 1)
        guard !overflow else {
            throw .invalidKeyDerivationParameters
        }
        let blockCount = roundedLength / hashLength
        guard UInt64(blockCount) <= UInt64(UInt32.max) else {
            throw .invalidKeyDerivationParameters
        }

        let passwordBytes = Array(password)
        let saltBytes = Array(salt)

        // Precompute inner and outer padded HMAC keys once across all PBKDF2 iterations!
        let blockSize = 64
        var normalizedKey = passwordBytes
        if normalizedKey.count > blockSize {
            normalizedKey = SHA256.hash(normalizedKey)
        }
        if normalizedKey.count < blockSize {
            normalizedKey.append(contentsOf: repeatElement(0, count: blockSize - normalizedKey.count))
        }

        var innerKeyPad = [UInt8](repeating: 0x36, count: blockSize)
        var outerKeyPad = [UInt8](repeating: 0x5c, count: blockSize)
        for i in 0..<blockSize {
            innerKeyPad[i] ^= normalizedKey[i]
            outerKeyPad[i] ^= normalizedKey[i]
        }
        defer {
            ConstantTime.zeroize(&normalizedKey)
            ConstantTime.zeroize(&innerKeyPad)
            ConstantTime.zeroize(&outerKeyPad)
        }

        var derivedKey: [UInt8] = []
        derivedKey.reserveCapacity(blockCount * hashLength)

        for blockIndex in 1...blockCount {
            let indexBE = UInt32(blockIndex)
            var initialMessage = innerKeyPad
            initialMessage.reserveCapacity(blockSize + saltBytes.count + 4)
            initialMessage.append(contentsOf: saltBytes)
            initialMessage.append(UInt8(truncatingIfNeeded: indexBE >> 24))
            initialMessage.append(UInt8(truncatingIfNeeded: indexBE >> 16))
            initialMessage.append(UInt8(truncatingIfNeeded: indexBE >> 8))
            initialMessage.append(UInt8(truncatingIfNeeded: indexBE))

            let innerFirst = SHA256.hash(initialMessage)
            var outerBuffer = outerKeyPad
            outerBuffer.reserveCapacity(blockSize + hashLength)
            outerBuffer.append(contentsOf: innerFirst)

            var u = SHA256.hash(outerBuffer)
            var accumulated = u

            var innerLoopBuffer = innerKeyPad
            innerLoopBuffer.append(contentsOf: repeatElement(0, count: hashLength))

            if iterations > 1 {
                for _ in 2...iterations {
                    for j in 0..<hashLength {
                        innerLoopBuffer[blockSize + j] = u[j]
                    }
                    let innerDigest = SHA256.hash(innerLoopBuffer)
                    for j in 0..<hashLength {
                        outerBuffer[blockSize + j] = innerDigest[j]
                    }
                    u = SHA256.hash(outerBuffer)
                    for j in 0..<hashLength {
                        accumulated[j] ^= u[j]
                    }
                }
            }

            derivedKey.append(contentsOf: accumulated)
            ConstantTime.zeroize(&u)
            ConstantTime.zeroize(&accumulated)
            ConstantTime.zeroize(&innerLoopBuffer)
        }

        if derivedKey.count > keyByteCount {
            derivedKey.removeLast(derivedKey.count - keyByteCount)
        }
        return derivedKey
    }

    /// Convenience UTF-8 passphrase overload for `PBKDF2-HMAC-SHA256`.
    public static func deriveKey(
        passphrase: String,
        salt: [UInt8],
        iterations: Int = defaultIterations,
        keyByteCount: Int = 32
    ) throws(SwiftCryptError) -> [UInt8] {
        try deriveKey(
            password: passphrase.utf8,
            salt: salt,
            iterations: iterations,
            keyByteCount: keyByteCount
        )
    }
}
