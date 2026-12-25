import Foundation

/// Pure-Swift implementation of the FIPS 180-4 SHA-256 cryptographic hash function
/// and RFC 2104 HMAC-SHA256 message authentication code.
public struct SHA256: Sendable {

    private static let initialHashValues: [UInt32] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ]

    private static let roundConstants: [UInt32] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]

    /// Computes the 32-byte SHA-256 digest of a borrowed `Span<UInt8>` buffer.
    @available(anyAppleOS 26.0, *)
    public static func hash(_ span: Span<UInt8>) -> [UInt8] {
        var bytes: [UInt8] = []
        bytes.reserveCapacity(span.count)
        for index in 0..<span.count {
            bytes.append(span[index])
        }
        return hashBytes(bytes)
    }

    /// Computes the 32-byte SHA-256 digest for any byte sequence.
    public static func hash(_ data: some Sequence<UInt8>) -> [UInt8] {
        hashBytes(Array(data))
    }

    /// Computes the 32-byte SHA-256 digest of a UTF-8 string.
    public static func hash(_ text: String) -> [UInt8] {
        if #available(anyAppleOS 26.0, *) {
            return hash(text.utf8Span.span)
        } else {
            return hashBytes(Array(text.utf8))
        }
    }

    /// Computes the lowercase 64-character hexadecimal SHA-256 digest of a UTF-8 string.
    public static func hashHex(_ text: String) -> String {
        XORCipher.bytesToHex(hash(text))
    }

    /// Computes the lowercase 64-character hexadecimal SHA-256 digest of any byte sequence.
    public static func hashHex(data: some Sequence<UInt8>) -> String {
        XORCipher.bytesToHex(hash(data))
    }

    /// Computes the 32-byte HMAC-SHA256 authentication tag (RFC 2104) for byte sequences.
    public static func hmacBytes(
        message: some Sequence<UInt8>,
        key: some Sequence<UInt8>
    ) -> [UInt8] {
        let blockSize = 64
        var normalizedKey = Array(key)
        if normalizedKey.count > blockSize {
            normalizedKey = hashBytes(normalizedKey)
        }
        if normalizedKey.count < blockSize {
            normalizedKey.append(contentsOf: repeatElement(0, count: blockSize - normalizedKey.count))
        }

        var innerKeyPad = [UInt8](repeating: 0x36, count: blockSize)
        var outerKeyPad = [UInt8](repeating: 0x5c, count: blockSize)
        for index in 0..<blockSize {
            innerKeyPad[index] ^= normalizedKey[index]
            outerKeyPad[index] ^= normalizedKey[index]
        }

        var innerPayload = innerKeyPad
        innerPayload.append(contentsOf: message)
        let innerDigest = hashBytes(innerPayload)

        var outerPayload = outerKeyPad
        outerPayload.append(contentsOf: innerDigest)
        return hashBytes(outerPayload)
    }

    /// Computes the lowercase 64-character hexadecimal HMAC-SHA256 authentication tag for UTF-8 strings.
    public static func hmac(message: String, key: String) -> String {
        XORCipher.bytesToHex(hmacBytes(message: message.utf8, key: key.utf8))
    }

    // MARK: - Core Compression Function

    private static func hashBytes(_ message: [UInt8]) -> [UInt8] {
        let bitLength = UInt64(message.count) &* 8

        // Merkle-Damgard padding: 0x80 followed by zeros up to 56 mod 64, then 64-bit big-endian bit length.
        let remainder = (message.count + 1) % 64
        let zeroPadCount = remainder <= 56 ? (56 - remainder) : (120 - remainder)

        var padded = message
        padded.reserveCapacity(message.count + 1 + zeroPadCount + 8)
        padded.append(0x80)
        padded.append(contentsOf: repeatElement(0, count: zeroPadCount))

        for shift in stride(from: 56, through: 0, by: -8) {
            padded.append(UInt8(truncatingIfNeeded: bitLength >> shift))
        }

        var h0 = initialHashValues[0]
        var h1 = initialHashValues[1]
        var h2 = initialHashValues[2]
        var h3 = initialHashValues[3]
        var h4 = initialHashValues[4]
        var h5 = initialHashValues[5]
        var h6 = initialHashValues[6]
        var h7 = initialHashValues[7]

        var w = [UInt32](repeating: 0, count: 64)

        for chunkStart in stride(from: 0, to: padded.count, by: 64) {
            for i in 0..<16 {
                let offset = chunkStart + (i * 4)
                w[i] = (UInt32(padded[offset]) << 24)
                    | (UInt32(padded[offset + 1]) << 16)
                    | (UInt32(padded[offset + 2]) << 8)
                    | UInt32(padded[offset + 3])
            }

            for i in 16..<64 {
                let s0 = rightRotate(w[i - 15], by: 7) ^ rightRotate(w[i - 15], by: 18) ^ (w[i - 15] >> 3)
                let s1 = rightRotate(w[i - 2], by: 17) ^ rightRotate(w[i - 2], by: 19) ^ (w[i - 2] >> 10)
                w[i] = w[i - 16] &+ s0 &+ w[i - 7] &+ s1
            }

            var a = h0
            var b = h1
            var c = h2
            var d = h3
            var e = h4
            var f = h5
            var g = h6
            var h = h7

            for i in 0..<64 {
                let s1 = rightRotate(e, by: 6) ^ rightRotate(e, by: 11) ^ rightRotate(e, by: 25)
                let ch = (e & f) ^ ((~e) & g)
                let temp1 = h &+ s1 &+ ch &+ roundConstants[i] &+ w[i]
                let s0 = rightRotate(a, by: 2) ^ rightRotate(a, by: 13) ^ rightRotate(a, by: 22)
                let maj = (a & b) ^ (a & c) ^ (b & c)
                let temp2 = s0 &+ maj

                h = g
                g = f
                f = e
                e = d &+ temp1
                d = c
                c = b
                b = a
                a = temp1 &+ temp2
            }

            h0 = h0 &+ a
            h1 = h1 &+ b
            h2 = h2 &+ c
            h3 = h3 &+ d
            h4 = h4 &+ e
            h5 = h5 &+ f
            h6 = h6 &+ g
            h7 = h7 &+ h
        }

        let words = [h0, h1, h2, h3, h4, h5, h6, h7]
        var digest: [UInt8] = []
        digest.reserveCapacity(32)
        for word in words {
            digest.append(UInt8(truncatingIfNeeded: word >> 24))
            digest.append(UInt8(truncatingIfNeeded: word >> 16))
            digest.append(UInt8(truncatingIfNeeded: word >> 8))
            digest.append(UInt8(truncatingIfNeeded: word))
        }
        return digest
    }

    @inline(__always)
    private static func rightRotate(_ value: UInt32, by bits: UInt32) -> UInt32 {
        (value >> bits) | (value << (32 - bits))
    }
}
