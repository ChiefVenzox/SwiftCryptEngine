import Foundation

/// Constant-time comparison and memory hygiene primitives for side-channel defense.
public enum ConstantTime: Sendable {

    /// Compares two byte collections in constant time with respect to their byte contents.
    ///
    /// Prevents timing side-channel oracles when verifying MACs, AEAD authentication tags,
    /// and key commitments by avoiding data-dependent early-exit branches.
    @inline(never)
    public static func equals(
        _ lhs: some Collection<UInt8>,
        _ rhs: some Collection<UInt8>
    ) -> Bool {
        let lhsCount = lhs.count
        let rhsCount = rhs.count

        // Accumulate length mismatch bit without skipping iteration over lhs.
        var diff: UInt8 = lhsCount == rhsCount ? 0 : 1

        var rhsIterator = rhs.makeIterator()
        for lhsByte in lhs {
            let rhsByte = rhsIterator.next() ?? lhsByte
            diff |= lhsByte ^ rhsByte
        }

        return diff == 0
    }

    /// Best-effort overwrite of this array's current storage. Swift copies and compiler temporaries
    /// may retain earlier bytes, so this is not a guaranteed erasure of every secret copy.
    @inline(never)
    public static func zeroize(_ buffer: inout [UInt8]) {
        buffer.withUnsafeMutableBufferPointer { ptr in
            guard let base = ptr.baseAddress else { return }
            for i in 0..<ptr.count {
                base.advanced(by: i).pointee = 0
            }
        }
    }
}

/// Cryptographically secure pseudorandom byte generator backed by the operating system's CSPRNG.
public enum CryptoRandom: Sendable {

    /// Generates `count` cryptographically strong random bytes using `SystemRandomNumberGenerator`
    /// (`getrandom` / `/dev/urandom` on Linux, `arc4random_buf` / corecrypto on Apple platforms).
    public static func bytes(count: Int) -> [UInt8] {
        guard count > 0 else { return [] }
        var generator = SystemRandomNumberGenerator()
        var output = [UInt8](repeating: 0, count: count)

        var index = 0
        while index + 8 <= count {
            let word = generator.next()
            output[index]     = UInt8(truncatingIfNeeded: word)
            output[index + 1] = UInt8(truncatingIfNeeded: word >> 8)
            output[index + 2] = UInt8(truncatingIfNeeded: word >> 16)
            output[index + 3] = UInt8(truncatingIfNeeded: word >> 24)
            output[index + 4] = UInt8(truncatingIfNeeded: word >> 32)
            output[index + 5] = UInt8(truncatingIfNeeded: word >> 40)
            output[index + 6] = UInt8(truncatingIfNeeded: word >> 48)
            output[index + 7] = UInt8(truncatingIfNeeded: word >> 56)
            index += 8
        }

        if index < count {
            var remainingWord = generator.next()
            while index < count {
                output[index] = UInt8(truncatingIfNeeded: remainingWord)
                remainingWord >>= 8
                index += 1
            }
        }

        return output
    }
}

/// Type-safe, redacted symmetric cryptographic key with constant-time equality semantics.
public struct SymmetricKey: Sendable, Equatable, CustomStringConvertible, CustomDebugStringConvertible {

    /// Standard cryptographic key sizes supported by `SwiftCryptEngine`.
    public enum Size: Int, Sendable, Equatable {
        /// 128-bit key (16 bytes), used directly by `AsconAEAD` (NIST SP 800-232).
        case bits128 = 16
        /// 256-bit key (32 bytes), used by `CryptVault` as master-key input for subkey derivation.
        case bits256 = 32

        public var byteCount: Int { rawValue }
        public var bitCount: Int { rawValue * 8 }
    }

    internal let rawBytes: [UInt8]

    /// Number of bytes in this key.
    public var byteCount: Int { rawBytes.count }

    /// Number of bits in this key.
    public var bitCount: Int { rawBytes.count * 8 }

    /// Generates a fresh random `SymmetricKey` of the requested size (default `.bits256`) using the OS CSPRNG.
    public init(size: Size = .bits256) {
        self.rawBytes = CryptoRandom.bytes(count: size.byteCount)
    }

    /// Creates a `SymmetricKey` from raw bytes, validating non-empty cryptographic key material.
    public init(bytes: some Collection<UInt8>) throws(SwiftCryptError) {
        let array = Array(bytes)
        guard array.count == Size.bits128.byteCount || array.count == Size.bits256.byteCount else {
            throw .invalidKeyLength(expected: Size.bits256.byteCount, actual: array.count)
        }
        self.rawBytes = array
    }

    /// Creates a `SymmetricKey` from a hexadecimal key string (32 hex chars for 128-bit, 64 hex chars for 256-bit).
    public init(hex: String) throws(SwiftCryptError) {
        guard let decoded = XORCipher.hexToBytes(hex) else {
            throw .invalidHexString
        }
        try self.init(bytes: decoded)
    }

    /// Exports the key as lowercase hexadecimal for explicit key backup/storage.
    public func exportHex() -> String {
        XORCipher.bytesToHex(rawBytes)
    }

    /// Provides scoped read-only access to the underlying key bytes.
    public func withUnsafeBytes<R>(_ body: ([UInt8]) throws -> R) rethrows -> R {
        try body(rawBytes)
    }

    public static func == (lhs: SymmetricKey, rhs: SymmetricKey) -> Bool {
        ConstantTime.equals(lhs.rawBytes, rhs.rawBytes)
    }

    /// Deliberately redacts raw key bytes to prevent accidental secret leakage into logs.
    public var description: String {
        "SymmetricKey(<redacted \(bitCount)-bit>)"
    }

    public var debugDescription: String {
        description
    }
}
