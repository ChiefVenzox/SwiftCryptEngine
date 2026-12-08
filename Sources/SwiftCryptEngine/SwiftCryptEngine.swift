import Foundation

/// Namespace and metadata for the SwiftCryptEngine library.
public enum SwiftCryptEngine: Sendable {
    /// Semantic version of the SwiftCryptEngine package.
    public static let version = "3.0.0"
}

/// Typed errors thrown by cryptographic, key-derivation, envelope, and compression operations in `SwiftCryptEngine`.
public enum SwiftCryptError: Error, Sendable, Equatable, CustomStringConvertible {
    /// Input string is not valid Base64-encoded data.
    case invalidBase64
    /// Input string is not a valid even-length hexadecimal string.
    case invalidHexString
    /// Decrypted or decompressed byte sequence is not valid UTF-8 text.
    case invalidUTF8Data
    /// Encountered a character other than `'0'` or `'1'` in a Huffman bitstream.
    case invalidBitstream(Character)
    /// Compressed data stream is truncated, out-of-range, or structurally invalid.
    case corruptedCompressedData
    /// Attempted to decompress with an uninitialized Huffman tree.
    case emptyHuffmanTree
    /// Provided cryptographic key length does not match algorithm requirements.
    case invalidKeyLength(expected: Int, actual: Int)
    /// Provided cryptographic nonce length does not match algorithm requirements.
    case invalidNonceLength(expected: Int, actual: Int)
    /// Provided authentication tag length does not match algorithm requirements.
    case invalidTagLength(expected: Int, actual: Int)
    /// Key derivation parameters (iteration count, PRK length, or output length) are out of valid bounds.
    case invalidKeyDerivationParameters
    /// AEAD authentication tag or CMT-4 key commitment verification failed; no plaintext is released.
    case authenticationFailed
    /// An encrypted envelope header or structure is truncated, corrupted, or uses an incompatible mode.
    case malformedEnvelope
    /// Sealed vault envelope specifies an unsupported wire-format version.
    case unsupportedEnvelopeVersion(UInt8)
    /// A lab recipe contains an unknown, repeated, or excessive transform.
    case invalidLabRecipe
    /// Selected pre-encryption compression cannot encode this input within the supported limit.
    case invalidCompressionParameters

    public var description: String {
        switch self {
        case .invalidBase64:
            return "The provided string is not valid Base64-encoded data."
        case .invalidHexString:
            return "The provided string is not valid hexadecimal data."
        case .invalidUTF8Data:
            return "The resulting byte sequence could not be decoded as valid UTF-8 text."
        case .invalidBitstream(let character):
            return "Invalid bit character '\(character)' in binary stream; expected '0' or '1'."
        case .corruptedCompressedData:
            return "The compressed payload is corrupted or truncated."
        case .emptyHuffmanTree:
            return "Huffman tree has not been initialized before decompression."
        case .invalidKeyLength(let expected, let actual):
            return "Invalid key length: expected \(expected) bytes, received \(actual) bytes."
        case .invalidNonceLength(let expected, let actual):
            return "Invalid nonce length: expected \(expected) bytes, received \(actual) bytes."
        case .invalidTagLength(let expected, let actual):
            return "Invalid authentication tag length: expected \(expected) bytes, received \(actual) bytes."
        case .invalidKeyDerivationParameters:
            return "Key derivation parameters are out of valid cryptographic bounds."
        case .authenticationFailed:
            return "Authentication failed: ciphertext, associated data, or key commitment is invalid."
        case .malformedEnvelope:
            return "The encrypted envelope is malformed, truncated, or mode-mismatched."
        case .unsupportedEnvelopeVersion(let version):
            return "Unsupported CryptVault envelope wire version: \(version)."
        case .invalidLabRecipe:
            return "Invalid lab recipe: choose one to three distinct supported transforms."
        case .invalidCompressionParameters:
            return "Compression input is too large or cannot be encoded."
        }
    }
}

/// Bit-level and byte-level metrics describing the efficiency of a lossless compression pass.
public struct CompressionStats: Sendable, Equatable, CustomStringConvertible {
    /// Size of the uncompressed input in bits.
    public let originalBits: Int
    /// Size of the compressed representation in bits.
    public let compressedBits: Int

    /// Size of the uncompressed input in bytes (rounded up to whole bytes).
    public var originalBytes: Int {
        (originalBits + 7) / 8
    }

    /// Size of the compressed representation in bytes (rounded up to whole bytes).
    public var compressedBytes: Int {
        (compressedBits + 7) / 8
    }

    /// Ratio of `compressedBits / originalBits` (`0.0` when `originalBits == 0`).
    /// Values below `1.0` indicate size reduction.
    public var compressionRatio: Double {
        guard originalBits > 0 else { return 0.0 }
        return Double(compressedBits) / Double(originalBits)
    }

    /// Percentage of bits saved (`(1.0 - compressionRatio) * 100.0`).
    /// Positive values indicate space saved; negative values indicate expansion overhead.
    public var spaceSavingsPercentage: Double {
        guard originalBits > 0 else { return 0.0 }
        return (1.0 - compressionRatio) * 100.0
    }

    public init(originalBits: Int, compressedBits: Int) {
        self.originalBits = max(0, originalBits)
        self.compressedBits = max(0, compressedBits)
    }

    public var description: String {
        let savings = String(format: "%.2f", spaceSavingsPercentage)
        return "\(originalBytes) B (\(originalBits) bits) -> \(compressedBytes) B (\(compressedBits) bits) [\(savings)% saved]"
    }
}
