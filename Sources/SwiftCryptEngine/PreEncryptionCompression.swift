import Foundation

/// Optional compression applied before authenticated encryption.
/// Compression can reveal information through ciphertext length when secrets and attacker-controlled text are mixed.
public enum CompressionMode: UInt8, CaseIterable, Sendable, Hashable {
    case none = 0
    case huffman = 1
    case lzw = 2

    /// Maximum plaintext length accepted when compression is enabled. Uncompressed encryption has no such limit.
    public static let maxInputByteCount = 1_048_576

    public var name: String {
        switch self {
        case .none: "none"
        case .huffman: "huffman"
        case .lzw: "lzw"
        }
    }
}

/// Binary, length-bounded adapters for the existing Huffman and LZW codecs.
/// The encoded payload lives inside the AEAD ciphertext; envelope headers authenticate the selected mode.
internal enum PreEncryptionCompression {
    private static let maxEncodedByteCount = 8 * CompressionMode.maxInputByteCount

    static func compress(_ input: [UInt8], mode: CompressionMode) throws(SwiftCryptError) -> [UInt8] {
        guard mode != .none else { return input }
        guard input.count <= CompressionMode.maxInputByteCount else { throw .invalidCompressionParameters }

        let encoded: [UInt8]
        switch mode {
        case .none: return input
        case .huffman: encoded = try encodeHuffman(input)
        case .lzw: encoded = try encodeLZW(input)
        }
        guard encoded.count <= maxEncodedByteCount else { throw .invalidCompressionParameters }
        return encoded
    }

    static func decompress(_ input: [UInt8], mode: CompressionMode) throws(SwiftCryptError) -> [UInt8] {
        guard mode != .none else { return input }
        guard input.count <= maxEncodedByteCount else { throw .corruptedCompressedData }
        switch mode {
        case .none: return input
        case .huffman: return try decodeHuffman(input)
        case .lzw: return try decodeLZW(input)
        }
    }

    // Map each byte to a distinct private-use scalar so Swift grapheme clustering cannot merge adjacent bytes.
    private static func scalar(for byte: UInt8) -> Unicode.Scalar {
        Unicode.Scalar(0xE000 + Int(byte))!
    }

    private static func character(for byte: UInt8) -> Character {
        Character(String(scalar(for: byte)))
    }

    private static func encodeHuffman(_ input: [UInt8]) throws(SwiftCryptError) -> [UInt8] {
        var mapped = String()
        for byte in input { mapped.unicodeScalars.append(scalar(for: byte)) }
        let archive = HuffmanCoding.compressToArchive(mapped)
        guard let bitCount = UInt32(exactly: archive.bitCount) else { throw .invalidCompressionParameters }
        var result: [UInt8] = []
        appendUInt32(UInt32(input.count), to: &result)
        appendUInt32(bitCount, to: &result)
        let symbolCount = archive.frequencies.count
        result.append(UInt8(truncatingIfNeeded: symbolCount >> 8))
        result.append(UInt8(truncatingIfNeeded: symbolCount))
        for value in 0...255 {
            let byte = UInt8(value)
            if let frequency = archive.frequencies[character(for: byte)] {
                result.append(byte)
                appendUInt32(UInt32(frequency), to: &result)
            }
        }
        result.append(contentsOf: archive.packedBytes)
        return result
    }

    private static func decodeHuffman(_ input: [UInt8]) throws(SwiftCryptError) -> [UInt8] {
        guard input.count >= 10 else { throw .corruptedCompressedData }
        let originalCount = try readUInt32(input, at: 0)
        let bitCount = try readUInt32(input, at: 4)
        let symbolCount = Int(input[8]) << 8 | Int(input[9])
        guard originalCount <= CompressionMode.maxInputByteCount,
              symbolCount <= 256,
              input.count >= 10 + symbolCount * 5 else { throw .corruptedCompressedData }
        let packed = Array(input[(10 + symbolCount * 5)...])
        guard bitCount <= CompressionMode.maxInputByteCount * 32,
              packed.count == (Int(bitCount) + 7) / 8 else { throw .corruptedCompressedData }
        if originalCount == 0 {
            guard bitCount == 0, symbolCount == 0, packed.isEmpty else { throw .corruptedCompressedData }
            return []
        }
        guard symbolCount > 0, bitCount > 0 else { throw .corruptedCompressedData }

        var frequencies: [Character: Int] = [:]
        var total = 0
        for index in 0..<symbolCount {
            let offset = 10 + index * 5
            let symbol = character(for: input[offset])
            let count = try readUInt32(input, at: offset + 1)
            guard count > 0, frequencies[symbol] == nil,
                  count <= originalCount - total else { throw .corruptedCompressedData }
            frequencies[symbol] = count
            total += count
        }
        guard total == originalCount else { throw .corruptedCompressedData }
        let archive = HuffmanArchive(packedBytes: packed, bitCount: Int(bitCount), frequencies: frequencies)
        let mapped = try HuffmanCoding.decompressArchive(archive)
        var output: [UInt8] = []
        output.reserveCapacity(total)
        for scalar in mapped.unicodeScalars {
            guard (0xE000...0xE0FF).contains(scalar.value) else { throw .corruptedCompressedData }
            output.append(UInt8(scalar.value - 0xE000))
        }
        guard output.count == total else { throw .corruptedCompressedData }
        return output
    }

    private static func encodeLZW(_ input: [UInt8]) throws(SwiftCryptError) -> [UInt8] {
        let codes = LZW.compressBytes(input)
        var result: [UInt8] = []
        result.reserveCapacity(8 + codes.count * 4)
        appendUInt32(UInt32(input.count), to: &result)
        appendUInt32(UInt32(codes.count), to: &result)
        for code in codes {
            guard let value = UInt32(exactly: code) else { throw .invalidCompressionParameters }
            appendUInt32(value, to: &result)
        }
        return result
    }

    private static func decodeLZW(_ input: [UInt8]) throws(SwiftCryptError) -> [UInt8] {
        guard input.count >= 8 else { throw .corruptedCompressedData }
        let originalCount = try readUInt32(input, at: 0)
        let codeCount = try readUInt32(input, at: 4)
        guard originalCount <= CompressionMode.maxInputByteCount,
              codeCount <= originalCount,
              input.count == 8 + codeCount * 4 else { throw .corruptedCompressedData }
        var codes: [Int] = []
        codes.reserveCapacity(Int(codeCount))
        for index in 0..<Int(codeCount) {
            codes.append(try readUInt32(input, at: 8 + index * 4))
        }
        let output = try LZW.decompressBytesThrowing(codes, maxOutputByteCount: Int(originalCount))
        guard output.count == originalCount else { throw .corruptedCompressedData }
        return output
    }

    private static func appendUInt32(_ value: UInt32, to output: inout [UInt8]) {
        output.append(UInt8(truncatingIfNeeded: value >> 24))
        output.append(UInt8(truncatingIfNeeded: value >> 16))
        output.append(UInt8(truncatingIfNeeded: value >> 8))
        output.append(UInt8(truncatingIfNeeded: value))
    }

    private static func readUInt32(_ input: [UInt8], at offset: Int) throws(SwiftCryptError) -> Int {
        guard offset >= 0, offset <= input.count - 4 else { throw .corruptedCompressedData }
        return Int(input[offset]) << 24 | Int(input[offset + 1]) << 16
            | Int(input[offset + 2]) << 8 | Int(input[offset + 3])
    }
}
