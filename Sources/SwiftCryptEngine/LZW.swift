import Foundation

/// Lossless dictionary-based Lempel-Ziv-Welch (LZW) compression operating over UTF-8 byte streams.
public struct LZW: Sendable {

    /// Compresses a borrowed `Span<UInt8>` byte buffer into LZW integer codes.
    @available(anyAppleOS 26.0, *)
    public static func compress(_ span: Span<UInt8>) -> [Int] {
        compressCore(byteCount: span.count) { span[$0] }
    }

    /// Compresses any byte collection into an array of LZW integer codes.
    public static func compressBytes(_ bytes: some Collection<UInt8>) -> [Int] {
        let input = Array(bytes)
        return compressCore(byteCount: input.count) { input[$0] }
    }

    /// Compresses a UTF-8 `String` (including Unicode, emojis, and CRLF sequences) into LZW integer codes.
    public static func compress(_ uncompressed: String) -> [Int] {
        if #available(anyAppleOS 26.0, *) {
            return compress(uncompressed.utf8Span.span)
        } else {
            return compressBytes(uncompressed.utf8)
        }
    }

    /// Decompresses an array of LZW integer codes into raw bytes, throwing a typed `SwiftCryptError` if corrupted.
    public static func decompressBytesThrowing(
        _ compressed: [Int],
        maxOutputByteCount: Int = Int.max
    ) throws(SwiftCryptError) -> [UInt8] {
        guard maxOutputByteCount >= 0 else { throw .corruptedCompressedData }
        guard let firstCode = compressed.first else { return [] }

        var dictionary = initialDecodeDictionary()
        guard var previousEntry = dictionary[firstCode] else {
            throw .corruptedCompressedData
        }
        guard previousEntry.count <= maxOutputByteCount else { throw .corruptedCompressedData }

        var outputBytes = previousEntry
        if compressed.count <= Int.max / 2 {
            outputBytes.reserveCapacity(min(maxOutputByteCount, compressed.count * 2))
        }

        var nextCode = 256
        for code in compressed.dropFirst() {
            let entry: [UInt8]
            if let existing = dictionary[code] {
                entry = existing
            } else if code == nextCode, let firstByte = previousEntry.first {
                // Classic KwKwK special case where an entry is referenced immediately upon creation.
                var synthesized = previousEntry
                synthesized.append(firstByte)
                entry = synthesized
            } else {
                throw .corruptedCompressedData
            }

            guard entry.count <= maxOutputByteCount - outputBytes.count else {
                throw .corruptedCompressedData
            }
            outputBytes.append(contentsOf: entry)

            if let firstEntryByte = entry.first {
                var newSequence = previousEntry
                newSequence.append(firstEntryByte)
                dictionary[nextCode] = newSequence
                nextCode += 1
            }

            previousEntry = entry
        }

        return outputBytes
    }

    /// Decompresses an array of LZW integer codes into raw bytes, returning `nil` on corrupted data.
    public static func decompressBytes(_ compressed: [Int]) -> [UInt8]? {
        try? decompressBytesThrowing(compressed)
    }

    /// Decompresses an array of LZW integer codes back to a validated UTF-8 `String` with Swift 6 typed throws.
    public static func decompressThrowing(_ compressed: [Int]) throws(SwiftCryptError) -> String {
        let bytes = try decompressBytesThrowing(compressed)
        guard let decoded = String(validating: bytes, as: UTF8.self) else {
            throw .invalidUTF8Data
        }
        return decoded
    }

    /// Decompresses an array of LZW integer codes back to a `String`, returning `nil` if corrupted or invalid UTF-8.
    public static func decompress(_ compressed: [Int]) -> String? {
        try? decompressThrowing(compressed)
    }

    /// Computes bit-level and byte-level compression metrics for `text` using the minimum fixed code bit-width.
    public static func stats(for text: String) -> CompressionStats {
        guard !text.isEmpty else {
            return CompressionStats(originalBits: 0, compressedBits: 0)
        }
        let codes = compress(text)
        let maxCode = codes.max() ?? 0
        // Standard LZW codes start at 9 bits once dictionary grows past 256 entries (minimum 8 bits).
        let bitsPerCode = max(9, Int.bitWidth - maxCode.leadingZeroBitCount)
        return CompressionStats(
            originalBits: text.utf8.count * 8,
            compressedBits: codes.count * bitsPerCode
        )
    }

    // MARK: - Dictionary Encoding

    /// Stores each new phrase as a transition from an existing phrase code and one byte.
    /// This avoids copying a growing byte array for every candidate phrase.
    private struct Transition: Hashable {
        let prefixCode: Int
        let nextByte: UInt8
    }

    private static func compressCore(byteCount: Int, byteAt: (Int) -> UInt8) -> [Int] {
        guard byteCount > 0 else { return [] }

        var transitions: [Transition: Int] = [:]
        transitions.reserveCapacity(min(byteCount, 4096))
        var result: [Int] = []
        result.reserveCapacity(min(byteCount, 4096))
        var currentCode = Int(byteAt(0))
        var nextCode = 256

        for index in 1..<byteCount {
            let byte = byteAt(index)
            let transition = Transition(prefixCode: currentCode, nextByte: byte)
            if let existingCode = transitions[transition] {
                currentCode = existingCode
            } else {
                result.append(currentCode)
                transitions[transition] = nextCode
                nextCode += 1
                currentCode = Int(byte)
            }
        }
        result.append(currentCode)
        return result
    }

    // MARK: - Initial Byte Tables

    private static func initialDecodeDictionary() -> [Int: [UInt8]] {
        var dictionary: [Int: [UInt8]] = [:]
        dictionary.reserveCapacity(512)
        for byteValue in 0..<256 {
            dictionary[byteValue] = [UInt8(byteValue)]
        }
        return dictionary
    }
}
