import Foundation

/// Self-contained, bit-packed Huffman compressed payload that can be transmitted or decoded independently.
public struct HuffmanArchive: Sendable, Equatable {
    /// Bit-packed Huffman bitstream (8 variable-length prefix bits per `UInt8` byte, MSB-first).
    public let packedBytes: [UInt8]
    /// Exact number of valid Huffman bits stored in `packedBytes` (excluding trailing zero-padding bits).
    public let bitCount: Int
    /// Character frequency table used to deterministically reconstruct the canonical Huffman tree.
    public let frequencies: [Character: Int]

    public init(packedBytes: [UInt8], bitCount: Int, frequencies: [Character: Int]) {
        self.packedBytes = packedBytes
        self.bitCount = bitCount
        self.frequencies = frequencies
    }
}

/// Optimal prefix-tree lossless data compression using deterministic Huffman Coding.
public final class HuffmanCoding {

    /// Immutable, value-type Huffman tree representation safe across concurrency domains.
    indirect enum TreeNode: Sendable, Equatable {
        case leaf(character: Character, frequency: Int)
        case branch(frequency: Int, minCharacter: Character, left: TreeNode, right: TreeNode?)

        var frequency: Int {
            switch self {
            case .leaf(_, let frequency), .branch(let frequency, _, _, _):
                return frequency
            }
        }

        var minCharacter: Character {
            switch self {
            case .leaf(let character, _):
                return character
            case .branch(_, let minCharacter, _, _):
                return minCharacter
            }
        }

        /// Strict total ordering: lowest frequency first, breaking ties deterministically by smallest character.
        static func precedes(_ lhs: TreeNode, _ rhs: TreeNode) -> Bool {
            if lhs.frequency != rhs.frequency {
                return lhs.frequency < rhs.frequency
            }
            return lhs.minCharacter < rhs.minCharacter
        }
    }

    private var root: TreeNode?
    private var encodingTable: [Character: String] = [:]

    public init() {}

    /// Builds a deterministic Huffman Tree and prefix code table from `text`.
    public func buildTree(from text: String) {
        guard !text.isEmpty else {
            self.root = nil
            self.encodingTable.removeAll()
            return
        }

        var frequencies: [Character: Int] = [:]
        for char in text {
            frequencies[char, default: 0] += 1
        }
        buildTree(fromFrequencies: frequencies)
    }

    /// Builds a deterministic Huffman Tree and prefix code table directly from character frequencies.
    public func buildTree(fromFrequencies frequencies: [Character: Int]) {
        let positiveFrequencies = frequencies.filter { $0.value > 0 }
        guard !positiveFrequencies.isEmpty else {
            self.root = nil
            self.encodingTable.removeAll()
            return
        }

        var nodes = positiveFrequencies.map { TreeNode.leaf(character: $0.key, frequency: $0.value) }
        nodes.sort(by: TreeNode.precedes)

        if nodes.count == 1 {
            // Single unique character edge case: wrap leaf under a single-branch root so it receives code "0".
            let onlyLeaf = nodes[0]
            self.root = .branch(
                frequency: onlyLeaf.frequency,
                minCharacter: onlyLeaf.minCharacter,
                left: onlyLeaf,
                right: nil
            )
        } else {
            while nodes.count > 1 {
                nodes.sort(by: TreeNode.precedes)
                let left = nodes.removeFirst()
                let right = nodes.removeFirst()
                let (combinedFrequency, overflow) = left.frequency.addingReportingOverflow(right.frequency)
                guard !overflow else {
                    self.root = nil
                    self.encodingTable.removeAll()
                    return
                }
                let parent = TreeNode.branch(
                    frequency: combinedFrequency,
                    minCharacter: min(left.minCharacter, right.minCharacter),
                    left: left,
                    right: right
                )
                nodes.append(parent)
            }
            self.root = nodes.first
        }

        self.encodingTable.removeAll(keepingCapacity: true)
        buildEncodingTable(node: self.root, currentCode: "")
    }

    private func buildEncodingTable(node: TreeNode?, currentCode: String) {
        guard let node else { return }

        switch node {
        case .leaf(let character, _):
            encodingTable[character] = currentCode.isEmpty ? "0" : currentCode
        case .branch(_, _, let left, let right):
            buildEncodingTable(node: left, currentCode: currentCode + "0")
            if let right {
                buildEncodingTable(node: right, currentCode: currentCode + "1")
            }
        }
    }

    /// Compresses `text` into a `'0'`/`'1'` bit-string representation.
    ///
    /// Automatically builds or refreshes the Huffman tree if it has not been initialized
    /// or does not cover all characters in `text`.
    public func compress(_ text: String) -> String {
        guard !text.isEmpty else { return "" }

        if encodingTable.isEmpty || text.contains(where: { encodingTable[$0] == nil }) {
            buildTree(from: text)
        }

        var result = ""
        result.reserveCapacity(text.count * 2)
        for char in text {
            if let code = encodingTable[char] {
                result += code
            }
        }
        return result
    }

    /// Decompresses a `'0'`/`'1'` binary string back to the original text, returning `""` on invalid input.
    public func decompress(_ binaryText: String) -> String {
        (try? decompressThrowing(binaryText)) ?? ""
    }

    /// Decompresses a `'0'`/`'1'` binary string with strict bitstream validation and Swift 6 typed throws.
    public func decompressThrowing(_ binaryText: String) throws(SwiftCryptError) -> String {
        guard !binaryText.isEmpty else { return "" }
        guard let root = self.root else { throw .emptyHuffmanTree }

        var result = ""
        var currentNode = root

        for bit in binaryText {
            switch currentNode {
            case .leaf:
                throw .corruptedCompressedData
            case .branch(_, _, let left, let right):
                if bit == "0" {
                    currentNode = left
                } else if bit == "1" {
                    guard let right else {
                        throw .corruptedCompressedData
                    }
                    currentNode = right
                } else {
                    throw .invalidBitstream(bit)
                }
            }

            if case .leaf(let character, _) = currentNode {
                result.append(character)
                currentNode = root
            }
        }

        // Ensure no trailing partial prefix bits were left unconsumed.
        if currentNode != root {
            throw .corruptedCompressedData
        }

        return result
    }

    /// Returns the active character-to-bit-code lookup table.
    public func getEncodingTable() -> [Character: String] {
        encodingTable
    }

    /// Computes bit-level and byte-level compression metrics for `text`.
    public func stats(for text: String) -> CompressionStats {
        guard !text.isEmpty else {
            return CompressionStats(originalBits: 0, compressedBits: 0)
        }
        let bitString = compress(text)
        return CompressionStats(
            originalBits: text.utf8.count * 8,
            compressedBits: bitString.count
        )
    }

    // MARK: - Self-Contained Bit-Packed Binary Archive API

    /// Compresses `text` into a self-contained, bit-packed `HuffmanArchive` (8 bits per `UInt8` byte).
    public static func compressToArchive(_ text: String) -> HuffmanArchive {
        guard !text.isEmpty else {
            return HuffmanArchive(packedBytes: [], bitCount: 0, frequencies: [:])
        }

        var frequencies: [Character: Int] = [:]
        for char in text {
            frequencies[char, default: 0] += 1
        }

        let coder = HuffmanCoding()
        coder.buildTree(fromFrequencies: frequencies)
        let bitString = coder.compress(text)

        let byteCount = (bitString.utf8.count + 7) / 8
        var packedBytes = [UInt8](repeating: 0, count: byteCount)

        for (bitIndex, bitByte) in bitString.utf8.enumerated() where bitByte == 49 { // '1' == 49
            let byteIndex = bitIndex / 8
            let bitOffset = 7 - (bitIndex % 8)
            packedBytes[byteIndex] |= (1 << bitOffset)
        }

        return HuffmanArchive(
            packedBytes: packedBytes,
            bitCount: bitString.utf8.count,
            frequencies: frequencies
        )
    }

    /// Decompresses a self-contained `HuffmanArchive` back into the original string.
    public static func decompressArchive(_ archive: HuffmanArchive) throws(SwiftCryptError) -> String {
        if archive.bitCount == 0 && archive.frequencies.isEmpty && archive.packedBytes.isEmpty {
            return ""
        }

        guard archive.bitCount > 0,
              !archive.frequencies.isEmpty else {
            throw .corruptedCompressedData
        }

        let requiredByteCount = (archive.bitCount - 1) / 8 + 1
        guard archive.packedBytes.count == requiredByteCount else {
            throw .corruptedCompressedData
        }
        let validBitsInLastByte = archive.bitCount % 8
        if validBitsInLastByte != 0 {
            let paddingMask = UInt8((1 << (8 - validBitsInLastByte)) - 1)
            guard let lastByte = archive.packedBytes.last,
                  lastByte & paddingMask == 0 else {
                throw .corruptedCompressedData
            }
        }

        // Every decoded character consumes at least one bit. Reject impossible
        // frequency tables before building a tree from untrusted metadata.
        var totalFrequency = 0
        for frequency in archive.frequencies.values {
            guard frequency > 0, frequency <= archive.bitCount - totalFrequency else {
                throw .corruptedCompressedData
            }
            totalFrequency += frequency
        }

        let coder = HuffmanCoding()
        coder.buildTree(fromFrequencies: archive.frequencies)

        var bitBytes: [UInt8] = []
        bitBytes.reserveCapacity(archive.bitCount)

        for bitIndex in 0..<archive.bitCount {
            let byteIndex = bitIndex / 8
            let bitOffset = 7 - (bitIndex % 8)
            let isOne = (archive.packedBytes[byteIndex] & (1 << bitOffset)) != 0
            bitBytes.append(isOne ? 49 : 48) // '1' or '0'
        }

        let bitString = String(decoding: bitBytes, as: UTF8.self)
        let decoded = try coder.decompressThrowing(bitString)
        guard decoded.count == totalFrequency else {
            throw .corruptedCompressedData
        }

        var decodedFrequencies: [Character: Int] = [:]
        for character in decoded {
            decodedFrequencies[character, default: 0] += 1
        }
        guard decodedFrequencies == archive.frequencies else {
            throw .corruptedCompressedData
        }
        return decoded
    }
}
