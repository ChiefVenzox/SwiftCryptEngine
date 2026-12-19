/// Authenticated metadata from an existing SCL1/SCL2 envelope.
public struct LabRecipe: Sendable, Equatable, CustomStringConvertible {
    public enum Step: UInt8, CaseIterable, Sendable {
        case reverse = 1
        case rotate1 = 2
        case swapNibbles = 3
        case xorA5 = 4
        case triplet128 = 5

        public var name: String {
            switch self {
            case .reverse: "reverse"
            case .rotate1: "rotate1"
            case .swapNibbles: "swap-nibbles"
            case .xorA5: "xor-a5"
            case .triplet128: "triplet128"
            }
        }
    }

    public let steps: [Step]

    fileprivate init?(steps: [Step]) {
        guard (1...3).contains(steps.count), Set(steps).count == steps.count else { return nil }
        self.steps = steps
    }

    public var description: String { steps.map(\.name).joined(separator: ",") }

    fileprivate func decode(_ bytes: inout [UInt8]) {
        for step in steps.reversed() { Self.undo(&bytes, step: step) }
    }

    private static func undo(_ bytes: inout [UInt8], step: Step) {
        switch step {
        case .reverse:
            bytes.reverse()
        case .rotate1:
            for index in bytes.indices {
                let byte = bytes[index]
                bytes[index] = byte >> 1 | byte << 7
            }
        case .swapNibbles:
            for index in bytes.indices {
                let byte = bytes[index]
                bytes[index] = byte << 4 | byte >> 4
            }
        case .xorA5:
            for index in bytes.indices { bytes[index] ^= 0xA5 }
        case .triplet128:
            undoTriplets(&bytes)
        }
    }

    // Legacy byte layout uses groups of three bits restarted at each 16-byte boundary.
    private static func undoTriplets(_ bytes: inout [UInt8]) {
        let table: [UInt8] = [7, 4, 1, 6, 3, 0, 5, 2]
        var blockStart = 0
        while blockStart < bytes.count {
            let blockEnd = min(blockStart + 16, bytes.count)
            let tripletCount = (blockEnd - blockStart) * 8 / 3
            for group in 0..<tripletCount {
                let bitOffset = group * 3
                let byteIndex = blockStart + bitOffset / 8
                let shift = 13 - bitOffset % 8
                let nextIndex = byteIndex + 1
                let window = UInt16(bytes[byteIndex]) << 8
                    | (nextIndex < blockEnd ? UInt16(bytes[nextIndex]) : 0)
                let mask = UInt16(7) << shift
                let value = Int((window & mask) >> shift)
                let changed = (window & ~mask) | UInt16(table[value]) << shift
                bytes[byteIndex] = UInt8(truncatingIfNeeded: changed >> 8)
                if nextIndex < blockEnd { bytes[nextIndex] = UInt8(truncatingIfNeeded: changed) }
            }
            blockStart = blockEnd
        }
    }
}

/// Read-only migration support. Authenticates the legacy header and associated
/// data before reversing any encoding or decompressing the payload.
public enum LabCipher: Sendable {
    private static let legacyMagic: [UInt8] = Array("SCL1".utf8)
    private static let compressedMagic: [UInt8] = Array("SCL2".utf8)

    public static func open(
        envelope: some Collection<UInt8>,
        key: some Collection<UInt8>,
        associatedData: some Collection<UInt8> = []
    ) throws(SwiftCryptError) -> (plaintext: [UInt8], recipe: LabRecipe) {
        let opened = try openWithMetadata(envelope: envelope, key: key, associatedData: associatedData)
        return (opened.plaintext, opened.recipe)
    }

    /// Opens either lab format and returns its authenticated compression selection as well.
    public static func openWithMetadata(
        envelope: some Collection<UInt8>,
        key: some Collection<UInt8>,
        associatedData: some Collection<UInt8> = []
    ) throws(SwiftCryptError) -> (plaintext: [UInt8], recipe: LabRecipe, compression: CompressionMode) {
        let bytes = Array(envelope)
        guard bytes.count >= 5 + 1 + AsconAEAD.nonceByteCount + AsconAEAD.tagByteCount,
              Array(bytes.prefix(4)) == legacyMagic || Array(bytes.prefix(4)) == compressedMagic else {
            throw .malformedEnvelope
        }
        let isCompressed = Array(bytes.prefix(4)) == compressedMagic
        let count = Int(bytes[4])
        guard (1...3).contains(count),
              bytes.count >= 5 + count + (isCompressed ? 1 : 0)
                + AsconAEAD.nonceByteCount + AsconAEAD.tagByteCount else {
            throw .malformedEnvelope
        }
        let steps = bytes[5..<(5 + count)].compactMap(LabRecipe.Step.init(rawValue:))
        guard steps.count == count,
              let recipe = LabRecipe(steps: steps) else { throw .malformedEnvelope }
        let compression: CompressionMode
        if isCompressed {
            guard let selected = CompressionMode(rawValue: bytes[5 + count]), selected != .none else {
                throw .malformedEnvelope
            }
            compression = selected
        } else {
            compression = .none
        }
        let headerEnd = 5 + count + (isCompressed ? 1 : 0)
        let header = Array(bytes[..<headerEnd])
        let box = try AsconAEAD.SealedBox(combined: bytes[headerEnd...])
        let aad = authenticatedData(header: header, context: Array(associatedData))
        var transformed = try AsconAEAD.open(box, key: key, associatedData: aad)
        recipe.decode(&transformed)
        let plaintext = try PreEncryptionCompression.decompress(transformed, mode: compression)
        return (plaintext, recipe, compression)
    }

    private static func authenticatedData(header: [UInt8], context: [UInt8]) -> [UInt8] {
        var aad = header
        let length = UInt64(context.count)
        for shift in stride(from: 56, through: 0, by: -8) {
            aad.append(UInt8(truncatingIfNeeded: length >> shift))
        }
        aad.append(contentsOf: context)
        return aad
    }
}
