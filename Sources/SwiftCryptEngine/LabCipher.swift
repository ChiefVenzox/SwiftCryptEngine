import Foundation

/// A bounded, reversible composition for experiments. These steps add no cryptographic strength.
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

        fileprivate init?(name: String) {
            guard let step = Self.allCases.first(where: { $0.name == name }) else { return nil }
            self = step
        }
    }

    public let steps: [Step]

    public init(steps: [Step]) throws(SwiftCryptError) {
        guard (1...3).contains(steps.count), Set(steps.map(\.rawValue)).count == steps.count else {
            throw .invalidLabRecipe
        }
        self.steps = steps
    }

    /// Strict comma-separated format also accepted from Foundation Models.
    public init(specification: String) throws(SwiftCryptError) {
        guard specification.utf8.count <= 64 else { throw .invalidLabRecipe }
        let names = specification.split(separator: ",", omittingEmptySubsequences: false)
        let parsed = names.compactMap { Step(name: String($0).trimmingCharacters(in: .whitespacesAndNewlines)) }
        guard parsed.count == names.count else { throw .invalidLabRecipe }
        try self.init(steps: parsed)
    }

    public var description: String { steps.map(\.name).joined(separator: ",") }

    /// Applies the recipe in place. These reversible steps do not provide encryption.
    public func encode(_ bytes: inout [UInt8]) {
        for step in steps { Self.transform(&bytes, step: step, inverse: false) }
    }

    /// Reverses the recipe in place, after the envelope has been authenticated.
    public func decode(_ bytes: inout [UInt8]) {
        for step in steps.reversed() { Self.transform(&bytes, step: step, inverse: true) }
    }

    private static func transform(_ bytes: inout [UInt8], step: Step, inverse: Bool) {
        switch step {
        case .reverse:
            bytes.reverse()
        case .rotate1:
            for index in bytes.indices {
                let byte = bytes[index]
                bytes[index] = inverse ? (byte >> 1 | byte << 7) : (byte << 1 | byte >> 7)
            }
        case .swapNibbles:
            for index in bytes.indices {
                let byte = bytes[index]
                bytes[index] = byte << 4 | byte >> 4
            }
        case .xorA5:
            for index in bytes.indices { bytes[index] ^= 0xA5 }
        case .triplet128:
            LabTriplet128.transform(&bytes, inverse: inverse)
        }
    }
}

/// A reversible 3-bit substitution over successive 128-bit windows.
/// The lookup tables implement y = (5x + 5) mod 8 and its inverse.
/// In particular, encoding 111 yields 000; decoding 000 yields 111.
/// This is an experimental encoding step, not a cryptographic primitive.
private enum LabTriplet128 {
    private static let encodeTable: [UInt8] = [5, 2, 7, 4, 1, 6, 3, 0]
    private static let decodeTable: [UInt8] = [7, 4, 1, 6, 3, 0, 5, 2]

    static func transform(_ bytes: inout [UInt8], inverse: Bool) {
        let table = inverse ? decodeTable : encodeTable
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

/// Experimental SCL1 (uncompressed) or SCL2 (compressed) envelope.
/// Uses Ascon-AEAD128 directly; it does not use SHA-256, HKDF, or prime-factor arithmetic.
/// The recipe, compression mode, and caller AAD are authenticated before any plaintext is returned.
public enum LabCipher: Sendable {
    private static let legacyMagic: [UInt8] = Array("SCL1".utf8)
    private static let compressedMagic: [UInt8] = Array("SCL2".utf8)

    public static func seal(
        plaintext: some Collection<UInt8>,
        key: some Collection<UInt8>,
        recipe: LabRecipe,
        associatedData: some Collection<UInt8> = [],
        compression: CompressionMode = .none
    ) throws(SwiftCryptError) -> [UInt8] {
        var compressed = try PreEncryptionCompression.compress(Array(plaintext), mode: compression)
        var header = (compression == .none ? legacyMagic : compressedMagic)
            + [UInt8(recipe.steps.count)] + recipe.steps.map(\.rawValue)
        if compression != .none { header.append(compression.rawValue) }
        let aad = authenticatedData(header: header, context: Array(associatedData))
        recipe.encode(&compressed)
        let box = try AsconAEAD.seal(
            plaintext: compressed,
            key: key,
            associatedData: aad
        )
        return header + box.combined
    }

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
              let recipe = try? LabRecipe(steps: steps) else { throw .malformedEnvelope }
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
