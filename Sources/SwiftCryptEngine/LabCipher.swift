import Foundation

/// A bounded, reversible composition for experiments. These steps add no cryptographic strength.
public struct LabRecipe: Sendable, Equatable, CustomStringConvertible {
    public enum Step: UInt8, CaseIterable, Sendable {
        case reverse = 1
        case rotate1 = 2
        case swapNibbles = 3
        case xorA5 = 4

        public var name: String {
            switch self {
            case .reverse: "reverse"
            case .rotate1: "rotate1"
            case .swapNibbles: "swap-nibbles"
            case .xorA5: "xor-a5"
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

    fileprivate func apply(to input: [UInt8]) -> [UInt8] {
        steps.reduce(input) { bytes, step in Self.transform(bytes, step: step, inverse: false) }
    }

    fileprivate func undo(on input: [UInt8]) -> [UInt8] {
        steps.reversed().reduce(input) { bytes, step in Self.transform(bytes, step: step, inverse: true) }
    }

    private static func transform(_ input: [UInt8], step: Step, inverse: Bool) -> [UInt8] {
        switch step {
        case .reverse:
            return Array(input.reversed())
        case .rotate1:
            return input.map { inverse ? ($0 >> 1 | $0 << 7) : ($0 << 1 | $0 >> 7) }
        case .swapNibbles:
            return input.map { $0 << 4 | $0 >> 4 }
        case .xorA5:
            return input.map { $0 ^ 0xA5 }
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
        let compressed = try PreEncryptionCompression.compress(Array(plaintext), mode: compression)
        var header = (compression == .none ? legacyMagic : compressedMagic)
            + [UInt8(recipe.steps.count)] + recipe.steps.map(\.rawValue)
        if compression != .none { header.append(compression.rawValue) }
        let aad = authenticatedData(header: header, context: Array(associatedData))
        let box = try AsconAEAD.seal(
            plaintext: recipe.apply(to: compressed),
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
        let transformed = try AsconAEAD.open(box, key: key, associatedData: aad)
        let plaintext = try PreEncryptionCompression.decompress(recipe.undo(on: transformed), mode: compression)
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
