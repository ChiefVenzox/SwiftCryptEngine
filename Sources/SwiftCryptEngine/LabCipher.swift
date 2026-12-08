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

/// Experimental SCL1 envelope: magic || step count || steps || nonce || ciphertext || tag.
/// Uses Ascon-AEAD128 directly; it does not use SHA-256, HKDF, or prime-factor arithmetic.
/// The recipe and caller AAD are authenticated before any plaintext is returned.
public enum LabCipher: Sendable {
    private static let magic: [UInt8] = Array("SCL1".utf8)

    public static func seal(
        plaintext: some Collection<UInt8>,
        key: some Collection<UInt8>,
        recipe: LabRecipe,
        associatedData: some Collection<UInt8> = []
    ) throws(SwiftCryptError) -> [UInt8] {
        let header = magic + [UInt8(recipe.steps.count)] + recipe.steps.map(\.rawValue)
        let aad = authenticatedData(header: header, context: Array(associatedData))
        let box = try AsconAEAD.seal(
            plaintext: recipe.apply(to: Array(plaintext)),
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
        let bytes = Array(envelope)
        guard bytes.count >= 5 + 1 + AsconAEAD.nonceByteCount + AsconAEAD.tagByteCount,
              Array(bytes.prefix(4)) == magic else { throw .malformedEnvelope }
        let count = Int(bytes[4])
        guard (1...3).contains(count),
              bytes.count >= 5 + count + AsconAEAD.nonceByteCount + AsconAEAD.tagByteCount else {
            throw .malformedEnvelope
        }
        let steps = bytes[5..<(5 + count)].compactMap(LabRecipe.Step.init(rawValue:))
        guard steps.count == count,
              let recipe = try? LabRecipe(steps: steps) else { throw .malformedEnvelope }
        let header = Array(bytes[..<(5 + count)])
        let box = try AsconAEAD.SealedBox(combined: bytes[(5 + count)...])
        let aad = authenticatedData(header: header, context: Array(associatedData))
        let transformed = try AsconAEAD.open(box, key: key, associatedData: aad)
        return (recipe.undo(on: transformed), recipe)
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
