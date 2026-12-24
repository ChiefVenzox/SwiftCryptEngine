import Foundation

/// Semantic role of a structured context payload exchanged with an LLM.
public enum ContextContentRole: UInt8, CaseIterable, Sendable, Hashable {
    case unspecified = 0
    case system = 1
    case user = 2
    case assistant = 3
    case tool = 4
    case schema = 5
    case document = 6

    public var name: String {
        switch self {
        case .unspecified: "unspecified"
        case .system: "system"
        case .user: "user"
        case .assistant: "assistant"
        case .tool: "tool"
        case .schema: "schema"
        case .document: "document"
        }
    }

    init?(name: String) {
        guard let role = Self.allCases.first(where: { $0.name == name }) else { return nil }
        self = role
    }
}

/// Bounded key/value tag stored in an understanding envelope.
public struct UnderstandingTag: Sendable, Equatable, Hashable {
    public let key: String
    public let value: String

    public init(key: String, value: String) throws(SwiftCryptError) {
        try UnderstandingEngine.validateTag(key: key, value: value)
        self.key = key
        self.value = value
    }
}

/// Typed metadata carried by a versioned understanding envelope.
public struct UnderstandingMetadata: Sendable, Equatable {
    /// Conversation or document role associated with the payload.
    public var role: ContextContentRole
    /// Optional schema identifier. Empty means unspecified.
    public var schema: String
    /// Optional context tags. Keys must be unique.
    public var tags: [UnderstandingTag]
    /// Codec stored in the envelope. `nil` during encoding asks `AIOptimizer` to choose.
    public var compression: CompressionMode?

    public init(
        role: ContextContentRole = .unspecified,
        schema: String = "",
        tags: [UnderstandingTag] = [],
        compression: CompressionMode? = nil
    ) {
        self.role = role
        self.schema = schema
        self.tags = tags
        self.compression = compression
    }
}

/// Result of encoding a payload into a self-describing understanding envelope.
public struct UnderstandingEncodeResult: Sendable, Equatable {
    /// Compact binary envelope, including the SHA-256 integrity digest.
    public let binaryEnvelope: [UInt8]
    /// LLM-friendly text wrapper around the same binary envelope.
    public let textEnvelope: String
    /// Metadata with the resolved compression mode.
    public let metadata: UnderstandingMetadata
    /// Optimizer metrics for the payload codec choice.
    public let metrics: OptimizationMetrics
}

/// Result of decoding and verifying an understanding envelope.
public struct UnderstandingDecodeResult: Sendable, Equatable {
    /// Exact original payload bytes.
    public let payload: [UInt8]
    /// UTF-8 view of `payload` when the bytes are valid UTF-8.
    public let utf8Text: String?
    /// Metadata recovered from the envelope, including the stored codec.
    public let metadata: UnderstandingMetadata
    /// Wire-format version.
    public let version: UInt8
    /// Lowercase hex SHA-256 digest stored in the envelope.
    public let digestHex: String
}

/// Deterministic, lossless encode/decode engine for LLM context payloads.
///
/// Envelopes are integrity-checked with SHA-256. They are not encrypted or authenticated
/// against a secret key. Compression remains independent of encryption.
public enum UnderstandingEngine: Sendable {
    /// 4-byte ASCII magic header `"SCUE"`.
    public static let magicBytes: [UInt8] = [0x53, 0x43, 0x55, 0x45]
    /// Current understanding-envelope wire version.
    public static let currentVersion: UInt8 = 1
    /// Maximum original payload length accepted by the engine.
    public static let maxPayloadByteCount = CompressionMode.maxInputByteCount
    /// Maximum schema identifier length in UTF-8 bytes.
    public static let maxSchemaByteCount = 128
    /// Maximum number of context tags.
    public static let maxTagCount = 16
    /// Maximum tag key length in UTF-8 bytes.
    public static let maxTagKeyByteCount = 32
    /// Maximum tag value length in UTF-8 bytes.
    public static let maxTagValueByteCount = 128
    /// Opening delimiter of the LLM-friendly text representation.
    public static let textBeginDelimiter = "-----BEGIN SCUE ENVELOPE-----"
    /// Closing delimiter of the LLM-friendly text representation.
    public static let textEndDelimiter = "-----END SCUE ENVELOPE-----"

    private static let digestByteCount = 32
    private static let utf8Flag: UInt8 = 0x01
    private static let reservedFlagMask: UInt8 = 0xFE
    private static let minimumEnvelopeByteCount = 4 + 1 + 1 + 1 + 1 + 2 + 1 + 4 + 4 + digestByteCount
    private static let maxHeaderByteCount =
        minimumEnvelopeByteCount - digestByteCount
        + maxSchemaByteCount
        + maxTagCount * (1 + maxTagKeyByteCount + 2 + maxTagValueByteCount)
    /// Maximum accepted binary envelope length, including compressed-payload expansion.
    public static let maxEnvelopeByteCount = maxHeaderByteCount + (8 * maxPayloadByteCount) + digestByteCount

    /// Encodes `payload` into a binary envelope, choosing a codec automatically unless metadata specifies one.
    public static func encode(
        payload: some Collection<UInt8>,
        metadata: UnderstandingMetadata = UnderstandingMetadata(),
        optimizerConfiguration: AIOptimizerConfiguration = .default
    ) throws(SwiftCryptError) -> UnderstandingEncodeResult {
        let bytes = Array(payload)
        guard bytes.count <= maxPayloadByteCount else { throw .oversizedPayload }
        try validateMetadata(metadata)

        let optimization: OptimizationResult
        if let explicit = metadata.compression {
            optimization = try AIOptimizer.apply(
                bytes,
                codec: explicit,
                configuration: optimizerConfiguration
            )
        } else {
            optimization = try AIOptimizer.optimize(bytes, configuration: optimizerConfiguration)
        }

        var resolved = metadata
        resolved.compression = optimization.metrics.chosenCodec
        let envelope = try serialize(
            payload: bytes,
            encodedPayload: optimization.encodedPayload,
            metadata: resolved
        )
        return UnderstandingEncodeResult(
            binaryEnvelope: envelope,
            textEnvelope: encodeText(envelope),
            metadata: resolved,
            metrics: optimization.metrics
        )
    }

    /// Encodes UTF-8 text and returns only the LLM-friendly envelope representation.
    public static func encodeText(
        _ text: String,
        metadata: UnderstandingMetadata = UnderstandingMetadata(),
        optimizerConfiguration: AIOptimizerConfiguration = .default
    ) throws(SwiftCryptError) -> String {
        try encode(
            payload: Array(text.utf8),
            metadata: metadata,
            optimizerConfiguration: optimizerConfiguration
        ).textEnvelope
    }

    /// Wraps a binary envelope in the canonical LLM-friendly text representation.
    public static func encodeText(_ binaryEnvelope: some Collection<UInt8>) -> String {
        let base64 = Data(binaryEnvelope).base64EncodedString()
        var lines = [textBeginDelimiter]
        var index = base64.startIndex
        while index < base64.endIndex {
            let next = base64.index(index, offsetBy: 76, limitedBy: base64.endIndex) ?? base64.endIndex
            lines.append(String(base64[index..<next]))
            index = next
        }
        lines.append(textEndDelimiter)
        return lines.joined(separator: "\n")
    }

    /// Decodes a compact binary understanding envelope after validating header, size, and SHA-256.
    public static func decode(
        _ envelope: some Collection<UInt8>
    ) throws(SwiftCryptError) -> UnderstandingDecodeResult {
        let bytes = Array(envelope)
        guard bytes.count <= maxEnvelopeByteCount else { throw .oversizedPayload }
        guard bytes.count >= minimumEnvelopeByteCount else { throw .truncatedUnderstandingEnvelope }
        guard Array(bytes.prefix(4)) == magicBytes else { throw .malformedUnderstandingEnvelope }

        let version = bytes[4]
        guard version == currentVersion else { throw .unsupportedUnderstandingVersion(version) }

        let parsed = try parseBody(bytes)
        let digestOffset = bytes.count - digestByteCount
        let expected = SHA256.hash(bytes[..<digestOffset])
        let actual = Array(bytes[digestOffset...])
        guard ConstantTime.equals(expected, actual) else { throw .checksumMismatch }

        let restored = try AIOptimizer.restore(
            parsed.encodedPayload,
            codec: parsed.compression,
            maxOutputByteCount: maxPayloadByteCount
        )
        guard restored.count == parsed.originalByteCount else { throw .malformedUnderstandingEnvelope }
        if parsed.claimsUTF8 {
            guard String(validating: restored, as: UTF8.self) != nil else {
                throw .malformedUnderstandingEnvelope
            }
        }

        var metadata = parsed.metadata
        metadata.compression = parsed.compression
        return UnderstandingDecodeResult(
            payload: restored,
            utf8Text: String(validating: restored, as: UTF8.self),
            metadata: metadata,
            version: version,
            digestHex: XORCipher.bytesToHex(actual)
        )
    }

    /// Decodes an LLM-friendly text envelope or a raw Base64 encoding of the binary envelope.
    public static func decodeText(_ text: String) throws(SwiftCryptError) -> UnderstandingDecodeResult {
        let normalized = text.replacingOccurrences(of: "\r\n", with: "\n")
        let trimmed = normalized.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { throw .truncatedUnderstandingEnvelope }
        guard trimmed.utf8.count <= maxTextByteCount else { throw .oversizedPayload }

        let base64Body: String
        if trimmed.hasPrefix(textBeginDelimiter) {
            base64Body = try extractTextBody(trimmed)
        } else {
            base64Body = trimmed
        }

        let compact = base64Body.filter { !$0.isWhitespace }
        guard let decoded = Data(base64Encoded: compact) else { throw .invalidBase64 }
        return try decode(decoded)
    }

    /// Concise machine-readable and LLM-readable description of the envelope schema.
    public static func schemaDescription() -> String {
        """
        SCUE understanding envelope, version \(currentVersion).
        This format is lossless and integrity-checked with SHA-256. It is not encryption.
        Binary layout, big-endian:
        - magic: 4 bytes ASCII SCUE
        - version: 1 byte, currently \(currentVersion)
        - flags: 1 byte, bit 0 set when the original payload is valid UTF-8
        - compression: 1 byte, 0=none, 1=huffman, 2=lzw
        - role: 1 byte, 0=unspecified, 1=system, 2=user, 3=assistant, 4=tool, 5=schema, 6=document
        - schema: UInt16 length followed by UTF-8 bytes, max \(maxSchemaByteCount)
        - tags: UInt8 count (max \(maxTagCount)), then key length/key/value length/value
        - original-bytes: UInt32
        - encoded-bytes: UInt32
        - payload: encoded-bytes of codec output
        - sha256: 32 bytes covering every preceding byte
        Text layout:
        - first line: \(textBeginDelimiter)
        - Base64 of the binary envelope, wrapped at 76 characters
        - last line: \(textEndDelimiter)
        Limits: payload <= \(maxPayloadByteCount) bytes; envelope <= \(maxEnvelopeByteCount) bytes.
        Decode rejects truncated input, unknown versions, checksum mismatches, and oversized payloads.
        """
    }

    /// LLM-readable summary of a decoded envelope. Does not include payload contents.
    public static func describe(_ result: UnderstandingDecodeResult) -> String {
        let compression = result.metadata.compression?.name ?? "none"
        let schema = result.metadata.schema.isEmpty ? "(none)" : result.metadata.schema
        let tags: String
        if result.metadata.tags.isEmpty {
            tags = "(none)"
        } else {
            tags = result.metadata.tags.map { "\($0.key)=\($0.value)" }.joined(separator: ",")
        }
        let utf8 = result.utf8Text == nil ? "no" : "yes"
        return """
        SCUE/\(result.version) role=\(result.metadata.role.name) schema=\(schema) compression=\(compression) bytes=\(result.payload.count) utf8=\(utf8) tags=\(tags) sha256=\(result.digestHex)
        """
    }

    // MARK: - Validation

    static func validateTag(key: String, value: String) throws(SwiftCryptError) {
        let keyBytes = Array(key.utf8)
        let valueBytes = Array(value.utf8)
        guard !keyBytes.isEmpty,
              keyBytes.count <= maxTagKeyByteCount,
              valueBytes.count <= maxTagValueByteCount,
              isSafeMetadata(keyBytes, allowEmpty: false),
              isSafeMetadata(valueBytes, allowEmpty: true) else {
            throw .invalidUnderstandingMetadata
        }
    }

    private static func validateMetadata(_ metadata: UnderstandingMetadata) throws(SwiftCryptError) {
        let schemaBytes = Array(metadata.schema.utf8)
        guard schemaBytes.count <= maxSchemaByteCount,
              isSafeMetadata(schemaBytes, allowEmpty: true),
              metadata.tags.count <= maxTagCount else {
            throw .invalidUnderstandingMetadata
        }
        var seen: Set<String> = []
        for tag in metadata.tags {
            try validateTag(key: tag.key, value: tag.value)
            guard seen.insert(tag.key).inserted else { throw .invalidUnderstandingMetadata }
        }
        if let compression = metadata.compression, CompressionMode(rawValue: compression.rawValue) == nil {
            throw .invalidUnderstandingMetadata
        }
    }

    private static func isSafeMetadata(_ bytes: [UInt8], allowEmpty: Bool) -> Bool {
        if bytes.isEmpty { return allowEmpty }
        for byte in bytes {
            if byte < 0x20 || byte == 0x7F { return false }
        }
        return String(validating: bytes, as: UTF8.self) != nil
    }

    // MARK: - Serialization

    private static func serialize(
        payload: [UInt8],
        encodedPayload: [UInt8],
        metadata: UnderstandingMetadata
    ) throws(SwiftCryptError) -> [UInt8] {
        guard let compression = metadata.compression else { throw .malformedUnderstandingEnvelope }
        let schemaBytes = Array(metadata.schema.utf8)
        guard schemaBytes.count <= maxSchemaByteCount,
              payload.count <= Int(UInt32.max),
              encodedPayload.count <= Int(UInt32.max) else {
            throw .invalidUnderstandingMetadata
        }

        var output: [UInt8] = []
        output.reserveCapacity(minimumEnvelopeByteCount + schemaBytes.count + encodedPayload.count)
        output.append(contentsOf: magicBytes)
        output.append(currentVersion)
        var flags: UInt8 = 0
        if String(validating: payload, as: UTF8.self) != nil {
            flags |= utf8Flag
        }
        output.append(flags)
        output.append(compression.rawValue)
        output.append(metadata.role.rawValue)
        appendUInt16(UInt16(schemaBytes.count), to: &output)
        output.append(contentsOf: schemaBytes)
        output.append(UInt8(metadata.tags.count))
        for tag in metadata.tags {
            let keyBytes = Array(tag.key.utf8)
            let valueBytes = Array(tag.value.utf8)
            output.append(UInt8(keyBytes.count))
            output.append(contentsOf: keyBytes)
            appendUInt16(UInt16(valueBytes.count), to: &output)
            output.append(contentsOf: valueBytes)
        }
        appendUInt32(UInt32(payload.count), to: &output)
        appendUInt32(UInt32(encodedPayload.count), to: &output)
        output.append(contentsOf: encodedPayload)
        output.append(contentsOf: SHA256.hash(output))
        guard output.count <= maxEnvelopeByteCount else { throw .oversizedPayload }
        return output
    }

    private struct ParsedEnvelope {
        let metadata: UnderstandingMetadata
        let compression: CompressionMode
        let originalByteCount: Int
        let encodedPayload: [UInt8]
        let claimsUTF8: Bool
    }

    private static func parseBody(_ bytes: [UInt8]) throws(SwiftCryptError) -> ParsedEnvelope {
        var offset = 5
        let flags = try readByte(bytes, at: &offset, limit: bytes.count - digestByteCount)
        guard flags & reservedFlagMask == 0 else { throw .malformedUnderstandingEnvelope }

        let compressionRaw = try readByte(bytes, at: &offset, limit: bytes.count - digestByteCount)
        guard let compression = CompressionMode(rawValue: compressionRaw) else {
            throw .malformedUnderstandingEnvelope
        }
        let roleRaw = try readByte(bytes, at: &offset, limit: bytes.count - digestByteCount)
        guard let role = ContextContentRole(rawValue: roleRaw) else {
            throw .malformedUnderstandingEnvelope
        }

        let schemaLength = try readUInt16(bytes, at: &offset, limit: bytes.count - digestByteCount)
        guard schemaLength <= maxSchemaByteCount else { throw .malformedUnderstandingEnvelope }
        let schemaBytes = try readBytes(bytes, count: schemaLength, at: &offset, limit: bytes.count - digestByteCount)
        guard isSafeMetadata(schemaBytes, allowEmpty: true),
              let schema = String(validating: schemaBytes, as: UTF8.self) else {
            throw .malformedUnderstandingEnvelope
        }

        let tagCount = Int(try readByte(bytes, at: &offset, limit: bytes.count - digestByteCount))
        guard tagCount <= maxTagCount else { throw .malformedUnderstandingEnvelope }
        var tags: [UnderstandingTag] = []
        var seen: Set<String> = []
        tags.reserveCapacity(tagCount)
        for _ in 0..<tagCount {
            let keyLength = Int(try readByte(bytes, at: &offset, limit: bytes.count - digestByteCount))
            guard keyLength > 0, keyLength <= maxTagKeyByteCount else { throw .malformedUnderstandingEnvelope }
            let keyBytes = try readBytes(bytes, count: keyLength, at: &offset, limit: bytes.count - digestByteCount)
            let valueLength = try readUInt16(bytes, at: &offset, limit: bytes.count - digestByteCount)
            guard valueLength <= maxTagValueByteCount else { throw .malformedUnderstandingEnvelope }
            let valueBytes = try readBytes(bytes, count: valueLength, at: &offset, limit: bytes.count - digestByteCount)
            guard isSafeMetadata(keyBytes, allowEmpty: false),
                  isSafeMetadata(valueBytes, allowEmpty: true),
                  let key = String(validating: keyBytes, as: UTF8.self),
                  let value = String(validating: valueBytes, as: UTF8.self) else {
                throw .malformedUnderstandingEnvelope
            }
            guard seen.insert(key).inserted else { throw .malformedUnderstandingEnvelope }
            tags.append(try UnderstandingTag(key: key, value: value))
        }

        let originalByteCount = try readUInt32(bytes, at: &offset, limit: bytes.count - digestByteCount)
        let encodedByteCount = try readUInt32(bytes, at: &offset, limit: bytes.count - digestByteCount)
        guard originalByteCount <= maxPayloadByteCount else { throw .oversizedPayload }
        guard encodedByteCount <= 8 * maxPayloadByteCount else { throw .oversizedPayload }
        if compression == .none {
            guard encodedByteCount == originalByteCount else { throw .malformedUnderstandingEnvelope }
        }

        let payloadLimit = bytes.count - digestByteCount
        guard offset <= payloadLimit, encodedByteCount == payloadLimit - offset else {
            if offset > payloadLimit || encodedByteCount > payloadLimit - offset {
                throw .truncatedUnderstandingEnvelope
            }
            throw .malformedUnderstandingEnvelope
        }
        let encodedPayload = Array(bytes[offset..<payloadLimit])
        return ParsedEnvelope(
            metadata: UnderstandingMetadata(role: role, schema: schema, tags: tags, compression: compression),
            compression: compression,
            originalByteCount: originalByteCount,
            encodedPayload: encodedPayload,
            claimsUTF8: flags & utf8Flag != 0
        )
    }

    private static func extractTextBody(_ text: String) throws(SwiftCryptError) -> String {
        let lines = text.split(separator: "\n", omittingEmptySubsequences: false).map {
            $0.trimmingCharacters(in: .whitespaces)
        }
        guard lines.count >= 2,
              lines.first == textBeginDelimiter,
              lines.last == textEndDelimiter else {
            throw .malformedUnderstandingEnvelope
        }
        let body = lines.dropFirst().dropLast().joined()
        guard !body.isEmpty else { throw .truncatedUnderstandingEnvelope }
        return body
    }

    private static var maxTextByteCount: Int {
        // Begin/end lines, Base64 expansion, and wrapping newlines.
        let base64 = ((maxEnvelopeByteCount + 2) / 3) * 4
        let wraps = (base64 + 75) / 76
        return textBeginDelimiter.utf8.count + textEndDelimiter.utf8.count + base64 + wraps + 8
    }

    // MARK: - Integer helpers

    private static func appendUInt16(_ value: UInt16, to output: inout [UInt8]) {
        output.append(UInt8(truncatingIfNeeded: value >> 8))
        output.append(UInt8(truncatingIfNeeded: value))
    }

    private static func appendUInt32(_ value: UInt32, to output: inout [UInt8]) {
        output.append(UInt8(truncatingIfNeeded: value >> 24))
        output.append(UInt8(truncatingIfNeeded: value >> 16))
        output.append(UInt8(truncatingIfNeeded: value >> 8))
        output.append(UInt8(truncatingIfNeeded: value))
    }

    private static func readByte(_ bytes: [UInt8], at offset: inout Int, limit: Int) throws(SwiftCryptError) -> UInt8 {
        guard offset >= 0, offset < limit, offset < bytes.count else { throw .truncatedUnderstandingEnvelope }
        let value = bytes[offset]
        offset += 1
        return value
    }

    private static func readBytes(
        _ bytes: [UInt8],
        count: Int,
        at offset: inout Int,
        limit: Int
    ) throws(SwiftCryptError) -> [UInt8] {
        guard count >= 0, offset >= 0, offset <= limit, count <= limit - offset, offset + count <= bytes.count else {
            throw .truncatedUnderstandingEnvelope
        }
        let slice = Array(bytes[offset..<(offset + count)])
        offset += count
        return slice
    }

    private static func readUInt16(_ bytes: [UInt8], at offset: inout Int, limit: Int) throws(SwiftCryptError) -> Int {
        let high = try readByte(bytes, at: &offset, limit: limit)
        let low = try readByte(bytes, at: &offset, limit: limit)
        return Int(high) << 8 | Int(low)
    }

    private static func readUInt32(_ bytes: [UInt8], at offset: inout Int, limit: Int) throws(SwiftCryptError) -> Int {
        let b0 = try readByte(bytes, at: &offset, limit: limit)
        let b1 = try readByte(bytes, at: &offset, limit: limit)
        let b2 = try readByte(bytes, at: &offset, limit: limit)
        let b3 = try readByte(bytes, at: &offset, limit: limit)
        return Int(b0) << 24 | Int(b1) << 16 | Int(b2) << 8 | Int(b3)
    }
}
