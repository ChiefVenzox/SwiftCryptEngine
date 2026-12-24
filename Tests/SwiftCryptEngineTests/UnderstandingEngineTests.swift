import Foundation
import Testing
@testable import SwiftCryptEngine

@Suite("Encode/Decode Understanding Engine")
struct UnderstandingEngineTests {
    @Test("Binary and LLM-text envelopes round-trip structured payloads")
    func roundTripBinaryAndText() throws {
        let samples: [(String, UnderstandingMetadata)] = [
            ("", UnderstandingMetadata(role: .system, schema: "empty")),
            ("hi", UnderstandingMetadata(role: .user, schema: "tiny")),
            (
                String(repeating: "func identity(_ value: Int) -> Int { return value }\n", count: 40),
                UnderstandingMetadata(
                    role: .assistant,
                    schema: "source.swift",
                    tags: [try UnderstandingTag(key: "lang", value: "swift")]
                )
            ),
            (
                "[" + Array(repeating: "{\"k\":\"v\"}", count: 30).joined(separator: ",") + "]",
                UnderstandingMetadata(role: .tool, schema: "json.array")
            ),
            (
                "ğüşiöçİ 🔒 context",
                UnderstandingMetadata(
                    role: .document,
                    schema: "utf8.sample",
                    tags: [
                        try UnderstandingTag(key: "locale", value: "tr-TR"),
                        try UnderstandingTag(key: "turn", value: "3"),
                    ]
                )
            ),
        ]

        for (text, metadata) in samples {
            let encoded = try UnderstandingEngine.encode(payload: Array(text.utf8), metadata: metadata)
            #expect(encoded.metadata.compression != nil)
            #expect(encoded.metrics.chosenCodec == encoded.metadata.compression)

            let binary = try UnderstandingEngine.decode(encoded.binaryEnvelope)
            #expect(binary.payload == Array(text.utf8))
            #expect(binary.utf8Text == text)
            #expect(binary.metadata.role == metadata.role)
            #expect(binary.metadata.schema == metadata.schema)
            #expect(binary.metadata.tags == metadata.tags)
            #expect(binary.metadata.compression == encoded.metadata.compression)
            #expect(binary.version == UnderstandingEngine.currentVersion)
            #expect(binary.digestHex.count == 64)

            let fromText = try UnderstandingEngine.decodeText(encoded.textEnvelope)
            #expect(fromText == binary)

            let compact = Data(encoded.binaryEnvelope).base64EncodedString()
            #expect(try UnderstandingEngine.decodeText(compact).payload == Array(text.utf8))
        }
    }

    @Test("Explicit codecs and automatic optimization both restore binary payloads")
    func binaryPayloadRoundTrip() throws {
        let payload: [UInt8] = [0, 1, 2, 0xFF, 0x80, 0x7F, 0x00, 0x00, 0x00]
        for compression in [nil, CompressionMode.none, .huffman, .lzw] as [CompressionMode?] {
            let encoded = try UnderstandingEngine.encode(
                payload: payload,
                metadata: UnderstandingMetadata(role: .unspecified, compression: compression)
            )
            let decoded = try UnderstandingEngine.decode(encoded.binaryEnvelope)
            #expect(decoded.payload == payload)
            #expect(decoded.utf8Text == nil)
            if let compression {
                #expect(decoded.metadata.compression == compression)
            }
        }
    }

    @Test("Schema description and envelope summary stay LLM-readable")
    func schemaAndDescription() throws {
        let schema = UnderstandingEngine.schemaDescription()
        #expect(schema.contains("SCUE"))
        #expect(schema.contains("SHA-256"))
        #expect(schema.contains("not encryption"))
        #expect(schema.contains(UnderstandingEngine.textBeginDelimiter))

        let encoded = try UnderstandingEngine.encode(
            payload: Array("hello".utf8),
            metadata: UnderstandingMetadata(
                role: .user,
                schema: "chat.turn",
                tags: [try UnderstandingTag(key: "id", value: "42")]
            )
        )
        let decoded = try UnderstandingEngine.decodeText(encoded.textEnvelope)
        let summary = UnderstandingEngine.describe(decoded)
        #expect(summary.contains("role=user"))
        #expect(summary.contains("schema=chat.turn"))
        #expect(summary.contains("id=42"))
        #expect(!summary.contains("hello"))
        #expect(encoded.textEnvelope.hasPrefix(UnderstandingEngine.textBeginDelimiter))
        #expect(encoded.textEnvelope.hasSuffix(UnderstandingEngine.textEndDelimiter))
    }

    @Test("Tampered payloads, digests, and metadata are rejected")
    func rejectsTampering() throws {
        let encoded = try UnderstandingEngine.encode(
            payload: Array("tamper-check".utf8),
            metadata: UnderstandingMetadata(role: .user, schema: "integrity")
        )

        var flippedPayload = encoded.binaryEnvelope
        flippedPayload[flippedPayload.count - 33] ^= 0x01
        #expect(throws: SwiftCryptError.checksumMismatch) {
            _ = try UnderstandingEngine.decode(flippedPayload)
        }

        var flippedDigest = encoded.binaryEnvelope
        flippedDigest[flippedDigest.count - 1] ^= 0x01
        #expect(throws: SwiftCryptError.checksumMismatch) {
            _ = try UnderstandingEngine.decode(flippedDigest)
        }

        var flippedRole = encoded.binaryEnvelope
        flippedRole[7] = ContextContentRole.assistant.rawValue
        #expect(throws: SwiftCryptError.checksumMismatch) {
            _ = try UnderstandingEngine.decode(flippedRole)
        }
    }

    @Test("Malformed headers, versions, truncation, and Base64 are rejected")
    func rejectsMalformedInput() throws {
        #expect(throws: SwiftCryptError.truncatedUnderstandingEnvelope) {
            _ = try UnderstandingEngine.decode([UInt8]())
        }
        #expect(throws: SwiftCryptError.truncatedUnderstandingEnvelope) {
            _ = try UnderstandingEngine.decode(Array("SCUE".utf8))
        }

        var badMagic = try UnderstandingEngine.encode(payload: Array("abc".utf8)).binaryEnvelope
        badMagic[0] = 0x00
        #expect(throws: SwiftCryptError.malformedUnderstandingEnvelope) {
            _ = try UnderstandingEngine.decode(badMagic)
        }

        var badVersion = try UnderstandingEngine.encode(payload: Array("abc".utf8)).binaryEnvelope
        badVersion[4] = 99
        #expect(throws: SwiftCryptError.unsupportedUnderstandingVersion(99)) {
            _ = try UnderstandingEngine.decode(badVersion)
        }

        var badRole = try UnderstandingEngine.encode(payload: Array("abc".utf8)).binaryEnvelope
        badRole[7] = 99
        resign(&badRole)
        #expect(throws: SwiftCryptError.malformedUnderstandingEnvelope) {
            _ = try UnderstandingEngine.decode(badRole)
        }

        var badCodec = try UnderstandingEngine.encode(payload: Array("abc".utf8)).binaryEnvelope
        badCodec[6] = 99
        resign(&badCodec)
        #expect(throws: SwiftCryptError.malformedUnderstandingEnvelope) {
            _ = try UnderstandingEngine.decode(badCodec)
        }

        let valid = try UnderstandingEngine.encode(payload: Array("abcdef".utf8)).binaryEnvelope
        #expect(throws: SwiftCryptError.truncatedUnderstandingEnvelope) {
            _ = try UnderstandingEngine.decode(Array(valid.dropLast(8)))
        }

        #expect(throws: SwiftCryptError.invalidBase64) {
            _ = try UnderstandingEngine.decodeText("not-valid-base64!!")
        }
        #expect(throws: SwiftCryptError.truncatedUnderstandingEnvelope) {
            _ = try UnderstandingEngine.decodeText("   ")
        }
        #expect(throws: SwiftCryptError.truncatedUnderstandingEnvelope) {
            _ = try UnderstandingEngine.decodeText(
                """
                \(UnderstandingEngine.textBeginDelimiter)
                \(UnderstandingEngine.textEndDelimiter)
                """
            )
        }
    }

    @Test("Oversized payloads, envelopes, and metadata are rejected")
    func rejectsOversizedAndInvalidMetadata() throws {
        let oversized = [UInt8](repeating: 1, count: UnderstandingEngine.maxPayloadByteCount + 1)
        #expect(throws: SwiftCryptError.oversizedPayload) {
            _ = try UnderstandingEngine.encode(payload: oversized)
        }

        let hugeEnvelope = [UInt8](repeating: 0, count: UnderstandingEngine.maxEnvelopeByteCount + 1)
        #expect(throws: SwiftCryptError.oversizedPayload) {
            _ = try UnderstandingEngine.decode(hugeEnvelope)
        }

        #expect(throws: SwiftCryptError.invalidUnderstandingMetadata) {
            _ = try UnderstandingTag(key: "", value: "x")
        }
        #expect(throws: SwiftCryptError.invalidUnderstandingMetadata) {
            _ = try UnderstandingTag(key: "bad\nkey", value: "x")
        }
        #expect(throws: SwiftCryptError.invalidUnderstandingMetadata) {
            _ = try UnderstandingEngine.encode(
                payload: Array("ok".utf8),
                metadata: UnderstandingMetadata(schema: String(repeating: "s", count: 129))
            )
        }
        #expect(throws: SwiftCryptError.invalidUnderstandingMetadata) {
            let tags = try (0..<17).map { try UnderstandingTag(key: "k\($0)", value: "v") }
            _ = try UnderstandingEngine.encode(
                payload: Array("ok".utf8),
                metadata: UnderstandingMetadata(tags: tags)
            )
        }
        #expect(throws: SwiftCryptError.invalidUnderstandingMetadata) {
            let tag = try UnderstandingTag(key: "dup", value: "1")
            _ = try UnderstandingEngine.encode(
                payload: Array("ok".utf8),
                metadata: UnderstandingMetadata(tags: [tag, tag])
            )
        }
    }

    @Test("UTF-8 flag mismatches are rejected after a repaired digest")
    func rejectsUTF8FlagMismatch() throws {
        var envelope = try UnderstandingEngine.encode(payload: [0xFF, 0xFE, 0xFD]).binaryEnvelope
        envelope[5] |= 0x01
        resign(&envelope)
        #expect(throws: SwiftCryptError.malformedUnderstandingEnvelope) {
            _ = try UnderstandingEngine.decode(envelope)
        }
    }

    private func resign(_ envelope: inout [UInt8]) {
        let digestOffset = envelope.count - 32
        let digest = SHA256.hash(envelope[..<digestOffset])
        envelope.replaceSubrange(digestOffset..<envelope.count, with: digest)
    }
}
