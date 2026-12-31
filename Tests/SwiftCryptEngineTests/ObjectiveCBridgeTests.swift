#if canImport(ObjectiveC)
import Foundation
import Testing
@testable import SwiftCryptEngine

@Suite("Objective-C bridge")
struct ObjectiveCBridgeTests {
    @Test func cryptoBridgeMatchesSwiftAPI() throws {
        let message = Data("Objective-C köprü".utf8)
        #expect(SCECrypto.sha256(message) == Data(SHA256.hash(Array(message))))
        #expect(SCECrypto.sha256Hex("abc") == SHA256.hashHex("abc"))
        #expect(SCECrypto.caesarEncrypt("Swift", shift: 3) == CaesarCipher.encrypt("Swift", shift: 3))
        #expect(SCECrypto.rot13("abc") == "nop")

        let codes = SCECrypto.lzwCompress("bridge bridge")
        #expect(try SCECrypto.lzwDecompress(codes) == "bridge bridge")

        let archive = SCECrypto.huffmanCompress("aynı metin")
        #expect(try SCECrypto.huffmanDecompress(archive) == "aynı metin")

        let key = Data((0..<32).map { UInt8($0) })
        let sealed = try SCECrypto.vaultSeal(
            plaintext: message, key: key, associatedData: Data("aad".utf8), compression: 0
        )
        let opened = try SCECrypto.vaultOpen(
            envelope: sealed, key: key, associatedData: Data("aad".utf8)
        )
        #expect(opened == message)

        let asconKey = Data(repeating: 7, count: 16)
        let nonce = Data(repeating: 3, count: 16)
        let combined = try SCECrypto.asconSeal(
            plaintext: message, key: asconKey, nonce: nonce, associatedData: Data()
        )
        #expect(try SCECrypto.asconOpen(combined: combined, key: asconKey, associatedData: Data()) == message)
    }

    @Test func embeddingBridgeMatchesSwiftSearch() throws {
        let documents: [[NSNumber]] = [[1, 0], [0, 1]]
        let index = try SCEEmbeddingIndex(documents: documents)
        let matches = try index.search(queries: [[1, 0]], k: 1)
        #expect(matches.count == 1)
        #expect(matches[0].first?.index == 0)
    }

    @Test func rejectsNonIntegerTokenCodes() {
        #expect(throws: (any Error).self) {
            try SCECrypto.lzwDecompress([NSNumber(value: 1.5)])
        }
    }
}

#if MLXBackend
@Suite("Objective-C inference bridge")
struct ObjectiveCInferenceBridgeTests {
    @Test func generationMatchesSwiftModel() throws {
        let directory = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("Fixtures/TinyQwen")
        let prompt: [NSNumber] = [321, 81, 274].map { NSNumber(value: $0) }
        let bridged = try SCELanguageModel(
            directory: directory, device: "cpu", useCheckpointPrecision: true
        )
        let swift = try MLXLanguageModel(
            directory: directory, device: .cpu, useCheckpointPrecision: true
        )
        let objcResult = try bridged.generate(
            tokenIDs: prompt, maxTokens: 8, prefillChunkSize: 512,
            temperature: 0, additionalStopIDs: [], stopOnEOS: false
        )
        let swiftResult = try swift.generate(
            tokenIDs: [321, 81, 274], maxTokens: 8, prefillChunkSize: 512,
            temperature: 0, stopOnEOS: false
        )
        #expect(objcResult.tokenIDs.map(\.intValue) == swiftResult.tokenIDs)
        #expect(objcResult.promptTokens == 3)
    }
}
#endif
#endif
