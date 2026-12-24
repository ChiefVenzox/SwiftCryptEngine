import Foundation
import Testing
@testable import SwiftCryptEngine

@Suite("AI Optimizer")
struct AIOptimizerTests {
    @Test("Empty input stays uncompressed with zero tokens")
    func emptyInput() throws {
        let result = try AIOptimizer.optimize([UInt8]())
        #expect(result.encodedPayload.isEmpty)
        #expect(result.metrics.chosenCodec == .none)
        #expect(result.metrics.originalSize == 0)
        #expect(result.metrics.optimizedSize == 0)
        #expect(result.metrics.savingsRatio == 0.0)
        #expect(result.metrics.estimatedOriginalTokens == 0)
        #expect(result.metrics.estimatedOptimizedTokens == 0)
        #expect(result.metrics.analysis.shannonEntropyBitsPerByte == 0.0)
        #expect(try AIOptimizer.restore(result.encodedPayload, codec: result.metrics.chosenCodec).isEmpty)
    }

    @Test("Tiny inputs keep the original bytes")
    func tinyInput() throws {
        let input = Array("hi".utf8)
        let result = try AIOptimizer.optimize(input)
        #expect(result.metrics.chosenCodec == .none)
        #expect(result.encodedPayload == input)
        #expect(result.metrics.optimizedSize == input.count)
        #expect(result.metrics.analysis.byteCount == 2)
        #expect(result.metrics.analysis.isValidUTF8)
        #expect(result.metrics.rationale.contains("tiny"))
    }

    @Test("Repetitive text or code selects a shrinking codec")
    func repetitiveTextAndCode() throws {
        let text = String(repeating: "the quick brown fox jumps over the lazy dog. ", count: 80)
        let code = String(repeating: "func identity(_ value: Int) -> Int { return value }\n", count: 60)
        for sample in [text, code] {
            let input = Array(sample.utf8)
            let result = try AIOptimizer.optimize(
                input,
                configuration: AIOptimizerConfiguration(goal: .smallestBytes)
            )
            #expect(result.metrics.chosenCodec != .none)
            #expect(result.metrics.optimizedSize < result.metrics.originalSize)
            #expect(result.metrics.savingsRatio > 0)
            #expect(try AIOptimizer.restore(result.encodedPayload, codec: result.metrics.chosenCodec) == input)
        }
    }

    @Test("JSON payloads round-trip and report candidate sizes")
    func jsonPayload() throws {
        let json = "[" + Array(repeating: "{\"id\":1,\"name\":\"sensor\",\"ok\":true}", count: 40).joined(separator: ",") + "]"
        let input = Array(json.utf8)
        let result = try AIOptimizer.optimize(input)
        #expect(result.metrics.candidateSizes[.none] == input.count)
        #expect(result.metrics.candidateSizes[.huffman] != nil)
        #expect(result.metrics.candidateSizes[.lzw] != nil)
        #expect(try AIOptimizer.restore(result.encodedPayload, codec: result.metrics.chosenCodec) == input)
        #expect(result.metrics.analysis.isValidUTF8)
    }

    @Test("Unicode payloads preserve exact UTF-8 bytes")
    func unicodePayload() throws {
        let input = Array("ğüşiöçİ 🔒 — コンテキスト圧縮".utf8)
        let result = try AIOptimizer.optimize(input)
        let restored = try AIOptimizer.restore(result.encodedPayload, codec: result.metrics.chosenCodec)
        #expect(restored == input)
        #expect(String(validating: restored, as: UTF8.self) == "ğüşiöçİ 🔒 — コンテキスト圧縮")
        #expect(result.metrics.analysis.isValidUTF8)
    }

    @Test("High-entropy bytes are not forced through expanding codecs")
    func highEntropyBytes() throws {
        let input = highEntropyBytes(count: 4096)
        let analysis = AIOptimizer.analyze(input)
        #expect(analysis.shannonEntropyBitsPerByte > 7.5)
        #expect(analysis.uniqueByteCount > 200)
        #expect(!analysis.isValidUTF8)

        let result = try AIOptimizer.optimize(input)
        #expect(result.metrics.chosenCodec == .none)
        #expect(result.encodedPayload == input)
        #expect(result.metrics.optimizedSize == input.count)
        #expect(result.metrics.rationale.contains("high"))
        #expect((result.metrics.candidateSizes[.huffman] ?? 0) >= input.count)
        #expect((result.metrics.candidateSizes[.lzw] ?? 0) >= input.count)
    }

    @Test("Token estimates and context budgets are reported deterministically")
    func tokenBudgetMetrics() throws {
        let input = Array(String(repeating: "abcd", count: 64).utf8)
        let configuration = AIOptimizerConfiguration(contextTokenBudget: 8)
        let first = try AIOptimizer.evaluate(input, configuration: configuration)
        let second = try AIOptimizer.evaluate(input, configuration: configuration)
        #expect(first == second)
        #expect(first.estimatedOriginalTokens == AIOptimizer.estimatedTokenCount(for: input, asUTF8Text: true))
        #expect(first.contextTokenBudget == 8)
        #expect(first.fitsInContextBudget == false)
        #expect(first.rationale.contains("Exceeds the 8-token context budget."))
        #expect(first.analysis.remainingContextTokens == 8 - first.estimatedOriginalTokens)
    }

    @Test("Explicit codec application can expand tiny inputs and still restore them")
    func explicitCodecRoundTrip() throws {
        let input = Array("xyz".utf8)
        for codec in [CompressionMode.huffman, .lzw] {
            let applied = try AIOptimizer.apply(input, codec: codec)
            #expect(applied.metrics.chosenCodec == codec)
            #expect(applied.metrics.rationale.contains("explicit codec"))
            #expect(try AIOptimizer.restore(applied.encodedPayload, codec: codec) == input)
        }
    }

    @Test("Optimizer and restore enforce size bounds")
    func sizeBounds() throws {
        let oversized = [UInt8](repeating: 7, count: CompressionMode.maxInputByteCount + 1)
        #expect(throws: SwiftCryptError.oversizedPayload) {
            _ = try AIOptimizer.optimize(oversized)
        }
        #expect(throws: SwiftCryptError.oversizedPayload) {
            _ = try AIOptimizer.restore(oversized, codec: .none)
        }

        let limited = AIOptimizerConfiguration(maxInputByteCount: 8)
        #expect(throws: SwiftCryptError.oversizedPayload) {
            _ = try AIOptimizer.optimize(Array("0123456789".utf8), configuration: limited)
        }
    }

    @Test("Smallest-bytes and token goals stay deterministic")
    func rankingGoals() throws {
        let input = Array(String(repeating: "AAAA", count: 256).utf8)
        let bytesGoal = try AIOptimizer.optimize(
            input,
            configuration: AIOptimizerConfiguration(goal: .smallestBytes)
        )
        let tokenGoal = try AIOptimizer.optimize(
            input,
            configuration: AIOptimizerConfiguration(goal: .smallestEstimatedTokens)
        )
        #expect(bytesGoal.metrics.optimizedSize <= tokenGoal.metrics.originalSize)
        #expect(try AIOptimizer.restore(bytesGoal.encodedPayload, codec: bytesGoal.metrics.chosenCodec) == input)
        #expect(try AIOptimizer.restore(tokenGoal.encodedPayload, codec: tokenGoal.metrics.chosenCodec) == input)
        if tokenGoal.metrics.chosenCodec != .none {
            #expect(tokenGoal.metrics.estimatedOptimizedTokens <= tokenGoal.metrics.estimatedOriginalTokens)
        }
    }

    private func highEntropyBytes(count: Int) -> [UInt8] {
        var state: UInt64 = 0x9E37_79B9_7F4A_7C15
        var bytes: [UInt8] = []
        bytes.reserveCapacity(count)
        for _ in 0..<count {
            state = state &* 6_364_136_223_846_793_005 &+ 1
            bytes.append(UInt8(truncatingIfNeeded: state >> 33))
        }
        return bytes
    }
}
