#if MLXBackend
import Foundation
import MLX
import Testing
@testable import SwiftCryptEngine

@Suite("Local MLX generation")
struct MLXInferenceTests {
    let directory = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .deletingLastPathComponent().appendingPathComponent("Fixtures/TinyQwen")
    let prompt = [321, 81, 274] // Apple
    // Greedy continuation from a separate Python MLX forward pass over the full prefix.
    let reference = [222, 325, 77, 291, 80, 79, 222, 259, 91, 261, 280, 303, 323, 313, 265, 80,
                     294, 222, 279, 339, 78, 74, 15]

    @Test func cachedDecodeMatchesReference() throws {
        let model = try MLXLanguageModel(directory: directory, device: .cpu)
        #expect(model.vocabularySize == 340)
        #expect(model.contextLength == 1024)
        for size in [1, 2, 512] {
            var emitted = [Int]()
            let result = try model.generate(tokenIDs: prompt, maxTokens: 32, prefillChunkSize: size) {
                emitted.append($0)
            }
            #expect(result.tokenIDs == reference)
            #expect(emitted == reference)
            #expect(result.stopReason == .endOfSequence)
            #expect(result.firstTokenMilliseconds > 0)
            #expect((result.decodeTokensPerSecond ?? 0) > 0)
        }
    }

    @Test func fixedLengthBenchmarkCanPassEOS() throws {
        let model = try MLXLanguageModel(directory: directory, device: .cpu, useCheckpointPrecision: true)
        #expect(model.precision == "float32")
        let result = try model.generate(tokenIDs: prompt, maxTokens: 26, stopOnEOS: false)
        #expect(result.tokenIDs == reference + [1, 84, 263])
        #expect(result.stopReason == .length)
        let stopped = try model.generate(tokenIDs: prompt, additionalStopIDs: [222], stopOnEOS: false)
        #expect(stopped.tokenIDs.isEmpty)
    }

    @Test func cacheGrowthPreservesOffsets() throws {
        let model = try MLXLanguageModel(directory: directory, device: .cpu)
        let long = Array(repeating: prompt, count: 86).flatMap { $0 }
        let single = try model.generate(tokenIDs: long, maxTokens: 3)
        let chunks = try model.generate(tokenIDs: long, maxTokens: 3, prefillChunkSize: 64)
        #expect(chunks.tokenIDs == single.tokenIDs)
        #expect(chunks.promptTokens == 258)
    }

    @Test func cancellationLimitsAndStops() throws {
        let model = try MLXLanguageModel(directory: directory, device: .cpu)
        let stopped = try model.generate(tokenIDs: prompt, additionalStopIDs: [222])
        #expect(stopped.tokenIDs.isEmpty)
        #expect(stopped.stopReason == .endOfSequence)
        #expect(stopped.decodeTokensPerSecond == nil)
        #expect(throws: CancellationError.self) {
            _ = try model.generate(tokenIDs: prompt) { _ in throw CancellationError() }
        }
        let next = try model.generate(tokenIDs: prompt, maxTokens: 2)
        #expect(next.tokenIDs == Array(reference.prefix(2)))
        #expect(next.stopReason == .length)
        let sampled = try model.generate(tokenIDs: prompt, maxTokens: 3, temperature: 0.5)
        #expect(sampled.tokenIDs.count <= 3)
        #expect(sampled.tokenIDs.allSatisfy { (0..<model.vocabularySize).contains($0) })
    }

    @Test func validatesBeforeDispatch() throws {
        let model = try MLXLanguageModel(directory: directory, device: .cpu)
        for input in [[], [-1], [340]] {
            #expect(throws: MLXInferenceError.invalidPrompt) {
                _ = try model.generate(tokenIDs: input)
            }
        }
        #expect(throws: MLXInferenceError.contextOverflow(1024)) {
            _ = try model.generate(tokenIDs: prompt, maxTokens: Int.max)
        }
        #expect(throws: MLXInferenceError.invalidOptions) {
            _ = try model.generate(tokenIDs: prompt, temperature: .nan)
        }
        #expect(throws: MLXInferenceError.invalidOptions) {
            _ = try model.generate(tokenIDs: prompt, prefillChunkSize: 0)
        }
        #expect(throws: MLXInferenceError.invalidOptions) {
            _ = try model.generate(tokenIDs: prompt, maxTokens: 0)
        }
        #if !canImport(Metal)
        #expect(throws: MLXInferenceError.metalUnavailable) {
            _ = try MLXLanguageModel(directory: directory, device: .metal)
        }
        #endif
    }

    @Test func denseTiedLlamaAndInvalidWeights() throws {
        let folder = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: folder) }
        // With zero projections the residual is the input embedding. Tying the
        // head to orthogonal embeddings should repeat the last input token.
        let config = """
        {"model_type":"llama","hidden_size":4,"intermediate_size":4,"num_hidden_layers":1,
         "num_attention_heads":1,"num_key_value_heads":1,"rms_norm_eps":0.00001,
         "max_position_embeddings":128,"vocab_size":3,"tie_word_embeddings":true,"eos_token_id":2}
        """
        let settings = folder.appendingPathComponent("config.json")
        try Data(config.utf8).write(to: settings)
        let generation = folder.appendingPathComponent("generation_config.json")
        try Data(#"{"eos_token_id":[0,1]}"#.utf8).write(to: generation)
        let first = folder.appendingPathComponent("model-00001-of-00002.safetensors")
        let second = folder.appendingPathComponent("model-00002-of-00002.safetensors")
        try Device.withDefaultDevice(.cpu) {
            let norm = MLXArray.ones([4])
            let embedding = MLXArray([Float(1),0,0,0, 0,1,0,0, 0,0,1,0], [3,4])
            try save(arrays: ["model.embed_tokens.weight": embedding, "model.norm.weight": norm], url: first)
            var block = ["model.layers.0.input_layernorm.weight": norm,
                         "model.layers.0.post_attention_layernorm.weight": norm]
            for part in ["self_attn.q", "self_attn.k", "self_attn.v", "self_attn.o",
                         "mlp.gate", "mlp.up", "mlp.down"] {
                block["model.layers.0.\(part)_proj.weight"] = MLXArray.zeros([4,4])
            }
            try save(arrays: block, url: second)
        }
        let model = try MLXLanguageModel(directory: folder, device: .cpu)
        let generated = try model.generate(tokenIDs: [0, 2], maxTokens: 3)
        #expect(generated.tokenIDs == [2, 2, 2])
        let stopped = try model.generate(tokenIDs: [1], maxTokens: 1)
        #expect(stopped.stopReason == .endOfSequence)
        let wrongSize = config.replacingOccurrences(of: #""vocab_size":3"#, with: #""vocab_size":4"#)
        try Data(wrongSize.utf8).write(to: settings)
        #expect(throws: MLXInferenceError.invalidWeights("model.embed_tokens.weight")) {
            _ = try MLXLanguageModel(directory: folder, device: .cpu)
        }
        let scaled = config.replacingOccurrences(of: "{", with: #"{"rope_scaling":{"factor":2},"#)
        try Data(scaled.utf8).write(to: settings)
        #expect(throws: MLXInferenceError.unsupportedModel) {
            _ = try MLXLanguageModel(directory: folder, device: .cpu)
        }
    }

    #if MLXText
    @Test func localTokenizerAndChatTemplate() async throws {
        let tokenizer = try await MLXTextTokenizer(directory: directory)
        #expect(try tokenizer.encode("Apple") == prompt)
        #expect(try tokenizer.encode("Apple", chat: true) == prompt)
        #expect(tokenizer.decode(reference) == " Silicon üzerinde MLX ile token üretimi.")
    }
    #endif

    #if canImport(Metal) && arch(arm64)
    @Test func metalMatchesGreedyReference() throws {
        let model = try MLXLanguageModel(directory: directory, device: .metal)
        let result = try model.generate(tokenIDs: prompt, maxTokens: 32, prefillChunkSize: 2)
        #expect(result.device == .metal)
        #expect(result.tokenIDs == reference)
    }
    #endif
}
#endif
