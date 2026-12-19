#if MLXBackend
import Foundation
import SwiftCryptEngine

enum GenerationCommand {
    struct Request: Decodable {
        let prompt: String?
        let tokenIDs: [Int]?
        let chat: Bool?
        let maxTokens: Int?
        let temperature: Float?
        let prefillChunkSize: Int?
        let stopIDs: [Int]?
        let device: MLXInferenceDevice?
    }

    struct Response: Encodable {
        let generation: MLXGeneration
        let text: String?
    }

    struct Benchmark: Encodable {
        let device: MLXInferenceDevice
        let promptTokens: Int
        let outputTokens: Int
        let runs: Int
        let medianFirstTokenMilliseconds: Double
        let medianDecodeTokensPerSecond: Double?
    }

    static func run(path: String, benchmark: Bool) async throws {
        let directory = URL(fileURLWithPath: path, isDirectory: true)
        let data = try readJSONInput()
        guard let request = try? JSONDecoder().decode(Request.self, from: data),
              (request.prompt == nil) != (request.tokenIDs == nil) else {
            throw InputError(message: "Expected JSON with exactly one of prompt or tokenIDs.")
        }
        let ids: [Int]
        #if MLXText
        var tokenizer: MLXTextTokenizer?
        #endif
        if let prompt = request.prompt {
            #if MLXText
            let local = try await MLXTextTokenizer(directory: directory)
            ids = try local.encode(prompt, chat: request.chat ?? false)
            tokenizer = local
            #else
            throw InputError(message: "Text prompts require the MLXText package trait.")
            #endif
        } else {
            guard let tokens = request.tokenIDs, request.chat != true else {
                throw InputError(message: "Chat templates require a text prompt.")
            }
            ids = tokens
        }
        if benchmark && (request.temperature ?? 0) != 0 {
            throw InputError(message: "Use temperature zero for reproducible benchmarks.")
        }
        let model = try MLXLanguageModel(directory: directory, device: request.device ?? .auto)
        func generate() throws -> MLXGeneration {
            try model.generate(
                tokenIDs: ids, maxTokens: request.maxTokens ?? 128,
                prefillChunkSize: request.prefillChunkSize ?? 512, temperature: request.temperature ?? 0,
                additionalStopIDs: Set(request.stopIDs ?? []))
        }

        let result = try generate()
        let encoded: Data
        if benchmark {
            var first = [Double](), decode = [Double]()
            for _ in 0..<5 {
                let sample = try generate()
                guard sample.tokenIDs == result.tokenIDs else { throw MLXInferenceError.invalidOutput }
                first.append(sample.firstTokenMilliseconds)
                if let rate = sample.decodeTokensPerSecond { decode.append(rate) }
            }
            encoded = try JSONEncoder().encode(Benchmark(
                device: result.device, promptTokens: ids.count, outputTokens: result.tokenIDs.count,
                runs: first.count, medianFirstTokenMilliseconds: first.sorted()[first.count / 2],
                medianDecodeTokensPerSecond: decode.isEmpty ? nil : decode.sorted()[decode.count / 2]))
        } else {
            #if MLXText
            let text = tokenizer?.decode(result.tokenIDs)
            #else
            let text: String? = nil
            #endif
            encoded = try JSONEncoder().encode(Response(generation: result, text: text))
        }
        print(String(decoding: encoded, as: UTF8.self))
    }
}
#endif
