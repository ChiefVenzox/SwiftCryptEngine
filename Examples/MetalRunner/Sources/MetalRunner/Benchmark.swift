import Foundation
import MLX
import SwiftCryptEngine

extension MetalRunner {
    private struct Request: Decodable {
        let tokenIDs: [Int]
        let maxTokens: Int
        let prefillChunkSize: Int
    }

    private struct Sample: Encodable {
        let device: MLXInferenceDevice
        let precision: String
        let promptTokens: Int
        let tokenIDs: [Int]
        let firstMs: Double
        let decodeMs: Double
        let totalMs: Double
        let peakMemoryBytes: Int
    }

    /// One JSON line per independent request. Timing is local to this process,
    /// from entry to the generation call through the first and last callbacks.
    static func benchmarkRequests(_ model: MLXLanguageModel) throws {
        let clock = ContinuousClock()
        while let line = readLine() {
            let request = try JSONDecoder().decode(Request.self, from: Data(line.utf8))
            guard request.maxTokens >= 2 else { throw MLXInferenceError.invalidOptions }
            var first: ContinuousClock.Instant?
            var last: ContinuousClock.Instant?
            Memory.peakMemory = 0
            let start = clock.now
            let output = try model.generate(
                tokenIDs: request.tokenIDs, maxTokens: request.maxTokens,
                prefillChunkSize: request.prefillChunkSize, stopOnEOS: false
            ) { _ in
                let now = clock.now
                if first == nil { first = now }
                last = now
            }
            let done = clock.now
            guard let first, let last, output.tokenIDs.count == request.maxTokens else {
                throw MLXInferenceError.invalidOutput
            }
            let sample = Sample(
                device: output.device, precision: model.precision,
                promptTokens: output.promptTokens, tokenIDs: output.tokenIDs,
                firstMs: start.duration(to: first) / .milliseconds(1),
                decodeMs: first.duration(to: last) / .milliseconds(1),
                totalMs: start.duration(to: done) / .milliseconds(1),
                peakMemoryBytes: Memory.peakMemory)
            var data = try JSONEncoder().encode(sample)
            data.append(0x0A)
            try FileHandle.standardOutput.write(contentsOf: data)
        }
    }
}
