#if MLXBackend
import Foundation
import MLX
#if canImport(Metal)
import Metal
#endif

public enum MLXInferenceDevice: String, Codable, Sendable {
    case auto, cpu, metal

    fileprivate func resolved() throws -> Self {
        if self == .cpu { return .cpu }
        #if canImport(Metal) && arch(arm64)
        if MTLCreateSystemDefaultDevice() != nil { return .metal }
        #endif
        if self == .metal { throw MLXInferenceError.metalUnavailable }
        return .cpu
    }

    fileprivate var mlx: Device { self == .metal ? .gpu : .cpu }
}

public struct MLXGeneration: Encodable, Sendable {
    public enum StopReason: String, Encodable, Sendable { case endOfSequence, length }
    public let device: MLXInferenceDevice
    public let tokenIDs: [Int]
    public let promptTokens: Int
    public let stopReason: StopReason
    public let firstTokenMilliseconds: Double
    public let decodeTokensPerSecond: Double?
}

private struct StopConfig: Decodable {
    let ids: [Int]?
    enum CodingKeys: String, CodingKey { case ids = "eos_token_id" }

    init(from decoder: any Decoder) throws {
        let fields = try decoder.container(keyedBy: CodingKeys.self)
        if let single = try? fields.decode(Int.self, forKey: .ids) {
            ids = [single]
        } else {
            ids = try fields.decodeIfPresent([Int].self, forKey: .ids)
        }
    }
}

// Drain temporary Metal objects between steps during long synchronous requests.
private func inferenceStep<T>(_ body: () throws -> T) rethrows -> T {
    #if canImport(ObjectiveC)
    return try autoreleasepool(invoking: body)
    #else
    return try body()
    #endif
}

/// Load local Hugging Face / MLX Safetensors once. Keep this model isolated to
/// one actor. Each call starts a fresh KV cache and never retains prior prompts.
public final class MLXLanguageModel {
    public let device: MLXInferenceDevice
    public var contextLength: Int { decoder.config.maxPositionEmbeddings }
    public var precision: String { String(describing: decoder.dtype) }
    public var vocabularySize: Int { decoder.config.vocabSize }
    private let stopIDs: Set<Int>
    private let decoder: TransformerDecoder

    /// Metal normally converts floating tensors to FP16. Preserve the checkpoint
    /// precision to compare native FP16 or BF16 weights with another runtime.
    public init(directory: URL, device requested: MLXInferenceDevice = .auto,
                useCheckpointPrecision: Bool = false) throws {
        let device = try requested.resolved()
        guard directory.isFileURL else { throw MLXInferenceError.invalidWeights("model directory") }
        let data = try Data(contentsOf: directory.appendingPathComponent("config.json"))
        let json = JSONDecoder()
        json.keyDecodingStrategy = .convertFromSnakeCase
        let config = try json.decode(DecoderConfig.self, from: data)
        try config.validate()
        let generation = directory.appendingPathComponent("generation_config.json")
        let overrides = FileManager.default.fileExists(atPath: generation.path)
            ? try JSONDecoder().decode(StopConfig.self, from: Data(contentsOf: generation)).ids : nil
        let ids = try overrides ?? JSONDecoder().decode(StopConfig.self, from: data).ids ?? []
        guard ids.allSatisfy({ (0..<config.vocabSize).contains($0) }) else {
            throw MLXInferenceError.invalidWeights("eos_token_id")
        }
        self.device = device
        self.stopIDs = Set(ids)
        self.decoder = try Device.withDefaultDevice(device.mlx) {
            let dtype: DType? = device == .cpu ? .float32 : (useCheckpointPrecision ? nil : .float16)
            let weights = try DecoderWeights(directory: directory, config: config, dtype: dtype)
            return TransformerDecoder(config: config, weights: weights, metal: device == .metal,
                                      dtype: weights.finalNorm.dtype)
        }
    }

    /// Greedy at temperature zero. Positive temperatures use categorical sampling.
    /// By default EOS is consumed but never emitted. Set stopOnEOS to false only
    /// for fixed-length runs. Additional stop IDs always apply.
    /// A throwing callback or task cancellation
    /// terminates the request and releases its cache.
    public func generate(
        tokenIDs: [Int], maxTokens: Int = 128, prefillChunkSize: Int = 512,
        temperature: Float = 0, additionalStopIDs: Set<Int> = [], stopOnEOS: Bool = true,
        onToken: (Int) throws -> Void = { _ in }
    ) throws -> MLXGeneration {
        let vocabulary = 0..<vocabularySize
        guard !tokenIDs.isEmpty, tokenIDs.allSatisfy(vocabulary.contains) else {
            throw MLXInferenceError.invalidPrompt
        }
        guard maxTokens > 0, (1...2048).contains(prefillChunkSize),
              temperature.isFinite, temperature >= 0,
              additionalStopIDs.allSatisfy(vocabulary.contains) else {
            throw MLXInferenceError.invalidOptions
        }
        guard tokenIDs.count <= contextLength, maxTokens <= contextLength - tokenIDs.count else {
            throw MLXInferenceError.contextOverflow(contextLength)
        }
        let stops = stopOnEOS ? stopIDs.union(additionalStopIDs) : additionalStopIDs
        return try Device.withDefaultDevice(device.mlx) {
            try Task.checkCancellation()
            let clock = ContinuousClock()
            let start = clock.now
            let cache = decoder.makeCache(limit: tokenIDs.count + maxTokens)
            // EOS or cancellation may leave a single queued prediction.
            defer { Stream.defaultStream.synchronize() }
            var offset = 0
            while tokenIDs.count - offset > prefillChunkSize {
                let end = offset + prefillChunkSize
                let ids = MLXArray(Array(tokenIDs[offset..<end]))
                try inferenceStep {
                    try withError {
                        _ = decoder.forward(ids, offset: offset, cache: cache, project: false)
                        // Keep prefill chunks on the GPU timeline without a
                        // host-side wait after every cache materialization.
                        asyncEval(cache.flatMap { [$0.keys, $0.values] })
                    }
                }
                offset = end
                try Task.checkCancellation()
            }

            func predict(_ ids: MLXArray, at position: Int) throws -> MLXArray {
                try withError {
                    let logits = decoder.forward(ids, offset: position, cache: cache, project: true)
                    let next = temperature == 0 ? logits.argMax() :
                        MLXRandom.categorical(logits.asType(.float32) / temperature)
                    let pending = next.asType(.int32).reshaped(1)
                    // The sampled token depends on the latest cache writes.
                    // Evaluating only the token avoids re-materializing the
                    // full KV prefix on every decode step.
                    asyncEval(pending)
                    return pending
                }
            }

            var pending = try inferenceStep {
                try predict(MLXArray(Array(tokenIDs[offset...])), at: offset)
            }
            var output = [Int]()
            var first = start, last = start
            var reason = MLXGeneration.StopReason.length
            for i in 0..<maxTokens {
                try Task.checkCancellation()
                let current = pending
                let hasNext = i + 1 < maxTokens
                // After first-token latency has been measured, enqueue one
                // dependent step while the device is still working on current.
                if i > 0 && hasNext {
                    pending = try inferenceStep { try predict(current, at: tokenIDs.count + i) }
                }
                let id = try withError { current.item(Int.self) }
                if i == 0 { first = clock.now }
                guard vocabulary.contains(id) else { throw MLXInferenceError.invalidOutput }
                if stops.contains(id) {
                    reason = .endOfSequence
                    break
                }
                last = clock.now
                output.append(id)
                if i == 0 && hasNext {
                    pending = try inferenceStep { try predict(current, at: tokenIDs.count) }
                }
                try onToken(id)
            }
            let seconds = first.duration(to: last) / .seconds(1)
            return MLXGeneration(
                device: device, tokenIDs: output, promptTokens: tokenIDs.count, stopReason: reason,
                firstTokenMilliseconds: start.duration(to: first) / .milliseconds(1),
                decodeTokensPerSecond: output.count > 1 && seconds > 0 ? Double(output.count - 1) / seconds : nil)
        }
    }
}
#endif
