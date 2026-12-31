#if canImport(ObjectiveC) && MLXBackend
import Foundation

/// Objective-C model loader. Build the package with the MLXBackend or MLXText trait.
/// Keep one model on one thread, matching `MLXLanguageModel`.
@objc(SCELanguageModel)
public final class SCELanguageModel: NSObject {
    private let model: MLXLanguageModel

    @objc public var contextLength: Int { model.contextLength }
    @objc public var precision: String { model.precision }
    @objc public var vocabularySize: Int { model.vocabularySize }
    @objc public var device: String { model.device.rawValue }

    /// `device` is `auto`, `cpu`, or `metal`.
    @objc public init(directory: URL, device: String, useCheckpointPrecision: Bool) throws {
        guard let requested = MLXInferenceDevice(rawValue: device) else {
            throw SCEBridge.bridgeError("Device must be auto, cpu, or metal.")
        }
        model = try MLXLanguageModel(
            directory: directory, device: requested,
            useCheckpointPrecision: useCheckpointPrecision
        )
    }

    @objc public func generate(
        tokenIDs: [NSNumber],
        maxTokens: Int,
        prefillChunkSize: Int,
        temperature: Float,
        additionalStopIDs: [NSNumber],
        stopOnEOS: Bool
    ) throws -> SCEGeneration {
        let stops = Set(try SCEBridge.ints(additionalStopIDs))
        let result = try model.generate(
            tokenIDs: try SCEBridge.ints(tokenIDs),
            maxTokens: maxTokens,
            prefillChunkSize: prefillChunkSize,
            temperature: temperature,
            additionalStopIDs: stops,
            stopOnEOS: stopOnEOS
        )
        return SCEGeneration(result)
    }
}

@objc(SCEGeneration)
public final class SCEGeneration: NSObject {
    @objc public let device: String
    @objc public let tokenIDs: [NSNumber]
    @objc public let promptTokens: Int
    /// `endOfSequence` or `length`.
    @objc public let stopReason: String
    @objc public let firstTokenMilliseconds: Double
    /// Nil when fewer than two tokens were decoded. Boxed because Objective-C cannot return an optional Double.
    @objc public let decodeTokensPerSecond: NSNumber?

    init(_ result: MLXGeneration) {
        device = result.device.rawValue
        tokenIDs = SCEBridge.numbers(result.tokenIDs)
        promptTokens = result.promptTokens
        stopReason = result.stopReason.rawValue
        firstTokenMilliseconds = result.firstTokenMilliseconds
        decodeTokensPerSecond = result.decodeTokensPerSecond.map { NSNumber(value: $0) }
    }
}
#endif

#if canImport(ObjectiveC) && MLXText
import Foundation

/// Local tokenizer. Loading is asynchronous in Swift, so Objective-C uses a completion handler.
@objc(SCETextTokenizer)
public final class SCETextTokenizer: NSObject, @unchecked Sendable {
    private let tokenizer: MLXTextTokenizer

    private init(_ tokenizer: MLXTextTokenizer) {
        self.tokenizer = tokenizer
    }

    @objc(loadDirectory:completion:)
    public static func load(
        directory: URL,
        completion: @escaping @Sendable (SCETextTokenizer?, NSError?) -> Void
    ) {
        Task {
            do {
                let tokenizer = try await MLXTextTokenizer(directory: directory)
                completion(SCETextTokenizer(tokenizer), nil)
            } catch {
                completion(nil, error as NSError)
            }
        }
    }

    @objc public func encode(_ prompt: String, chat: Bool) throws -> [NSNumber] {
        SCEBridge.numbers(try tokenizer.encode(prompt, chat: chat))
    }

    @objc public func decode(_ tokenIDs: [NSNumber]) throws -> String {
        tokenizer.decode(try SCEBridge.ints(tokenIDs))
    }
}
#endif
