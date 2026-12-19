#if MLXText
import Foundation
import Tokenizers

/// A local tokenizer paired with the weights in the same directory. Chat mode
/// uses the checkpoint's template, raw completion uses its normal postprocessor.
public struct MLXTextTokenizer: Sendable {
    private let tokenizer: any Tokenizer

    public init(directory: URL) async throws {
        guard directory.isFileURL else { throw MLXInferenceError.invalidWeights("tokenizer directory") }
        tokenizer = try await AutoTokenizer.from(modelFolder: directory)
    }

    public func encode(_ prompt: String, chat: Bool = false) throws -> [Int] {
        guard !prompt.isEmpty else { throw MLXInferenceError.invalidPrompt }
        if chat {
            return try tokenizer.applyChatTemplate(messages: [["role": "user", "content": prompt]])
        }
        return tokenizer.encode(text: prompt, addSpecialTokens: true)
    }

    public func decode(_ tokenIDs: [Int]) -> String {
        tokenizer.decode(tokens: tokenIDs, skipSpecialTokens: true)
    }
}
#endif
