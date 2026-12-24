import Foundation

/// Goal used when ranking candidate lossless codecs.
public enum OptimizationGoal: String, Sendable, CaseIterable, Hashable {
    /// Prefer the smallest encoded byte length. Ties keep `.none`, then `.huffman`, then `.lzw`.
    case smallestBytes = "smallest-bytes"
    /// Prefer the smallest estimated LLM token count of the stored representation.
    /// UTF-8 `.none` payloads are counted as text; compressed or binary payloads are counted after Base64.
    case smallestEstimatedTokens = "smallest-estimated-tokens"
}

/// Deterministic measurements of a payload before a codec is applied.
public struct PayloadAnalysis: Sendable, Equatable, CustomStringConvertible {
    /// Input length in bytes.
    public let byteCount: Int
    /// Number of distinct byte values present in the input (`0...256`).
    public let uniqueByteCount: Int
    /// Shannon entropy in bits per byte (`0.0...8.0`). Empty input reports `0.0`.
    public let shannonEntropyBitsPerByte: Double
    /// Fraction of adjacent byte pairs that are identical (`0.0...1.0`).
    public let consecutiveRepetitionRatio: Double
    /// Length of the longest run of a single repeated byte.
    public let longestRunLength: Int
    /// `true` when the bytes decode as well-formed UTF-8.
    public let isValidUTF8: Bool
    /// Deterministic token estimate for the original payload representation.
    public let estimatedTokenCount: Int
    /// Optional caller-supplied context-window budget used when reporting remaining tokens.
    public let contextTokenBudget: Int?

    /// Remaining tokens in `contextTokenBudget` after the original payload estimate, if a budget was supplied.
    public var remainingContextTokens: Int? {
        guard let contextTokenBudget else { return nil }
        return contextTokenBudget - estimatedTokenCount
    }

    public var description: String {
        let entropy = String(format: "%.3f", shannonEntropyBitsPerByte)
        let repetition = String(format: "%.3f", consecutiveRepetitionRatio)
        return "\(byteCount) B, entropy \(entropy) bits/byte, repetition \(repetition), ~\(estimatedTokenCount) tokens"
    }
}

/// Size, token, codec, and rationale returned by `AIOptimizer`.
public struct OptimizationMetrics: Sendable, Equatable, CustomStringConvertible {
    /// Uncompressed input length in bytes.
    public let originalSize: Int
    /// Encoded payload length in bytes after the chosen codec.
    public let optimizedSize: Int
    /// `(originalSize - optimizedSize) / originalSize`, or `0.0` when `originalSize == 0`.
    /// Positive values indicate savings; negative values indicate expansion.
    public let savingsRatio: Double
    /// Estimated tokens for the original payload representation.
    public let estimatedOriginalTokens: Int
    /// Estimated tokens for the optimized payload representation.
    public let estimatedOptimizedTokens: Int
    /// `estimatedOriginalTokens - estimatedOptimizedTokens`. Positive values save tokens.
    public let estimatedTokenImpact: Int
    /// Codec applied to produce `optimizedSize`.
    public let chosenCodec: CompressionMode
    /// Deterministic explanation of the codec choice. Does not include payload contents.
    public let rationale: String
    /// Analysis of the original payload.
    public let analysis: PayloadAnalysis
    /// Encoded size of each considered codec, including `.none`.
    public let candidateSizes: [CompressionMode: Int]
    /// Optional context-window budget copied from the optimizer configuration.
    public let contextTokenBudget: Int?

    /// `true` when a budget was supplied and the optimized token estimate fits inside it.
    public var fitsInContextBudget: Bool? {
        guard let contextTokenBudget else { return nil }
        return estimatedOptimizedTokens <= contextTokenBudget
    }

    public var description: String {
        let savings = String(format: "%.2f", savingsRatio * 100.0)
        return "\(originalSize) B -> \(optimizedSize) B [\(savings)%] codec=\(chosenCodec.name) tokens \(estimatedOriginalTokens)->\(estimatedOptimizedTokens)"
    }
}

/// Encoded bytes plus the metrics that justified the codec choice.
public struct OptimizationResult: Sendable, Equatable {
    /// Payload after the chosen codec. Identical to the input when `metrics.chosenCodec == .none`.
    public let encodedPayload: [UInt8]
    /// Structured size, token, codec, and rationale metrics.
    public let metrics: OptimizationMetrics
}

/// Configuration for payload analysis and codec selection.
public struct AIOptimizerConfiguration: Sendable, Equatable {
    /// Maximum accepted input length. Defaults to the existing 1 MiB compression bound.
    public var maxInputByteCount: Int
    /// Optional LLM context-window budget used only for metrics and rationale.
    public var contextTokenBudget: Int?
    /// Ranking goal for codec selection.
    public var goal: OptimizationGoal
    /// Bytes-per-token heuristic used by the deterministic estimator. Must be greater than zero.
    public var bytesPerToken: Double
    /// Inputs at or below this length are described as tiny in the rationale.
    public var tinyInputByteCount: Int
    /// Entropy at or above this bits-per-byte value is described as high-entropy in the rationale.
    public var highEntropyThreshold: Double

    /// Default configuration: 1 MiB bound, token-oriented ranking, 4 bytes per token.
    public static let `default` = AIOptimizerConfiguration()

    public init(
        maxInputByteCount: Int = CompressionMode.maxInputByteCount,
        contextTokenBudget: Int? = nil,
        goal: OptimizationGoal = .smallestEstimatedTokens,
        bytesPerToken: Double = 4.0,
        tinyInputByteCount: Int = 48,
        highEntropyThreshold: Double = 7.5
    ) {
        self.maxInputByteCount = max(0, maxInputByteCount)
        if let contextTokenBudget {
            self.contextTokenBudget = max(0, contextTokenBudget)
        } else {
            self.contextTokenBudget = nil
        }
        self.goal = goal
        self.bytesPerToken = bytesPerToken > 0 ? bytesPerToken : 4.0
        self.tinyInputByteCount = max(0, tinyInputByteCount)
        self.highEntropyThreshold = min(8.0, max(0.0, highEntropyThreshold))
    }
}

/// Analyzes payloads and selects a lossless codec from the existing `.none`, `.huffman`, and `.lzw` modes.
///
/// The optimizer never encrypts data and never inspects secrets beyond size, entropy, and repetition.
/// Compression is skipped when every codec would expand the payload or increase the estimated token cost.
public enum AIOptimizer: Sendable {

    /// Measures byte size, Shannon entropy, repetition, UTF-8 validity, and estimated tokens.
    public static func analyze(
        _ input: some Collection<UInt8>,
        configuration: AIOptimizerConfiguration = .default
    ) -> PayloadAnalysis {
        analyzeBytes(Array(input), configuration: configuration)
    }

    /// Selects a codec and returns metrics without requiring the caller to keep the encoded bytes.
    public static func evaluate(
        _ input: some Collection<UInt8>,
        configuration: AIOptimizerConfiguration = .default
    ) throws(SwiftCryptError) -> OptimizationMetrics {
        try optimize(input, configuration: configuration).metrics
    }

    /// Applies the selected codec and returns the encoded payload with structured metrics.
    public static func optimize(
        _ input: some Collection<UInt8>,
        configuration: AIOptimizerConfiguration = .default
    ) throws(SwiftCryptError) -> OptimizationResult {
        let bytes = Array(input)
        try enforceInputLimit(bytes.count, configuration: configuration)

        let analysis = analyzeBytes(bytes, configuration: configuration)
        var encodedByCodec: [CompressionMode: [UInt8]] = [:]
        var candidateSizes: [CompressionMode: Int] = [:]

        for mode in CompressionMode.allCases {
            let encoded = try encode(bytes, mode: mode)
            encodedByCodec[mode] = encoded
            candidateSizes[mode] = encoded.count
        }

        let chosen = selectCodec(
            original: bytes,
            analysis: analysis,
            encodedByCodec: encodedByCodec,
            configuration: configuration
        )
        let encodedPayload = encodedByCodec[chosen] ?? bytes
        let metrics = makeMetrics(
            original: bytes,
            encoded: encodedPayload,
            chosen: chosen,
            analysis: analysis,
            candidateSizes: candidateSizes,
            configuration: configuration
        )
        return OptimizationResult(encodedPayload: encodedPayload, metrics: metrics)
    }

    /// Applies an explicit codec. Unlike `optimize`, this honors the caller even if the result expands.
    public static func apply(
        _ input: some Collection<UInt8>,
        codec: CompressionMode,
        configuration: AIOptimizerConfiguration = .default
    ) throws(SwiftCryptError) -> OptimizationResult {
        let bytes = Array(input)
        try enforceInputLimit(bytes.count, configuration: configuration)
        let analysis = analyzeBytes(bytes, configuration: configuration)
        let encoded = try encode(bytes, mode: codec)
        var candidateSizes: [CompressionMode: Int] = [.none: bytes.count]
        candidateSizes[codec] = encoded.count
        let metrics = makeMetrics(
            original: bytes,
            encoded: encoded,
            chosen: codec,
            analysis: analysis,
            candidateSizes: candidateSizes,
            configuration: configuration,
            explicitCodec: true
        )
        return OptimizationResult(encodedPayload: encoded, metrics: metrics)
    }

    /// Restores a payload previously produced by `optimize` or `apply`.
    public static func restore(
        _ encoded: some Collection<UInt8>,
        codec: CompressionMode,
        maxOutputByteCount: Int = CompressionMode.maxInputByteCount
    ) throws(SwiftCryptError) -> [UInt8] {
        let bytes = Array(encoded)
        let limit = max(0, maxOutputByteCount)
        if codec == .none {
            guard bytes.count <= limit else { throw .oversizedPayload }
            return bytes
        }
        guard bytes.count <= maxEncodedByteCount(for: limit) else { throw .oversizedPayload }
        let restored = try PreEncryptionCompression.decompress(bytes, mode: codec)
        guard restored.count <= limit else { throw .oversizedPayload }
        return restored
    }

    /// Deterministic token estimate used by analysis and metrics.
    ///
    /// UTF-8 text is estimated from its raw byte length. Binary or compressed bytes are estimated
    /// after Base64 expansion so the figure matches a typical LLM text channel.
    public static func estimatedTokenCount(
        for input: some Collection<UInt8>,
        asUTF8Text: Bool,
        bytesPerToken: Double = 4.0
    ) -> Int {
        let bytes = Array(input)
        guard !bytes.isEmpty else { return 0 }
        let divisor = bytesPerToken > 0 ? bytesPerToken : 4.0
        let representedByteCount: Int
        if asUTF8Text {
            representedByteCount = bytes.count
        } else {
            representedByteCount = base64EncodedByteCount(bytes.count)
        }
        let tokens = Int(ceil(Double(representedByteCount) / divisor))
        return max(1, tokens)
    }

    // MARK: - Analysis

    private static func analyzeBytes(
        _ bytes: [UInt8],
        configuration: AIOptimizerConfiguration
    ) -> PayloadAnalysis {
        let isValidUTF8 = String(validating: bytes, as: UTF8.self) != nil
        return PayloadAnalysis(
            byteCount: bytes.count,
            uniqueByteCount: uniqueByteCount(bytes),
            shannonEntropyBitsPerByte: shannonEntropy(bytes),
            consecutiveRepetitionRatio: consecutiveRepetitionRatio(bytes),
            longestRunLength: longestRunLength(bytes),
            isValidUTF8: isValidUTF8,
            estimatedTokenCount: estimatedTokenCount(
                for: bytes,
                asUTF8Text: isValidUTF8,
                bytesPerToken: configuration.bytesPerToken
            ),
            contextTokenBudget: configuration.contextTokenBudget
        )
    }

    private static func uniqueByteCount(_ bytes: [UInt8]) -> Int {
        var seen = [Bool](repeating: false, count: 256)
        var unique = 0
        for byte in bytes where !seen[Int(byte)] {
            seen[Int(byte)] = true
            unique += 1
        }
        return unique
    }

    private static func shannonEntropy(_ bytes: [UInt8]) -> Double {
        guard !bytes.isEmpty else { return 0.0 }
        var counts = [Int](repeating: 0, count: 256)
        for byte in bytes {
            counts[Int(byte)] += 1
        }
        let total = Double(bytes.count)
        var entropy = 0.0
        for count in counts where count > 0 {
            let probability = Double(count) / total
            entropy -= probability * log2(probability)
        }
        return entropy
    }

    private static func consecutiveRepetitionRatio(_ bytes: [UInt8]) -> Double {
        guard bytes.count > 1 else { return 0.0 }
        var repeats = 0
        for index in 1..<bytes.count where bytes[index] == bytes[index - 1] {
            repeats += 1
        }
        return Double(repeats) / Double(bytes.count - 1)
    }

    private static func longestRunLength(_ bytes: [UInt8]) -> Int {
        guard !bytes.isEmpty else { return 0 }
        var longest = 1
        var run = 1
        for index in 1..<bytes.count {
            if bytes[index] == bytes[index - 1] {
                run += 1
                longest = max(longest, run)
            } else {
                run = 1
            }
        }
        return longest
    }

    // MARK: - Codec selection

    private static func encode(_ bytes: [UInt8], mode: CompressionMode) throws(SwiftCryptError) -> [UInt8] {
        if mode == .none { return bytes }
        do {
            return try PreEncryptionCompression.compress(bytes, mode: mode)
        } catch {
            throw .invalidCompressionParameters
        }
    }

    private static func selectCodec(
        original: [UInt8],
        analysis: PayloadAnalysis,
        encodedByCodec: [CompressionMode: [UInt8]],
        configuration: AIOptimizerConfiguration
    ) -> CompressionMode {
        var best = CompressionMode.none
        var bestScore = score(
            codec: .none,
            original: original,
            encoded: original,
            analysis: analysis,
            configuration: configuration
        )

        for mode in [CompressionMode.huffman, .lzw] {
            guard let encoded = encodedByCodec[mode] else { continue }
            // Never keep a codec that expands the stored bytes.
            guard encoded.count < original.count else { continue }
            let candidate = score(
                codec: mode,
                original: original,
                encoded: encoded,
                analysis: analysis,
                configuration: configuration
            )
            if isBetter(candidate, than: bestScore, codec: mode, current: best, goal: configuration.goal) {
                best = mode
                bestScore = candidate
            }
        }
        return best
    }

    private struct CodecScore {
        let tokens: Int
        let bytes: Int
    }

    private static func score(
        codec: CompressionMode,
        original: [UInt8],
        encoded: [UInt8],
        analysis: PayloadAnalysis,
        configuration: AIOptimizerConfiguration
    ) -> CodecScore {
        let asUTF8Text = codec == .none && analysis.isValidUTF8
        return CodecScore(
            tokens: estimatedTokenCount(
                for: encoded,
                asUTF8Text: asUTF8Text,
                bytesPerToken: configuration.bytesPerToken
            ),
            bytes: encoded.count
        )
    }

    private static func isBetter(
        _ candidate: CodecScore,
        than current: CodecScore,
        codec: CompressionMode,
        current currentCodec: CompressionMode,
        goal: OptimizationGoal
    ) -> Bool {
        switch goal {
        case .smallestBytes:
            if candidate.bytes != current.bytes {
                return candidate.bytes < current.bytes
            }
            return tieBreakRank(codec) < tieBreakRank(currentCodec)
        case .smallestEstimatedTokens:
            if candidate.tokens != current.tokens {
                return candidate.tokens < current.tokens
            }
            if candidate.bytes != current.bytes {
                return candidate.bytes < current.bytes
            }
            return tieBreakRank(codec) < tieBreakRank(currentCodec)
        }
    }

    private static func tieBreakRank(_ codec: CompressionMode) -> Int {
        switch codec {
        case .none: 0
        case .huffman: 1
        case .lzw: 2
        }
    }

    private static func makeMetrics(
        original: [UInt8],
        encoded: [UInt8],
        chosen: CompressionMode,
        analysis: PayloadAnalysis,
        candidateSizes: [CompressionMode: Int],
        configuration: AIOptimizerConfiguration,
        explicitCodec: Bool = false
    ) -> OptimizationMetrics {
        let originalTokens = analysis.estimatedTokenCount
        let optimizedTokens = estimatedTokenCount(
            for: encoded,
            asUTF8Text: chosen == .none && analysis.isValidUTF8,
            bytesPerToken: configuration.bytesPerToken
        )
        let savingsRatio: Double
        if original.isEmpty {
            savingsRatio = 0.0
        } else {
            savingsRatio = Double(original.count - encoded.count) / Double(original.count)
        }
        return OptimizationMetrics(
            originalSize: original.count,
            optimizedSize: encoded.count,
            savingsRatio: savingsRatio,
            estimatedOriginalTokens: originalTokens,
            estimatedOptimizedTokens: optimizedTokens,
            estimatedTokenImpact: originalTokens - optimizedTokens,
            chosenCodec: chosen,
            rationale: rationale(
                original: original,
                encoded: encoded,
                chosen: chosen,
                analysis: analysis,
                candidateSizes: candidateSizes,
                configuration: configuration,
                optimizedTokens: optimizedTokens,
                explicitCodec: explicitCodec
            ),
            analysis: analysis,
            candidateSizes: candidateSizes,
            contextTokenBudget: configuration.contextTokenBudget
        )
    }

    private static func rationale(
        original: [UInt8],
        encoded: [UInt8],
        chosen: CompressionMode,
        analysis: PayloadAnalysis,
        candidateSizes: [CompressionMode: Int],
        configuration: AIOptimizerConfiguration,
        optimizedTokens: Int,
        explicitCodec: Bool
    ) -> String {
        var parts: [String] = []
        if explicitCodec {
            parts.append("Applied explicit codec \(chosen.name).")
        } else {
            parts.append("Selected \(chosen.name).")
        }

        if original.isEmpty {
            parts.append("Empty input needs no compression.")
        } else if original.count <= configuration.tinyInputByteCount {
            parts.append("Input is tiny (\(original.count) bytes); codec headers usually dominate.")
        }

        if analysis.shannonEntropyBitsPerByte >= configuration.highEntropyThreshold {
            parts.append(
                "Shannon entropy \(format(analysis.shannonEntropyBitsPerByte)) bits/byte is high."
            )
        } else if !original.isEmpty {
            parts.append(
                "Shannon entropy \(format(analysis.shannonEntropyBitsPerByte)) bits/byte, repetition \(format(analysis.consecutiveRepetitionRatio))."
            )
        }

        let huffmanSize = candidateSizes[.huffman].map(String.init) ?? "n/a"
        let lzwSize = candidateSizes[.lzw].map(String.init) ?? "n/a"
        parts.append("Candidate sizes: none=\(original.count), huffman=\(huffmanSize), lzw=\(lzwSize).")

        if chosen == .none {
            parts.append("Kept the original bytes because compression did not improve the \(configuration.goal.rawValue) goal.")
        } else {
            parts.append("Encoded \(original.count) -> \(encoded.count) bytes.")
        }

        parts.append("Estimated tokens \(analysis.estimatedTokenCount) -> \(optimizedTokens).")
        if let budget = configuration.contextTokenBudget {
            if optimizedTokens <= budget {
                parts.append("Fits in the \(budget)-token context budget.")
            } else {
                parts.append("Exceeds the \(budget)-token context budget.")
            }
        }
        return parts.joined(separator: " ")
    }

    private static func format(_ value: Double) -> String {
        String(format: "%.3f", value)
    }

    private static func enforceInputLimit(
        _ count: Int,
        configuration: AIOptimizerConfiguration
    ) throws(SwiftCryptError) {
        guard count <= configuration.maxInputByteCount else { throw .oversizedPayload }
        guard count <= CompressionMode.maxInputByteCount else { throw .oversizedPayload }
    }

    private static func maxEncodedByteCount(for maxInputByteCount: Int) -> Int {
        8 * max(0, maxInputByteCount)
    }

    private static func base64EncodedByteCount(_ byteCount: Int) -> Int {
        ((byteCount + 2) / 3) * 4
    }
}
