#if MLXBackend
import Foundation
import MLX

public enum MLXInferenceError: Error, Equatable, CustomStringConvertible {
    case metalUnavailable
    case unsupportedModel
    case invalidWeights(String)
    case invalidPrompt
    case invalidOptions
    case contextOverflow(Int)
    case invalidOutput

    public var description: String {
        switch self {
        case .metalUnavailable: "Metal requires an Apple silicon device with MLX Metal shaders."
        case .unsupportedModel: "Expected a standard Qwen2 or Llama decoder with full attention and unscaled RoPE."
        case .invalidWeights(let name): "Missing or incompatible model tensor or file: \(name)"
        case .invalidPrompt: "Supply a nonempty prompt with valid vocabulary IDs."
        case .invalidOptions: "Check token budget, prefill chunk size, temperature and stop IDs."
        case .contextOverflow(let limit): "The requested sequence exceeds the model context of \(limit) tokens."
        case .invalidOutput: "The model produced an invalid token."
        }
    }
}

struct DecoderConfig: Decodable {
    struct Quantization: Decodable {
        let bits: Int
        let groupSize: Int
        let mode: String?
    }
    struct Scaling: Decodable {}
    let modelType: String
    let vocabSize: Int
    let hiddenSize: Int
    let intermediateSize: Int
    let numHiddenLayers: Int
    let numAttentionHeads: Int
    let numKeyValueHeads: Int
    let maxPositionEmbeddings: Int
    let rmsNormEps: Float
    let ropeTheta: Float?
    let ropeScaling: Scaling?
    let ropeTraditional: Bool?
    let headDim: Int?
    let tieWordEmbeddings: Bool?
    let hiddenAct: String?
    let useSlidingWindow: Bool?
    let attentionBias: Bool?
    let mlpBias: Bool?
    let quantization: Quantization?
    var width: Int { hiddenSize / numAttentionHeads }
    var kvWidth: Int { width * numKeyValueHeads }

    func validate() throws {
        guard ["llama", "qwen2"].contains(modelType),
              (1...512).contains(numHiddenLayers), (1...1024).contains(numAttentionHeads),
              (1...numAttentionHeads).contains(numKeyValueHeads),
              numAttentionHeads.isMultiple(of: numKeyValueHeads),
              (1...131072).contains(hiddenSize), hiddenSize.isMultiple(of: numAttentionHeads),
              (2...512).contains(width), width.isMultiple(of: 2), headDim == nil || headDim == width,
              (1...1_048_576).contains(intermediateSize), (2...1_048_576).contains(vocabSize),
              (1...Int(Int32.max)).contains(maxPositionEmbeddings),
              rmsNormEps.isFinite, rmsNormEps > 0, (ropeTheta ?? 10000) > 0,
              ropeScaling == nil, ropeTraditional != true, useSlidingWindow != true,
              hiddenAct == nil || hiddenAct == "silu", mlpBias != true,
              modelType == "qwen2" || attentionBias != true else {
            throw MLXInferenceError.unsupportedModel
        }
        if let q = quantization {
            guard [4, 8].contains(q.bits), [32, 64, 128].contains(q.groupSize),
                  q.mode == nil || q.mode == "affine" else {
                throw MLXInferenceError.invalidWeights("quantization")
            }
        }
    }
}

/// A packed matrix stays quantized through multiplication. For a tied vocabulary
/// only the prompt's selected embedding rows are dequantized.
struct DecoderMatrix {
    let weight: MLXArray
    let scales: MLXArray?
    let biases: MLXArray?
    let format: DecoderConfig.Quantization?

    var arrays: [MLXArray] { [weight, scales, biases].compactMap { $0 } }

    func project(_ x: MLXArray) -> MLXArray {
        if let format, let scales {
            return quantizedMM(x, weight, scales: scales, biases: biases,
                               groupSize: format.groupSize, bits: format.bits)
        }
        return matmul(x, weight.T)
    }

    func embed(_ tokens: MLXArray) -> MLXArray {
        let rows = weight.take(tokens, axis: 0)
        if let format, let scales {
            return dequantized(rows, scales: scales.take(tokens, axis: 0),
                               biases: biases?.take(tokens, axis: 0),
                               groupSize: format.groupSize, bits: format.bits)
        }
        return rows
    }
}

struct DecoderLayer {
    let inputNorm, postNorm: MLXArray
    let qkv, output, gateUp, down: DecoderMatrix
    let qkvBias: MLXArray?
}

struct DecoderWeights {
    let embedding, head: DecoderMatrix
    let layers: [DecoderLayer]
    let finalNorm: MLXArray

    init(directory: URL, config: DecoderConfig, dtype: DType?) throws {
        let files = try FileManager.default.contentsOfDirectory(at: directory, includingPropertiesForKeys: nil)
            .filter { $0.lastPathComponent == "model.safetensors" ||
                ($0.lastPathComponent.hasPrefix("model-") && $0.pathExtension == "safetensors") }
        guard !files.isEmpty else { throw MLXInferenceError.invalidWeights("model.safetensors") }
        var tensors = [String: MLXArray]()
        for file in files {
            for (name, value) in try loadArrays(url: file) {
                guard tensors.updateValue(value, forKey: name) == nil else {
                    throw MLXInferenceError.invalidWeights(name)
                }
            }
        }

        func tensor(_ name: String, _ shape: [Int], packed: Bool = false) throws -> MLXArray {
            guard let array = tensors.removeValue(forKey: name), array.shape == shape,
                  packed ? array.dtype == .uint32 : [.float16, .float32, .bfloat16].contains(array.dtype) else {
                throw MLXInferenceError.invalidWeights(name)
            }
            guard !packed, let dtype else { return array }
            return array.asType(dtype)
        }

        // Merge output rows once, saving two projection dispatches for QKV
        // and one for the gated MLP at every layer and every generated token.
        func matrix(_ parts: [(String, Int)], input: Int) throws -> DecoderMatrix {
            let packed = tensors[parts[0].0 + ".weight"]?.dtype == .uint32
            func merge(_ suffix: String, columns: Int, packed: Bool = false) throws -> MLXArray {
                let arrays = try parts.map { try tensor($0.0 + suffix, [$0.1, columns], packed: packed) }
                return arrays.count == 1 ? arrays[0] : concatenated(arrays, axis: 0)
            }
            let result: DecoderMatrix
            if packed {
                guard let q = config.quantization, input.isMultiple(of: q.groupSize) else {
                    throw MLXInferenceError.invalidWeights(parts[0].0)
                }
                let groups = input / q.groupSize
                result = try DecoderMatrix(
                    weight: merge(".weight", columns: input * q.bits / 32, packed: true),
                    scales: merge(".scales", columns: groups), biases: merge(".biases", columns: groups),
                    format: q)
            } else {
                result = try DecoderMatrix(weight: merge(".weight", columns: input),
                                           scales: nil, biases: nil, format: nil)
            }
            return result
        }

        let d = config.hiddenSize, kv = config.kvWidth, m = config.intermediateSize
        embedding = try matrix([("model.embed_tokens", config.vocabSize)], input: d)
        head = config.tieWordEmbeddings == true ? embedding :
            try matrix([("lm_head", config.vocabSize)], input: d)
        finalNorm = try tensor("model.norm.weight", [d])
        try checkedEval(embedding.arrays + head.arrays + [finalNorm])
        var blocks = [DecoderLayer]()
        for i in 0..<config.numHiddenLayers {
            try Task.checkCancellation()
            let prefix = "model.layers.\(i)."
            let attention = prefix + "self_attn."
            let mlp = prefix + "mlp."
            let parts = [(attention + "q_proj", d), (attention + "k_proj", kv), (attention + "v_proj", kv)]
            let bias = config.modelType == "qwen2" ?
                try concatenated(parts.map { try tensor($0.0 + ".bias", [$0.1]) }, axis: 0) : nil
            let layer = try DecoderLayer(
                inputNorm: tensor(prefix + "input_layernorm.weight", [d]),
                postNorm: tensor(prefix + "post_attention_layernorm.weight", [d]),
                qkv: matrix(parts, input: d),
                output: matrix([(attention + "o_proj", d)], input: d),
                gateUp: matrix([(mlp + "gate_proj", m), (mlp + "up_proj", m)], input: d),
                down: matrix([(mlp + "down_proj", d)], input: m),
                qkvBias: bias)
            // Finish packing one block before loading the next shard's data.
            let matrices = [layer.qkv, layer.output, layer.gateUp, layer.down]
            let norms = [layer.inputNorm, layer.postNorm, bias].compactMap { $0 }
            try checkedEval(matrices.flatMap(\.arrays) + norms)
            blocks.append(layer)
        }
        layers = blocks
        if let unexpected = tensors.keys.first(where: { !$0.hasSuffix(".rotary_emb.inv_freq") && $0 != "lm_head.weight" }) {
            throw MLXInferenceError.invalidWeights(unexpected)
        }
    }
}
#endif
