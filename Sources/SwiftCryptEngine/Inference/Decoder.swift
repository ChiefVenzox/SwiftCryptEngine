#if MLXBackend
import Foundation
import MLX

/// Fused SwiGLU used by every decode and prefill MLP. Compilation matches the
/// shapeless kernel MLX-LM applies, without changing the SiLU definition.
private let compiledSwiGLU: @Sendable (MLXArray, MLXArray) -> MLXArray = compile(shapeless: true) {
    gate, up in
    (gate * sigmoid(gate)) * up
}

/// One request owns the cache. Capacity is reserved up to the request limit so
/// appending a token writes into the existing buffer instead of concatenating.
final class DecoderCache {
    private(set) var keys: MLXArray
    private(set) var values: MLXArray
    private let limit: Int

    init(config: DecoderConfig, dtype: DType, limit: Int) {
        self.limit = limit
        // Allocate the request capacity once so prefill and decode never
        // concatenate the growing history.
        let shape = [1, config.numKeyValueHeads, limit, config.width]
        keys = MLXArray.zeros(shape, dtype: dtype)
        values = MLXArray.zeros(shape, dtype: dtype)
    }

    func append(_ k: MLXArray, _ v: MLXArray, offset: Int) -> (MLXArray, MLXArray) {
        let end = offset + k.dim(2)
        let capacity = keys.dim(2)
        if end > capacity {
            var shape = keys.shape
            shape[2] = min(limit, max(end, capacity * 2)) - capacity
            keys = concatenated([keys, MLXArray.zeros(shape, dtype: k.dtype)], axis: 2)
            values = concatenated([values, MLXArray.zeros(shape, dtype: v.dtype)], axis: 2)
        }
        keys[.ellipsis, offset..<end, 0...] = k
        values[.ellipsis, offset..<end, 0...] = v
        return (keys[.ellipsis, ..<end, 0...], values[.ellipsis, ..<end, 0...])
    }
}

struct TransformerDecoder {
    let config: DecoderConfig
    let weights: DecoderWeights
    let metal: Bool
    let dtype: DType

    func makeCache(limit: Int) -> [DecoderCache] {
        weights.layers.map { _ in DecoderCache(config: config, dtype: dtype, limit: limit) }
    }

    /// Input shape [tokens]. For intermediate prefill chunks only the cache
    /// matters. Only the final hidden row needs a vocabulary projection.
    func forward(_ ids: MLXArray, offset: Int, cache: [DecoderCache], project: Bool) -> MLXArray {
        let n = ids.dim(0)
        let d = config.hiddenSize, kv = config.kvWidth
        let positions = metal ? nil : Positions(config: config, offset: offset, length: n)
        var x = weights.embedding.embed(ids)
        for (i, layer) in weights.layers.enumerated() {
            var qkv = layer.qkv.project(norm(x, weight: layer.inputNorm))
            if let bias = layer.qkvBias { qkv = qkv + bias }
            let chunks = qkv.split(indices: [d, d + kv], axis: -1)
            func heads(_ tensor: MLXArray) -> MLXArray {
                tensor.reshaped(1, n, -1, config.width).transposed(0, 2, 1, 3)
            }
            let q = rotate(heads(chunks[0]), offset: offset, positions: positions)
            let k = rotate(heads(chunks[1]), offset: offset, positions: positions)
            let (keys, values) = cache[i].append(k, heads(chunks[2]), offset: offset)
            if !project && i == weights.layers.count - 1 { break }
            let attention = attend(q, keys, values, positions: positions)
                .transposed(0, 2, 1, 3).reshaped(n, d)
            let residual = x + layer.output.project(attention)
            let gated = layer.gateUp.project(norm(residual, weight: layer.postNorm))
            let (gate, up) = gated.split(axis: -1)
            x = residual + layer.down.project(compiledSwiGLU(gate, up))
        }
        if !project { return x }
        let last = norm(x[(n - 1)..<n], weight: weights.finalNorm)
        return weights.head.project(last).reshaped(-1)
    }

    private func norm(_ x: MLXArray, weight: MLXArray) -> MLXArray {
        #if canImport(Metal)
        if metal {
            return MLXFast.rmsNorm(x, weight: weight, eps: config.rmsNormEps)
        }
        #endif
        return x * rsqrt((x * x).mean(axis: -1, keepDims: true) + config.rmsNormEps) * weight
    }

    private func rotate(_ x: MLXArray, offset: Int, positions: Positions?) -> MLXArray {
        #if canImport(Metal)
        if metal {
            return MLXFast.RoPE(x, dimensions: config.width, traditional: false,
                                base: config.ropeTheta ?? 10000, scale: 1, offset: offset)
        }
        #endif
        let (first, second) = x.split(axis: -1)
        let p = positions!
        return concatenated([first * p.cosine - second * p.sine,
                             second * p.cosine + first * p.sine], axis: -1)
    }

    private func attend(
        _ q: MLXArray, _ k: MLXArray, _ v: MLXArray, positions: Positions?
    ) -> MLXArray {
        let scale = 1 / Float(config.width).squareRoot()
        #if canImport(Metal)
        if metal {
            let mask: MLXFast.ScaledDotProductAttentionMaskMode = q.dim(2) == 1 ? .none : .causal
            return MLXFast.scaledDotProductAttention(
                queries: q, keys: k, values: v, scale: scale, mask: mask)
        }
        #endif
        // Broadcast shared KV heads across groups, without materializing copies.
        let heads = config.numKeyValueHeads
        let count = q.dim(2), width = config.width
        let queries = q.reshaped(heads, -1, count, width)
        let keys = k.reshaped(heads, 1, -1, width)
        var scores = matmul(queries * scale, keys.transposed(0, 1, 3, 2))
        if let mask = positions?.mask { scores = which(mask, scores, -Float.infinity) }
        return matmul(softmax(scores, axis: -1), v.reshaped(heads, 1, -1, width))
            .reshaped(1, -1, count, width)
    }

    /// Reuse trigonometric terms and the offset-aware causal mask across CPU layers.
    private struct Positions {
        let sine, cosine: MLXArray
        let mask: MLXArray?

        init(config: DecoderConfig, offset: Int, length: Int) {
            let half = config.width / 2
            let step = -log(config.ropeTheta ?? 10000) / Float(half)
            let frequencies = exp(arange(half, dtype: .float32) * step)
            let positions = (arange(length) + offset).reshaped(-1, 1)
            let angles = positions.asType(.float32) * frequencies
            sine = sin(angles)
            cosine = cos(angles)
            mask = length > 1 ? (arange(offset + length) .<= positions) : nil
        }
    }
}
#endif
