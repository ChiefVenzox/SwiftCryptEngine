#if MLXBackend
import Foundation
import MLX

/// Exact cosine search using the current MLX device. Reuse this index on the
/// same actor as the model. MLX arrays stay on the device between searches.
public struct MLXEmbeddingIndex: EmbeddingSearch {
    public let count: Int
    public let dimensions: Int
    private let vectors: MLXArray

    public init(documents: [[Float]]) throws {
        let (values, width) = try EmbeddingIndex.prepare(documents)
        count = documents.count
        dimensions = width
        vectors = MLXArray(values, [count, width])
    }

    /// Accept model output directly, without first converting it to Swift rows.
    public init(documents: MLXArray) throws {
        vectors = try Self.normalized(documents)
        count = documents.dim(0)
        dimensions = documents.dim(1)
    }

    /// Seal the normalized document matrix as Safetensors in an Ascon box.
    /// Use a separate 128-bit key and bind the model version and document order in context.
    public func seal(using key: SymmetricKey, context: String) throws -> AsconAEAD.SealedBox {
        guard key.byteCount == AsconAEAD.keyByteCount else {
            throw SwiftCryptError.invalidKeyLength(expected: AsconAEAD.keyByteCount, actual: key.byteCount)
        }
        let data = try saveToData(arrays: ["documents": vectors])
        return try key.withUnsafeBytes {
            try AsconAEAD.seal(plaintext: data, key: $0, associatedData: Self.cacheContext(context))
        }
    }

    /// Authenticate before passing any bytes to the Safetensors reader.
    public init(opening box: AsconAEAD.SealedBox, using key: SymmetricKey, context: String) throws {
        let bytes = try key.withUnsafeBytes {
            try AsconAEAD.open(box, key: $0, associatedData: Self.cacheContext(context))
        }
        let tensors = try loadArrays(data: Data(bytes))
        guard tensors.count == 1, let rows = tensors["documents"],
              rows.ndim == 2, rows.dim(0) > 0, rows.dim(1) > 0 else {
            throw EmbeddingError.invalidShape
        }
        guard rows.dtype == .float32 else { throw EmbeddingError.unsupportedDataType }
        // Validate unit length without normalizing a second time. Repeated
        // cache round trips must preserve the original scores and tie order.
        let valid = try withError {
            let squaredNorms = (rows * rows).sum(axis: 1)
            let unitRows = (MLX.abs(squaredNorms - 1) .< Float(1e-3)).all()
            eval(rows, unitRows)
            return unitRows
        }
        guard valid.item(Bool.self) else { throw EmbeddingError.invalidVector }
        vectors = rows
        count = rows.dim(0)
        dimensions = rows.dim(1)
    }

    private static func cacheContext(_ context: String) -> [UInt8] {
        Array("SwiftCryptEngine.MLXEmbeddingIndex.v1\0".utf8) + context.utf8
    }

    public func search(queries: [[Float]], k: Int) throws -> [[EmbeddingMatch]] {
        guard (1...count).contains(k) else { throw EmbeddingError.invalidK }
        let (values, width) = try EmbeddingIndex.prepare(queries, dimensions: dimensions)
        return try rank(MLXArray(values, [queries.count, width]), k: k)
    }

    public func search(queries: MLXArray, k: Int) throws -> [[EmbeddingMatch]] {
        guard (1...count).contains(k) else { throw EmbeddingError.invalidK }
        guard queries.ndim == 2, queries.dim(1) == dimensions else {
            throw EmbeddingError.invalidShape
        }
        return try rank(Self.normalized(queries), k: k)
    }

    private func rank(_ normalized: MLXArray, k: Int) throws -> [[EmbeddingMatch]] {
        var results = [[EmbeddingMatch]]()
        let queryCount = normalized.dim(0)
        results.reserveCapacity(queryCount)

        // A score tile is at most 32 x 32,768 Float32 values (4 MiB).
        // Evaluate and reduce it before scheduling the next lazy operation.
        for start in stride(from: 0, to: queryCount, by: 32) {
            let end = min(start + 32, queryCount)
            let batch = normalized[start..<end]
            var best = (start..<end).map { _ in TopMatches(k: k) }
            for offset in stride(from: 0, to: count, by: 32_768) {
                let limit = min(offset + 32_768, count)
                let width = limit - offset
                let scores = try withError {
                    let tile = matmul(batch, vectors[offset..<limit].T)
                    tile.eval()
                    return tile
                }
                // On unified memory, read contiguous output in place. The Data
                // view is borrowed and must never outlive its MLXArray.
                withExtendedLifetime(scores) {
                    scores.asData(access: .noCopyIfContiguous).data.withUnsafeBytes { bytes in
                        for q in best.indices {
                            for d in 0..<width {
                                let position = (q * width + d) * MemoryLayout<Float>.stride
                                let score = bytes.loadUnaligned(fromByteOffset: position, as: Float.self)
                                best[q].insert(index: offset + d, score: score)
                            }
                        }
                    }
                }
            }
            results.append(contentsOf: best.map { $0.sorted() })
        }
        return results
    }

    private static func normalized(_ rows: MLXArray) throws -> MLXArray {
        guard rows.ndim == 2, rows.dim(0) > 0, rows.dim(1) > 0 else {
            throw EmbeddingError.invalidShape
        }
        guard [.float16, .bfloat16, .float32].contains(rows.dtype) else {
            throw EmbeddingError.unsupportedDataType
        }

        // Rescale before squaring to keep norms within Float32 range. Zero
        // and nonfinite rows produce nonfinite normalized values and fail together.
        let (vectors, valid) = try withError {
            let values = rows.asType(.float32)
            let scaled = values / MLX.abs(values).max(axis: 1, keepDims: true)
            let vectors = scaled * rsqrt((scaled * scaled).sum(axis: 1, keepDims: true))
            let valid = isFinite(vectors).all()
            eval(vectors, valid)
            return (vectors, valid)
        }
        guard valid.item(Bool.self) else { throw EmbeddingError.invalidVector }
        return vectors
    }
}
#endif
