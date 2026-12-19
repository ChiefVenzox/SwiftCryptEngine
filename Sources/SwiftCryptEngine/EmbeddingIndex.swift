/// A zero-based row in the original document matrix and its cosine similarity.
public struct EmbeddingMatch: Sendable, Equatable, Encodable {
    public let index: Int
    public let score: Float

    public init(index: Int, score: Float) {
        self.index = index
        self.score = score
    }

    fileprivate func precedes(_ other: Self) -> Bool {
        score == other.score ? index < other.index : score > other.score
    }
}

public enum EmbeddingError: Error, Equatable, CustomStringConvertible {
    case invalidShape
    case invalidVector
    case invalidK
    case unsupportedDataType

    public var description: String {
        switch self {
        case .invalidShape: "Expected a nonempty matrix with matching embedding dimensions."
        case .invalidVector: "Embedding rows must contain finite values and have a nonzero norm."
        case .invalidK: "k must be between 1 and the document count."
        case .unsupportedDataType: "Expected float16, bfloat16 or float32 embeddings."
        }
    }
}

/// Build once per corpus. Supply embeddings from the same model for each batch of queries.
public protocol EmbeddingSearch {
    var count: Int { get }
    var dimensions: Int { get }
    init(documents: [[Float]]) throws
    /// One list per query in input order. Exact ties favor the smaller document index.
    func search(queries: [[Float]], k: Int) throws -> [[EmbeddingMatch]]
}

private func validateShape(_ rows: [[Float]], dimensions: Int? = nil) throws -> Int {
    guard let width = rows.first?.count, width > 0,
          dimensions == nil || dimensions == width,
          rows.allSatisfy({ $0.count == width }),
          rows.count <= Int32.max, width <= Int32.max,
          rows.count <= Int.max / MemoryLayout<Float>.stride / width else {
        throw EmbeddingError.invalidShape
    }
    return width
}

/// Portable, exact cosine search with contiguous, normalized Float32 document rows.
public struct EmbeddingIndex: EmbeddingSearch, Sendable {
    public let count: Int
    public let dimensions: Int
    private let vectors: [Float]

    public init(documents: [[Float]]) throws {
        count = documents.count
        (vectors, dimensions) = try Self.prepare(documents)
    }

    // Pack Swift rows in one pass. The MLX adapter uses the same buffer layout.
    static func prepare(_ rows: [[Float]], dimensions: Int? = nil) throws -> ([Float], Int) {
        let width = try validateShape(rows, dimensions: dimensions)
        var storage = [Float]()
        storage.reserveCapacity(rows.count * width)
        for row in rows {
            try appendNormalized(row, to: &storage)
        }
        return (storage, width)
    }

    public func search(queries: [[Float]], k: Int) throws -> [[EmbeddingMatch]] {
        guard (1...count).contains(k) else { throw EmbeddingError.invalidK }
        _ = try validateShape(queries, dimensions: dimensions)
        var query = [Float]()
        query.reserveCapacity(dimensions)
        return try vectors.withUnsafeBytes { documents in
            try queries.map { row in
                query.removeAll(keepingCapacity: true)
                try Self.appendNormalized(row, to: &query)
                var best = TopMatches(k: k)
                query.withUnsafeBytes { bytes in
                    for i in 0..<count {
                        let score = Self.dot(bytes, documents, offset: i * bytes.count)
                        best.insert(index: i, score: score)
                    }
                }
                return best.sorted()
            }
        }
    }

    private static func appendNormalized(_ row: [Float], to storage: inout [Float]) throws {
        // Accumulating in Double also handles very large or very small finite Float inputs.
        let squaredNorm = row.reduce(0.0) { $0 + Double($1) * Double($1) }
        guard squaredNorm > 0, squaredNorm.isFinite else { throw EmbeddingError.invalidVector }
        let scale = 1 / squaredNorm.squareRoot()
        for value in row { storage.append(Float(Double(value) * scale)) }
    }

    private static func dot(
        _ query: UnsafeRawBufferPointer, _ documents: UnsafeRawBufferPointer, offset: Int
    ) -> Float {
        // Rows need not start on a SIMD boundary or have a multiple of eight components.
        var sum = SIMD8<Float>.zero
        var cursor = 0
        let stride = MemoryLayout<SIMD8<Float>>.stride
        while cursor + stride <= query.count {
            let a = query.loadUnaligned(fromByteOffset: cursor, as: SIMD8<Float>.self)
            let b = documents.loadUnaligned(fromByteOffset: offset + cursor, as: SIMD8<Float>.self)
            sum += a * b
            cursor += stride
        }
        var result = sum.sum()
        while cursor < query.count {
            let a = query.loadUnaligned(fromByteOffset: cursor, as: Float.self)
            let b = documents.loadUnaligned(fromByteOffset: offset + cursor, as: Float.self)
            result += a * b
            cursor += MemoryLayout<Float>.stride
        }
        return result
    }
}

/// Keep the worst retained match at the root. Both backends use the same tie rule
/// even when equal scores straddle a tile boundary.
struct TopMatches {
    private let k: Int
    private var heap = [EmbeddingMatch]()

    init(k: Int) {
        self.k = k
        heap.reserveCapacity(k)
    }

    mutating func insert(index: Int, score: Float) {
        let match = EmbeddingMatch(index: index, score: min(1, max(-1, score)))
        if heap.count < k {
            heap.append(match)
            var child = heap.count - 1
            while child > 0 {
                let parent = (child - 1) / 2
                guard heap[parent].precedes(heap[child]) else { break }
                heap.swapAt(parent, child)
                child = parent
            }
            return
        }

        guard match.precedes(heap[0]) else { return }
        heap[0] = match
        var parent = 0
        while parent * 2 + 1 < k {
            var child = parent * 2 + 1
            if child + 1 < k && heap[child].precedes(heap[child + 1]) { child += 1 }
            guard heap[parent].precedes(heap[child]) else { break }
            heap.swapAt(parent, child)
            parent = child
        }
    }

    func sorted() -> [EmbeddingMatch] {
        heap.sorted { $0.precedes($1) }
    }
}
