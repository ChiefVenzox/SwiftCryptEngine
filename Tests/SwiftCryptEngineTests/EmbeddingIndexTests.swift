import Testing
@testable import SwiftCryptEngine
#if MLXBackend
import MLX
#endif

@Suite("Cosine embedding search")
struct EmbeddingIndexTests {
    private var implementations: [any EmbeddingSearch.Type] {
        #if MLXBackend
        [EmbeddingIndex.self, MLXEmbeddingIndex.self]
        #else
        [EmbeddingIndex.self]
        #endif
    }

    @Test func ordersBatchesAndBreaksTiesByRow() throws {
        for engine in implementations {
            let index = try engine.init(documents: [[1, 0], [0, 2], [-3, 0], [4, 0], [0, -1]])
            #expect(index.count == 5)
            #expect(index.dimensions == 2)
            let matches = try index.search(queries: [[1, 0], [0, -5]], k: 5)
            #expect(matches[0].map(\.index) == [0, 3, 1, 4, 2])
            #expect(matches[1].map(\.index) == [4, 0, 2, 3, 1])
            #expect(matches[0].map(\.score) == [1, 1, 0, 0, -1])
            #expect(try index.search(queries: [[9, 0]], k: 1)[0].map(\.index) == [0])
        }
    }

    @Test func rejectsBadMatricesAndLimits() throws {
        for engine in implementations {
            for bad: [[Float]] in [[], [[]], [[1, 2], [1]]] {
                #expect(throws: EmbeddingError.invalidShape) { _ = try engine.init(documents: bad) }
            }
            let index = try engine.init(documents: [[1, 2]])
            for bad: [[Float]] in [[], [[]], [[1]], [[1, 2], [3]]] {
                #expect(throws: EmbeddingError.invalidShape) { _ = try index.search(queries: bad, k: 1) }
            }
            for vector: [Float] in [[0, 0], [1, .nan], [.infinity, -1], [0, -.infinity]] {
                #expect(throws: EmbeddingError.invalidVector) {
                    _ = try engine.init(documents: [[1, 2], vector])
                }
                #expect(throws: EmbeddingError.invalidVector) {
                    _ = try index.search(queries: [vector], k: 1)
                }
            }
            for k in [Int.min, 0, 2, Int.max] {
                #expect(throws: EmbeddingError.invalidK) { _ = try index.search(queries: [[1, 2]], k: k) }
            }
        }
    }

    @Test func finiteInputsDoNotOverflowOrUnderflowDuringNormalization() throws {
        for engine in implementations {
            let large = Float.greatestFiniteMagnitude
            let small: Float = 1e-30
            let index = try engine.init(documents: [[large, large], [small, -small]])
            let matches = try index.search(queries: [[-large, large]], k: 2)[0]
            #expect(matches.map(\.index) == [0, 1])
            #expect(abs(matches[0].score) < 1e-5)
            #expect(abs(matches[1].score + 1) < 1e-5)
        }
    }

    @Test("Compare SIMD tails, unaligned rows and heap selection to a full Double sort")
    func referenceSearch() throws {
        var state: UInt32 = 37
        func vector(_ width: Int) -> [Float] {
            (0..<width).map { _ in
                state = 1664525 &* state &+ 1013904223
                return Float(Int32(bitPattern: state)) / Float(Int32.max)
            }
        }
        func unit(_ v: [Float]) -> [Double] {
            let norm = v.reduce(0.0) { $0 + Double($1) * Double($1) }.squareRoot()
            return v.map { Double($0) / norm }
        }
        for width in [7, 8, 17, 384] {
            let documents = (0..<51).map { _ in vector(width) }
            let queries = (0..<4).map { _ in vector(width) }
            let expected = queries.map { query in
                let q = unit(query)
                return documents.enumerated().map { i, document in
                    (i, zip(q, unit(document)).reduce(0.0) { $0 + $1.0 * $1.1 })
                }.sorted { $0.1 > $1.1 }
            }
            for engine in implementations {
                let index = try engine.init(documents: documents)
                for k in [1, 2, 7, 51] {
                    let actual = try index.search(queries: queries, k: k)
                    #expect(actual.count == queries.count)
                    for (row, reference) in zip(actual, expected) {
                        #expect(row.count == k)
                        for (match, value) in zip(row, reference) {
                            #expect(match.index == value.0)
                            #expect(abs(Double(match.score) - value.1) < 1e-5)
                        }
                    }
                }
            }
        }
    }

    #if MLXBackend
    @Test func authenticatedIndexCache() throws {
        let index = try MLXEmbeddingIndex(documents: [[0, 3], [-3, 4], [1, 0]] as [[Float]])
        let key = SymmetricKey(size: .bits128)
        let context = "encoder-v1/corpus-7"
        let box = try index.seal(using: key, context: context)
        let restored = try MLXEmbeddingIndex(
            opening: AsconAEAD.SealedBox(combined: box.combined), using: key, context: context
        )
        let matches = try restored.search(queries: [[-3, 4]] as [[Float]], k: 2)
        #expect(try index.search(queries: [[-3, 4]] as [[Float]], k: 2) == matches)
        #expect(matches[0].map(\.index) == [1, 0])
        #expect(abs(matches[0][1].score - 0.8) < 1e-5)
        #expect(throws: SwiftCryptError.authenticationFailed) {
            _ = try MLXEmbeddingIndex(opening: box, using: key, context: "encoder-v2/corpus-7")
        }
        #expect(throws: SwiftCryptError.authenticationFailed) {
            _ = try MLXEmbeddingIndex(opening: box, using: SymmetricKey(size: .bits128), context: context)
        }
        var damaged = box.combined
        damaged[AsconAEAD.nonceByteCount] ^= 1
        let invalid = try AsconAEAD.SealedBox(combined: damaged)
        #expect(throws: SwiftCryptError.authenticationFailed) {
            _ = try MLXEmbeddingIndex(opening: invalid, using: key, context: context)
        }
    }

    @Test func nativeTensorsMatchSwiftRows() throws {
        let documents: [[Float]] = [[3, 4, -2], [1, -3, 0], [1, 1, 1], [2, -1, 3]]
        let queries: [[Float]] = [[-1, 4, 7], [5, 0, -3]]
        let expected = try EmbeddingIndex(documents: documents).search(queries: queries, k: 3)
        let index = try MLXEmbeddingIndex(documents: MLXArray(documents))
        let actual = try index.search(queries: MLXArray(queries), k: 3)
        for (row, reference) in zip(actual, expected) {
            #expect(row.map(\.index) == reference.map(\.index))
            for (lhs, rhs) in zip(row, reference) {
                #expect(abs(lhs.score - rhs.score) < 1e-5)
            }
        }
    }

    @Test func modelTensorsCrossBothTileBoundaries() throws {
        let rows: [[Float]] = Array(repeating: [1, 0], count: 32_768) + [[0, 1], [1, 0]]
        let index = try MLXEmbeddingIndex(documents: MLXArray(rows).asType(.float16))
        let queries: [[Float]] = Array(repeating: [1, 0], count: 32) + [[0, 1]]
        let matches = try index.search(queries: MLXArray(queries).asType(.bfloat16), k: 2)
        #expect(matches.count == 33)
        #expect(matches[0].map(\.index) == [0, 1])
        #expect(matches[32].map(\.index) == [32_768, 0])
        for row: [Float] in [[0, 0], [.nan, 0], [1, .infinity]] {
            #expect(throws: EmbeddingError.invalidVector) {
                _ = try index.search(queries: MLXArray(row, [1, 2]), k: 1)
            }
        }
        #expect(throws: EmbeddingError.unsupportedDataType) {
            _ = try MLXEmbeddingIndex(documents: MLXArray([[1, 2]]))
        }
        #expect(throws: EmbeddingError.invalidShape) {
            _ = try index.search(queries: MLXArray([Float(1), 2]), k: 1)
        }
    }
    #endif
}
