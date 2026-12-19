import Foundation
import SwiftCryptEngine
#if MLXBackend
import MLX
#endif

struct InputError: Error {
    let message: String
}

func readJSONInput() throws -> Data {
    var data = Data()
    while let chunk = try FileHandle.standardInput.read(upToCount: 64 * 1024), !chunk.isEmpty {
        guard data.count + chunk.count <= 64 * 1024 * 1024 else {
            throw InputError(message: "Input JSON exceeds 64 MiB. Use the library for larger inputs.")
        }
        data.append(chunk)
    }
    return data
}

enum SearchCommand {
    private struct Request: Decodable {
        let documents: [[Float]]
        let queries: [[Float]]
        let k: Int
    }

    private struct Response: Encodable {
        let backend: String
        let device: String
        let matches: [[EmbeddingMatch]]
    }

    private enum Backend: String, CaseIterable {
        case swift
        #if MLXBackend
        case mlx
        #endif

        var device: String {
            switch self {
            case .swift: "cpu"
            #if MLXBackend
            case .mlx: Device.defaultDevice().deviceType.rawValue
            #endif
            }
        }

        func makeIndex(_ documents: [[Float]]) throws -> any EmbeddingSearch {
            switch self {
            case .swift: try EmbeddingIndex(documents: documents)
            #if MLXBackend
            case .mlx: try MLXEmbeddingIndex(documents: documents)
            #endif
            }
        }
    }

    static func search(backend name: String?) throws {
        #if MLXBackend
        let defaultBackend = Backend.mlx
        #else
        let defaultBackend = Backend.swift
        #endif
        guard let backend = Backend(rawValue: name ?? defaultBackend.rawValue) else {
            throw InputError(message: name == "mlx"
                ? "MLX is unavailable in this build. Enable the MLXBackend package trait."
                : "Choose swift or mlx.")
        }

        let data = try readJSONInput()
        guard let request = try? JSONDecoder().decode(Request.self, from: data) else {
            throw InputError(message: "Expected JSON with documents, queries and integer k.")
        }
        guard request.k > 0, request.queries.count <= 1_000_000 / request.k else {
            throw InputError(message: "Use a positive k and at most 1,000,000 total matches.")
        }
        let index = try backend.makeIndex(request.documents)
        let matches = try index.search(queries: request.queries, k: request.k)
        let output = Response(backend: backend.rawValue, device: backend.device, matches: matches)
        print(String(decoding: try JSONEncoder().encode(output), as: UTF8.self))
    }

    static func demo() -> Bool {
        let index = try? EmbeddingIndex(documents: [[1, 0], [0, 1], [-1, 0]])
        let matches = try? index?.search(queries: [[0, 3], [-2, 0]], k: 1)
        let passed = matches?.map { $0.first?.index } == [1, 2]
        print("\n--- Cosine embedding search ---")
        print("Verification    : \(passed ? "✓ Nearest documents found" : "✗ Mismatch")")
        return passed
    }

    static func benchmark() throws {
        // Identical synthetic input for both paths. Keep generation and JSON I/O outside timing.
        let count = 8192, dimensions = 384, k = 5, iterations = 7
        var state: UInt64 = 42
        let documents: [[Float]] = (0..<count).map { _ in
            (0..<dimensions).map { _ in
                state = state &* 6364136223846793005 &+ 1
                return Float(Int32(truncatingIfNeeded: state >> 32)) / Float(Int32.max)
            }
        }
        let clock = ContinuousClock()
        print("Synthetic cosine search | \(count) documents x \(dimensions) | k=\(k) | \(iterations) timed runs")
        for backend in Backend.allCases {
            let start = clock.now
            let index = try backend.makeIndex(documents)
            let setup = milliseconds(start.duration(to: clock.now))
            print(String(format: "%@ (%@) index %.3f ms", backend.rawValue, backend.device, setup))
            for size in [1, 32] {
                let queries = Array(documents.prefix(size))
                let warmup = try index.search(queries: queries, k: k)
                guard warmup.enumerated().allSatisfy({ $0.element.first?.index == $0.offset }) else {
                    throw InputError(message: "Benchmark nearest-neighbor check failed.")
                }
                var samples = [Double]()
                for _ in 0..<iterations {
                    let start = clock.now
                    let results = try index.search(queries: queries, k: k)
                    samples.append(milliseconds(start.duration(to: clock.now)))
                    guard results == warmup else {
                        throw InputError(message: "Benchmark results changed between iterations.")
                    }
                }
                let median = samples.sorted()[iterations / 2]
                print(String(format: "  batch %2d | median %.3f ms | %.1f queries/s",
                             size, median, Double(size) * 1000 / median))
            }
        }
    }

    private static func milliseconds(_ duration: Duration) -> Double {
        let parts = duration.components
        return Double(parts.seconds) * 1e3 + Double(parts.attoseconds) / 1e15
    }
}
