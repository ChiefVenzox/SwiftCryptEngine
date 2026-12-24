#if canImport(ObjectiveC)
import Foundation

/// Errors returned through the Objective-C bridge. The Swift API is unchanged.
public let SCEErrorDomain = "SwiftCryptEngine"

enum SCEBridge {
    static func data(_ bytes: [UInt8]) -> Data { Data(bytes) }

    static func bytes(_ data: Data) -> [UInt8] { Array(data) }

    static func ints(_ values: [NSNumber]) throws -> [Int] {
        try values.map { number in
            let value = number.int64Value
            guard number.doubleValue == Double(value),
                  value >= Int64(Int.min), value <= Int64(Int.max) else {
                throw bridgeError("Expected an integer that fits in NSInteger.")
            }
            return Int(value)
        }
    }

    static func numbers(_ values: [Int]) -> [NSNumber] {
        values.map { NSNumber(value: $0) }
    }

    static func floats(_ rows: [[NSNumber]]) throws -> [[Float]] {
        try rows.map { row in
            try row.map { number in
                let value = number.floatValue
                guard value.isFinite else {
                    throw bridgeError("Embedding values must be finite.")
                }
                return value
            }
        }
    }

    static func compression(_ raw: Int) throws -> CompressionMode {
        guard let mode = CompressionMode(rawValue: UInt8(clamping: raw)),
              Int(mode.rawValue) == raw else {
            throw bridgeError("Compression mode must be 0 (none), 1 (Huffman), or 2 (LZW).")
        }
        return mode
    }

    static func key(_ data: Data) throws -> SymmetricKey {
        try SymmetricKey(bytes: bytes(data))
    }

    static func bridgeError(_ message: String) -> NSError {
        NSError(domain: SCEErrorDomain, code: 1, userInfo: [NSLocalizedDescriptionKey: message])
    }
}
#endif
