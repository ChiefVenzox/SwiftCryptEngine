import Foundation

/// Symmetric repeating-key bitwise XOR (`^`) cipher with Base64, Hex, and Swift 6.4 `Span<UInt8>` support.
public struct XORCipher: Sendable {

    /// Zero-copy repeating-key XOR over borrowed `Span<UInt8>` buffers using Swift 6.4 `Span` iteration.
    @available(anyAppleOS 26.0, *)
    public static func process(_ input: Span<UInt8>, key: Span<UInt8>) -> [UInt8] {
        guard !input.isEmpty else { return [] }

        var result: [UInt8] = []
        result.reserveCapacity(input.count)

        if key.isEmpty {
            for index in 0..<input.count {
                result.append(input[index])
            }
            return result
        }

        let keyCount = key.count
        var keyIndex = 0
        for index in 0..<input.count {
            result.append(input[index] ^ key[keyIndex])
            keyIndex = (keyIndex + 1) % keyCount
        }
        return result
    }

    /// Applies repeating-key XOR across arbitrary byte collections.
    public static func processBytes(
        _ bytes: some Collection<UInt8>,
        key: some Collection<UInt8>
    ) -> [UInt8] {
        guard !bytes.isEmpty else { return [] }
        let keyArray = Array(key)
        guard !keyArray.isEmpty else { return Array(bytes) }

        var result: [UInt8] = []
        result.reserveCapacity(bytes.count)

        let keyCount = keyArray.count
        var keyIndex = 0
        for byte in bytes {
            result.append(byte ^ keyArray[keyIndex])
            keyIndex = (keyIndex + 1) % keyCount
        }
        return result
    }

    /// Applies repeating-key XOR to the UTF-8 representation of `text` and `key`.
    public static func process(text: String, key: String) -> [UInt8] {
        if #available(anyAppleOS 26.0, *) {
            return process(text.utf8Span.span, key: key.utf8Span.span)
        } else {
            return processBytes(text.utf8, key: key.utf8)
        }
    }

    /// Encrypts `text` with `key` via XOR and encodes the resulting bytes as Base64.
    public static func encryptToBase64(_ text: String, key: String) -> String {
        Data(process(text: text, key: key)).base64EncodedString()
    }

    /// Decrypts a Base64-encoded XOR payload using `key`, returning `nil` if Base64 or UTF-8 decoding fails.
    public static func decryptFromBase64(_ base64: String, key: String) -> String? {
        try? decryptFromBase64Throwing(base64, key: key)
    }

    /// Decrypts a Base64-encoded XOR payload using `key` with Swift 6 typed throws.
    public static func decryptFromBase64Throwing(
        _ base64: String,
        key: String
    ) throws(SwiftCryptError) -> String {
        guard let cipherData = Data(base64Encoded: base64) else {
            throw .invalidBase64
        }
        let decryptedBytes = processBytes(cipherData, key: key.utf8)
        guard let decoded = String(validating: decryptedBytes, as: UTF8.self) else {
            throw .invalidUTF8Data
        }
        return decoded
    }

    /// Encrypts `text` with `key` via XOR and encodes the resulting bytes as lowercase hexadecimal.
    public static func encryptToHex(_ text: String, key: String) -> String {
        let bytes = process(text: text, key: key)
        return bytesToHex(bytes)
    }

    /// Decrypts a hexadecimal XOR payload using `key`, returning `nil` if hex or UTF-8 decoding fails.
    public static func decryptFromHex(_ hex: String, key: String) -> String? {
        try? decryptFromHexThrowing(hex, key: key)
    }

    /// Decrypts a hexadecimal XOR payload using `key` with Swift 6 typed throws.
    public static func decryptFromHexThrowing(
        _ hex: String,
        key: String
    ) throws(SwiftCryptError) -> String {
        guard let cipherBytes = hexToBytes(hex) else {
            throw .invalidHexString
        }
        let decryptedBytes = processBytes(cipherBytes, key: key.utf8)
        guard let decoded = String(validating: decryptedBytes, as: UTF8.self) else {
            throw .invalidUTF8Data
        }
        return decoded
    }

    // MARK: - Hex Helpers

    internal static func bytesToHex(_ bytes: [UInt8]) -> String {
        let hexDigits: [UInt8] = Array("0123456789abcdef".utf8)
        var out: [UInt8] = []
        out.reserveCapacity(bytes.count * 2)
        for byte in bytes {
            out.append(hexDigits[Int(byte >> 4)])
            out.append(hexDigits[Int(byte & 0x0F)])
        }
        return String(decoding: out, as: UTF8.self)
    }

    internal static func hexToBytes(_ hex: String) -> [UInt8]? {
        let utf8 = Array(hex.utf8)
        guard utf8.count.isMultiple(of: 2) else { return nil }

        var bytes: [UInt8] = []
        bytes.reserveCapacity(utf8.count / 2)

        var index = 0
        while index < utf8.count {
            guard let high = nibbleValue(utf8[index]),
                  let low = nibbleValue(utf8[index + 1]) else {
                return nil
            }
            bytes.append((high << 4) | low)
            index += 2
        }
        return bytes
    }

    private static func nibbleValue(_ ascii: UInt8) -> UInt8? {
        switch ascii {
        case 48...57: return ascii - 48       // '0'...'9'
        case 65...70: return ascii - 55       // 'A'...'F'
        case 97...102: return ascii - 87      // 'a'...'f'
        default: return nil
        }
    }
}
