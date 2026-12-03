import Foundation

/// Classical monoalphabetic Caesar shift cipher operating on ASCII Latin letters (`A–Z`, `a–z`).
public struct CaesarCipher: Sendable {
    /// Encrypts `text` by shifting ASCII alphabetic characters forward by `shift` positions.
    ///
    /// Non-ASCII and non-alphabetic characters (digits, punctuation, whitespace, emojis)
    /// are preserved unchanged. Supports arbitrary positive, zero, and negative shifts
    /// including `Int.min` and `Int.max` without arithmetic overflow.
    public static func encrypt(_ text: String, shift: Int) -> String {
        let normalizedShift = ((shift % 26) + 26) % 26
        return shiftCharacters(in: text, normalizedShift: UInt32(normalizedShift))
    }

    /// Decrypts `text` by reversing the specified `shift`.
    ///
    /// Safe against signed integer overflow for all `Int` values, including `Int.min`.
    public static func decrypt(_ text: String, shift: Int) -> String {
        let forwardShift = ((shift % 26) + 26) % 26
        let backwardShift = (26 - forwardShift) % 26
        return shiftCharacters(in: text, normalizedShift: UInt32(backwardShift))
    }

    /// Applies the symmetric ROT13 transformation (`shift == 13`).
    public static func rot13(_ text: String) -> String {
        shiftCharacters(in: text, normalizedShift: 13)
    }

    /// Generates all 25 non-trivial decryption candidates (`shift` `1...25`) for cryptanalysis.
    public static func bruteForce(_ ciphertext: String) -> [(shift: Int, plaintext: String)] {
        (1...25).map { shift in
            (shift: shift, plaintext: decrypt(ciphertext, shift: shift))
        }
    }

    private static func shiftCharacters(in text: String, normalizedShift: UInt32) -> String {
        guard normalizedShift != 0, !text.isEmpty else { return text }

        var output = String.UnicodeScalarView()
        output.reserveCapacity(text.unicodeScalars.count)

        for scalar in text.unicodeScalars {
            let value = scalar.value
            if value >= 65 && value <= 90 {
                let shifted = ((value - 65 + normalizedShift) % 26) + 65
                output.append(Unicode.Scalar(UInt8(shifted)))
            } else if value >= 97 && value <= 122 {
                let shifted = ((value - 97 + normalizedShift) % 26) + 97
                output.append(Unicode.Scalar(UInt8(shifted)))
            } else {
                output.append(scalar)
            }
        }

        return String(output)
    }
}

/// Classical polyalphabetic Vigenère substitution cipher operating on ASCII Latin letters (`A–Z`, `a–z`).
public struct VigenereCipher: Sendable {
    /// Encrypts `text` dynamically using ASCII alphabetic shift offsets derived from `keyword`.
    ///
    /// Non-alphabetic characters in `keyword` are ignored. If `keyword` contains no ASCII
    /// letters (`A–Z` or `a–z`), `text` is returned unchanged.
    public static func encrypt(_ text: String, keyword: String) -> String {
        process(text: text, keyword: keyword, encrypting: true)
    }

    /// Decrypts `text` using ASCII alphabetic shift offsets derived from `keyword`.
    public static func decrypt(_ text: String, keyword: String) -> String {
        process(text: text, keyword: keyword, encrypting: false)
    }

    private static func extractKeywordShifts(from keyword: String) -> [UInt32] {
        var shifts: [UInt32] = []
        shifts.reserveCapacity(keyword.utf8.count)

        for byte in keyword.utf8 {
            if byte >= 65 && byte <= 90 {
                shifts.append(UInt32(byte - 65))
            } else if byte >= 97 && byte <= 122 {
                shifts.append(UInt32(byte - 97))
            }
        }
        return shifts
    }

    private static func process(text: String, keyword: String, encrypting: Bool) -> String {
        let shifts = extractKeywordShifts(from: keyword)
        guard !shifts.isEmpty, !text.isEmpty else { return text }

        var output = String.UnicodeScalarView()
        output.reserveCapacity(text.unicodeScalars.count)

        var keywordIndex = 0
        let shiftCount = shifts.count

        for scalar in text.unicodeScalars {
            let value = scalar.value
            let isUpper = value >= 65 && value <= 90
            let isLower = value >= 97 && value <= 122

            if isUpper || isLower {
                let base: UInt32 = isUpper ? 65 : 97
                let keyShift = shifts[keywordIndex]
                let effectiveShift = encrypting ? keyShift : (26 - keyShift) % 26
                let shifted = ((value - base + effectiveShift) % 26) + base

                keywordIndex = (keywordIndex + 1) % shiftCount
                output.append(Unicode.Scalar(UInt8(shifted)))
            } else {
                output.append(scalar)
            }
        }

        return String(output)
    }
}
