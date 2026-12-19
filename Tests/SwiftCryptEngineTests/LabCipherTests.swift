import Foundation
import Testing
@testable import SwiftCryptEngine

@Suite("Read-only SCL1/SCL2 migration")
struct LabCipherTests {
    // Fixtures written by swift-crypt --lab at 6347227 using all five legacy steps.
    let key = [UInt8](0..<16)
    let context = Array("legacy".utf8)
    let scl1 = "U0NMMQMBAgW+eHJuUcnyU/vBTmBeeXgqA3Vf3pvsGbc8sZBv1zGZRtSl8zr6EtYwGYlA98lHcpMOxjmBY2bLFMkPZej/Rw=="
    let huffman = "U0NMMgIDBAFHHHSqkLfhY/zNY+VqOtB9PCCYXaoCT1ec9RNiM6VHAw/vK/NQQRMBcvwerZeDkqUxJt//gx3MtnDwtfMf+GotAGeJ3uHRjDVzRaIZ9dCawWDE/lm2G02MwqS651yxct85G+bH+oeUTN0o8aC/LUb+0uxo5qq9ZWNkIuUWLKYEI2Z1Hs/Kzp4vEKBvXR9TtWOxSUmlUoNFjUPbMOBJ6h0irxS36ruj1fCm"
    let lzw = "U0NMMgEFAiRr5AhBJ64W3s691JA1jZSzspO8n+rjZll22P6Dxr9vmsjQu8129EPGnm/YFGSWYjDk6YnYkwYFj3iMTV7u5o0VbgYuDE7i8PNpo6+WCXwBI6whWk2W2MciZmiCkGsqFpK4897r7HDmDuVZX7YL425BFc5ra/hi5DXB4HUHbhGdsORxdwj5pOtn3g4sFpqIJjhdOL62hZK0HkbkAoLeWyk="

    @Test func opensOldEnvelopes() throws {
        for (encoded, steps, mode) in [
            (scl1, "reverse,rotate1,triplet128", CompressionMode.none),
            (huffman, "swap-nibbles,xor-a5", .huffman),
            (lzw, "triplet128", .lzw),
        ] {
            let envelope = try #require(Data(base64Encoded: encoded))
            let opened = try LabCipher.openWithMetadata(envelope: envelope, key: key, associatedData: context)
            #expect(opened.plaintext == Array("existing document 123 Türkçe".utf8))
            #expect(opened.recipe.description == steps)
            #expect(opened.compression == mode)
        }
    }

    @Test func rejectsTampering() throws {
        let envelope = try #require(Data(base64Encoded: huffman))
        // Recipe, compression, nonce, ciphertext and tag.
        for (index, mask) in [(5, UInt8(2)), (7, 3), (8, 1), (24, 1), (envelope.count - 1, 1)] {
            var modified = envelope
            modified[index] ^= mask
            #expect(throws: SwiftCryptError.authenticationFailed) {
                _ = try LabCipher.open(envelope: modified, key: key, associatedData: context)
            }
        }
        #expect(throws: SwiftCryptError.authenticationFailed) {
            _ = try LabCipher.open(envelope: envelope, key: key.reversed(), associatedData: context)
        }
        #expect(throws: SwiftCryptError.authenticationFailed) {
            _ = try LabCipher.open(envelope: envelope, key: key, associatedData: [])
        }
    }

    @Test func rejectsMalformedInput() throws {
        let bytes = try #require(Data(base64Encoded: scl1))
        for (index, invalid) in [(0, UInt8(0)), (4, 0), (4, 4), (5, 2), (5, 99)] {
            var malformed = bytes
            malformed[index] = invalid
            #expect(throws: SwiftCryptError.malformedEnvelope) {
                _ = try LabCipher.open(envelope: malformed, key: key)
            }
        }
        for length in [0, 5, 20, 39] {
            #expect(throws: SwiftCryptError.malformedEnvelope) {
                _ = try LabCipher.open(envelope: bytes.prefix(length), key: key)
            }
        }
    }
}
