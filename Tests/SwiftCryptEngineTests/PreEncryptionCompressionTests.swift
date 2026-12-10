import Foundation
import Testing
@testable import SwiftCryptEngine

@Suite("Optional pre-encryption compression")
struct PreEncryptionCompressionTests {
    @Test("LZW code stream remains compatible with existing compressed envelopes")
    func lzwWireCompatibility() throws {
        let plaintext = Array("TOBEORNOTTOBEORTOBEORNOT".utf8)
        let expectedCodes = [84, 79, 66, 69, 79, 82, 78, 79, 84, 256, 258, 260, 265, 259, 261, 263]
        #expect(LZW.compressBytes(plaintext) == expectedCodes)

        var payload: [UInt8] = [0, 0, 0, UInt8(plaintext.count), 0, 0, 0, UInt8(expectedCodes.count)]
        for code in expectedCodes {
            payload.append(UInt8(truncatingIfNeeded: code >> 24))
            payload.append(UInt8(truncatingIfNeeded: code >> 16))
            payload.append(UInt8(truncatingIfNeeded: code >> 8))
            payload.append(UInt8(truncatingIfNeeded: code))
        }
        #expect(try PreEncryptionCompression.compress(plaintext, mode: .lzw) == payload)
        #expect(try PreEncryptionCompression.decompress(payload, mode: .lzw) == plaintext)
    }

    @Test("LZW paths agree across byte patterns and lengths")
    func lzwBytePatterns() throws {
        for count in 0...260 {
            let input = (0..<count).map { UInt8(truncatingIfNeeded: $0 &* 73 &+ count) }
            let codes = LZW.compressBytes(input)
            #expect(try LZW.decompressBytesThrowing(codes) == input)
            if #available(anyAppleOS 26.0, *) {
                #expect(LZW.compress(input.span) == codes)
            }
        }
    }

    @Test("SCL1 and SCE1 stay the default wire formats")
    func defaultsRemainUncompressed() throws {
        let labKey = [UInt8](0..<16)
        let recipe = try LabRecipe(specification: "reverse")
        let lab = try LabCipher.seal(plaintext: [1, 2, 3], key: labKey, recipe: recipe)
        #expect(Array(lab.prefix(4)) == Array("SCL1".utf8))
        let labOpened = try LabCipher.openWithMetadata(envelope: lab, key: labKey)
        #expect(labOpened.plaintext == [1, 2, 3])
        #expect(labOpened.compression == .none)

        let key = SymmetricKey(size: .bits256)
        let vault = try CryptVault.seal(plaintext: [1, 2, 3], using: key)
        #expect(vault[4] == CryptVault.currentVersion)
        #expect(vault[5] == 1)
        #expect(try CryptVault.open(envelope: vault, using: key) == [1, 2, 3])
    }

    @Test("Huffman and LZW round-trip arbitrary bytes through both authenticated envelopes")
    func compressionRoundTrips() throws {
        let labKey = [UInt8](0..<16)
        let vaultKey = SymmetricKey(size: .bits256)
        let recipe = try LabRecipe(specification: "reverse,rotate1,triplet128")
        let messages: [[UInt8]] = [
            [],
            Array(0...255).map(UInt8.init),
            Array(repeating: 0, count: 1024),
            Array("ğüşiöçİ 🔒\r\n".utf8),
        ]
        let repeated = messages[2]
        let uncompressed = try LabCipher.seal(plaintext: repeated, key: labKey, recipe: recipe)
        for mode in [CompressionMode.huffman, .lzw] {
            for message in messages {
                let lab = try LabCipher.seal(
                    plaintext: message, key: labKey, recipe: recipe,
                    associatedData: [42], compression: mode
                )
                #expect(Array(lab.prefix(4)) == Array("SCL2".utf8))
                let labOpened = try LabCipher.openWithMetadata(envelope: lab, key: labKey, associatedData: [42])
                #expect(labOpened.plaintext == message)
                #expect(labOpened.compression == mode)

                let vault = try CryptVault.seal(
                    plaintext: message, using: vaultKey, associatedData: [42], compression: mode
                )
                #expect(vault[4] == CryptVault.compressedVersion)
                #expect(vault[6] == mode.rawValue)
                #expect(try CryptVault.open(envelope: vault, using: vaultKey, associatedData: [42]) == message)
                if message == repeated {
                    #expect(lab.count < uncompressed.count)
                }
            }
        }
    }

    @Test("Passphrase SCE1 opens compressed envelopes")
    func passphraseRoundTrip() throws {
        let message = Array("Passphrase example 🔒".utf8)
        for mode in [CompressionMode.huffman, .lzw] {
            let envelope = try CryptVault.seal(
                plaintext: message, passphrase: "test-passphrase", associatedData: [8],
                iterations: 100, compression: mode
            )
            #expect(envelope[4] == CryptVault.compressedVersion)
            #expect(try CryptVault.open(
                envelope: envelope, passphrase: "test-passphrase", associatedData: [8]
            ) == message)

            let token = try CryptVault.sealToBase64(
                "Passphrase example 🔒", passphrase: "test-passphrase",
                associatedData: "context", iterations: 100, compression: mode
            )
            #expect(try CryptVault.openFromBase64(
                token, passphrase: "test-passphrase", associatedData: "context"
            ) == "Passphrase example 🔒")
        }
    }

    @Test("Compression selection is authenticated before decompression")
    func rejectsTampering() throws {
        let recipe = try LabRecipe(specification: "reverse")
        let labKey = [UInt8](0..<16)
        var lab = try LabCipher.seal(plaintext: [4, 5, 6], key: labKey, recipe: recipe, compression: .huffman)
        lab[6] = CompressionMode.lzw.rawValue
        #expect(throws: SwiftCryptError.authenticationFailed) {
            _ = try LabCipher.open(envelope: lab, key: labKey)
        }

        let vaultKey = SymmetricKey(size: .bits256)
        var vault = try CryptVault.seal(plaintext: [4, 5, 6], using: vaultKey, compression: .huffman)
        vault[6] = CompressionMode.lzw.rawValue
        #expect(throws: SwiftCryptError.authenticationFailed) {
            _ = try CryptVault.open(envelope: vault, using: vaultKey)
        }
    }

    @Test("Compressed payloads are size-bounded and malformed metadata is rejected")
    func rejectsOversizedAndMalformedData() throws {
        let oversized = [UInt8](repeating: 0, count: CompressionMode.maxInputByteCount + 1)
        #expect(throws: SwiftCryptError.invalidCompressionParameters) {
            _ = try PreEncryptionCompression.compress(oversized, mode: .huffman)
        }
        #expect(throws: SwiftCryptError.invalidCompressionParameters) {
            _ = try PreEncryptionCompression.compress(oversized, mode: .lzw)
        }

        let huffman = try PreEncryptionCompression.compress([1, 1, 2], mode: .huffman)
        #expect(throws: SwiftCryptError.corruptedCompressedData) {
            _ = try PreEncryptionCompression.decompress(Array(huffman.dropLast()), mode: .huffman)
        }
        let lzw = try PreEncryptionCompression.compress([1, 1, 1, 1], mode: .lzw)
        var badLength = lzw
        badLength[3] = 1
        #expect(throws: SwiftCryptError.corruptedCompressedData) {
            _ = try PreEncryptionCompression.decompress(badLength, mode: .lzw)
        }
    }
}
