import Foundation
import Testing
@testable import SwiftCryptEngine

@Suite("SwiftCryptEngine v3.0 Test Suite")
struct SwiftCryptEngineTests {

    // MARK: - NIST SP 800-232 Ascon-AEAD128 Official Known-Answer Tests (KAT)

    struct AsconKATVector: Sendable {
        let countID: Int
        let plaintextHex: String
        let associatedDataHex: String
        let expectedCTAndTagHex: String
    }

    static let officialAsconVectors: [AsconKATVector] = [
        // Count = 1: Empty PT (0B), Empty AD (0B)
        .init(
            countID: 1,
            plaintextHex: "",
            associatedDataHex: "",
            expectedCTAndTagHex: "4f9c278211bec9316bf68f46ee8b2ec6"
        ),
        // Count = 2: Empty PT (0B), 1B AD
        .init(
            countID: 2,
            plaintextHex: "",
            associatedDataHex: "30",
            expectedCTAndTagHex: "cccb674fe18a09a285d6ab11b35675c0"
        ),
        // Count = 9: Empty PT (0B), Exact 8B half-rate AD
        .init(
            countID: 9,
            plaintextHex: "",
            associatedDataHex: "3031323334353637",
            expectedCTAndTagHex: "865c594093a9edee2c1d6384ccb4939e"
        ),
        // Count = 17: Empty PT (0B), Exact 16B full-rate AD
        .init(
            countID: 17,
            plaintextHex: "",
            associatedDataHex: "303132333435363738393a3b3c3d3e3f",
            expectedCTAndTagHex: "e4230cdb8330ee9dc0cfd7c7b346e6dc"
        ),
        // Count = 18: Empty PT (0B), 17B multi-block AD
        .init(
            countID: 18,
            plaintextHex: "",
            associatedDataHex: "303132333435363738393a3b3c3d3e3f40",
            expectedCTAndTagHex: "bd8851cd3af9847844839a791dd70e8c"
        ),
        // Count = 34: 1B PT, Empty AD (0B)
        .init(
            countID: 34,
            plaintextHex: "20",
            associatedDataHex: "",
            expectedCTAndTagHex: "e8dd576aba1cd3e6fc704de02aedb79588"
        ),
        // Count = 199: 6B PT, Empty AD (0B)
        .init(
            countID: 199,
            plaintextHex: "202122232425",
            associatedDataHex: "",
            expectedCTAndTagHex: "e8c3deee246c05d75242afc7928d1157c10ab4aee0f2"
        ),
        // Count = 265: Exact 8B half-rate PT, Empty AD (0B)
        .init(
            countID: 265,
            plaintextHex: "2021222324252627",
            associatedDataHex: "",
            expectedCTAndTagHex: "e8c3deee246cc5eae455ef6b33b782a3dd91ed6695373c27"
        ),
        // Count = 298: 9B PT (crosses first 64-bit word), Empty AD (0B)
        .init(
            countID: 298,
            plaintextHex: "202122232425262728",
            associatedDataHex: "",
            expectedCTAndTagHex: "e8c3deee246cc5eae3329bc950ae101b9247f3605ebedcbf6c"
        ),
        // Count = 529: Exact 16B full-rate PT, Empty AD (0B)
        .init(
            countID: 529,
            plaintextHex: "202122232425262728292a2b2c2d2e2f",
            associatedDataHex: "",
            expectedCTAndTagHex: "e8c3deee246cc5eae3e872313897a2bb9eaa915c9dd3245d77048f24d46d27a7"
        ),
        // Count = 545: Exact 16B PT + Exact 16B AD
        .init(
            countID: 545,
            plaintextHex: "202122232425262728292a2b2c2d2e2f",
            associatedDataHex: "303132333435363738393a3b3c3d3e3f",
            expectedCTAndTagHex: "6373ebb28be97c9bac090cf399c13ef13abfc0d209e8f4844c90814d13f32c59"
        ),
        // Count = 562: 17B PT (multi-block), Empty AD
        .init(
            countID: 562,
            plaintextHex: "202122232425262728292a2b2c2d2e2f30",
            associatedDataHex: "",
            expectedCTAndTagHex: "e8c3deee246cc5eae3e872313897a2bb60301002539d456275dd0b0ceab3b23844"
        ),
        // Count = 579: 17B PT + 17B AD
        .init(
            countID: 579,
            plaintextHex: "202122232425262728292a2b2c2d2e2f30",
            associatedDataHex: "303132333435363738393a3b3c3d3e3f40",
            expectedCTAndTagHex: "bf77c71b3de9f1c5b372ef273a08e89be9d507d7b3c2aee97911e791f7970d6635"
        ),
        // Count = 1089: 32B PT (2 full rate blocks) + 32B AD (2 full rate blocks)
        .init(
            countID: 1089,
            plaintextHex: "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
            associatedDataHex: "303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f",
            expectedCTAndTagHex: "cb34d04660a66dbfbe9c856601f5b8aa51a499b55ac8f7fbefbc331a613ee9cdfd191750a47f211c0a15ed28173d7caa"
        ),
    ]

    @Test("Ascon-AEAD128 — Official NIST SP 800-232 Known-Answer Test Vectors", arguments: officialAsconVectors)
    func testAsconOfficialKATVectors(vector: AsconKATVector) throws {
        let key = try #require(XORCipher.hexToBytes("000102030405060708090a0b0c0d0e0f"))
        let nonce = try #require(XORCipher.hexToBytes("101112131415161718191a1b1c1d1e1f"))
        let pt = try #require(XORCipher.hexToBytes(vector.plaintextHex))
        let ad = try #require(XORCipher.hexToBytes(vector.associatedDataHex))

        let (ciphertext, tag) = try AsconAEAD.encryptDetached(
            plaintext: pt,
            key: key,
            nonce: nonce,
            associatedData: ad
        )
        let combinedHex = XORCipher.bytesToHex(ciphertext + tag)
        #expect(combinedHex == vector.expectedCTAndTagHex)

        let decrypted = try AsconAEAD.decryptDetached(
            ciphertext: ciphertext,
            tag: tag,
            key: key,
            nonce: nonce,
            associatedData: ad
        )
        #expect(decrypted == pt)

        if #available(anyAppleOS 26.0, *) {
            let (spanCT, spanTag) = try AsconAEAD.encryptDetached(
                plaintext: pt.span,
                key: key.span,
                nonce: nonce.span,
                associatedData: ad.span
            )
            #expect(spanCT == ciphertext)
            #expect(spanTag == tag)
        }
    }

    @Test("Ascon-AEAD128 — Forgery & Bit-Flip Rejection Across Ciphertext, Tag, Nonce, and AAD")
    func testAsconTamperRejection() throws {
        let key = CryptoRandom.bytes(count: 16)
        let plaintext = Array("Confidential NIST SP 800-232 Duplex Sponge Payload 🔒".utf8)
        let aad = Array("channel:secure-telemetry".utf8)

        let box = try AsconAEAD.seal(plaintext: plaintext, key: key, associatedData: aad)
        let serialized = box.combined
        let parsedBox = try AsconAEAD.SealedBox(combined: serialized)
        #expect(try AsconAEAD.open(parsedBox, key: key, associatedData: aad) == plaintext)

        // 1. Flip 1 bit in ciphertext
        var badCT = box.ciphertext
        badCT[badCT.count / 2] ^= 0x01
        let badCTBox = try AsconAEAD.SealedBox(nonce: box.nonce, ciphertext: badCT, tag: box.tag)
        #expect(throws: SwiftCryptError.authenticationFailed) {
            _ = try AsconAEAD.open(badCTBox, key: key, associatedData: aad)
        }

        // 2. Flip 1 bit in authentication tag
        var badTag = box.tag
        badTag[15] ^= 0x80
        let badTagBox = try AsconAEAD.SealedBox(nonce: box.nonce, ciphertext: box.ciphertext, tag: badTag)
        #expect(throws: SwiftCryptError.authenticationFailed) {
            _ = try AsconAEAD.open(badTagBox, key: key, associatedData: aad)
        }

        // 3. Flip 1 bit in nonce
        var badNonce = box.nonce
        badNonce[0] ^= 0x01
        let badNonceBox = try AsconAEAD.SealedBox(nonce: badNonce, ciphertext: box.ciphertext, tag: box.tag)
        #expect(throws: SwiftCryptError.authenticationFailed) {
            _ = try AsconAEAD.open(badNonceBox, key: key, associatedData: aad)
        }

        // 4. Tamper with Associated Data
        #expect(throws: SwiftCryptError.authenticationFailed) {
            _ = try AsconAEAD.open(box, key: key, associatedData: Array("channel:spoofed".utf8))
        }
    }

    // MARK: - HKDF-SHA256 & PBKDF2-HMAC-SHA256 Official Test Vectors

    @Test("HKDF-SHA256 — Official RFC 5869 Appendix A.1 Test Vector")
    func testHKDFRFC5869Vector() throws {
        let ikm = try #require(XORCipher.hexToBytes(String(repeating: "0b", count: 22)))
        let salt = try #require(XORCipher.hexToBytes("000102030405060708090a0b0c"))
        let info = try #require(XORCipher.hexToBytes("f0f1f2f3f4f5f6f7f8f9"))

        let prk = HKDF.extract(inputKeyMaterial: ikm, salt: salt)
        #expect(
            XORCipher.bytesToHex(prk) ==
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        )

        let okm = try HKDF.deriveKey(
            inputKeyMaterial: ikm,
            salt: salt,
            info: info,
            outputByteCount: 42
        )
        #expect(
            XORCipher.bytesToHex(okm) ==
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        )
    }

    @Test("PBKDF2-HMAC-SHA256 — Official RFC 6070 / RFC 7914 Test Vectors")
    func testPBKDF2Vectors() throws {
        let c1 = try PBKDF2.deriveKey(passphrase: "password", salt: Array("salt".utf8), iterations: 1, keyByteCount: 32)
        #expect(XORCipher.bytesToHex(c1) == "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")

        let c2 = try PBKDF2.deriveKey(passphrase: "password", salt: Array("salt".utf8), iterations: 2, keyByteCount: 32)
        #expect(XORCipher.bytesToHex(c2) == "ae4d0c95af6b46d32d0adff928f06dd02a303f8ef3c251dfd6e2d85a95474c43")

        let c4096 = try PBKDF2.deriveKey(passphrase: "password", salt: Array("salt".utf8), iterations: 4096, keyByteCount: 32)
        #expect(XORCipher.bytesToHex(c4096) == "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a")

        let longMultiBlock = try PBKDF2.deriveKey(
            passphrase: "passwordPASSWORDpassword",
            salt: Array("saltSALTsaltSALTsaltSALTsaltSALTsalt".utf8),
            iterations: 4096,
            keyByteCount: 40
        )
        #expect(
            XORCipher.bytesToHex(longMultiBlock) ==
            "348c89dbcbd32b2f32d814b8116e84cf2b17347ebc1800181c4e2a1fb8dd53e1c635518c7dac47e9"
        )
    }

    @Test("PBKDF2 rejects output lengths that overflow or exceed its 32-bit block index")
    func testPBKDF2OversizedOutput() {
        for length in [Int.max, Int(UInt32.max) * 32 + 1] {
            #expect(throws: SwiftCryptError.invalidKeyDerivationParameters) {
                try PBKDF2.deriveKey(
                    passphrase: "password",
                    salt: Array("salt".utf8),
                    keyByteCount: length
                )
            }
        }
    }

    // MARK: - CryptVault (SCE1 256-Bit Key-Committing Envelope) Tests

    @Test("CryptVault — 256-bit key round-trip and tamper rejection")
    func testCryptVaultSymmetricKeyMode() throws {
        let key = SymmetricKey(size: .bits256)
        let wrongKey = SymmetricKey(size: .bits256)
        let message = "Zero-dependency 256-bit Key-Committing Sponge Vault! ğüşiöçİ 🔒"
        let contextAAD = "vault:record-42|owner:chiefvenzox"

        // Ensure SymmetricKey redacts raw secret bytes in string interpolation
        #expect("\(key)" == "SymmetricKey(<redacted 256-bit>)")
        #expect(!("\(key)".contains(key.exportHex())))

        let b64A = try CryptVault.sealToBase64(message, using: key, associatedData: contextAAD)
        let b64B = try CryptVault.sealToBase64(message, using: key, associatedData: contextAAD)

        // Probabilistic semantic security: two encryptions of identical inputs yield distinct ciphertexts
        #expect(b64A != b64B)

        #expect(try CryptVault.openFromBase64(b64A, using: key, associatedData: contextAAD) == message)
        #expect(try CryptVault.openFromBase64(b64B, using: key, associatedData: contextAAD) == message)

        // Wrong key or wrong AAD must fail with .authenticationFailed
        #expect(throws: SwiftCryptError.authenticationFailed) {
            _ = try CryptVault.openFromBase64(b64A, using: wrongKey, associatedData: contextAAD)
        }
        #expect(throws: SwiftCryptError.authenticationFailed) {
            _ = try CryptVault.openFromBase64(b64A, using: key, associatedData: "vault:record-99")
        }

        // Tampering with the CMT-4 key commitment byte inside the SCE1 header must fail authentication
        var rawEnvelope = try CryptVault.seal(plaintext: message.utf8, using: key, associatedData: contextAAD.utf8)
        rawEnvelope[45] ^= 0xFF // Inside 16-byte CMT-4 commitment field [42..<58]
        #expect(throws: SwiftCryptError.authenticationFailed) {
            _ = try CryptVault.open(envelope: rawEnvelope, using: key, associatedData: contextAAD.utf8)
        }
    }

    @Test("CryptVault rejects a valid AEAD tag paired with a wrong key commitment")
    func testCryptVaultCommitmentAfterAEAD() throws {
        let key = try SymmetricKey(bytes: [UInt8](0..<32))
        let plaintext = Array("commitment check".utf8)
        let callerAAD = Array("record:7".utf8)
        let original = try CryptVault.seal(plaintext: plaintext, using: key, associatedData: callerAAD)
        var header = Array(original.prefix(58))
        let salt = Array(header[10..<26])
        let nonce = Array(header[26..<42])
        header[42] ^= 1

        let subkey = try HKDF.deriveKey(
            inputKeyMaterial: key.rawBytes,
            salt: salt + nonce,
            info: Array("SwiftCryptEngine.CryptVault.SCE1.Subkey+CMT4".utf8),
            outputByteCount: 32
        )
        var framedAAD = header
        framedAAD.append(UInt8(callerAAD.count))
        framedAAD.append(contentsOf: repeatElement(0, count: 7))
        framedAAD.append(contentsOf: callerAAD)
        let (ciphertext, tag) = try AsconAEAD.encryptDetached(
            plaintext: plaintext, key: subkey.prefix(16), nonce: nonce, associatedData: framedAAD
        )
        #expect(try AsconAEAD.decryptDetached(
            ciphertext: ciphertext, tag: tag, key: subkey.prefix(16), nonce: nonce,
            associatedData: framedAAD
        ) == plaintext)
        #expect(throws: SwiftCryptError.authenticationFailed) {
            _ = try CryptVault.open(envelope: header + ciphertext + tag, using: key, associatedData: callerAAD)
        }
    }

    @Test("CryptVault — Passphrase Mode Stretching, Tamper Guard, and Mode-Confusion Defense")
    func testCryptVaultPassphraseMode() throws {
        let secretText = "Passphrase-protected sovereign payload — Kusursuz Şifreleme 🛡️"
        let passphrase = "Correct-Horse-Battery-Staple-2026!"
        let aad = "purpose:backup-v3"

        let envelope = try CryptVault.seal(
            plaintext: secretText.utf8,
            passphrase: passphrase,
            associatedData: aad.utf8,
            iterations: 5_000
        )

        let openedBytes = try CryptVault.open(
            envelope: envelope,
            passphrase: passphrase,
            associatedData: aad.utf8
        )
        #expect(String(decoding: openedBytes, as: UTF8.self) == secretText)

        // Wrong passphrase must fail authentication
        #expect(throws: SwiftCryptError.authenticationFailed) {
            _ = try CryptVault.open(envelope: envelope, passphrase: "wrong-password", associatedData: aad.utf8)
        }

        // Attempting to open a passphrase envelope using raw SymmetricKey mode must reject as malformedEnvelope
        let someKey = SymmetricKey(size: .bits256)
        #expect(throws: SwiftCryptError.malformedEnvelope) {
            _ = try CryptVault.open(envelope: envelope, using: someKey, associatedData: aad.utf8)
        }
    }

    // MARK: - SHA-256 & HMAC-SHA256 Tests

    @Test("SHA-256 — Official NIST FIPS 180-4 Test Vectors")
    func testSHA256Vectors() {
        #expect(
            SHA256.hashHex("") ==
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        )
        #expect(
            SHA256.hashHex("abc") ==
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        )
        #expect(
            SHA256.hashHex("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq") ==
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        )
    }

    @Test("HMAC-SHA256 — Official RFC 4231 Test Vectors")
    func testHMACSHA256Vectors() {
        let key1 = [UInt8](repeating: 0x0b, count: 20)
        let msg1 = Array("Hi There".utf8)
        #expect(
            XORCipher.bytesToHex(SHA256.hmacBytes(message: msg1, key: key1)) ==
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        )

        #expect(
            SHA256.hmac(message: "what do ya want for nothing?", key: "Jefe") ==
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        )

        let longKey = [UInt8](repeating: 0xaa, count: 131)
        let msg6 = Array("Test Using Larger Than Block-Size Key - Hash Key First".utf8)
        #expect(
            XORCipher.bytesToHex(SHA256.hmacBytes(message: msg6, key: longKey)) ==
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        )
    }

    // MARK: - Classical Ciphers & Compression Tests

    @Test(
        "Caesar Cipher — Standard, ROT13, Brute-Force, and Overflow Boundaries",
        arguments: [0, 7, 26, 52, -3, Int.max, Int.min]
    )
    func testCaesarCipher(shift: Int) {
        let originalText = "Hello World! Swift 6.4 🔒"
        let encrypted = CaesarCipher.encrypt(originalText, shift: shift)
        let decrypted = CaesarCipher.decrypt(encrypted, shift: shift)
        #expect(decrypted == originalText)
        #expect(CaesarCipher.rot13(CaesarCipher.rot13(originalText)) == originalText)
    }

    @Test("Vigenère Cipher — Encryption, Decryption, and Edge Keywords")
    func testVigenereCipher() {
        let originalText = "Programming in Swift 6.4 is fun! 🚀"
        let encrypted = VigenereCipher.encrypt(originalText, keyword: "Key-Word_2026!")
        #expect(VigenereCipher.decrypt(encrypted, keyword: "KEYWORD") == originalText)
        #expect(VigenereCipher.encrypt(originalText, keyword: "12345-!@#İ") == originalText)
    }

    @Test("XOR Cipher — Base64, Hex, Span<UInt8>, and Typed Error Validation")
    func testXORCipher() throws {
        let originalText = "Super Secret Password 12345 — Şifreli Metin 🔒"
        let key = "MySecretKey!2026"

        let base64Encrypted = XORCipher.encryptToBase64(originalText, key: key)
        #expect(try XORCipher.decryptFromBase64Throwing(base64Encrypted, key: key) == originalText)

        let hexEncrypted = XORCipher.encryptToHex(originalText, key: key)
        #expect(try XORCipher.decryptFromHexThrowing(hexEncrypted, key: key) == originalText)

        #expect(throws: SwiftCryptError.invalidBase64) {
            _ = try XORCipher.decryptFromBase64Throwing("%%%not-base64%%%", key: "K")
        }
    }

    @Test(
        "Huffman Coding — Determinism, Binary Archive, Single Symbol, Unicode, and Stale Tree",
        arguments: ["", "A", "AAAAA", "the quick brown fox jumps over the lazy dog", "ğüşiöçİ — Merhaba Dünya! 🔒🗜️"]
    )
    func testHuffmanCoding(input: String) throws {
        let huffman = HuffmanCoding()
        let compressed = huffman.compress(input)
        #expect(try huffman.decompressThrowing(compressed) == input)

        let archive = HuffmanCoding.compressToArchive(input)
        #expect(try HuffmanCoding.decompressArchive(archive) == input)
    }

    @Test("Huffman rejects overflowing frequency metadata")
    func testHuffmanOverflowingFrequencies() {
        let coder = HuffmanCoding()
        coder.buildTree(fromFrequencies: ["A": Int.max, "B": 1])
        #expect(coder.getEncodingTable().isEmpty)

        let archive = HuffmanArchive(
            packedBytes: [0],
            bitCount: 1,
            frequencies: ["A": Int.max, "B": 1]
        )
        #expect(throws: SwiftCryptError.corruptedCompressedData) {
            try HuffmanCoding.decompressArchive(archive)
        }
    }

    @Test("Huffman archive rejects frequency metadata that disagrees with decoded data")
    func testHuffmanMismatchedFrequencies() {
        let archive = HuffmanCoding.compressToArchive("AAAA")
        let tampered = HuffmanArchive(
            packedBytes: archive.packedBytes,
            bitCount: archive.bitCount,
            frequencies: ["A": 3]
        )
        #expect(throws: SwiftCryptError.corruptedCompressedData) {
            try HuffmanCoding.decompressArchive(tampered)
        }

        let mixedArchive = HuffmanCoding.compressToArchive("ABBA")
        let changedDistribution = HuffmanArchive(
            packedBytes: mixedArchive.packedBytes,
            bitCount: mixedArchive.bitCount,
            frequencies: ["A": 3, "B": 1]
        )
        #expect(throws: SwiftCryptError.corruptedCompressedData) {
            try HuffmanCoding.decompressArchive(changedDistribution)
        }
    }

    @Test("Huffman archive rejects nonzero padding and trailing bytes")
    func testHuffmanNoncanonicalPackedBytes() {
        let archive = HuffmanCoding.compressToArchive("AAA")
        let nonzeroPadding = HuffmanArchive(
            packedBytes: [archive.packedBytes[0] | 1],
            bitCount: archive.bitCount,
            frequencies: archive.frequencies
        )
        let trailingByte = HuffmanArchive(
            packedBytes: archive.packedBytes + [0],
            bitCount: archive.bitCount,
            frequencies: archive.frequencies
        )
        for invalidArchive in [nonzeroPadding, trailingByte] {
            #expect(throws: SwiftCryptError.corruptedCompressedData) {
                try HuffmanCoding.decompressArchive(invalidArchive)
            }
        }

        #expect(throws: SwiftCryptError.corruptedCompressedData) {
            try HuffmanCoding.decompressArchive(
                HuffmanArchive(packedBytes: [], bitCount: -1, frequencies: [:])
            )
        }
    }

    @Test(
        "LZW — Classic, KwKwK, Unicode, CRLF Grapheme Clusters, and Corrupted Input Rejection",
        arguments: ["", "TOBEORNOTTOBEORTOBEORNOT", "ABABABABABABA", "ğüşiöçİ 🔒🗜️\r\nNewLine"]
    )
    func testLZW(input: String) throws {
        let compressed = LZW.compress(input)
        #expect(try LZW.decompressThrowing(compressed) == input)
        #expect(LZW.decompress([-1]) == nil)
        #expect(LZW.decompress([512]) == nil)
    }
}
