#if canImport(ObjectiveC)
import Foundation

/// Objective-C entry points for hashing, ciphers, compression, and key derivation.
/// Each method calls the existing Swift implementation.
@objc(SCECrypto)
public final class SCECrypto: NSObject {
    @objc public static var libraryVersion: String { SwiftCryptEngine.version }

    @objc public static func sha256(_ data: Data) -> Data {
        SCEBridge.data(SHA256.hash(SCEBridge.bytes(data)))
    }

    @objc public static func sha256Hex(_ text: String) -> String {
        SHA256.hashHex(text)
    }

    @objc public static func hmacSHA256(message: Data, key: Data) -> Data {
        SCEBridge.data(SHA256.hmacBytes(message: SCEBridge.bytes(message), key: SCEBridge.bytes(key)))
    }

    @objc public static func caesarEncrypt(_ text: String, shift: Int) -> String {
        CaesarCipher.encrypt(text, shift: shift)
    }

    @objc public static func caesarDecrypt(_ text: String, shift: Int) -> String {
        CaesarCipher.decrypt(text, shift: shift)
    }

    @objc public static func rot13(_ text: String) -> String {
        CaesarCipher.rot13(text)
    }

    @objc public static func vigenereEncrypt(_ text: String, keyword: String) -> String {
        VigenereCipher.encrypt(text, keyword: keyword)
    }

    @objc public static func vigenereDecrypt(_ text: String, keyword: String) -> String {
        VigenereCipher.decrypt(text, keyword: keyword)
    }

    @objc public static func xor(_ data: Data, key: Data) -> Data {
        SCEBridge.data(XORCipher.processBytes(SCEBridge.bytes(data), key: SCEBridge.bytes(key)))
    }

    @objc public static func xorEncryptBase64(_ text: String, key: String) -> String {
        XORCipher.encryptToBase64(text, key: key)
    }

    @objc public static func xorDecryptBase64(_ base64: String, key: String) throws -> String {
        try XORCipher.decryptFromBase64Throwing(base64, key: key)
    }

    @objc public static func lzwCompress(_ text: String) -> [NSNumber] {
        SCEBridge.numbers(LZW.compress(text))
    }

    @objc public static func lzwDecompress(_ codes: [NSNumber]) throws -> String {
        try LZW.decompressThrowing(SCEBridge.ints(codes))
    }

    @objc public static func huffmanCompress(_ text: String) -> SCEHuffmanArchive {
        let archive = HuffmanCoding.compressToArchive(text)
        var frequencies: [String: NSNumber] = [:]
        for (character, count) in archive.frequencies {
            frequencies[String(character)] = NSNumber(value: count)
        }
        return SCEHuffmanArchive(
            packedBytes: SCEBridge.data(archive.packedBytes),
            bitCount: archive.bitCount,
            frequencies: frequencies
        )
    }

    @objc public static func huffmanDecompress(_ archive: SCEHuffmanArchive) throws -> String {
        var frequencies: [Character: Int] = [:]
        for (key, count) in archive.frequencies {
            guard key.count == 1, let character = key.first else {
                throw SCEBridge.bridgeError("Huffman frequency keys must be single characters.")
            }
            frequencies[character] = count.intValue
        }
        return try HuffmanCoding.decompressArchive(
            HuffmanArchive(
                packedBytes: SCEBridge.bytes(archive.packedBytes),
                bitCount: archive.bitCount,
                frequencies: frequencies
            )
        )
    }

    @objc public static func hkdf(
        inputKeyMaterial: Data, salt: Data, info: Data, outputByteCount: Int
    ) throws -> Data {
        SCEBridge.data(try HKDF.deriveKey(
            inputKeyMaterial: SCEBridge.bytes(inputKeyMaterial),
            salt: SCEBridge.bytes(salt),
            info: SCEBridge.bytes(info),
            outputByteCount: outputByteCount
        ))
    }

    @objc public static func pbkdf2(
        password: Data, salt: Data, iterations: Int, keyByteCount: Int
    ) throws -> Data {
        SCEBridge.data(try PBKDF2.deriveKey(
            password: SCEBridge.bytes(password),
            salt: SCEBridge.bytes(salt),
            iterations: iterations,
            keyByteCount: keyByteCount
        ))
    }

    @objc public static func randomBytes(_ count: Int) -> Data {
        SCEBridge.data(CryptoRandom.bytes(count: count))
    }

    @objc public static func constantTimeEquals(_ left: Data, _ right: Data) -> Bool {
        ConstantTime.equals(SCEBridge.bytes(left), SCEBridge.bytes(right))
    }

    @objc public static func asconSeal(
        plaintext: Data, key: Data, nonce: Data?, associatedData: Data
    ) throws -> Data {
        let box = try AsconAEAD.seal(
            plaintext: SCEBridge.bytes(plaintext),
            key: SCEBridge.bytes(key),
            nonce: nonce.map(SCEBridge.bytes),
            associatedData: SCEBridge.bytes(associatedData)
        )
        return SCEBridge.data(box.combined)
    }

    @objc public static func asconOpen(
        combined: Data, key: Data, associatedData: Data
    ) throws -> Data {
        let box = try AsconAEAD.SealedBox(combined: SCEBridge.bytes(combined))
        return SCEBridge.data(try AsconAEAD.open(
            box, key: SCEBridge.bytes(key), associatedData: SCEBridge.bytes(associatedData)
        ))
    }

    @objc public static func vaultSeal(
        plaintext: Data, key: Data, associatedData: Data, compression: Int
    ) throws -> Data {
        SCEBridge.data(try CryptVault.seal(
            plaintext: SCEBridge.bytes(plaintext),
            using: try SCEBridge.key(key),
            associatedData: SCEBridge.bytes(associatedData),
            compression: try SCEBridge.compression(compression)
        ))
    }

    @objc public static func vaultOpen(
        envelope: Data, key: Data, associatedData: Data
    ) throws -> Data {
        SCEBridge.data(try CryptVault.open(
            envelope: SCEBridge.bytes(envelope),
            using: try SCEBridge.key(key),
            associatedData: SCEBridge.bytes(associatedData)
        ))
    }

    @objc public static func vaultSeal(
        plaintext: Data, passphrase: String, associatedData: Data,
        iterations: Int, compression: Int
    ) throws -> Data {
        SCEBridge.data(try CryptVault.seal(
            plaintext: SCEBridge.bytes(plaintext),
            passphrase: passphrase,
            associatedData: SCEBridge.bytes(associatedData),
            iterations: iterations,
            compression: try SCEBridge.compression(compression)
        ))
    }

    @objc public static func vaultOpen(
        envelope: Data, passphrase: String, associatedData: Data
    ) throws -> Data {
        SCEBridge.data(try CryptVault.open(
            envelope: SCEBridge.bytes(envelope),
            passphrase: passphrase,
            associatedData: SCEBridge.bytes(associatedData)
        ))
    }

    /// Opens a legacy SCL1/SCL2 envelope. The recipe is returned as its stable name list.
    @objc public static func labOpen(
        envelope: Data, key: Data, associatedData: Data
    ) throws -> SCELabOpenResult {
        let opened = try LabCipher.openWithMetadata(
            envelope: SCEBridge.bytes(envelope),
            key: SCEBridge.bytes(key),
            associatedData: SCEBridge.bytes(associatedData)
        )
        return SCELabOpenResult(
            plaintext: SCEBridge.data(opened.plaintext),
            recipe: opened.recipe.description,
            compression: Int(opened.compression.rawValue)
        )
    }
}

@objc(SCEHuffmanArchive)
public final class SCEHuffmanArchive: NSObject {
    @objc public let packedBytes: Data
    @objc public let bitCount: Int
    @objc public let frequencies: [String: NSNumber]

    @objc public init(packedBytes: Data, bitCount: Int, frequencies: [String: NSNumber]) {
        self.packedBytes = packedBytes
        self.bitCount = bitCount
        self.frequencies = frequencies
    }
}

@objc(SCELabOpenResult)
public final class SCELabOpenResult: NSObject {
    @objc public let plaintext: Data
    @objc public let recipe: String
    @objc public let compression: Int

    init(plaintext: Data, recipe: String, compression: Int) {
        self.plaintext = plaintext
        self.recipe = recipe
        self.compression = compression
    }
}

/// Portable cosine search. Vectors are arrays of NSNumber so Objective-C can pass them directly.
@objc(SCEEmbeddingIndex)
public final class SCEEmbeddingIndex: NSObject {
    private let index: EmbeddingIndex

    @objc public var count: Int { index.count }
    @objc public var dimensions: Int { index.dimensions }

    @objc public init(documents: [[NSNumber]]) throws {
        index = try EmbeddingIndex(documents: SCEBridge.floats(documents))
    }

    @objc public func search(queries: [[NSNumber]], k: Int) throws -> [[SCEEmbeddingMatch]] {
        try index.search(queries: SCEBridge.floats(queries), k: k).map { row in
            row.map { SCEEmbeddingMatch(index: $0.index, score: $0.score) }
        }
    }
}

@objc(SCEEmbeddingMatch)
public final class SCEEmbeddingMatch: NSObject {
    @objc public let index: Int
    @objc public let score: Float

    init(index: Int, score: Float) {
        self.index = index
        self.score = score
    }
}
#endif
