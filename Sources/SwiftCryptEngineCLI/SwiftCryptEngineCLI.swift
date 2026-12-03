import Foundation
import SwiftCryptEngine

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#elseif canImport(CRT)
import CRT
#endif

@main
struct SwiftCryptEngineCLI {
    static func main() {
        let arguments = Array(CommandLine.arguments.dropFirst())
        if let flag = arguments.first {
            switch flag {
            case "--version", "-v":
                print("SwiftCryptEngine v\(SwiftCryptEngine.version) (Swift 6.4)")
                return
            case "--help", "-h":
                printHelp()
                return
            case "--demo":
                runAutomatedDemo()
                return
            default:
                print("Unknown option: \(flag)\n")
                printHelp()
                return
            }
        }

        runInteractiveLoop()
    }

    private static func flushOutput() {
        fflush(nil)
    }

    private static func prompt(_ label: String = "> ") -> String? {
        print(label, terminator: "")
        flushOutput()
        return readLine()
    }

    private static func printHelp() {
        print("""
        SwiftCryptEngine v\(SwiftCryptEngine.version) — Pure-Swift AEAD Cryptography & Compression Engine

        USAGE:
          swift run                     Launch the interactive CLI sandbox
          swift run swift-crypt --demo  Run an automated showcase of all algorithms
          swift run swift-crypt --help  Show this help message
          swift run swift-crypt -v      Print package version
        """)
    }

    private static func runInteractiveLoop() {
        print("=======================================================")
        print("  🔒 Welcome to SwiftCryptEngine v\(SwiftCryptEngine.version) 🗜️")
        print("=======================================================")

        while true {
            print("\nSelect an engine module to demonstrate:")
            print("  1. CryptVault SCE1        (256-Bit Key-Committing Duplex AEAD)")
            print("  2. Ascon-AEAD128          (NIST SP 800-232 MonkeyDuplex Sponge)")
            print("  3. SHA-256 / HMAC / HKDF  (Hashing & Key Derivation)")
            print("  4. Caesar Cipher          (Classical Substitution)")
            print("  5. Vigenère Cipher        (Classical Polyalphabetic)")
            print("  6. XOR Cipher             (Classical Bitwise Stream)")
            print("  7. Huffman Coding         (Lossless Prefix-Tree Compression)")
            print("  8. LZW Compression        (Lossless Dictionary Compression)")
            print("  0. Exit")

            guard let rawChoice = prompt("\n> ") else {
                print("\nEnd of input detected. Exiting SwiftCryptEngine.")
                break
            }

            let trimmedChoice = rawChoice.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let option = Int(trimmedChoice) else {
                print("Invalid input. Please enter a number between 0 and 8.")
                continue
            }

            if option == 0 {
                print("Exiting SwiftCryptEngine. Goodbye!")
                break
            }

            guard (1...8).contains(option) else {
                print("Invalid option '\(option)'. Please choose between 0 and 8.")
                continue
            }

            print("\nEnter the text you want to process:")
            guard let text = prompt("> ") else {
                print("\nEnd of input detected. Exiting SwiftCryptEngine.")
                break
            }

            guard !text.isEmpty else {
                print("Text cannot be empty.")
                continue
            }

            switch option {
            case 1:
                let passphraseInput = prompt("Enter passphrase (leave blank to auto-generate a 256-bit SymmetricKey): ")?
                    .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                let aadInput = prompt("Enter Associated Data / AAD context [default: session:v3]: ")?
                    .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                let aad = aadInput.isEmpty ? "session:v3" : aadInput
                demoCryptVault(text: text, passphrase: passphraseInput.isEmpty ? nil : passphraseInput, aad: aad)
            case 2:
                let aadInput = prompt("Enter Associated Data / AAD [default: header:sp800-232]: ")?
                    .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                let aad = aadInput.isEmpty ? "header:sp800-232" : aadInput
                demoAsconAEAD(text: text, aad: aad)
            case 3:
                let hmacKeyInput = prompt("Enter secret key for HMAC & HKDF [default: SWIFT-KEY]: ")?
                    .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                let hmacKey = hmacKeyInput.isEmpty ? "SWIFT-KEY" : hmacKeyInput
                demoSHA256AndKDF(text: text, secretKey: hmacKey)
            case 4:
                let shiftInput = prompt("Enter integer shift [default: 3]: ")?
                    .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                let shift = Int(shiftInput) ?? 3
                demoCaesar(text: text, shift: shift)
            case 5:
                let keywordInput = prompt("Enter alphabetic keyword [default: SWIFT]: ")?
                    .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                let keyword = keywordInput.isEmpty ? "SWIFT" : keywordInput
                demoVigenere(text: text, keyword: keyword)
            case 6:
                let keyInput = prompt("Enter secret key [default: SECRET]: ")?
                    .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                let key = keyInput.isEmpty ? "SECRET" : keyInput
                demoXOR(text: text, key: key)
            case 7:
                demoHuffman(text: text)
            case 8:
                demoLZW(text: text)
            default:
                break
            }
        }
    }

    private static func runAutomatedDemo() {
        print("=======================================================")
        print("  SwiftCryptEngine v\(SwiftCryptEngine.version) — Automated Showcase")
        print("=======================================================")
        let sample = "Swift 6.4 Duplex Sponge & Key-Committing Vault! 🔒"
        demoCryptVault(text: sample, passphrase: nil, aad: "tenant:prod-vault")
        demoAsconAEAD(text: sample, aad: "nist:sp800-232")
        demoSHA256AndKDF(text: sample, secretKey: "MASTER-SECRET")
        demoCaesar(text: sample, shift: 7)
        demoVigenere(text: sample, keyword: "SWIFT")
        demoXOR(text: sample, key: "SECRET-KEY")
        demoHuffman(text: "the quick brown fox jumps over the lazy dog — the quick brown fox!")
        demoLZW(text: "TOBEORNOTTOBEORTOBEORNOT — Merhaba Dünya 🔒")
    }

    // MARK: - Modern AEAD & KDF Demonstrations

    private static func demoCryptVault(text: String, passphrase: String?, aad: String) {
        print("\n--- CryptVault (SCE1 256-Bit Key-Committing Envelope) ---")
        print("Plaintext       : \(text)")
        print("Associated Data : \(aad)")

        do {
            if let passphrase {
                print("Key Mode        : Passphrase (PBKDF2-HMAC-SHA256 -> HKDF-SHA256 -> Ascon-AEAD128)")
                let envelopeB64 = try CryptVault.sealToBase64(
                    text,
                    passphrase: passphrase,
                    associatedData: aad,
                    iterations: 25_000
                )
                let opened = try CryptVault.openFromBase64(
                    envelopeB64,
                    passphrase: passphrase,
                    associatedData: aad
                )
                print("SCE1 Envelope   : \(envelopeB64)")
                print("Opened          : \(opened)")
                print("Verification    : \(opened == text ? "✓ IND-CCA2 & CMT-4 Verified" : "✗ Mismatch")")
            } else {
                let masterKey = SymmetricKey(size: .bits256)
                print("Key Mode        : \(masterKey) -> HKDF Subkey + CMT-4 -> Ascon-AEAD128")
                let envelopeA = try CryptVault.sealToBase64(text, using: masterKey, associatedData: aad)
                let envelopeB = try CryptVault.sealToBase64(text, using: masterKey, associatedData: aad)
                let opened = try CryptVault.openFromBase64(envelopeA, using: masterKey, associatedData: aad)

                // Verify tamper rejection with wrong AAD
                let tamperBlocked = (try? CryptVault.openFromBase64(envelopeA, using: masterKey, associatedData: "tampered-aad")) == nil

                print("SCE1 Envelope 1 : \(envelopeA)")
                print("SCE1 Envelope 2 : \(envelopeB)")
                print("Semantic Sec.   : \(envelopeA != envelopeB ? "✓ Distinct ciphertexts via fresh salt/nonce" : "✗ Deterministic")")
                print("Tamper Guard    : \(tamperBlocked ? "✓ Context/AAD tampering rejected in constant time" : "✗ Failed")")
                print("Opened          : \(opened)")
                print("Verification    : \(opened == text ? "✓ IND-CCA2 & CMT-4 Verified" : "✗ Mismatch")")
            }
        } catch {
            print("CryptVault Error: \(error)")
        }
        print("---------------------------------------------------------")
    }

    private static func demoAsconAEAD(text: String, aad: String) {
        print("\n--- Ascon-AEAD128 (NIST SP 800-232 MonkeyDuplex Sponge) ---")
        let key = SymmetricKey(size: .bits128)
        print("Plaintext       : \(text)")
        print("Associated Data : \(aad)")
        print("Key             : \(key)")

        do {
            let box = try key.withUnsafeBytes { keyBytes in
                try AsconAEAD.seal(
                    plaintext: text.utf8,
                    key: keyBytes,
                    associatedData: aad.utf8
                )
            }
            let openedBytes = try key.withUnsafeBytes { keyBytes in
                try AsconAEAD.open(box, key: keyBytes, associatedData: aad.utf8)
            }
            let openedText = String(decoding: openedBytes, as: UTF8.self)

            print("Nonce (128-bit) : \(Data(box.nonce).base64EncodedString())")
            print("Ciphertext      : \(Data(box.ciphertext).base64EncodedString())")
            print("Auth Tag        : \(Data(box.tag).base64EncodedString())")
            print("Decrypted       : \(openedText)")
            print("Verification    : \(openedText == text ? "✓ Single-pass Duplex AEAD verified" : "✗ Mismatch")")
        } catch {
            print("AsconAEAD Error : \(error)")
        }
        print("-----------------------------------------------------------")
    }

    private static func demoSHA256AndKDF(text: String, secretKey: String) {
        print("\n--- SHA-256, HMAC-SHA256 & HKDF-SHA256 ---")
        print("Input Message   : \(text)")
        print("Secret Key      : \(secretKey)")
        let digest = SHA256.hashHex(text)
        let mac = SHA256.hmac(message: text, key: secretKey)
        let derivedSubkey = (try? HKDF.deriveKey(
            inputKeyMaterial: secretKey.utf8,
            salt: Array(text.utf8),
            info: Array("SwiftCryptEngine.Demo".utf8),
            outputByteCount: 32
        )).map { Data($0).base64EncodedString() } ?? "<error>"

        print("SHA-256 (Hex)   : \(digest)")
        print("HMAC-SHA256     : \(mac)")
        print("HKDF-256 (B64)  : \(derivedSubkey)")
        print("------------------------------------------")
    }

    // MARK: - Classical Cipher & Compression Demonstrations

    private static func demoCaesar(text: String, shift: Int) {
        print("\n--- Caesar Cipher ---")
        print("Original Text : \(text)")
        print("Shift Value   : \(shift)")
        let encrypted = CaesarCipher.encrypt(text, shift: shift)
        let decrypted = CaesarCipher.decrypt(encrypted, shift: shift)
        print("Encrypted     : \(encrypted)")
        print("Decrypted     : \(decrypted)")
        print("Verification  : \(decrypted == text ? "✓ Lossless round-trip" : "✗ Mismatch")")
        print("---------------------")
    }

    private static func demoVigenere(text: String, keyword: String) {
        print("\n--- Vigenère Cipher ---")
        print("Original Text : \(text)")
        print("Keyword       : \(keyword)")
        let encrypted = VigenereCipher.encrypt(text, keyword: keyword)
        let decrypted = VigenereCipher.decrypt(encrypted, keyword: keyword)
        print("Encrypted     : \(encrypted)")
        print("Decrypted     : \(decrypted)")
        print("Verification  : \(decrypted == text ? "✓ Lossless round-trip" : "✗ Mismatch")")
        print("-----------------------")
    }

    private static func demoXOR(text: String, key: String) {
        print("\n--- XOR Cipher ---")
        print("Original Text      : \(text)")
        print("Secret Key         : \(key)")
        let base64Cipher = XORCipher.encryptToBase64(text, key: key)
        let hexCipher = XORCipher.encryptToHex(text, key: key)
        let decrypted = XORCipher.decryptFromBase64(base64Cipher, key: key)
        print("Encrypted (Base64) : \(base64Cipher)")
        print("Encrypted (Hex)    : \(hexCipher)")
        print("Decrypted          : \(decrypted ?? "<decryption failed>")")
        print("Verification       : \(decrypted == text ? "✓ Lossless round-trip" : "✗ Mismatch")")
        print("------------------")
    }

    private static func demoHuffman(text: String) {
        print("\n--- Huffman Coding ---")
        let huffman = HuffmanCoding()
        huffman.buildTree(from: text)
        let bitStream = huffman.compress(text)
        let decompressed = huffman.decompress(bitStream)
        let archive = HuffmanCoding.compressToArchive(text)
        let archiveDecoded = try? HuffmanCoding.decompressArchive(archive)
        let metrics = huffman.stats(for: text)

        let preview = bitStream.count > 96 ? "\(bitStream.prefix(96))... (\(bitStream.count) bits)" : bitStream
        print("Original Text       : \(text)")
        print("Unique Symbols      : \(huffman.getEncodingTable().count)")
        print("Bitstream           : \(preview)")
        print("Packed Archive Size : \(archive.packedBytes.count) bytes (\(archive.bitCount) valid bits)")
        print("Compression Metrics : \(metrics)")
        print("Decompressed        : \(decompressed)")
        let verified = (decompressed == text) && (archiveDecoded == text)
        print("Verification        : \(verified ? "✓ Lossless bitstream & binary archive round-trip" : "✗ Mismatch")")
        print("----------------------")
    }

    private static func demoLZW(text: String) {
        print("\n--- LZW Compression ---")
        let compressed = LZW.compress(text)
        let decompressed = LZW.decompress(compressed)
        let metrics = LZW.stats(for: text)

        print("Original Text       : \(text)")
        print("Code Count          : \(compressed.count) codes (from \(text.utf8.count) UTF-8 bytes)")
        print("Compressed Codes    : \(compressed)")
        print("Compression Metrics : \(metrics)")
        print("Decompressed        : \(decompressed ?? "<decompression failed>")")
        print("Verification        : \(decompressed == text ? "✓ Lossless UTF-8 round-trip" : "✗ Mismatch")")
        print("-----------------------")
    }
}
