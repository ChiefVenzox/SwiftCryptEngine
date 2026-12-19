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
    static func main() async {
        let arguments = Array(CommandLine.arguments.dropFirst())
        guard let flag = arguments.first else {
            runInteractiveLoop()
            return
        }
        let generate = flag == "--generate" || flag == "--benchmark-generation"
        let validCount = generate ? arguments.count == 2 :
            arguments.count == 1 || (flag == "--search" && arguments.count == 2)
        guard validCount else {
            usageError("Unexpected arguments.")
        }

        do {
            switch flag {
            case "--version", "-v":
                print("SwiftCryptEngine v\(SwiftCryptEngine.version) (Swift 6.4)")
            case "--help", "-h":
                printHelp()
            case "--search":
                try SearchCommand.search(backend: arguments.dropFirst().first)
            case "--generate", "--benchmark-generation":
                #if MLXBackend
                try await GenerationCommand.run(path: arguments[1], benchmark: flag == "--benchmark-generation")
                #else
                usageError("Generation requires the MLXBackend or MLXText package trait.")
                #endif
            case "--benchmark":
                try SearchCommand.benchmark()
            case "--demo":
                if !runAutomatedDemo() {
                    FileHandle.standardError.write(Data("Demo verification failed.\n".utf8))
                    exit(1)
                }
            case "--open-legacy":
                try openLegacyEnvelope()
            default:
                usageError("Unknown option: \(flag)")
            }
        } catch let error as InputError {
            usageError(error.message)
        } catch {
            FileHandle.standardError.write(Data("\(flag) failed: \(error)\n".utf8))
            exit(1)
        }
    }

    private static func flushOutput() {
        fflush(nil)
    }

    private static func prompt(_ label: String = "> ") -> String? {
        print(label, terminator: "")
        flushOutput()
        return readLine()
    }

    private static func promptTrimmed(_ label: String) -> String? {
        prompt(label)?.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func promptSecret(_ label: String) -> String? {
        print(label, terminator: "")
        flushOutput()

        var terminal = termios()
        guard isatty(STDIN_FILENO) == 1,
              tcgetattr(STDIN_FILENO, &terminal) == 0 else {
            return readLine()
        }

        var hidden = terminal
        hidden.c_lflag &= ~tcflag_t(ECHO)
        guard tcsetattr(STDIN_FILENO, TCSANOW, &hidden) == 0 else {
            return readLine()
        }
        defer {
            tcsetattr(STDIN_FILENO, TCSANOW, &terminal)
            print()
        }
        return readLine()
    }

    private static func usageError(_ message: String) -> Never {
        FileHandle.standardError.write(Data("\(message)\nRun swift-crypt --help for usage.\n".utf8))
        exit(2)
    }

    private static func printHelp() {
        print("""
        SwiftCryptEngine v\(SwiftCryptEngine.version) — Local inference, embedding search, encryption and compression

        USAGE:
          swift-crypt                    Interactive encryption and compression demos
          swift-crypt --search [swift|mlx]  Read JSON from stdin and return cosine matches
          swift-crypt --generate DIR     Generate from local weights and stdin JSON
          swift-crypt --benchmark-generation DIR  Time five warm generation runs
          swift-crypt --benchmark        Measure search on each compiled backend
          swift-crypt --open-legacy      Read an existing SCL1/SCL2 envelope
          swift-crypt --demo             Run verification examples
          swift-crypt --help             Show this help message
          swift-crypt --version          Print package version

        Example input for --generate (MLXText) or token IDs (MLXBackend)
          {"prompt":"Hello","maxTokens":32,"device":"auto"}
          {"tokenIDs":[1,42],"maxTokens":32}

        Example input for --search
          {"documents":[[1,0],[0,1]],"queries":[[1,1]],"k":1}
        """)
    }

    private static func openLegacyEnvelope() throws {
        guard let encoded = prompt("Legacy envelope (Base64): "),
              let keyInput = promptSecret("128-bit key as 32 hex characters: "),
              let context = prompt("Associated data / context: ") else {
            usageError("Missing envelope, key or context.")
        }
        guard let envelope = Data(base64Encoded: encoded) else {
            throw SwiftCryptError.invalidBase64
        }
        let key = try SymmetricKey(hex: keyInput)
        let opened = try key.withUnsafeBytes {
            try LabCipher.openWithMetadata(envelope: envelope, key: $0, associatedData: context.utf8)
        }
        guard let plaintext = String(bytes: opened.plaintext, encoding: .utf8) else {
            throw SwiftCryptError.invalidUTF8Data
        }
        print("Authenticated recipe: \(opened.recipe)")
        print("Authenticated compression: \(opened.compression.name)")
        print("Plaintext: \(plaintext)")
    }

    private static func parseCompression(_ input: String) -> CompressionMode? {
        switch input.lowercased() {
        case "", "none": CompressionMode.none
        case "huffman": .huffman
        case "lzw": .lzw
        default: nil
        }
    }

    private static let usesColor: Bool = {
        let environment = ProcessInfo.processInfo.environment
        return isatty(STDOUT_FILENO) == 1
            && environment["NO_COLOR"] == nil
            && environment["TERM"] != nil
            && environment["TERM"] != "dumb"
    }()

    private static func styled(_ text: String, as code: String) -> String {
        guard usesColor else { return text }
        return "\u{001B}[\(code)m\(text)\u{001B}[0m"
    }

    private static func printWelcome() {
        let width = 58
        let horizontal = String(repeating: "─", count: width)

        func row(_ text: String, color: String? = nil) {
            let content = "  \(text)"
            let padding = String(repeating: " ", count: max(0, width - content.count))
            let displayedContent = color.map { styled(content, as: $0) } ?? content
            print("\(styled("│", as: "36"))\(displayedContent)\(padding)\(styled("│", as: "36"))")
        }

        print()
        print(styled("╭\(horizontal)╮", as: "36"))
        row("")
        row("SWIFTCRYPTENGINE  v\(SwiftCryptEngine.version)", color: "1")
        row("Embedding search via --search and --benchmark")
        row("")
        print(styled("╰\(horizontal)╯", as: "36"))
    }

    private static func printMenuItem(_ number: Int, _ name: String, _ detail: String) {
        let numberText = String(format: "%02d", number)
        let paddedName = name.padding(toLength: 23, withPad: " ", startingAt: 0)
        print("  \(styled(numberText, as: "1;36"))  \(styled(paddedName, as: "1")) \(detail)")
    }

    private static func printMenu() {
        print("\n  \(styled("CRYPTOGRAPHY", as: "1;36"))")
        printMenuItem(1, "CryptVault SCE1", "Sealed envelopes")
        printMenuItem(2, "Ascon-AEAD128", "Authenticated encryption")
        printMenuItem(3, "SHA-256 / HMAC / HKDF", "Hashing and key derivation")

        print("\n  \(styled("COMPRESSION", as: "1;36"))")
        printMenuItem(4, "Huffman Coding", "Prefix codes")
        printMenuItem(5, "LZW Compression", "Dictionary codes")
        print("\n  \(styled("00", as: "1;36"))  Exit")
    }

    private static func runInteractiveLoop() {
        printWelcome()

        while true {
            printMenu()

            guard let rawChoice = prompt("\n  Choose a module [0-5] > ") else {
                print("\nEnd of input detected. Exiting SwiftCryptEngine.")
                break
            }

            let trimmedChoice = rawChoice.trimmingCharacters(in: .whitespacesAndNewlines)
            guard let option = Int(trimmedChoice) else {
                print("Invalid input. Please enter a number between 0 and 5.")
                continue
            }

            if option == 0 {
                print("Exiting SwiftCryptEngine. Goodbye!")
                break
            }

            guard (1...5).contains(option) else {
                print("Invalid option '\(option)'. Please choose between 0 and 5.")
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
                guard let passphraseInput = promptSecret("Enter passphrase (leave blank to auto-generate a 256-bit SymmetricKey): "),
                      let aadInput = promptTrimmed("Enter Associated Data / AAD context [default: session:v3]: "),
                      let compressionInput = promptTrimmed("Compression [none/huffman/lzw] (default: none): ") else {
                    print("\nEnd of input detected. Exiting SwiftCryptEngine.")
                    return
                }
                guard let compression = parseCompression(compressionInput) else {
                    print("Invalid compression. Choose none, huffman, or lzw.")
                    continue
                }
                let aad = aadInput.isEmpty ? "session:v3" : aadInput
                demoCryptVault(text: text, passphrase: passphraseInput.isEmpty ? nil : passphraseInput, aad: aad, compression: compression)
            case 2:
                guard let aadInput = promptTrimmed("Enter Associated Data / AAD [default: header:sp800-232]: ") else {
                    print("\nEnd of input detected. Exiting SwiftCryptEngine.")
                    return
                }
                let aad = aadInput.isEmpty ? "header:sp800-232" : aadInput
                demoAsconAEAD(text: text, aad: aad)
            case 3:
                guard let hmacKeyInput = promptSecret("Enter secret key for HMAC & HKDF [default: SWIFT-KEY]: ") else {
                    print("\nEnd of input detected. Exiting SwiftCryptEngine.")
                    return
                }
                let hmacKey = hmacKeyInput.isEmpty ? "SWIFT-KEY" : hmacKeyInput
                demoSHA256AndKDF(text: text, secretKey: hmacKey)
            case 4:
                demoHuffman(text: text)
            case 5:
                demoLZW(text: text)
            default:
                break
            }
        }
    }

    private static func runAutomatedDemo() -> Bool {
        print("=======================================================")
        print("  SwiftCryptEngine v\(SwiftCryptEngine.version) — Automated Showcase")
        print("=======================================================")
        let sample = "Local AI document example"
        let results = [
            demoCryptVault(text: sample, passphrase: nil, aad: "tenant:prod-vault"),
            demoAsconAEAD(text: sample, aad: "nist:sp800-232"),
            demoSHA256AndKDF(text: sample, secretKey: "MASTER-SECRET"),
            SearchCommand.demo(),
            demoHuffman(text: "the quick brown fox jumps over the lazy dog — the quick brown fox!"),
            demoLZW(text: "TOBEORNOTTOBEORTOBEORNOT — Merhaba Dünya 🔒"),
        ]
        return results.allSatisfy { $0 }
    }

    // MARK: - Modern AEAD & KDF Demonstrations

    @discardableResult
    private static func demoCryptVault(
        text: String,
        passphrase: String?,
        aad: String,
        compression: CompressionMode = .none
    ) -> Bool {
        print("\n--- CryptVault (experimental SCE1 envelope) ---")
        print("Plaintext       : \(text)")
        print("Associated Data : \(aad)")
        print("Compression     : \(compression.name)")

        var verified = false
        do {
            if let passphrase {
                print("Key Mode        : Passphrase (PBKDF2-HMAC-SHA256 -> HKDF-SHA256 -> Ascon-AEAD128)")
                let envelopeB64 = try CryptVault.sealToBase64(
                    text,
                    passphrase: passphrase,
                    associatedData: aad,
                    iterations: 25_000,
                    compression: compression
                )
                let opened = try CryptVault.openFromBase64(
                    envelopeB64,
                    passphrase: passphrase,
                    associatedData: aad
                )
                print("SCE1 Envelope   : \(envelopeB64)")
                print("Opened          : \(opened)")
                print("Verification    : \(opened == text ? "✓ Round-trip verified" : "✗ Mismatch")")
                verified = opened == text
            } else {
                let masterKey = SymmetricKey(size: .bits256)
                print("Key Mode        : \(masterKey) -> HKDF Subkey + CMT-4 -> Ascon-AEAD128")
                let envelopeA = try CryptVault.sealToBase64(text, using: masterKey, associatedData: aad, compression: compression)
                let envelopeB = try CryptVault.sealToBase64(text, using: masterKey, associatedData: aad, compression: compression)
                let opened = try CryptVault.openFromBase64(envelopeA, using: masterKey, associatedData: aad)

                // Verify tamper rejection with wrong AAD
                let tamperBlocked = (try? CryptVault.openFromBase64(envelopeA, using: masterKey, associatedData: "tampered-aad")) == nil

                print("SCE1 Envelope 1 : \(envelopeA)")
                print("SCE1 Envelope 2 : \(envelopeB)")
                print("Semantic Sec.   : \(envelopeA != envelopeB ? "✓ Distinct ciphertexts via fresh salt/nonce" : "✗ Deterministic")")
                print("Tamper Guard    : \(tamperBlocked ? "✓ Context/AAD tampering rejected" : "✗ Failed")")
                print("Opened          : \(opened)")
                print("Verification    : \(opened == text ? "✓ Round-trip verified" : "✗ Mismatch")")
                verified = envelopeA != envelopeB && tamperBlocked && opened == text
            }
        } catch {
            print("CryptVault Error: \(error)")
        }
        print("---------------------------------------------------------")
        return verified
    }

    @discardableResult
    private static func demoAsconAEAD(text: String, aad: String) -> Bool {
        print("\n--- Ascon-AEAD128 (NIST SP 800-232) ---")
        let key = SymmetricKey(size: .bits128)
        print("Plaintext       : \(text)")
        print("Associated Data : \(aad)")
        print("Key             : \(key)")

        var verified = false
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
            verified = openedText == text
        } catch {
            print("AsconAEAD Error : \(error)")
        }
        print("-----------------------------------------------------------")
        return verified
    }

    @discardableResult
    private static func demoSHA256AndKDF(text: String, secretKey: String) -> Bool {
        print("\n--- SHA-256, HMAC-SHA256 & HKDF-SHA256 ---")
        print("Input Message   : \(text)")
        print("Secret Key      : <redacted>")
        let digest = SHA256.hashHex(text)
        let mac = SHA256.hmac(message: text, key: secretKey)
        let derivedSubkey = (try? HKDF.deriveKey(
            inputKeyMaterial: secretKey.utf8,
            salt: Array(text.utf8),
            info: Array("SwiftCryptEngine.Demo".utf8),
            outputByteCount: 32
        )).map { Data($0).base64EncodedString() }

        print("SHA-256 (Hex)   : \(digest)")
        print("HMAC-SHA256     : \(mac)")
        print("HKDF-256 (B64)  : \(derivedSubkey ?? "<error>")")
        print("------------------------------------------")
        return derivedSubkey != nil
    }

    // MARK: - Compression demonstrations

    @discardableResult
    private static func demoHuffman(text: String) -> Bool {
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
        return verified
    }

    @discardableResult
    private static func demoLZW(text: String) -> Bool {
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
        return decompressed == text
    }
}
