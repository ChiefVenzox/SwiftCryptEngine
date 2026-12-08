import Foundation
import Testing
@testable import SwiftCryptEngine

@Suite("Experimental SCL1 lab")
struct LabCipherTests {
    @Test("All allowed recipes round-trip binary and UTF-8 payloads")
    func recipesRoundTrip() throws {
        let key = [UInt8](0..<16)
        let inputs: [[UInt8]] = [[], [0, 0xff, 0x81, 0x7f], Array("Merhaba 🔒".utf8)]
        let steps = LabRecipe.Step.allCases
        func check(_ selected: [LabRecipe.Step]) throws {
            let recipe = try LabRecipe(steps: selected)
            for input in inputs {
                let envelope = try LabCipher.seal(
                    plaintext: input, key: key, recipe: recipe, associatedData: Array("tenant:7".utf8)
                )
                let opened = try LabCipher.open(
                    envelope: envelope, key: key, associatedData: Array("tenant:7".utf8)
                )
                #expect(opened.plaintext == input)
                #expect(opened.recipe == recipe)
            }
        }
        for first in steps {
            try check([first])
            for second in steps where second != first {
                try check([first, second])
                for third in steps where third != first && third != second {
                    try check([first, second, third])
                }
            }
        }
    }

    @Test("Recipe, nonce, ciphertext, tag, key, and caller context are authenticated")
    func rejectsTampering() throws {
        let key = [UInt8](0..<16)
        let recipe = try LabRecipe(specification: "reverse")
        let envelope = try LabCipher.seal(
            plaintext: Array("secret".utf8), key: key, recipe: recipe, associatedData: [1, 2, 3]
        )
        // SCL1 (4) + count (1) + recipe (1) + nonce (16) + ciphertext + tag (16)
        let tamperCases: [(Int, UInt8)] = [(5, 3), (6, 1), (22, 1), (envelope.count - 1, 1)]
        for (index, mask) in tamperCases {
            var modified = envelope
            modified[index] ^= mask
            #expect(throws: SwiftCryptError.authenticationFailed) {
                _ = try LabCipher.open(envelope: modified, key: key, associatedData: [1, 2, 3])
            }
        }
        #expect(throws: SwiftCryptError.authenticationFailed) {
            _ = try LabCipher.open(envelope: envelope, key: [UInt8](repeating: 0, count: 16), associatedData: [1, 2, 3])
        }
        #expect(throws: SwiftCryptError.authenticationFailed) {
            _ = try LabCipher.open(envelope: envelope, key: key, associatedData: [1, 2, 4])
        }
    }

    @Test("Untrusted recipes and truncated envelopes are rejected")
    func rejectsInvalidFormats() throws {
        for specification in ["", "reverse,reverse", "reverse,rotate1,swap-nibbles,xor-a5", "reverse,custom", "reverse,"] {
            #expect(throws: SwiftCryptError.invalidLabRecipe) {
                _ = try LabRecipe(specification: specification)
            }
        }
        let recipe = try LabRecipe(specification: "reverse")
        let envelope = try LabCipher.seal(plaintext: [42], key: [UInt8](0..<16), recipe: recipe)
        for malformed in [Array(envelope.prefix(5)), Array(envelope.prefix(20)), Array("SCE1".utf8) + Array(envelope.dropFirst(4))] {
            #expect(throws: SwiftCryptError.malformedEnvelope) {
                _ = try LabCipher.open(envelope: malformed, key: [UInt8](0..<16))
            }
        }
    }
}
