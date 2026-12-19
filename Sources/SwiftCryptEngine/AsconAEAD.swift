import Foundation

/// Pure-Swift implementation of **NIST SP 800-232 `Ascon-AEAD128`** Authenticated Encryption
/// with Associated Data (AEAD), based on a 320-bit MonkeyDuplex Sponge and a bit-sliced 5-bit S-box.
///
/// Unlike Merkle-Damgård hash constructions (`SHA256`) that rely on 32-bit modular addition carry chains
/// and fully exposed chaining states, `AsconAEAD` partitions a 320-bit permutation state into a 128-bit
/// outer rate and a 192-bit hidden capacity, executing 64 parallel 5-bit algebraic S-boxes in constant time
/// without lookup tables or arithmetic additions.
public struct AsconAEAD: Sendable {

    /// Key size in bytes required by `Ascon-AEAD128` (`16` bytes / 128 bits).
    public static let keyByteCount = 16
    /// Nonce size in bytes required by `Ascon-AEAD128` (`16` bytes / 128 bits).
    public static let nonceByteCount = 16
    /// Authentication tag size in bytes produced by `Ascon-AEAD128` (`16` bytes / 128 bits).
    public static let tagByteCount = 16
    /// Duplex sponge outer rate in bytes (`16` bytes / 128 bits; inner capacity is `24` bytes / 192 bits).
    public static let rateByteCount = 16

    /// Official NIST SP 800-232 64-bit Initialization Vector for `Ascon-AEAD128`.
    private static let initializationVector: UInt64 = 0x0000_1000_808c_0001

    /// Domain separation bit injected into `S[4]` between associated data and payload phases.
    private static let domainSeparationMask: UInt64 = UInt64(0x80) << 56

    /// Self-contained authenticated ciphertext bundle (`nonce || ciphertext || tag`).
    public struct SealedBox: Sendable, Equatable {
        /// 128-bit public nonce (`16` bytes).
        public let nonce: [UInt8]
        /// Encrypted payload bytes (identical in length to the plaintext).
        public let ciphertext: [UInt8]
        /// 128-bit authentication tag (`16` bytes).
        public let tag: [UInt8]

        /// Concatenated wire representation `nonce (16 B) || ciphertext (N B) || tag (16 B)`.
        public var combined: [UInt8] {
            var out: [UInt8] = []
            out.reserveCapacity(nonce.count + ciphertext.count + tag.count)
            out.append(contentsOf: nonce)
            out.append(contentsOf: ciphertext)
            out.append(contentsOf: tag)
            return out
        }

        public init(
            nonce: some Collection<UInt8>,
            ciphertext: some Collection<UInt8>,
            tag: some Collection<UInt8>
        ) throws(SwiftCryptError) {
            let nonceBytes = Array(nonce)
            let tagBytes = Array(tag)
            guard nonceBytes.count == AsconAEAD.nonceByteCount else {
                throw .invalidNonceLength(expected: AsconAEAD.nonceByteCount, actual: nonceBytes.count)
            }
            guard tagBytes.count == AsconAEAD.tagByteCount else {
                throw .invalidTagLength(expected: AsconAEAD.tagByteCount, actual: tagBytes.count)
            }
            self.nonce = nonceBytes
            self.ciphertext = Array(ciphertext)
            self.tag = tagBytes
        }

        /// Parses a `SealedBox` from its concatenated `nonce || ciphertext || tag` representation.
        public init(combined: some Collection<UInt8>) throws(SwiftCryptError) {
            let bytes = Array(combined)
            let minimumLength = AsconAEAD.nonceByteCount + AsconAEAD.tagByteCount
            guard bytes.count >= minimumLength else {
                throw .malformedEnvelope
            }
            let nonceEnd = AsconAEAD.nonceByteCount
            let tagStart = bytes.count - AsconAEAD.tagByteCount
            self.nonce = Array(bytes[0..<nonceEnd])
            self.ciphertext = Array(bytes[nonceEnd..<tagStart])
            self.tag = Array(bytes[tagStart..<bytes.count])
        }
    }

    // MARK: - High-Level SealedBox API

    /// Seals `plaintext` and authenticates `associatedData` using `Ascon-AEAD128`.
    ///
    /// Generates a fresh 128-bit CSPRNG nonce automatically when `nonce` is `nil`.
    public static func seal(
        plaintext: some Collection<UInt8>,
        key: some Collection<UInt8>,
        nonce: [UInt8]? = nil,
        associatedData: some Collection<UInt8> = []
    ) throws(SwiftCryptError) -> SealedBox {
        let effectiveNonce = nonce ?? CryptoRandom.bytes(count: nonceByteCount)
        let (ciphertext, tag) = try encryptDetached(
            plaintext: plaintext,
            key: key,
            nonce: effectiveNonce,
            associatedData: associatedData
        )
        return try SealedBox(nonce: effectiveNonce, ciphertext: ciphertext, tag: tag)
    }

    /// Authenticates and decrypts a `SealedBox`, releasing plaintext only if the tag is valid.
    public static func open(
        _ box: SealedBox,
        key: some Collection<UInt8>,
        associatedData: some Collection<UInt8> = []
    ) throws(SwiftCryptError) -> [UInt8] {
        try decryptDetached(
            ciphertext: box.ciphertext,
            tag: box.tag,
            key: key,
            nonce: box.nonce,
            associatedData: associatedData
        )
    }

    // MARK: - Swift 6.4 Span<UInt8> Overloads

    /// Accepts borrowed `Span<UInt8>` inputs; copies them into the internal byte-array engine.
    @available(anyAppleOS 26.0, *)
    public static func encryptDetached(
        plaintext: Span<UInt8>,
        key: Span<UInt8>,
        nonce: Span<UInt8>,
        associatedData: Span<UInt8>
    ) throws(SwiftCryptError) -> (ciphertext: [UInt8], tag: [UInt8]) {
        try encryptBytes(
            plaintext: copySpan(plaintext),
            key: copySpan(key),
            nonce: copySpan(nonce),
            associatedData: copySpan(associatedData)
        )
    }

    // MARK: - NIST SP 800-232 Detached Encrypt / Decrypt

    /// Encrypts `plaintext` into `(ciphertext, tag)` according to NIST SP 800-232 `Ascon-AEAD128.enc`.
    ///
    /// Note: Concatenating `ciphertext + tag` matches the official NIST SP 800-232 `CT` test vector output.
    public static func encryptDetached(
        plaintext: some Collection<UInt8>,
        key: some Collection<UInt8>,
        nonce: some Collection<UInt8>,
        associatedData: some Collection<UInt8> = []
    ) throws(SwiftCryptError) -> (ciphertext: [UInt8], tag: [UInt8]) {
        try encryptBytes(
            plaintext: Array(plaintext),
            key: Array(key),
            nonce: Array(nonce),
            associatedData: Array(associatedData)
        )
    }

    /// Verifies `tag` in constant time and decrypts `ciphertext` according to NIST SP 800-232 `Ascon-AEAD128.dec`.
    ///
    /// If tag verification fails, attempts to overwrite the temporary plaintext before throwing `.authenticationFailed`.
    public static func decryptDetached(
        ciphertext: some Collection<UInt8>,
        tag: some Collection<UInt8>,
        key: some Collection<UInt8>,
        nonce: some Collection<UInt8>,
        associatedData: some Collection<UInt8> = []
    ) throws(SwiftCryptError) -> [UInt8] {
        try decryptBytes(
            ciphertext: Array(ciphertext),
            tag: Array(tag),
            key: Array(key),
            nonce: Array(nonce),
            associatedData: Array(associatedData)
        )
    }

    // MARK: - Core MonkeyDuplex Sponge Engine

    private struct State {
        var s0: UInt64
        var s1: UInt64
        var s2: UInt64
        var s3: UInt64
        var s4: UInt64

        @inline(__always)
        mutating func permute12() {
            round(0xf0)
            round(0xe1)
            round(0xd2)
            round(0xc3)
            round(0xb4)
            round(0xa5)
            round(0x96)
            round(0x87)
            round(0x78)
            round(0x69)
            round(0x5a)
            round(0x4b)
        }

        @inline(__always)
        mutating func permute8() {
            round(0xb4)
            round(0xa5)
            round(0x96)
            round(0x87)
            round(0x78)
            round(0x69)
            round(0x5a)
            round(0x4b)
        }

        /// Executes one SPN round: constant addition `p_C`, 64x5-bit bit-sliced S-box `p_S`, and linear diffusion `p_L`.
        @inline(__always)
        mutating func round(_ constant: UInt64) {
            // 1. Addition of round constant
            s2 ^= constant

            // 2. Bit-sliced 5-bit non-linear substitution layer (affine -> Keccak chi -> affine)
            s0 ^= s4
            s4 ^= s3
            s2 ^= s1

            var t0 = s0 ^ (~s1 & s2)
            var t1 = s1 ^ (~s2 & s3)
            var t2 = s2 ^ (~s3 & s4)
            var t3 = s3 ^ (~s4 & s0)
            let t4 = s4 ^ (~s0 & s1)

            t1 ^= t0
            t0 ^= t4
            t3 ^= t2
            t2 = ~t2

            // 3. 64-bit intra-word linear diffusion layer
            s0 = t0 ^ rotateRight(t0, by: 19) ^ rotateRight(t0, by: 28)
            s1 = t1 ^ rotateRight(t1, by: 61) ^ rotateRight(t1, by: 39)
            s2 = t2 ^ rotateRight(t2, by: 1)  ^ rotateRight(t2, by: 6)
            s3 = t3 ^ rotateRight(t3, by: 10) ^ rotateRight(t3, by: 17)
            s4 = t4 ^ rotateRight(t4, by: 7)  ^ rotateRight(t4, by: 41)
        }

        @inline(__always)
        mutating func wipe() {
            s0 = 0; s1 = 0; s2 = 0; s3 = 0; s4 = 0
        }
    }

    private static func encryptBytes(
        plaintext: [UInt8],
        key: [UInt8],
        nonce: [UInt8],
        associatedData: [UInt8]
    ) throws(SwiftCryptError) -> (ciphertext: [UInt8], tag: [UInt8]) {
        guard key.count == keyByteCount else {
            throw .invalidKeyLength(expected: keyByteCount, actual: key.count)
        }
        guard nonce.count == nonceByteCount else {
            throw .invalidNonceLength(expected: nonceByteCount, actual: nonce.count)
        }

        let k0 = loadWordLE(key, offset: 0, count: 8)
        let k1 = loadWordLE(key, offset: 8, count: 8)
        let n0 = loadWordLE(nonce, offset: 0, count: 8)
        let n1 = loadWordLE(nonce, offset: 8, count: 8)

        var state = State(
            s0: initializationVector,
            s1: k0,
            s2: k1,
            s3: n0,
            s4: n1
        )
        defer { state.wipe() }

        // Phase 1: Initialization
        state.permute12()
        state.s3 ^= k0
        state.s4 ^= k1

        // Phase 2: Associated Data Absorption + Domain Separation
        absorbAssociatedData(associatedData, into: &state)
        state.s4 ^= domainSeparationMask

        // Phase 3: Plaintext Absorption & Ciphertext Squeezing
        var ciphertext: [UInt8] = []
        ciphertext.reserveCapacity(plaintext.count)

        var ptOffset = 0
        while ptOffset + rateByteCount <= plaintext.count {
            state.s0 ^= loadWordLE(plaintext, offset: ptOffset, count: 8)
            state.s1 ^= loadWordLE(plaintext, offset: ptOffset + 8, count: 8)
            storeWordLE(state.s0, into: &ciphertext, count: 8)
            storeWordLE(state.s1, into: &ciphertext, count: 8)
            state.permute8()
            ptOffset += rateByteCount
        }

        let remaining = plaintext.count - ptOffset
        if remaining >= 8 {
            state.s0 ^= loadWordLE(plaintext, offset: ptOffset, count: 8)
            state.s1 ^= loadWordLE(plaintext, offset: ptOffset + 8, count: remaining - 8)
            storeWordLE(state.s0, into: &ciphertext, count: 8)
            storeWordLE(state.s1, into: &ciphertext, count: remaining - 8)
            state.s1 ^= padWord(remaining - 8)
        } else {
            state.s0 ^= loadWordLE(plaintext, offset: ptOffset, count: remaining)
            storeWordLE(state.s0, into: &ciphertext, count: remaining)
            state.s0 ^= padWord(remaining)
        }

        // Phase 4: Finalization & Tag Generation
        state.s2 ^= k0
        state.s3 ^= k1
        state.permute12()
        state.s3 ^= k0
        state.s4 ^= k1

        var tag: [UInt8] = []
        tag.reserveCapacity(tagByteCount)
        storeWordLE(state.s3, into: &tag, count: 8)
        storeWordLE(state.s4, into: &tag, count: 8)

        return (ciphertext: ciphertext, tag: tag)
    }

    private static func decryptBytes(
        ciphertext: [UInt8],
        tag: [UInt8],
        key: [UInt8],
        nonce: [UInt8],
        associatedData: [UInt8]
    ) throws(SwiftCryptError) -> [UInt8] {
        guard key.count == keyByteCount else {
            throw .invalidKeyLength(expected: keyByteCount, actual: key.count)
        }
        guard nonce.count == nonceByteCount else {
            throw .invalidNonceLength(expected: nonceByteCount, actual: nonce.count)
        }
        guard tag.count == tagByteCount else {
            throw .invalidTagLength(expected: tagByteCount, actual: tag.count)
        }

        let k0 = loadWordLE(key, offset: 0, count: 8)
        let k1 = loadWordLE(key, offset: 8, count: 8)
        let n0 = loadWordLE(nonce, offset: 0, count: 8)
        let n1 = loadWordLE(nonce, offset: 8, count: 8)

        var state = State(
            s0: initializationVector,
            s1: k0,
            s2: k1,
            s3: n0,
            s4: n1
        )
        defer { state.wipe() }

        // Phase 1: Initialization
        state.permute12()
        state.s3 ^= k0
        state.s4 ^= k1

        // Phase 2: Associated Data Absorption + Domain Separation
        absorbAssociatedData(associatedData, into: &state)
        state.s4 ^= domainSeparationMask

        // Phase 3: Ciphertext Injection & Candidate Plaintext Extraction
        var plaintext: [UInt8] = []
        plaintext.reserveCapacity(ciphertext.count)

        var ctOffset = 0
        while ctOffset + rateByteCount <= ciphertext.count {
            let c0 = loadWordLE(ciphertext, offset: ctOffset, count: 8)
            let c1 = loadWordLE(ciphertext, offset: ctOffset + 8, count: 8)
            storeWordLE(state.s0 ^ c0, into: &plaintext, count: 8)
            storeWordLE(state.s1 ^ c1, into: &plaintext, count: 8)
            state.s0 = c0
            state.s1 = c1
            state.permute8()
            ctOffset += rateByteCount
        }

        let remaining = ciphertext.count - ctOffset
        if remaining >= 8 {
            let c0 = loadWordLE(ciphertext, offset: ctOffset, count: 8)
            let c1 = loadWordLE(ciphertext, offset: ctOffset + 8, count: remaining - 8)
            storeWordLE(state.s0 ^ c0, into: &plaintext, count: 8)
            storeWordLE(state.s1 ^ c1, into: &plaintext, count: remaining - 8)
            state.s0 = c0
            state.s1 = clearLowBytes(state.s1, count: remaining - 8) | c1
            state.s1 ^= padWord(remaining - 8)
        } else {
            let c0 = loadWordLE(ciphertext, offset: ctOffset, count: remaining)
            storeWordLE(state.s0 ^ c0, into: &plaintext, count: remaining)
            state.s0 = clearLowBytes(state.s0, count: remaining) | c0
            state.s0 ^= padWord(remaining)
        }

        // Phase 4: Finalization & Constant-Time Tag Verification
        state.s2 ^= k0
        state.s3 ^= k1
        state.permute12()
        state.s3 ^= k0
        state.s4 ^= k1

        var computedTag: [UInt8] = []
        computedTag.reserveCapacity(tagByteCount)
        storeWordLE(state.s3, into: &computedTag, count: 8)
        storeWordLE(state.s4, into: &computedTag, count: 8)

        guard ConstantTime.equals(tag, computedTag) else {
            ConstantTime.zeroize(&plaintext)
            ConstantTime.zeroize(&computedTag)
            throw .authenticationFailed
        }

        ConstantTime.zeroize(&computedTag)
        return plaintext
    }

    private static func absorbAssociatedData(_ ad: [UInt8], into state: inout State) {
        guard !ad.isEmpty else { return }

        var adOffset = 0
        while adOffset + rateByteCount <= ad.count {
            state.s0 ^= loadWordLE(ad, offset: adOffset, count: 8)
            state.s1 ^= loadWordLE(ad, offset: adOffset + 8, count: 8)
            state.permute8()
            adOffset += rateByteCount
        }

        let remaining = ad.count - adOffset
        if remaining >= 8 {
            state.s0 ^= loadWordLE(ad, offset: adOffset, count: 8)
            state.s1 ^= loadWordLE(ad, offset: adOffset + 8, count: remaining - 8)
            state.s1 ^= padWord(remaining - 8)
        } else {
            state.s0 ^= loadWordLE(ad, offset: adOffset, count: remaining)
            state.s0 ^= padWord(remaining)
        }
        state.permute8()
    }

    // MARK: - Little-Endian Word Helpers

    @inline(__always)
    private static func rotateRight(_ value: UInt64, by bits: UInt64) -> UInt64 {
        (value >> bits) | (value << (64 - bits))
    }

    @inline(__always)
    private static func padWord(_ byteIndex: Int) -> UInt64 {
        UInt64(0x01) << (8 * byteIndex)
    }

    @inline(__always)
    private static func loadWordLE(_ bytes: [UInt8], offset: Int, count: Int) -> UInt64 {
        var word: UInt64 = 0
        for i in 0..<count {
            word |= UInt64(bytes[offset + i]) << (8 * i)
        }
        return word
    }

    @inline(__always)
    private static func storeWordLE(_ word: UInt64, into output: inout [UInt8], count: Int) {
        for i in 0..<count {
            output.append(UInt8(truncatingIfNeeded: word >> (8 * i)))
        }
    }

    @inline(__always)
    private static func clearLowBytes(_ word: UInt64, count: Int) -> UInt64 {
        guard count > 0 else { return word }
        if count >= 8 { return 0 }
        let mask: UInt64 = ~((UInt64(1) << (8 * count)) - 1)
        return word & mask
    }

    @available(anyAppleOS 26.0, *)
    private static func copySpan(_ span: Span<UInt8>) -> [UInt8] {
        var out: [UInt8] = []
        out.reserveCapacity(span.count)
        // Indexed access keeps Span usable on macOS 26, where Iterable is unavailable.
        for index in 0..<span.count {
            out.append(span[index])
        }
        return out
    }
}
