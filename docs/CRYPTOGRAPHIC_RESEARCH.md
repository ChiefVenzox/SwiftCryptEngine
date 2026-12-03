# Cryptographic Research: From SHA-256 Merkle–Damgård Compression to Bit-Sliced MonkeyDuplex Sponge Encryption (`CryptVault` & `Ascon-AEAD128`)

## Abstract

This document presents the cryptographic research, mathematical foundations, and architectural rationale behind **SwiftCryptEngine v3.0**. Using our pure-Swift [`SHA256`](../Sources/SwiftCryptEngine/SHA256.swift) module (FIPS 180-4) as an analytical baseline, we examine the structural properties and inherent limitations of **Merkle–Damgård / Davies–Meyer ARX hash compression** when contrasted with **Authenticated Encryption with Associated Data (AEAD)**. We then detail a fundamentally different encryption paradigm—the **320-bit Bit-Sliced MonkeyDuplex Sponge** standardized in **NIST SP 800-232 (`Ascon-AEAD128`, August 2025)**—implemented in [`AsconAEAD.swift`](../Sources/SwiftCryptEngine/AsconAEAD.swift), and demonstrate how [`CryptVault.swift`](../Sources/SwiftCryptEngine/CryptVault.swift) unifies `SHA256`-based key derivation (`PBKDF2-HMAC-SHA256` and `HKDF-SHA256`) with `Ascon-AEAD128` to achieve **IND-CCA2 confidentiality**, **INT-CTXT integrity**, **CMT-4 key commitment**, and **constant-time side-channel immunity**.

---

## 1. Baseline Analysis: Dissecting Our `SHA256` Module

In [`Sources/SwiftCryptEngine/SHA256.swift`](../Sources/SwiftCryptEngine/SHA256.swift), SHA-256 processes arbitrary-length inputs into a fixed 256-bit digest using two classical constructions:

### 1.1 Merkle–Damgård Iterated Strengthening
`SHA256.hashBytes(_:)` appends a `0x80` bit-marker, pads with zero bytes to $56 \pmod{64}$ bytes, and appends the 64-bit big-endian bit-length $\ell = 8 \cdot |M|$. The padded message is split into 512-bit blocks $M^{(1)}, \dots, M^{(N)}$, updating an $8 \times 32$-bit chaining state $H^{(i)} = (h_0, \dots, h_7)$:

$$H^{(i)} = H^{(i-1)} \boxplus E_{M^{(i)}}\!\left(H^{(i-1)}\right)$$

where $\boxplus$ denotes word-wise addition modulo $2^{32}$.

### 1.2 ARX Non-Linearity & Davies–Meyer Feed-Forward
Inside each 64-round block compression pass in [`SHA256.swift`](../Sources/SwiftCryptEngine/SHA256.swift):
1. **Message Schedule Expansion ($W_0 \dots W_{63}$):** 16 input words expand linearly over $\mathbb{Z}_{2^{32}}$ via $\sigma_0(x) = \text{ROTR}^7(x) \oplus \text{ROTR}^{18}(x) \oplus (x \gg 3)$ and $\sigma_1(x) = \text{ROTR}^{17}(x) \oplus \text{ROTR}^{19}(x) \oplus (x \gg 10)$.
2. **Carry-Propagating ARX Rounds:** Non-linearity comes from mixing bitwise boolean functions—$\text{Ch}(e,f,g) = (e \land f) \oplus (\lnot e \land g)$ and $\text{Maj}(a,b,c) = (a \land b) \oplus (a \land c) \oplus (b \land c)$—with **modular arithmetic addition (`&+`)** over 32-bit words. Carry bits ripple across bit positions inside each 32-bit word.
3. **Davies–Meyer Feed-Forward:** At the end of 64 rounds, the working registers $(a \dots h)$ are added back into $(h_0 \dots h_7)$ (`h0 = h0 &+ a`, etc.).

### 1.3 Why SHA-256 Cannot Directly Encrypt—and Its Structural Trade-offs
Analyzing [`SHA256.swift`](../Sources/SwiftCryptEngine/SHA256.swift) reveals three fundamental reasons why a Merkle–Damgård hash module is unsuitable as a standalone encryption primitive, yet ideal as an entropy extractor:

1. **Irreversibility by Design:** The Davies–Meyer feed-forward $H^{(i)} = H^{(i-1)} \boxplus F(M^{(i)}, H^{(i-1)})$ destroys bijectivity when $M^{(i)}$ is unknown, intentionally preventing decryption.
2. **Full-State Exposure & Length-Extension Attacks:** When `SHA256.hashBytes(_:)` emits its 32-byte digest, it outputs **100% of its internal 256-bit state** $(h_0 \dots h_7)$. Consequently, given $SHA256(K \parallel M)$ and $|K \parallel M|$, an adversary can resume the compression loop from that exact chaining state to forge $SHA256(K \parallel M \parallel \text{pad} \parallel M')$ without knowing $K$. This is precisely why [`SHA256.hmacBytes`](../Sources/SwiftCryptEngine/SHA256.swift) must execute **two nested passes** (`H(outerPad || H(innerPad || message))`, RFC 2104) to shield the inner state.
3. **Multi-Primitive Fragmentation:** Constructing an ad-hoc stream cipher out of SHA-256 (e.g., XORing plaintext with $H(K \parallel N \parallel \text{counter})$) still provides **zero ciphertext integrity**, requiring a separate MAC (`Encrypt-then-MAC`), separate domain-separation tags, and doubled state passes over memory.

---

## 2. A Completely Different Encryption Paradigm: Bit-Sliced MonkeyDuplex Sponge (`Ascon-AEAD128`)

Rather than building encryption from SHA-256 stream hashing, classical substitution ciphers, or lookup-table block ciphers (such as AES, whose 256-byte SRAM S-box lookups are notorious for CPU cache-timing leaks without dedicated hardware instructions), [`AsconAEAD.swift`](../Sources/SwiftCryptEngine/AsconAEAD.swift) implements **NIST SP 800-232 `Ascon-AEAD128`**—a **Keyed MonkeyDuplex Sponge** driven by an unkeyed 320-bit Substitution–Permutation Network (SPN).

```mermaid
flowchart LR
    subgraph SHA256Arch["SHA-256 (Merkle–Damgård + Davies–Meyer)"]
        direction TB
        MDIn["512-bit Message Block W[0..63]"] --> MDComp["64-Round 32-bit ARX Core<br/>(&+, Ch, Maj, ROTR)"]
        MDState["256-bit State (h0..h7)<br/>100% Exposed as Digest"] --> MDComp
        MDComp --> MDFeed["Davies–Meyer Feed-Forward (+)<br/>Non-Invertible • One-Way"]
    end

    subgraph AsconArch["Ascon-AEAD128 (NIST SP 800-232 MonkeyDuplex Sponge)"]
        direction TB
        Rate["128-bit Outer Rate (S0, S1)<br/>Absorbs AAD & Plaintext ↔ Emits Ciphertext"]
        Cap["192-bit Hidden Capacity (S2, S3, S4)<br/>Never Exposed • Immune to Length Extension"]
        Perm["Invertible 320-bit Permutation (p¹² / p⁸)<br/>64×5-bit Bit-Sliced S-Box • Zero '&+' • Zero LUTs"]
        Rate --> Perm
        Cap --> Perm
    end
```

### 2.1 Architectural Contrast: `SHA256` vs. `Ascon-AEAD128`

| Dimension | `SHA256` (FIPS 180-4) | `AsconAEAD` (NIST SP 800-232) |
| :--- | :--- | :--- |
| **Macro-Construction** | Merkle–Damgård + Davies–Meyer | Keyed **MonkeyDuplex Sponge** |
| **Internal State Geometry** | $8 \times 32\text{-bit} = 256\text{ bits}$ (fully output) | $5 \times 64\text{-bit} = 320\text{ bits}$ ($r = 128$ outer rate, $c = 192$ hidden capacity) |
| **Core Transformation** | Keyed/Message-Parameterized One-Way Compression | Fixed, Unkeyed, Bijective 320-bit Permutation ($p^{12}, p^8$) |
| **Source of Non-Linearity** | 32-bit Modular Addition (`&+`) Carry Chains + `Ch`/`Maj` | **64 Parallel 5-bit Algebraic S-Boxes** over $\mathbb{F}_2^5$ (Keccak-$\chi$ core) |
| **Arithmetic Carry Ops (`&+`)** | 7 modular 32-bit additions per round (448 per block) | **Zero (`0`)** — purely boolean (`^`, `&`, `~`) and bit-rotations |
| **Lookup Tables (LUTs)** | 64 round constants $K_0 \dots K_{63}$ | **Zero S-box LUTs** (1-byte algebraic round constant `0xf0...0x4b`) |
| **Length-Extension Vulnerability** | Vulnerable on raw `SHA256(K \|\| M)` | **Immune by construction** (192-bit capacity is never revealed) |
| **Confidentiality + Integrity** | Hashing only (requires HMAC + separate cipher) | **Unified single-pass AEAD** (encrypts & authenticates simultaneously) |

### 2.2 Mathematical Structure of the Bit-Sliced 5-Bit S-Box ($p_S$)
Where `SHA256` relies on arithmetic carry propagation across adjacent bits of a 32-bit word, `AsconAEAD` arranges its five 64-bit state words $(S_0, S_1, S_2, S_3, S_4)$ vertically. Column $j \in \{0, \dots, 63\}$ forms a 5-bit vector $(x_0, x_1, x_2, x_3, x_4) \in \mathbb{F}_2^5$.

In [`AsconAEAD.State.round(_:)`](../Sources/SwiftCryptEngine/AsconAEAD.swift), all **64 columns are transformed in parallel** in just 21 register-level boolean instructions:
1. **Input Affine Mixing:** $x_0 \leftarrow x_0 \oplus x_4,\; x_4 \leftarrow x_4 \oplus x_3,\; x_2 \leftarrow x_2 \oplus x_1$.
2. **Degree-2 Keccak-$\chi$ Bijection:**
   $$t_i = x_i \oplus \left((\lnot x_{(i+1) \bmod 5}) \land x_{(i+2) \bmod 5}\right) \quad \forall i \in \{0, 1, 2, 3, 4\}$$
3. **Output Affine Mixing:** $t_1 \leftarrow t_1 \oplus t_0,\; t_0 \leftarrow t_0 \oplus t_4,\; t_3 \leftarrow t_3 \oplus t_2,\; t_2 \leftarrow \lnot t_2$.

This 5-bit S-box achieves algebraic degree 2, differential uniformity $2^{-3}$ ($8/32$), and linear probability $2^{-2}$, while executing in **strictly constant CPU cycles** with zero memory lookups and zero data-dependent branches.

### 2.3 Intra-Word Linear Diffusion ($p_L$) & Keyed Barriers
Following $p_S$, each 64-bit word diffuses horizontally across bit-slices via linear polynomials $\Sigma_i(x) = x \oplus (x \ggg r_{i,1}) \oplus (x \ggg r_{i,2})$:
* $\Sigma_0(x_0) = x_0 \oplus (x_0 \ggg 19) \oplus (x_0 \ggg 28)$
* $\Sigma_1(x_1) = x_1 \oplus (x_1 \ggg 61) \oplus (x_1 \ggg 39)$
* $\Sigma_2(x_2) = x_2 \oplus (x_2 \ggg 1) \oplus (x_2 \ggg 6)$
* $\Sigma_3(x_3) = x_3 \oplus (x_3 \ggg 10) \oplus (x_3 \ggg 17)$
* $\Sigma_4(x_4) = x_4 \oplus (x_4 \ggg 7) \oplus (x_4 \ggg 41)$

Crucially, because $p^{12}$ and $p^8$ are public permutations, `Ascon-AEAD128` injects the 128-bit key $(K_0, K_1)$ into the hidden capacity both **after** initialization ($S_{3,4} \leftarrow S_{3,4} \oplus K$) and **before and after** finalization ($S_{2,3} \leftarrow S_{2,3} \oplus K$, then $p^{12}$, then $S_{3,4} \leftarrow S_{3,4} \oplus K$). Even if an attacker observes rate outputs $(S_0, S_1)$ during encryption, the 192-bit unknown capacity prevents inverting the state, and the keyed finalization barrier prevents recovering internal state from the 128-bit tag $T$.

---

## 3. Synthesizing Both Paradigms: The `CryptVault` (`SCE1`) Architecture

While `Ascon-AEAD128` is an extraordinary AEAD primitive, a **truly flawless real-world encryption system** must also address four practical cryptographic hazards beyond single-key AEAD:
1. **256-Bit & Post-Quantum Brute-Force Margins:** `Ascon-AEAD128` uses a 128-bit key ($2^{64}$ Grover quantum bound). High-security vaults require a **256-bit master key** ($2^{128}$ quantum security).
2. **Multi-Message Key Wear-Out & Nonce Collisions:** Encrypting billions of records under one static AEAD key narrows birthday margins on random nonces.
3. **Human Passphrase Entropy:** Users frequently supply low-entropy passphrases that require salted, iterative key stretching.
4. **Multi-Key Collision ("Invisible Salamander") Attacks (Lack of CMT-4 Key Commitment):** Standard AEADs do not guarantee that a ciphertext authenticates under *at most one* key; an attacker holding two keys can craft ambiguous ciphertexts in non-committing schemes.

### 3.1 How `CryptVault` Combines `SHA256` KDFs with `AsconAEAD`
[`CryptVault.swift`](../Sources/SwiftCryptEngine/CryptVault.swift) uses [`SHA256.swift`](../Sources/SwiftCryptEngine/SHA256.swift) where Merkle–Damgård shines—**key stretching, entropy extraction, and collision-resistant key commitment**—and hands symmetric encryption + authentication to **Ascon's MonkeyDuplex Sponge**:

```mermaid
sequenceDiagram
    participant Caller
    participant KDF as SHA-256 KDF Layer<br/>(PBKDF2 + HKDF)
    participant Sponge as Ascon-AEAD128<br/>(320-bit Duplex Sponge)

    Caller->>KDF: 256-bit SymmetricKey OR Passphrase + 128-bit CSPRNG Salt
    Note over KDF: Passphrase mode runs PBKDF2-HMAC-SHA256<br/>with precomputed inner/outer pads
    Caller->>KDF: Fresh 128-bit CSPRNG Nonce
    KDF->>KDF: HKDF-SHA256(IKM=MasterKey, Salt=Salt||Nonce, Info="SCE1")
    KDF-->>Sponge: Ephemeral 128-bit Message Subkey (Bytes 0..15)
    KDF-->>Sponge: 128-bit CMT-4 Key Commitment (Bytes 16..31)
    Note over Sponge: Canonical AAD = SCE1 Header (58 B) || uint64(len(AAD)) || Caller AAD
    Sponge->>Sponge: Absorb Canonical AAD → Domain Sep → Duplex Encrypt Plaintext
    Sponge-->>Caller: Authenticated SCE1 Envelope (Header || Ciphertext || 128-bit Tag)
```

### 3.2 `SCE1` Binary Wire Format & Security Properties

```text
+--------+---------+------+------------+-----------+------------+----------------+------------+-----------+
| Magic  | Version | Mode | Iterations |   Salt    |   Nonce    | Key Commitment | Ciphertext | Ascon Tag |
| "SCE1" |  0x01   | 1 B  | 4 B (BE)   |   16 B    |   16 B     |      16 B      |    N B     |   16 B    |
+--------+---------+------+------------+-----------+------------+----------------+------------+-----------+
|<------------------------------ 58-Byte Authenticated Header ------------------>|
```

* **Per-Message Ephemeral Keys:** Every `CryptVault.seal` invocation draws 256 bits of fresh OS CSPRNG randomness (`128-bit salt || 128-bit nonce`) and derives a brand-new `ephemeralKey` via `HKDF-SHA256`. Even across $2^{64}$ sealed messages under the same 256-bit `SymmetricKey`, no two messages share the same `Ascon-AEAD128` key unless both the 128-bit salt *and* 128-bit nonce collide simultaneously ($2^{-256}$ probability).
* **CMT-4 Key Commitment:** Finding two distinct master keys $K_A \neq K_B$ that open the same `SCE1` envelope requires finding a second preimage or collision across the 128-bit `HKDF-SHA256` commitment **and** the 128-bit Ascon tag simultaneously.
* **Bijective AAD Framing:** By absorbing `header (58 B) || UInt64_LE(callerAAD.count) || callerAAD`, no suffix of the header can ever be reinterpreted as a prefix of `callerAAD`, defeating canonicalization and mode-downgrade attacks.
* **Constant-Time Verification & Zeroization:** [`ConstantTime.equals`](../Sources/SwiftCryptEngine/CryptoSecurity.swift) verifies both the CMT-4 commitment and the 128-bit Ascon tag without data-dependent branches. Unauthenticated candidate plaintext buffers and ephemeral subkeys are overwritten via [`ConstantTime.zeroize`](../Sources/SwiftCryptEngine/CryptoSecurity.swift) before returning or throwing [`SwiftCryptError.authenticationFailed`](../Sources/SwiftCryptEngine/SwiftCryptEngine.swift).

---

## 4. Compression + Encryption Interaction (`CRIME` / `BREACH` Advisory)

Because `SwiftCryptEngine` includes both lossless compression ([`HuffmanCoding`](../Sources/SwiftCryptEngine/HuffmanCoding.swift), [`LZW`](../Sources/SwiftCryptEngine/LZW.swift)) and AEAD encryption ([`CryptVault`](../Sources/SwiftCryptEngine/CryptVault.swift), [`AsconAEAD`](../Sources/SwiftCryptEngine/AsconAEAD.swift)), two golden rules govern combining them:

1. **Never Compress *After* Encryption:** Output from `AsconAEAD` and `CryptVault` is computationally indistinguishable from uniform random noise (maximum Shannon entropy $\approx 8.0$ bits/byte) and is incompressible.
2. **Beware Compression Oracle Side Channels (`CRIME` / `BREACH`):** Because stream/sponge AEADs preserve exact plaintext byte length ($|C| = |P|$), compressing a payload that mixes **high-value secrets** (e.g., session tokens) with **attacker-controlled inputs** in the same compression window allows an eavesdropper to infer secret prefixes from ciphertext size reductions. Only apply `HuffmanCoding` or `LZW` prior to `CryptVault.seal` when the entire uncompressed payload comes from a single trust boundary.

---

## 5. Standards & Empirical Verification Matrix

Every primitive in this research is verified in [`SwiftCryptEngineTests.swift`](../Tests/SwiftCryptEngineTests/SwiftCryptEngineTests.swift) against official international test vectors:

| Module | Specification / Standard | Verified Vectors in Test Suite |
| :--- | :--- | :--- |
| [`SHA256`](../Sources/SwiftCryptEngine/SHA256.swift) | **NIST FIPS 180-4** | Empty input, `"abc"`, 448-bit multi-block message |
| [`SHA256.hmacBytes`](../Sources/SwiftCryptEngine/SHA256.swift) | **IETF RFC 2104 / RFC 4231** | Test Cases 1, 2 (`"Jefe"`), and 6 (131-byte key $> 64\text{B}$ block) |
| [`HKDF`](../Sources/SwiftCryptEngine/KeyDerivation.swift) | **IETF RFC 5869** | Appendix A.1 (`PRK` & 42-byte multi-block `OKM` verification) |
| [`PBKDF2`](../Sources/SwiftCryptEngine/KeyDerivation.swift) | **IETF RFC 8018 / RFC 6070 / RFC 7914** | $c \in \{1, 2, 4096\}$ and 40-byte multi-block key stretching |
| [`AsconAEAD`](../Sources/SwiftCryptEngine/AsconAEAD.swift) | **NIST SP 800-232 (August 2025)** | 14 official `LWC_AEAD_KAT_128_128` vectors across 0B, 1B, 6B, 8B, 9B, 16B, 17B, and 32B rate boundaries |
| [`CryptVault`](../Sources/SwiftCryptEngine/CryptVault.swift) | **`SCE1` Hybrid Envelope** | IND-CPA randomness, AAD transplant rejection, CMT-4 commitment bit-flip rejection, KDF mode-confusion defense |

---

## References

1. National Institute of Standards and Technology (2015). *FIPS PUB 180-4: Secure Hash Standard (SHS)*.
2. National Institute of Standards and Technology (August 2025). *NIST Special Publication 800-232: Ascon-Based Lightweight Cryptography Standards for Constrained Devices: Authenticated Encryption, Hash, and Extendable Output Functions*. DOI: `10.6028/NIST.SP.800-232`.
3. Dobraunig, C., Eichlseder, M., Mendel, F., & Schläffer, M. (2021). *Ascon v1.2: Lightweight Authenticated Encryption and Hashing*. Journal of Cryptology, 34(3), 33.
4. Bertoni, G., Daemen, J., Peeters, M., & Van Assche, G. (2011). *Duplexing the Sponge: Single-Pass Authenticated Encryption and Other Applications*. Selected Areas in Cryptography (SAC 2011).
5. Krawczyk, H., & Eronen, P. (2010). *RFC 5869: HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*. IETF.
6. Moriarty, K., Kaliski, B., Jonsson, J., & Rusch, A. (2017). *RFC 8018: PKCS #5: Password-Based Cryptography Specification Version 2.1*. IETF.
7. Albertini, A., Duong, T., Gueron, S., Kölbl, S., Luykx, A., & Schmieg, S. (2022). *How to Abuse and Fix Authenticated Encryption Without Key Commitment*. USENIX Security Symposium.
