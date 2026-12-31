# SwiftCryptEngine

[![Swift 6.4](https://img.shields.io/badge/Swift-6.4-F05138?logo=swift&logoColor=white)](https://www.swift.org)
[![Platforms](https://img.shields.io/badge/Platforms-macOS_14%2B_%7C_Linux_%7C_iOS_17%2B_%7C_visionOS-blue)](https://www.swift.org/platform-support/)
[![NIST SP 800-232](https://img.shields.io/badge/AEAD-NIST_SP_800--232_Ascon-0A66C2)](docs/CRYPTOGRAPHIC_RESEARCH.md)
[![Swift CI](https://github.com/ChiefVenzox/SwiftCryptEngine/actions/workflows/swift.yml/badge.svg)](https://github.com/ChiefVenzox/SwiftCryptEngine/actions/workflows/swift.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**SwiftCryptEngine** runs local language model inference and embedding search with [MLX Swift](https://github.com/ml-explore/mlx-swift). The optional [Apple silicon example](#local-generation-on-apple-silicon) uses Metal for token generation. The default Swift build includes portable vector search, [authenticated encryption and lossless compression](#library) without external packages.

Use your own encoder for document and query embeddings. Keep the same encoder version and pooling policy, and map document IDs to input rows. The decoder loads existing local checkpoints. It does not download or train models.

## Quick start

Use Swift 6.4 or later. The portable package targets Linux, macOS 14+, iOS 17+, tvOS 17+, watchOS 10+ and visionOS 1+.

```bash
swift build -c release
swift test
echo '{"documents":[[1,0],[0,2],[-1,0]],"queries":[[0,1],[-1,0]],"k":2}' |
  swift run -c release swift-crypt --search
swift run -c release swift-crypt --benchmark
```

The JSON response identifies the backend and device. The first query below selects document 1 and the second selects document 2.

```json
{
  "backend": "swift",
  "device": "cpu",
  "matches": [
    [{"index":1,"score":1},{"index":0,"score":0}],
    [{"index":2,"score":1},{"index":1,"score":0}]
  ]
}
```

`--search` reads one JSON object from stdin. It uses MLX when built with the `MLXBackend` trait, otherwise Swift. Specify `--search swift` or `--search mlx` to require a backend. An unavailable backend or invalid request exits with a nonzero status. CLI limits are 64 MiB of JSON and one million returned matches. The CLI constructs a fresh index per invocation. Use the library to reuse it across requests.

## Local generation on Apple silicon

Use Swift 6.4+, Xcode with the Metal toolchain and an Apple silicon Mac running macOS 14+. The [MetalRunner example](Examples/MetalRunner) enables the `MLXText` package trait. Use Xcode or `xcodebuild` to compile and bundle MLX's Metal shaders. Plain `swift run` cannot build the shaders. An initial build fetches package dependencies. All inference uses local files.

### Qwen2.5 4-bit benchmark against MLX-LM

Run the [Apple silicon benchmark](Benchmarks/Qwen25/README.md) with an arm64 Python 3.12 environment and Xcode. The launcher installs the Python dependencies in an isolated environment, builds the Swift runner in Release mode and downloads a pinned 880 MB Qwen2.5-1.5B-Instruct-4bit snapshot on first use. Both engines run greedily on Metal with the same token IDs and native checkpoint precision. Results include the median decode rate, first-token latency, output equality and a signed gain percentage for matching outputs.

```bash
bash Benchmarks/Qwen25/run.sh
```

### Metal smoke test and KV cache comparison

From the repository root, build the runner, verify a known continuation on Metal and run both Metal and CPU comparisons with the included [TinyQwen fixture](Tests/Fixtures/TinyQwen).

```bash
bash Examples/MetalRunner/check-metal.sh
```

The first prompt should produce ` Silicon üzerinde MLX ile token üretimi.`. The runner requires Metal by default. It keeps the model loaded, processes each input line independently, and writes timing data to stderr. Use `--cpu` to select the CPU explicitly. Replace the fixture directory with your own compatible checkpoint and pass `--chat` for instruction-tuned models with a chat template.

```bash
runner="$PWD/.build/metal/Build/Products/Release/MetalRunner"
printf 'Apple\nSwift\n' | "$runner" Tests/Fixtures/TinyQwen
printf 'Bir KV önbelleği nasıl çalışır?\n' | "$runner" "$HOME/Models/Qwen2.5-0.5B-Instruct-4bit" --chat
```

`--compare` times greedy generation of up to 64 tokens with and without reusing the KV cache. The baseline starts a fresh one-token request for each growing prefix. Both paths include cache allocation and stop at EOS. After a warm-up the runner alternates the order, verifies identical output IDs and prints median total latency over five runs. A near-tie can change token selection between floating-point executions. Compare on your target model, prompt lengths and hardware. The tiny fixture checks correctness and has very different timing characteristics from a production model.

### Model files and limits

- Use a trusted local directory with `config.json` and `model.safetensors` or `model-*.safetensors` shards. Text mode also requires `tokenizer.json` and `tokenizer_config.json`. The optional `generation_config.json` can override `eos_token_id` with an integer or a list.
- The decoder supports standard Qwen2 and Qwen2.5 (`model_type=qwen2`) and bias-free Llama (`model_type=llama`) with full causal attention, SiLU, RMSNorm and unscaled, nontraditional RoPE. Sliding windows, scaled RoPE, MoE and Qwen3 are outside this subset.
- By default dense FP16, BF16 and FP32 weights run as FP16 on Metal or FP32 on CPU. The Metal benchmark preserves native precision with `useCheckpointPrecision: true`. MLX affine 4-bit and 8-bit matrices use packed UInt32 weights, scales and biases. The `quantization` object must specify `bits` and `group_size` (32, 64 or 128). GGUF, GPTQ and AWQ files require conversion before use.
- Budget memory for weights, workspace and the request's KV cache. The cache uses approximately `2 × layers × KV heads × head width × allocated tokens × bytes per element` bytes. It starts at up to 256 tokens and grows geometrically within the requested length. Chunking bounds prefill work per step. The full cache still grows with context.

### Reuse the model from Swift

Enable `.package(path: "../SwiftCryptEngine", traits: ["MLXText"])` in the consuming package and depend on its `SwiftCryptEngine` product. If you already have token IDs, `MLXBackend` alone is sufficient. Keep the model on one actor, off the UI thread. Loading, prefill and generation are synchronous operations.

```swift
import Foundation
import SwiftCryptEngine

func complete(directory: URL, prompt: String) async throws -> String {
    let tokenizer = try await MLXTextTokenizer(directory: directory)
    let model = try MLXLanguageModel(directory: directory, device: .metal)
    let ids = try tokenizer.encode(prompt, chat: true)
    let result = try model.generate(tokenIDs: ids, maxTokens: 128, prefillChunkSize: 512) { id in
        print(id)  // Receive one token ID at a time. Throw to cancel.
    }
    return tokenizer.decode(result.tokenIDs)
}
```

### Call the library from Objective-C

The Swift API stays in place. On Apple platforms the package also exports `NSObject` classes that Objective-C can import from the generated `SwiftCryptEngine-Swift.h` header. Build the `SwiftCryptEngine` target, then include that header. Crypto, compression, portable search, and the vault use `NSData`, `NSString`, and `NSNumber`. Generation and tokenization require the `MLXBackend` or `MLXText` trait. `SCELanguageModel` loads a local checkpoint and returns token IDs. `SCETextTokenizer` loads asynchronously through a completion handler. Keep one model on one thread. Errors are returned as `NSError` in the `SwiftCryptEngine` domain.

```objc
#import "SwiftCryptEngine-Swift.h"

NSError *error = nil;
SCELanguageModel *model = [[SCELanguageModel alloc] initWithDirectory:modelURL
                                                             device:@"metal"
                                           useCheckpointPrecision:NO
                                                              error:&error];
SCEGeneration *result = [model generateWithTokenIDs:tokenIDs
                                         maxTokens:128
                                  prefillChunkSize:512
                                       temperature:0
                                 additionalStopIDs:@[]
                                         stopOnEOS:YES
                                             error:&error];
```

The Objective-C bridge calls the same Swift implementations. It does not replace the Swift types, and it does not expose `Span` overloads or the per-token Swift callback.

Keep the tokenizer and model between calls. Each `generate` starts a fresh request. Loading merges Q/K/V and gate/up projection rows once. Metal uses MLXFast RMSNorm, RoPE and scaled dot-product attention with shared KV heads. Packed weights stay quantized during matrix multiplication. Only selected embedding rows are unpacked. Prefill projects just the final hidden row to vocabulary logits. During decode MLX schedules up to one step ahead and only reads the sampled token ID back into Swift. An extra queued step may finish after a stop token or cancellation and is discarded before returning.

### JSON CLI and measurements

Use the [Linux build instructions](#linux-cpu-and-benchmarks) below to set `bin` for the following commands.

```bash
model=Tests/Fixtures/TinyQwen
echo '{"prompt":"Apple","maxTokens":32,"device":"cpu"}' | "$bin" --generate "$model"
echo '{"tokenIDs":[321,81,274],"maxTokens":32}' | "$bin" --generate "$model"
echo '{"prompt":"Apple","maxTokens":32}' | "$bin" --benchmark-generation "$model"
```

Supply exactly one of `prompt` or `tokenIDs`. Optional fields are `chat` (text only, default false), `device` (`auto`, `cpu` or `metal`), `maxTokens` (default 128), `prefillChunkSize` (1–2048, default 512), `temperature` (zero for greedy, positive for categorical sampling) and `stopIDs` (extra stopping tokens). Automatic selection uses Metal on supported Apple silicon devices and CPU elsewhere. An explicit Metal request fails if unavailable. The prompt plus output budget must fit the configured context. Stop IDs are excluded from output.

The response includes generation metadata, output IDs, the resolved device and, for a text prompt, decoded text. Time to first token includes KV allocation and prefill. Decode throughput counts tokens after the first and is omitted for fewer than two output tokens. Both metrics exclude loading, tokenization and text decoding. A slow token callback can affect throughput. The benchmark requires greedy decoding, warms up once, checks the output IDs of five more runs and reports medians.

## Reusable embedding index

```swift
import SwiftCryptEngine

let documents: [[Float]] = [[1, 0], [0, 2], [-1, 0]]
let index = try EmbeddingIndex(documents: documents)
let hits = try index.search(queries: [[0, 1], [-1, 0]], k: 2)
let more = try index.search(queries: [[1, 1]], k: 1)
```

- Both [EmbeddingIndex](Sources/SwiftCryptEngine/EmbeddingIndex.swift) and [MLXEmbeddingIndex](Sources/SwiftCryptEngine/MLXEmbeddingIndex.swift) implement `EmbeddingSearch`. Pass rectangular, nonempty matrices of shape `[rows, dimensions]`. Each row must have a finite, nonzero norm. Query width must match document width. Choose `1...index.count` for `k`.
- Results follow query order. Matches are sorted by descending cosine similarity, with smaller zero-based row indices first for exact ties. Float32 rounding can change nearly tied results across devices.
- Documents are normalized once. Swift uses contiguous SIMD dot products. MLX scores up to 32 queries against 32,768 documents per block. Each Float32 score block occupies at most 4 MiB, excluding model, inputs, MLX workspace and results. The host retains the best `k` matches per query in a heap.
- Both perform an exhaustive search. Time grows with the number of queries, documents and dimensions. Plan for `4 × documentCount × dimensions` bytes for the index alone. For large query streams, send batches and consume their results incrementally.

## MLX integration

### Apple silicon

In a Swift 6.4 package that uses the local checkout, enable the trait and import MLX in the target that supplies tensors. The following manifest entries assume adjacent project directories.

```swift
dependencies: [
    .package(path: "../SwiftCryptEngine", traits: ["MLXBackend"]),
    .package(url: "https://github.com/ml-explore/mlx-swift.git", exact: "0.33.1", traits: [])
],
targets: [
    .target(name: "YourTarget", dependencies: [
        .product(name: "SwiftCryptEngine", package: "SwiftCryptEngine"),
        .product(name: "MLX", package: "mlx-swift")
    ])
]
```

Build the consuming app with Xcode or `xcodebuild` so MLX's Metal shaders are compiled and bundled. See the [MLX build instructions](https://github.com/ml-explore/mlx-swift/tree/0.33.1#installation). Use a supported MLX platform, such as macOS 14+ on Apple silicon. Keep the index on your model's actor. It uses the current MLX device and accepts Float16, BFloat16 and Float32 tensors. Normalization and scoring use Float32.

```swift
import MLX
import SwiftCryptEngine

// In an app, pass the encoder's pooled outputs directly.
let documents = MLXArray([Float(1), 0, 0, 2, -1, 0], [3, 2])
let queries = MLXArray([Float(0), 1, -1, 0], [2, 2])
let index = try MLXEmbeddingIndex(documents: documents)
let hits = try index.search(queries: queries, k: 2)
```

### Encrypted MLX cache

Save the normalized matrix as an authenticated, encrypted Safetensors payload. Use a dedicated 128-bit key from secure storage and supply the same context when reopening. Change the context whenever the model, pooling settings or ordered document collection changes.

```swift
let key = SymmetricKey(size: .bits128) // Persist separately in secure storage.
let context = "encoder-v1/mean/corpus-revision-7"
let box = try index.seal(using: key, context: context)
let storedBytes = box.combined

let restored = try MLXEmbeddingIndex(
    opening: AsconAEAD.SealedBox(combined: storedBytes),
    using: key, context: context
)
let nextHits = try restored.search(queries: queries, k: 2)
```

The cache contains only vectors. Preserve row-to-document mappings separately. Authentication runs before Safetensors parsing. Saving and loading process complete buffers in memory and can require several times the index size. An open index contains plaintext embeddings.

### Linux CPU and benchmarks

The default build skips MLX. For MLX on Ubuntu install `gfortran`, `libopenblas-dev` and `liblapacke-dev`. Disable the upstream CUDA build for CPU-only hosts.

```bash
export SPM_CUDA=0
export OPENBLAS_NUM_THREADS=4
swift test --build-system native -c release --traits MLXText
bin="$(swift build --build-system native -c release --traits MLXText --show-bin-path)/swift-crypt"
python3 Tests/CLISmoke.py "$bin" --text
"$bin" --benchmark
```

The search benchmark uses 8,192 synthetic 384-dimensional documents, `k=5`, and batches of 1 and 32 queries. It prints index construction separately, verifies a warm-up, then reports median batch latency and throughput over seven completed searches. Measurements include query preparation, MLX evaluation and host ranking. They exclude input generation, JSON, model inference and cache I/O. Swift uses one thread for search. Compare MLX with one and several BLAS threads, and measure on your target device before choosing a backend. For a single query the overhead of MLX can outweigh its benefits.

## Library

### Cryptography and key handling

- **[`AsconAEAD`](Sources/SwiftCryptEngine/AsconAEAD.swift):** Pure-Swift implementation of the NIST SP 800-232 Ascon-AEAD128 algorithm with associated data. The high-level `seal` API generates a fresh nonce; callers supplying their own nonce must never reuse it with the same key.
- **[`SHA256`](Sources/SwiftCryptEngine/SHA256.swift):** SHA-256 digests and HMAC-SHA256. A plain digest does not authenticate its sender; HMAC requires a shared secret key.
- **[`HKDF` and `PBKDF2`](Sources/SwiftCryptEngine/KeyDerivation.swift):** RFC 5869 key derivation and RFC 8018 passphrase stretching, both using HMAC-SHA256.
- **[`CryptoSecurity`](Sources/SwiftCryptEngine/CryptoSecurity.swift):** OS-backed random bytes, `SymmetricKey`, and comparison and memory-hygiene helpers. Applications remain responsible for storing keys securely.

```swift
import SwiftCryptEngine

let key = CryptoRandom.bytes(count: AsconAEAD.keyByteCount)
let context = Array("sensor:node-07".utf8)
let box = try AsconAEAD.seal(
    plaintext: Array("Telemetry".utf8),
    key: key,
    associatedData: context
)
let plaintext = try AsconAEAD.open(box, key: key, associatedData: context)

let digest = SHA256.hashHex("Verify artifact integrity")
let mac = SHA256.hmac(message: "Payload", key: "shared-key")
let subkey = try HKDF.deriveKey(
    inputKeyMaterial: Array("master-secret".utf8),
    salt: CryptoRandom.bytes(count: 16),
    info: Array("domain:subkey".utf8),
    outputByteCount: 32
)
```

### Lossless compression

- **[`HuffmanCoding` and `HuffmanArchive`](Sources/SwiftCryptEngine/HuffmanCoding.swift):** Deterministic Huffman prefix coding and self-contained bit-packed archives.
- **[`LZW`](Sources/SwiftCryptEngine/LZW.swift):** UTF-8 byte-level dictionary compression.

Both codecs can also be selected explicitly before encryption with `CryptVault`. The default is `none`.

```swift
let archive = HuffmanCoding.compressToArchive("the quick brown fox")
let decoded = try HuffmanCoding.decompressArchive(archive)

let codes = LZW.compress("TOBEORNOTTOBEORNOT — Unicode 🔒")
let restored = try LZW.decompressThrowing(codes)
```

Compression does not encrypt or authenticate data. Avoid compressing secrets together with attacker-controlled text before encryption because ciphertext length can reveal information.

### Experimental `CryptVault` / `SCE1`

**`SCE1` is experimental, not independently audited.** `CryptVault` combines a 256-bit master key or a PBKDF2-stretched passphrase with HKDF-SHA256 and Ascon-AEAD128. Its envelope stores parameters needed for opening and authenticates the header and caller-supplied associated data. Its key-commitment design and security claims have not been independently validated; passing the test vectors is not a security proof.

```swift
import SwiftCryptEngine

let masterKey = SymmetricKey(size: .bits256)
let context = "tenant:acme|record:9041"
let token = try CryptVault.sealToBase64(
    "Example record",
    using: masterKey,
    associatedData: context
)
let opened = try CryptVault.openFromBase64(
    token,
    using: masterKey,
    associatedData: context
)

// Explicit opt-in; opening detects the authenticated compression mode.
let compressedToken = try CryptVault.sealToBase64(
    "Repeated example record",
    using: masterKey,
    associatedData: context,
    compression: .lzw
)
let openedCompressed = try CryptVault.openFromBase64(
    compressedToken,
    using: masterKey,
    associatedData: context
)
```

Passphrase mode is also available through `CryptVault.sealToBase64(_:passphrase:associatedData:iterations:)`. Obtain a strong passphrase from the user and retain the complete envelope. Associated data is authenticated but **not encrypted**; use identifiers and context there, not secrets.

Compression is opt-in for both key and passphrase sealing: pass `compression: .huffman` or `.lzw` to `seal` or `sealToBase64`. Omit the argument for `.none`. Uncompressed envelopes retain `SCE1` wire version 1; compressed envelopes use version 2 with the compression choice authenticated in the header. `open` detects the version and decompresses only after authentication, so existing version 1 envelopes remain readable.

Compressed envelopes have a 1 MiB plaintext limit. Keep secrets separate from attacker-controlled text and remember that compression may increase payload size.

## Migration and CLI

The Foundation Models recipe generator, `--lab`, recipe construction and encoding, and `LabCipher.seal` have been removed. Existing SCL1/SCL2 payloads remain readable via `LabCipher.open` and `LabCipher.openWithMetadata`. To recover a text envelope, run `swift run swift-crypt --open-legacy` and provide its Base64 data, original 128-bit hex key and associated data. Use `AsconAEAD.seal` for new authenticated payloads. The SCE1 format is unchanged.

Run `swift run swift-crypt --help` for commands, `swift run swift-crypt` for interactive encryption and compression examples, or `swift run swift-crypt --demo` for verification. The classical cipher APIs remain available for source compatibility and education. They are unsuitable for protecting sensitive data.

## Testing

The Swift suite compares search results against a Double-precision reference sort and covers malformed inputs, legacy envelope fixtures, compression, authentication and standard cryptographic test vectors. The MLX configuration also covers native tensors, block boundaries, encrypted cache integrity, Qwen2 reference tokens, KV growth, chunking, cancellation, local tokenization and a sharded Llama fixture. An Apple silicon test checks the Metal result against the greedy reference. For the portable CLI run `swift build --build-system native` followed by `python3 Tests/CLISmoke.py "$(swift build --build-system native --show-bin-path)/swift-crypt"`.

## Security Guidance

Read the [Security Policy](SECURITY.md) for reporting and scope. Treat serialized envelopes, compressed data, and other external input as untrusted. Keep keys separately from ciphertext, bind records to their context through associated data, and remember that these APIs process complete values in memory rather than streaming files. Review the implementation and your threat model before using any cryptographic API for sensitive data; `SCE1` remains **experimental, not independently audited**.

## Contributing

Contributions, security audits, bug reports, and feature proposals are welcome. Use [GitHub Issues](https://github.com/ChiefVenzox/SwiftCryptEngine/issues) for non-sensitive topics. For a potential vulnerability, follow the [Security Policy](SECURITY.md) and keep technical details private.

## License

This project is licensed under the **MIT License**; see [LICENSE](LICENSE).
