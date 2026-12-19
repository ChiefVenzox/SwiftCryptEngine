import Foundation
import SwiftCryptEngine

/// Keep one model in memory and read independent prompts, one per line.
/// The default explicitly requests Metal, so CPU timings cannot be mislabeled.
@main
struct MetalRunner {
    static func main() async {
        let args = CommandLine.arguments.dropFirst()
        guard let path = args.first, !path.hasPrefix("--"),
              args.dropFirst().allSatisfy({ ["--cpu", "--chat", "--compare", "--benchmark-json"].contains($0) }) else {
            FileHandle.standardError.write(Data("Usage: MetalRunner MODEL_DIR [--cpu] [--chat] [--compare]\n".utf8))
            exit(2)
        }
        do {
            let directory = URL(fileURLWithPath: path, isDirectory: true)
            let benchmark = args.contains("--benchmark-json")
            let model = try MLXLanguageModel(
                directory: directory, device: args.contains("--cpu") ? .cpu : .metal,
                useCheckpointPrecision: benchmark)
            if benchmark {
                try benchmarkRequests(model)
                return
            }
            let tokenizer = try await MLXTextTokenizer(directory: directory)
            while let prompt = readLine() {
                let ids = try tokenizer.encode(prompt, chat: args.contains("--chat"))
                if args.contains("--compare") {
                    try compare(model, ids: ids)
                    continue
                }
                let result = try model.generate(tokenIDs: ids, maxTokens: 64)
                print(tokenizer.decode(result.tokenIDs))
                let rate = result.decodeTokensPerSecond.map { String(format: "%.2f", $0) } ?? "n/a"
                let first = String(format: "%.2f", result.firstTokenMilliseconds)
                let stats = "\(result.device.rawValue) | first token \(first) ms | \(rate) tokens/s\n"
                FileHandle.standardError.write(Data(stats.utf8))
            }
        } catch {
            FileHandle.standardError.write(Data("Generation failed: \(error)\n".utf8))
            exit(1)
        }
    }
}

extension MetalRunner {
    /// Compare the same model, device, prompt and greedy output, with the
    /// cost of a new prefill and cache allocation at every baseline step.
    static func compare(_ model: MLXLanguageModel, ids: [Int]) throws {
        let budget = 64
        func fullPrefix() throws -> [Int] {
            var prefix = ids
            for _ in 0..<budget {
                let result = try model.generate(tokenIDs: prefix, maxTokens: 1)
                guard let next = result.tokenIDs.first else { break }
                prefix.append(next)
            }
            return Array(prefix.dropFirst(ids.count))
        }

        func cached() throws -> [Int] {
            try model.generate(tokenIDs: ids, maxTokens: budget).tokenIDs
        }

        let reference = try cached()
        guard try fullPrefix() == reference else { throw MLXInferenceError.invalidOutput }
        func time(_ run: () throws -> [Int]) throws -> Double {
            let clock = ContinuousClock()
            let start = clock.now
            let result = try run()
            let milliseconds = start.duration(to: clock.now) / .milliseconds(1)
            guard result == reference else { throw MLXInferenceError.invalidOutput }
            return milliseconds
        }

        var fullTimes = [Double](), cachedTimes = [Double]()
        for i in 0..<5 {
            if i.isMultiple(of: 2) {
                fullTimes.append(try time(fullPrefix))
                cachedTimes.append(try time(cached))
            } else {
                cachedTimes.append(try time(cached))
                fullTimes.append(try time(fullPrefix))
            }
        }
        let full = fullTimes.sorted()[2], reused = cachedTimes.sorted()[2]
        print("\(model.device.rawValue) | prompt \(ids.count) | output \(reference.count) | matched all 5 runs")
        print(String(format: "median full prefix %.2f ms | cached %.2f ms | %.2fx", full, reused, full / reused))
    }
}
