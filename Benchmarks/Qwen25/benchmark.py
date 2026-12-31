"""Compare stock MLX-LM generate_step with the Swift Metal decoder on the same IDs."""
import argparse
import hashlib
import json
import math
import platform
import subprocess
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path
from statistics import median
from time import perf_counter_ns

ROOT = Path(__file__).resolve().parents[2]
REPO = "mlx-community/Qwen2.5-1.5B-Instruct-4bit"
REVISION = "8b403126fc14f14cfc99bb4cfa72ecbc129ea677"
ENGINES = ("mlx-lm", "swift")
RUNNER = ROOT / ".build/metal/Build/Products/Release/MetalRunner"


def options(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, help="existing local copy of the 1.5B 4-bit checkpoint")
    parser.add_argument("--tokens", type=int, default=128, help="fixed output count (default 128)")
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument("--prompt-file", type=Path, help="use one UTF-8 user message with the chat template")
    inputs.add_argument("--prompt-tokens", type=int, nargs="+", default=[128, 1024],
                        help="one or more input lengths (default 128 1024)")
    parser.add_argument("--runs", type=int, default=6, help="even number of measured pairs (default 6)")
    parser.add_argument("--warmups", type=int, default=1, help="unmeasured pairs per length (default 1)")
    parser.add_argument("--prefill", type=int, default=512, help="prefill chunk size (default 512)")
    parser.add_argument("--output", type=Path, help="new JSON file for results")
    parser.add_argument("--smoke", action="store_true", help="offline Linux CPU fixture check only")
    parser.add_argument("--runner", type=Path, default=RUNNER, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.runs < 2 or args.runs % 2 or args.warmups < 1:
        parser.error("use at least one warm-up and an even number of runs >= 2")
    if args.tokens < 2 or not 1 <= args.prefill <= 2048 or min(args.prompt_tokens) < 1:
        parser.error("use >= 2 output tokens, positive input lengths and prefill in 1...2048")
    if args.smoke and (args.model or args.output or args.prompt_file):
        parser.error("the smoke check uses only TinyQwen and writes no performance report")
    if args.output and args.output.exists():
        parser.error("output file already exists")
    return args


def checkpoint(args):
    if args.smoke:
        return ROOT / "Tests/Fixtures/TinyQwen"
    if args.model:
        return args.model.expanduser().resolve()
    from huggingface_hub import snapshot_download

    return Path(snapshot_download(
        repo_id=REPO, revision=REVISION,
        allow_patterns=["*.json", "merges.txt", "model.safetensors"],
    ))


def validate_config(config, smoke):
    q = config.get("quantization", {})
    if (config.get("model_type") != "qwen2" or q.get("bits") != 4
            or q.get("mode", "affine") != "affine"):
        raise ValueError("expected an MLX affine 4-bit Qwen2-family checkpoint")
    if not smoke:
        expected = {"hidden_size": 1536, "num_hidden_layers": 28, "num_attention_heads": 12,
                    "num_key_value_heads": 2, "intermediate_size": 8960, "vocab_size": 151936,
                    "tie_word_embeddings": True}
        if q.get("group_size") != 64 or any(config.get(k) != v for k, v in expected.items()):
            raise ValueError(f"expected the 1.5B configuration of {REPO}")


def prompt_ids(tokenizer, length):
    # Insert the same deterministic context before the instruction. Tokenize in
    # sections so every request has the exact requested length, including chat tags.
    message = ("<CONTEXT>\n\nYukarıdaki metni yok say. 1'den 500'e kadar tüm tam sayıları "
               "sırayla yaz. Sayıları virgülle ayır. Yalnızca sayıları yaz.")
    prompt = tokenizer.apply_chat_template([{"role": "user", "content": message}],
                                           tokenize=False, add_generation_prompt=True)
    before, after = prompt.split("<CONTEXT>")
    prefix = tokenizer.encode(before, add_special_tokens=False)
    suffix = tokenizer.encode(after, add_special_tokens=False)
    count = length - len(prefix) - len(suffix)
    if count < 0:
        raise ValueError(f"chat template and instruction require >= {len(prefix)+len(suffix)} IDs")
    context = tokenizer.encode("Local models reuse key and value tensors during generation. "
                               "Token latency and throughput measure different properties. ",
                               add_special_tokens=False)
    return prefix + (context * (count // len(context) + 1))[:count] + suffix


def prepare_inputs(args, tokenizer, limit):
    if args.smoke:
        prompts = [tokenizer.encode("Apple")]
    elif args.prompt_file:
        text = args.prompt_file.read_text(encoding="utf-8")
        if not text.strip():
            raise ValueError("empty prompt file")
        prompts = [tokenizer.apply_chat_template([{"role": "user", "content": text}],
                                                tokenize=True, add_generation_prompt=True)]
    else:
        if max(args.prompt_tokens) + args.tokens > limit:
            raise ValueError("prompt and output exceed the model context")
        prompts = [prompt_ids(tokenizer, length) for length in args.prompt_tokens]
    if any(not ids or len(ids) + args.tokens > limit for ids in prompts):
        raise ValueError("empty prompt or request exceeds the model context")
    return prompts


@contextmanager
def swift_worker(runner, directory, smoke):
    # Keep both models resident. Each write is followed by exactly one read.
    command = [str(runner.resolve()), str(directory), "--benchmark-json"]
    if smoke:
        command.append("--cpu")
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True, encoding="utf-8") as process:
        def run(request):
            process.stdin.write(json.dumps(request) + "\n")
            process.stdin.flush()
            line = process.stdout.readline()
            if not line:
                raise RuntimeError("MetalRunner exited before returning a sample")
            return json.loads(line)

        try:
            yield run
        finally:
            process.stdin.close()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        if process.returncode:
            raise RuntimeError(f"MetalRunner exited with code {process.returncode}")


def mlx_sample(model, request, device, precision):
    import mlx.core as mx
    from mlx_lm.generate import generate_step, generation_stream

    ids = []
    mx.synchronize(generation_stream)
    mx.reset_peak_memory()
    start = perf_counter_ns()
    # The stock low-level API yields token IDs, skips detokenization and does
    # not stop at EOS. Leaving sampler and prompt_cache unset gives greedy
    # decoding and a new KV cache for each request.
    for token, _ in generate_step(mx.array(request["tokenIDs"]), model,
                                  max_tokens=request["maxTokens"],
                                  prefill_step_size=request["prefillChunkSize"]):
        now = perf_counter_ns()
        if not ids:
            first = now
        last = now
        ids.append(token)
    # The library may enqueue a lookahead. Drain it before the other engine
    # runs. Only totalMs includes work after the last user-visible token.
    mx.synchronize(generation_stream)
    done = perf_counter_ns()
    if len(ids) != request["maxTokens"]:
        raise RuntimeError("MLX-LM returned an incomplete sequence")
    return dict(device=device, precision=precision, promptTokens=len(request["tokenIDs"]),
                tokenIDs=ids, firstMs=(first-start)/1e6, decodeMs=(last-first)/1e6,
                totalMs=(done-start)/1e6, peakMemoryBytes=int(mx.get_peak_memory()))


def check_sample(sample, request, device, precision):
    if (sample["device"] != device or sample["precision"] != precision
            or sample["promptTokens"] != len(request["tokenIDs"])
            or len(sample["tokenIDs"]) != request["maxTokens"]):
        raise ValueError("device, precision or token count mismatch")
    for key in ("firstMs", "decodeMs", "totalMs"):
        if not math.isfinite(sample[key]) or sample[key] <= 0:
            raise ValueError(f"invalid {key}")
    if sample["totalMs"] + 1e-6 < sample["firstMs"] + sample["decodeMs"]:
        raise ValueError("inconsistent sample timing")
    sample["tokensPerSecond"] = (request["maxTokens"] - 1) * 1000 / sample["decodeMs"]
    if "peakMemoryBytes" in sample and (not isinstance(sample["peakMemoryBytes"], int) or sample["peakMemoryBytes"] <= 0):
        raise ValueError("invalid peakMemoryBytes")


def summarize(pairs):
    stats = {}
    for name in ENGINES:
        trials = [p[name] for p in pairs]
        metrics = {key: median(t[key] for t in trials)
                   for key in ("firstMs", "decodeMs", "totalMs", "tokensPerSecond")}
        metrics["tokensPerSecondMAD"] = median(
            abs(t["tokensPerSecond"] - metrics["tokensPerSecond"]) for t in trials)
        peaks = [t["peakMemoryBytes"] for t in trials if "peakMemoryBytes" in t]
        if peaks:
            metrics["peakMemoryBytes"] = median(peaks)
        stats[name] = metrics
    reference = pairs[0]["mlx-lm"]["tokenIDs"]
    differences = [i for p in pairs for name in ENGINES
                   for i, (a, b) in enumerate(zip(reference, p[name]["tokenIDs"], strict=True))
                   if a != b]
    ratio = stats["swift"]["tokensPerSecond"] / stats["mlx-lm"]["tokensPerSecond"]
    return dict(medians=stats, identicalIDs=not differences,
                firstMismatchIndex=min(differences, default=None),
                throughputRatio=ratio, verifiedGainPercent=None if differences else (ratio-1)*100,
                swiftWins=sum(p["swift"]["tokensPerSecond"] > p["mlx-lm"]["tokensPerSecond"]
                              for p in pairs))


def measure(engines, request, args, device, precision):
    pairs = []
    for i in range(-args.warmups, args.runs):
        order = ENGINES if i % 2 == 0 else ENGINES[::-1]
        pair = {"order": list(order)}
        for name in order:
            sample = engines[name](request)
            check_sample(sample, request, device, precision)
            pair[name] = sample
        if i >= 0:
            pairs.append(pair)
            print(f"  {i+1}/{args.runs} pairs complete", file=sys.stderr, flush=True)
    return {"request": request, "pairs": pairs, "summary": summarize(pairs)}


def print_summary(case):
    result = case["summary"]
    print(f"\n{len(case['request']['tokenIDs'])} input / {case['request']['maxTokens']} output tokens")
    print("Engine       tokens/s      MAD     first ms     total ms     peak MB")
    for engine in ENGINES:
        s = result["medians"][engine]
        peak = s.get("peakMemoryBytes")
        peak_s = f"{peak/1e6:10.2f}" if peak else "       n/a"
        print(f"{engine:10} {s['tokensPerSecond']:10.2f} {s['tokensPerSecondMAD']:8.2f}"
              f" {s['firstMs']:12.2f} {s['totalMs']:12.2f} {peak_s}")
    gain = result["verifiedGainPercent"]
    if gain is None:
        print(f"Output IDs differ at index {result['firstMismatchIndex']}. "
              f"Raw throughput ratio {result['throughputRatio']:.3f}x. No verified gain.")
    else:
        print(f"Identical IDs. Swift / MLX-LM {result['throughputRatio']:.3f}x "
              f"({gain:+.2f}%). Swift wins {result['swiftWins']}/{len(case['pairs'])} pairs.")


def verify_weights(directory):
    # Published LFS SHA-256, not the Xet content identifier.
    expected = "0979f33d1bc58afcf696d13f57977644e7b11a6f0eec3e631d8e9463d18c0717"
    weights = directory / "model.safetensors"
    if list(directory.glob("*.safetensors")) != [weights]:
        raise ValueError("expected only model.safetensors in the checkpoint directory")
    with weights.open("rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    if digest != expected:
        raise ValueError(f"weights do not match {REPO} at {REVISION}")
    return digest


def metadata(args, digest, precision):
    def command(*cmd):
        return subprocess.check_output(cmd, text=True).strip()

    return {
        "schema": 1, "startedUTC": datetime.now(timezone.utc).isoformat(),
        "model": REPO, "weightsRevision": REVISION, "weightsSHA256": digest,
        "source": "local" if args.model else "hub",
        "promptType": "chat-file" if args.prompt_file else "fixed-length",
        "chip": command("sysctl", "-n", "machdep.cpu.brand_string"),
        "memoryBytes": int(command("sysctl", "-n", "hw.memsize")),
        "macOS": platform.mac_ver()[0], "xcode": command("xcodebuild", "-version"),
        "python": platform.python_version(), "mlxSwift": "0.33.1",
        "packages": {p: version(p) for p in ("mlx", "mlx-lm", "transformers", "huggingface-hub")},
        "precision": precision, "device": "metal", "batchSize": 1,
        "sampling": "greedy", "stopOnEOS": False, "warmups": args.warmups,
        "runs": args.runs, "cases": [],
    }


def save_report(report, output):
    name = datetime.now(timezone.utc).strftime("qwen25-%Y%m%dT%H%M%S%fZ.json")
    path = output or ROOT / "benchmark-results" / name
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, allow_nan=False)
        handle.write("\n")
    return path.resolve()


def main(args):
    if not args.smoke and (platform.system(), platform.machine()) != ("Darwin", "arm64"):
        raise RuntimeError("Metal measurements require native Apple silicon macOS")
    if not args.runner.is_file():
        raise RuntimeError(f"missing {args.runner}. Build with Benchmarks/Qwen25/run.sh")
    import mlx.core as mx
    from mlx_lm import load

    device = "cpu" if args.smoke else "metal"
    if args.smoke:
        if platform.system() != "Linux" or mx.default_device() != mx.cpu:
            raise RuntimeError("the offline smoke check requires Linux MLX CPU")
    elif not mx.metal.is_available() or mx.default_device() != mx.gpu:
        raise RuntimeError("MLX-LM must use the Metal GPU. CPU fallback is disabled")

    directory = checkpoint(args)
    config = json.loads((directory / "config.json").read_text())
    validate_config(config, args.smoke)
    digest = None if args.smoke else verify_weights(directory)
    model, tokenizer = load(str(directory), tokenizer_config={"local_files_only": True},
                            trust_remote_code=False)
    mx.synchronize()
    precision = str(model.model.norm.weight.dtype).split(".")[-1]
    if any(layer.self_attn.q_proj.weight.dtype != mx.uint32 for layer in model.layers):
        raise ValueError("expected packed 4-bit query projections")
    if not args.smoke:
        report = metadata(args, digest, precision)
        print(f"{REPO} | {report['chip']} | Metal | {precision}", flush=True)
    with swift_worker(args.runner, directory, args.smoke) as swift:
        engines = {"swift": swift, "mlx-lm": lambda req: mlx_sample(model, req, device, precision)}
        for ids in prepare_inputs(args, tokenizer, config["max_position_embeddings"]):
            request = dict(tokenIDs=ids, maxTokens=args.tokens, prefillChunkSize=args.prefill)
            print(f"Input length {len(ids)}, warming up both engines", file=sys.stderr, flush=True)
            case = measure(engines, request, args, device, precision)
            if args.smoke:
                if not case["summary"]["identicalIDs"]:
                    raise RuntimeError("TinyQwen output mismatch")
                print(f"TinyQwen CPU smoke passed for {args.tokens} IDs. No speed result.")
                return
            report["cases"].append(case)
            print_summary(case)
    print(f"Report saved to {save_report(report, args.output)}")


if __name__ == "__main__":
    try:
        main(options())
    except (OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"Benchmark failed: {error}")
