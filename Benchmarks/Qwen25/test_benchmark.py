import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import benchmark as bench


class BenchmarkTests(unittest.TestCase):
    request = dict(tokenIDs=[321, 81, 274], maxTokens=3, prefillChunkSize=2)

    def sample(self, ms=20, **overrides):
        sample = dict(device="metal", precision="float16", promptTokens=3,
                      tokenIDs=[222, 325, 77], firstMs=4, decodeMs=ms, totalMs=ms+5)
        return dict(sample, **overrides)

    def checked(self, **kwargs):
        sample = self.sample(**kwargs)
        bench.check_sample(sample, self.request, "metal", "float16")
        return sample

    def test_decode_rate_excludes_first_and_drain(self):
        self.assertEqual(self.checked()["tokensPerSecond"], 100)
        self.assertEqual(self.checked(firstMs=500, totalMs=570)["tokensPerSecond"], 100)

    def test_malformed_or_incomparable_samples(self):
        for bad in (dict(device="cpu"), dict(precision="bfloat16"), dict(tokenIDs=[1]),
                    dict(promptTokens=4), dict(firstMs=float("inf")), dict(totalMs=23),
                    dict(decodeMs=0), dict(totalMs=float("nan"))):
            with self.subTest(**bad), self.assertRaises(ValueError):
                self.checked(**bad)

    def test_signed_gain_and_median(self):
        for times, expected in [([10, 2, 10], 100), ([40, 40, 42], -50), ([20, 20, 20], 0)]:
            pairs = [{"mlx-lm": self.checked(), "swift": self.checked(ms=t)} for t in times]
            self.assertEqual(bench.summarize(pairs)["verifiedGainPercent"], expected)

    def test_mismatch_anywhere_invalidates_gain(self):
        for engine in bench.ENGINES:
            pairs = [{name: self.checked() for name in bench.ENGINES} for _ in range(2)]
            pairs[1][engine]["tokenIDs"][1] += 1
            stats = bench.summarize(pairs)
            self.assertIsNone(stats["verifiedGainPercent"])
            self.assertEqual(stats["firstMismatchIndex"], 1)

    def test_warmups_excluded_and_order_balanced(self):
        calls = []

        def engine(name):
            def run(request):
                self.assertIs(request, self.request)
                calls.append(name)
                return self.sample(ms=1000 if len(calls) <= 2 else 20)
            return run
        engines = {name: engine(name) for name in bench.ENGINES}
        result = bench.measure(engines, self.request, SimpleNamespace(warmups=1, runs=2),
                               "metal", "float16")
        self.assertEqual(calls, ["swift", "mlx-lm", "mlx-lm", "swift", "swift", "mlx-lm"])
        self.assertEqual([p["swift"]["decodeMs"] for p in result["pairs"]], [20, 20])

    def test_fixture_cannot_be_used_as_production_model(self):
        folder = bench.ROOT / "Tests/Fixtures/TinyQwen"
        config = json.loads((folder / "config.json").read_text())
        bench.validate_config(config, True)
        with self.assertRaises(ValueError):
            bench.validate_config(config, False)
        with self.assertRaises(ValueError):
            bench.verify_weights(folder)
        config["quantization"]["bits"] = 8
        with self.assertRaises(ValueError):
            bench.validate_config(config, True)

    def test_report_round_trip_and_no_overwrite(self):
        pairs = [{name: self.checked() for name in bench.ENGINES}]
        report = {"cases": [{"request": self.request, "pairs": pairs, "summary": bench.summarize(pairs)}]}
        with TemporaryDirectory() as directory:
            path = Path(directory) / "runs" / "test.json"
            bench.save_report(report, path)
            with self.assertRaises(FileExistsError):
                bench.save_report({}, path)
            self.assertEqual(json.loads(path.read_text()), report)

    def test_custom_prompt_and_context_limit(self):
        class Template:
            def apply_chat_template(self, messages, **kwargs):
                return [0, len(messages[0]["content"]), 2]

        with TemporaryDirectory() as directory:
            file = Path(directory) / "input.txt"
            file.write_text("Türkçe", encoding="utf-8")
            args = bench.options(["--prompt-file", str(file), "--tokens", "5"])
            self.assertEqual(bench.prepare_inputs(args, Template(), 8), [[0, 6, 2]])
            with self.assertRaises(ValueError):
                bench.prepare_inputs(args, Template(), 7)
            file.write_text(" ", encoding="utf-8")
            with self.assertRaises(ValueError):
                bench.prepare_inputs(args, Template(), 8)

    def test_prompt_sizes_include_template(self):
        class Tokenizer:
            def apply_chat_template(self, messages, **_):
                return "user " + messages[0]["content"] + " assistant"

            def encode(self, text, **_):
                return list(range(len(text.split())))

        for length in (128, 1024):
            self.assertEqual(len(bench.prompt_ids(Tokenizer(), length)), length)
        with self.assertRaises(ValueError):
            bench.prompt_ids(Tokenizer(), 1)


if __name__ == "__main__":
    unittest.main()
