"""Run CLI behavior checks against an already built swift-crypt executable."""

import hashlib
import hmac
import json
from pathlib import Path
import subprocess
import sys
import unittest


BINARY = sys.argv[1]
MODEL = Path(__file__).parent / "Fixtures" / "TinyQwen"
HAS_TEXT = "--text" in sys.argv[2:]
HAS_MLX = HAS_TEXT or "--mlx" in sys.argv[2:]
sys.argv = sys.argv[:1]


def run_cli(*args, input_text=None):
    return subprocess.run(
        [BINARY, *args],
        input=input_text,
        text=True,
        capture_output=True,
        check=False,
    )


class CLISmokeTests(unittest.TestCase):
    def test_invalid_options_fail(self):
        for args in [("--unknown",), ("--demo", "--help"), ("--lab",), ("--search", "bad"), ("--benchmark", "bad")]:
            with self.subTest(args=args):
                result = run_cli(*args)
                self.assertEqual(result.returncode, 2)
                self.assertIn("Run swift-crypt --help for usage.", result.stderr)

    def test_invalid_interactive_values_do_not_run_modules(self):
        result = run_cli(input_text="1\nhello\n\n\ninvalid\n0\n")
        self.assertEqual(result.returncode, 0)
        self.assertIn("Invalid compression.", result.stdout)
        self.assertNotIn("--- CryptVault", result.stdout)

    def test_eof_during_followup_prompt_stops_without_running_module(self):
        for option, module in [
            ("1", "--- CryptVault"),
            ("2", "--- Ascon-AEAD128"),
            ("3", "--- SHA-256"),
        ]:
            with self.subTest(option=option):
                result = run_cli(input_text=f"{option}\nhello\n")
                self.assertEqual(result.returncode, 0)
                self.assertIn("End of input detected.", result.stdout)
                self.assertNotIn(module, result.stdout)

    def test_secrets_are_not_repeated_in_output(self):
        for option, expected in [
            ("1", "Verification"),
            ("3", "HMAC-SHA256"),
        ]:
            with self.subTest(option=option):
                if option == "1":
                    input_text = "1\nhello\nMY_PRIVATE_KEY_123\n\n\n0\n"
                else:
                    input_text = f"{option}\nhello\nMY_PRIVATE_KEY_123\n0\n"
                result = run_cli(input_text=input_text)
                self.assertEqual(result.returncode, 0)
                self.assertIn(expected, result.stdout)
                self.assertNotIn("MY_PRIVATE_KEY_123", result.stdout)

    def test_secret_whitespace_is_preserved(self):
        result = run_cli(input_text="3\nhello\n  private key  \n0\n")
        expected = hmac.new(b"  private key  ", b"hello", hashlib.sha256).hexdigest()
        self.assertEqual(result.returncode, 0)
        self.assertIn(f"HMAC-SHA256     : {expected}", result.stdout)

    def test_automated_demo_reports_success(self):
        result = run_cli("--demo")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.count("Verification"), 5)
        self.assertIn("Nearest documents found", result.stdout)
        self.assertNotIn("Caesar", result.stdout)

    def test_optional_pre_encryption_compression(self):
        for mode in ("none", "huffman", "lzw"):
            result = run_cli(input_text=f"1\nhello hello\n\n\n{mode}\n0\n")
            self.assertEqual(result.returncode, 0)
            self.assertIn(f"Compression     : {mode}", result.stdout)
            self.assertIn("Round-trip verified", result.stdout)

    def test_read_legacy_only(self):
        envelope = "U0NMMQMBAgW+eHJuUcnyU/vBTmBeeXgqA3Vf3pvsGbc8sZBv1zGZRtSl8zr6EtYwGYlA98lHcpMOxjmBY2bLFMkPZej/Rw=="
        key = "000102030405060708090a0b0c0d0e0f"
        opened = run_cli("--open-legacy", input_text=f"{envelope}\n{key}\nlegacy\n")
        self.assertEqual(opened.returncode, 0)
        self.assertIn("Plaintext: existing document 123 Türkçe", opened.stdout)
        self.assertNotIn(key, opened.stdout)
        rejected = run_cli("--open-legacy", input_text=f"{envelope}\n{key}\nwrong\n")
        self.assertNotEqual(rejected.returncode, 0)
        self.assertNotIn("Plaintext", rejected.stdout)
        self.assertNotIn(key, rejected.stderr)

    def test_local_generation(self):
        result = run_cli("--generate", MODEL, input_text='{"tokenIDs":[321,81,274],"maxTokens":3,"device":"cpu"}')
        if not HAS_MLX:
            self.assertEqual(result.returncode, 2)
            self.assertIn("MLXBackend", result.stderr)
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        output = json.loads(result.stdout)
        self.assertEqual(output["generation"]["tokenIDs"], [222, 325, 77])
        self.assertEqual(output["generation"]["stopReason"], "length")
        self.assertEqual(output["generation"]["device"], "cpu")
        self.assertNotIn("text", output)

        result = run_cli("--generate", MODEL, input_text='{"prompt":"Apple","chat":true,"device":"cpu"}')
        if not HAS_TEXT:
            self.assertEqual(result.returncode, 2)
            self.assertIn("MLXText", result.stderr)
            return
        self.assertEqual(result.returncode, 0, result.stderr)
        output = json.loads(result.stdout)
        self.assertEqual(output["text"], " Silicon üzerinde MLX ile token üretimi.")
        self.assertEqual(output["generation"]["stopReason"], "endOfSequence")

    @unittest.skipUnless(HAS_MLX, "requires MLX")
    def test_generation_metrics(self):
        result = run_cli("--benchmark-generation", MODEL,
                         input_text='{"tokenIDs":[321,81,274],"maxTokens":3,"device":"cpu"}')
        self.assertEqual(result.returncode, 0, result.stderr)
        output = json.loads(result.stdout)
        self.assertEqual(output["runs"], 5)
        self.assertEqual(output["promptTokens"], 3)
        self.assertEqual(output["outputTokens"], 3)
        self.assertGreater(output["medianFirstTokenMilliseconds"], 0)
        self.assertGreater(output["medianDecodeTokensPerSecond"], 0)

    @unittest.skipUnless(HAS_MLX, "requires MLX")
    def test_invalid_generation(self):
        for request in [
            "{}", '{"tokenIDs":[1],"prompt":"Hello"}', '{"tokenIDs":[-1]}',
            '{"tokenIDs":[1],"chat":true}', '{"tokenIDs":[1],"device":"unknown"}',
            '{"tokenIDs":[1],"maxTokens":1024}', '{"tokenIDs":[1],"temperature":0.5}',
        ]:
            with self.subTest(request=request):
                result = run_cli("--benchmark-generation", MODEL, input_text=request)
                self.assertNotEqual(result.returncode, 0)
                self.assertTrue(result.stderr)
                self.assertEqual(result.stdout, "")

    def test_batched_search(self):
        request = '{"documents":[[1,0],[0,2],[-1,0]],"queries":[[0,1],[-1,0]],"k":2}'
        for options in [(), ("swift",), ("mlx",)]:
            result = run_cli("--search", *options, input_text=request)
            if options == ("mlx",) and not HAS_MLX:
                self.assertEqual(result.returncode, 2)
                self.assertIn("MLXBackend", result.stderr)
                self.assertEqual(result.stdout, "")
                continue
            self.assertEqual(result.returncode, 0, result.stderr)
            response = json.loads(result.stdout)
            default = "mlx" if HAS_MLX else "swift"
            self.assertEqual(response["backend"], options[0] if options else default)
            self.assertEqual(response["matches"], [
                [{"index": 1, "score": 1}, {"index": 0, "score": 0}],
                [{"index": 2, "score": 1}, {"index": 1, "score": 0}],
            ])

    def test_search_rejects_bad_requests_without_partial_results(self):
        for request in [
            "not JSON", "{}",
            '{"documents":[[1]],"queries":[[1],[0]],"k":1}',
            '{"documents":[[1],[1,0]],"queries":[[1]],"k":1}',
            '{"documents":[[1]],"queries":[[1]],"k":2}',
            '{"documents":[[1]],"queries":[[1]],"k":0}',
        ]:
            result = run_cli("--search", input_text=request)
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue(result.stderr)
            self.assertEqual(result.stdout, "")


if __name__ == "__main__":
    unittest.main()
