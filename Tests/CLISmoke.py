"""Run CLI behavior checks against an already built swift-crypt executable."""

import hashlib
import hmac
import subprocess
import sys
import unittest


BINARY = sys.argv[1]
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
        for args in [("--unknown",), ("--demo", "--help")]:
            with self.subTest(args=args):
                result = run_cli(*args)
                self.assertEqual(result.returncode, 2)
                self.assertIn("Run swift-crypt --help for usage.", result.stderr)

    def test_invalid_interactive_values_do_not_run_modules(self):
        for input_text, message, module in [
            ("4\nhello\ninvalid\n0\n", "Invalid shift.", "--- Caesar Cipher ---"),
            ("5\nhello\n123\n0\n", "Invalid keyword.", "--- Vigenère Cipher ---"),
            ("5\nhello\nA-1\n0\n", "Invalid keyword.", "--- Vigenère Cipher ---"),
        ]:
            with self.subTest(input_text=input_text):
                result = run_cli(input_text=input_text)
                self.assertEqual(result.returncode, 0)
                self.assertIn(message, result.stdout)
                self.assertNotIn(module, result.stdout)

    def test_eof_during_followup_prompt_stops_without_running_module(self):
        for option, module in [
            ("1", "--- CryptVault"),
            ("2", "--- Ascon-AEAD128"),
            ("3", "--- SHA-256"),
            ("4", "--- Caesar Cipher"),
            ("5", "--- Vigenère Cipher"),
            ("6", "--- XOR Cipher"),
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
            ("5", "Verification"),
            ("6", "Verification"),
        ]:
            with self.subTest(option=option):
                if option == "1":
                    input_text = "1\nhello\nMY_PRIVATE_KEY_123\n\n0\n"
                elif option == "5":
                    input_text = "5\nhello\nPRIVATEKEY\n0\n"
                else:
                    input_text = f"{option}\nhello\nMY_PRIVATE_KEY_123\n0\n"
                result = run_cli(input_text=input_text)
                self.assertEqual(result.returncode, 0)
                self.assertIn(expected, result.stdout)
                self.assertNotIn("MY_PRIVATE_KEY_123", result.stdout)
                self.assertNotIn("PRIVATEKEY", result.stdout)

    def test_secret_whitespace_is_preserved(self):
        result = run_cli(input_text="3\nhello\n  private key  \n0\n")
        expected = hmac.new(b"  private key  ", b"hello", hashlib.sha256).hexdigest()
        self.assertEqual(result.returncode, 0)
        self.assertIn(f"HMAC-SHA256     : {expected}", result.stdout)

    def test_automated_demo_reports_success(self):
        result = run_cli("--demo")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.count("Verification"), 7)


if __name__ == "__main__":
    unittest.main()
