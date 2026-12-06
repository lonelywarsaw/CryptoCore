"""Проверки команды derive."""

import contextlib
import hashlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptocore.csprng import RandomSourceError
from cryptocore.derive_cli import create_parser
from cryptocore.derive_cli import main


SALT_HEX = "00112233445566778899aabbccddeeff"
SALT = bytes.fromhex(SALT_HEX)


class DeriveCLITests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def invoke(self, arguments):
        stdout = io.StringIO()
        stderr = io.StringIO()

        with contextlib.redirect_stdout(stdout):
            with contextlib.redirect_stderr(stderr):
                code = main(arguments)

        return code, stdout.getvalue(), stderr.getvalue()

    def base_arguments(self):
        return [
            "--password", "password",
            "--salt", SALT_HEX,
            "--iterations", "2",
            "--length", "32",
        ]

    def test_cli_routing_and_exact_stdout(self):
        result = subprocess.run(
            [
                sys.executable,
                "-m", "cryptocore.cli",
                "derive",
                *self.base_arguments(),
            ],
            capture_output=True,
            text=True,
            check=False,
        )

        expected = hashlib.pbkdf2_hmac(
            "sha256", b"password", SALT, 2, 32
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout,
            f"{expected.hex()}  {SALT_HEX}\n",
        )
        self.assertIn("100000", result.stderr)

    def test_defaults(self):
        args = create_parser().parse_args(
            ["--password", "password"]
        )

        self.assertEqual(args.algorithm, "pbkdf2")
        self.assertEqual(args.iterations, 100000)
        self.assertEqual(args.length, 32)
        self.assertIsNone(args.salt)

    def test_binary_output(self):
        output = self.directory / "derived.key"

        code, stdout, stderr = self.invoke(
            self.base_arguments()
            + ["--output", str(output)]
        )

        expected = hashlib.pbkdf2_hmac(
            "sha256", b"password", SALT, 2, 32
        )

        self.assertEqual(code, 0, stderr)
        self.assertEqual(output.read_bytes(), expected)
        self.assertEqual(output.stat().st_size, 32)
        self.assertEqual(
            stdout,
            f"{expected.hex()}  {SALT_HEX}\n",
        )

    def test_password_file_preserves_bytes(self):
        source = self.directory / "password.bin"
        password = b"pass\x00word\n"
        source.write_bytes(password)

        code, stdout, stderr = self.invoke([
            "--password-file", str(source),
            "--salt", SALT_HEX,
            "--iterations", "2",
        ])

        expected = hashlib.pbkdf2_hmac(
            "sha256", password, SALT, 2, 32
        )

        self.assertEqual(code, 0, stderr)
        self.assertEqual(
            stdout,
            f"{expected.hex()}  {SALT_HEX}\n",
        )
        self.assertEqual(source.read_bytes(), password)

    def test_password_environment(self):
        password = "Пароль с пробелами!"

        with patch.dict(
            os.environ,
            {"CRYPTOCORE_TEST_PASSWORD": password},
        ):
            code, stdout, stderr = self.invoke([
                "--password-env", "CRYPTOCORE_TEST_PASSWORD",
                "--salt", SALT_HEX,
                "--iterations", "2",
            ])

        expected = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            SALT,
            2,
            32,
        )

        self.assertEqual(code, 0, stderr)
        self.assertEqual(
            stdout,
            f"{expected.hex()}  {SALT_HEX}\n",
        )

    def test_missing_environment(self):
        with patch.dict(os.environ, {}, clear=True):
            code, stdout, stderr = self.invoke([
                "--password-env", "CRYPTOCORE_MISSING_PASSWORD",
                "--iterations", "1",
            ])

        self.assertEqual(code, 1)
        self.assertEqual(stdout, "")
        self.assertIn("не найдена", stderr)

    def test_generated_salt_uses_csprng(self):
        nonce = b"\x42" * 16

        with patch(
            "cryptocore.csprng.generate_random_bytes",
            return_value=nonce,
        ) as source:
            code, stdout, stderr = self.invoke([
                "--password", "password",
                "--iterations", "2",
            ])

        source.assert_called_once_with(16)
        self.assertEqual(code, 0, stderr)

        expected = hashlib.pbkdf2_hmac(
            "sha256", b"password", nonce, 2, 32
        )

        self.assertEqual(
            stdout,
            f"{expected.hex()}  {nonce.hex()}\n",
        )

    def test_1000_generated_salts_are_unique(self):
        salts = set()

        # PBKDF2 подменяется только в этом тесте:
        # проверяется реальная генерация salt через CLI.
        with patch(
            "cryptocore.derive_cli.pbkdf2_hmac_sha256",
            return_value=b"\x00" * 32,
        ):
            for _ in range(1000):
                code, stdout, stderr = self.invoke([
                    "--password", "password",
                    "--iterations", "1",
                ])

                self.assertEqual(code, 0, stderr)
                salt_hex = stdout.strip().split("  ")[1]
                salt = bytes.fromhex(salt_hex)

                self.assertEqual(len(salt), 16)
                self.assertNotIn(salt, salts)
                salts.add(salt)

        self.assertEqual(len(salts), 1000)

    def test_random_source_failure(self):
        output = self.directory / "derived.key"

        with patch(
            "cryptocore.csprng.generate_random_bytes",
            side_effect=RandomSourceError("source unavailable"),
        ):
            code, stdout, stderr = self.invoke([
                "--password", "password",
                "--iterations", "1",
                "--output", str(output),
            ])

        self.assertEqual(code, 1)
        self.assertEqual(stdout, "")
        self.assertIn("source unavailable", stderr)
        self.assertFalse(output.exists())

    def test_password_file_cannot_be_overwritten(self):
        source = self.directory / "password.bin"
        source.write_bytes(b"KEEP")

        code, stdout, stderr = self.invoke([
            "--password-file", str(source),
            "--salt", SALT_HEX,
            "--iterations", "1",
            "--output", str(source),
        ])

        self.assertEqual(code, 1)
        self.assertEqual(stdout, "")
        self.assertEqual(source.read_bytes(), b"KEEP")
        self.assertIn("перезаписывать", stderr)

    def test_output_failure_does_not_print_key(self):
        output = self.directory / "missing" / "derived.key"

        code, stdout, stderr = self.invoke(
            self.base_arguments()
            + ["--output", str(output)]
        )

        self.assertEqual(code, 1)
        self.assertEqual(stdout, "")
        self.assertFalse(output.exists())
        self.assertIn("Ошибка", stderr)

    def test_invalid_options(self):
        invalid_cases = (
            [],
            ["--password", "p", "--password-env", "NAME"],
            ["--password", "p", "--salt", "xyz"],
            ["--password", "p", "--salt", "abc"],
            ["--password", "p", "--salt", "aa bb"],
            ["--password", "p", "--iterations", "0"],
            ["--password", "p", "--iterations", "-1"],
            ["--password", "p", "--iterations", "1.5"],
            ["--password", "p", "--length", "0"],
            ["--password", "p", "--algorithm", "sha1"],
        )

        for arguments in invalid_cases:
            with self.subTest(arguments=arguments):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as error:
                        main(arguments)

                self.assertEqual(error.exception.code, 2)


if __name__ == "__main__":
    unittest.main()