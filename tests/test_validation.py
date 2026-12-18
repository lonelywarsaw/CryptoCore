"""Негативные проверки режимов AES и контекстов AEAD."""

import argparse
import contextlib
import io
import unittest
from unittest.mock import patch

from cryptocore.aead import AuthenticationError
from cryptocore.aead.etm import ETMContext
from cryptocore.aead.etm import derive_keys
from cryptocore.aead.gcm import Counter
from cryptocore.aead.gcm import GCM
from cryptocore.aead.gcm import GCMContext
from cryptocore.aead.gcm import GHASH
from cryptocore.aead.gcm import make_j0
from cryptocore.aead_cli import main as aead_main
from cryptocore.aead_cli import parse_hex
from cryptocore.csprng import RandomSourceError
from cryptocore.modes.ecb import add_padding
from cryptocore.modes.ecb import decrypt
from cryptocore.modes.ecb import encrypt
from cryptocore.modes.ecb import remove_padding
from cryptocore.modes.ecb import validate_key


KEY = bytes(range(16))
MASTER = bytes(range(32))
NONCE = bytes(range(12))


class ECBValidationTests(unittest.TestCase):
    def test_invalid_key_lengths(self):
        for size in (0, 15, 17, 24, 32):
            key = b"K" * size

            with self.subTest(size=size):
                with self.assertRaises(ValueError):
                    validate_key(key)

                with self.assertRaises(ValueError):
                    encrypt(b"message", key)

                with self.assertRaises(ValueError):
                    decrypt(b"\x00" * 16, key)

    def test_invalid_ciphertext_lengths(self):
        for size in (0, 1, 15, 17, 31):
            with self.subTest(size=size):
                with self.assertRaises(ValueError):
                    decrypt(b"\x00" * size, KEY)

    def test_padding_round_trip(self):
        for size in range(65):
            with self.subTest(size=size):
                original = bytes(range(size))
                padded = add_padding(original)

                self.assertEqual(len(padded) % 16, 0)
                self.assertGreater(len(padded), len(original))
                self.assertEqual(remove_padding(padded), original)

    def test_invalid_padding(self):
        invalid = (
            b"",
            b"x" * 15,
            b"x" * 15 + b"\x00",
            b"x" * 15 + b"\x11",
            b"x" * 14 + b"\x01\x02",
        )

        for value in invalid:
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    remove_padding(value)


class GCMValidationTests(unittest.TestCase):
    def test_invalid_keys(self):
        for size in (0, 15, 17, 32):
            with self.subTest(size=size):
                with self.assertRaises(ValueError):
                    GCM(b"K" * size, NONCE)

                with self.assertRaises(ValueError):
                    GCMContext(
                        b"K" * size,
                        NONCE,
                        io.BytesIO(),
                    )

    def test_invalid_ghash_key(self):
        for size in (0, 15, 17):
            with self.subTest(size=size):
                with self.assertRaises(ValueError):
                    GHASH(b"H" * size)

    def test_ghash_requires_complete_block(self):
        result = GHASH(b"H" * 16)
        result.update(b"x")

        with self.assertRaises(ValueError):
            result.digest()

        result.pad()
        self.assertEqual(len(result.digest()), 16)

    def test_invalid_nonce(self):
        with self.assertRaises(ValueError):
            GCM(KEY, b"")

        with self.assertRaises(ValueError):
            make_j0(b"H" * 16, b"")

        # Искусственно уменьшаем лимит вместо создания
        # огромного nonce.
        with patch(
            "cryptocore.aead.gcm.MAX_LENGTH_BYTES",
            3,
        ):
            with self.assertRaises(ValueError):
                make_j0(b"H" * 16, b"1234")

    def test_container_requires_12_byte_nonce(self):
        result = GCM(KEY, b"N" * 8)

        with self.assertRaises(ValueError):
            result.encrypt(b"message")

        # Detached-интерфейс с таким nonce разрешён.
        ciphertext, tag = result.encrypt_detached(b"message")
        self.assertEqual(
            result.decrypt_detached(ciphertext, tag),
            b"message",
        )

    def test_short_container(self):
        for size in (0, 11, 12, 27):
            with self.subTest(size=size):
                with self.assertRaises(AuthenticationError):
                    GCM(KEY, NONCE).decrypt(b"\x00" * size)

    def test_counter_initial_length(self):
        for size in (0, 15, 17):
            with self.subTest(size=size):
                with self.assertRaises(ValueError):
                    Counter(KEY, b"\x00" * size)

    def test_counter_chunking(self):
        initial = NONCE + b"\x00\x00\x00\x01"
        original = bytes(range(50))

        whole = Counter(KEY, initial).transform(original)
        chunked = Counter(KEY, initial)

        actual = (
            chunked.transform(b"")
            + chunked.transform(original[:1])
            + chunked.transform(original[1:7])
            + chunked.transform(original[7:19])
            + chunked.transform(original[19:])
        )

        self.assertEqual(actual, whole)

    def test_counter_limit(self):
        result = Counter(
            KEY,
            NONCE + b"\x00\x00\x00\x01",
        )
        result._blocks = (1 << 32) - 2

        with self.assertRaises(ValueError):
            result.transform(b"x")

    def test_counter_wraps_low_32_bits(self):
        from Crypto.Cipher import AES

        result = Counter(
            KEY,
            NONCE + b"\xff\xff\xff\xff",
        )

        expected = AES.new(
            KEY, AES.MODE_ECB
        ).encrypt(NONCE + b"\x00" * 4)

        self.assertEqual(
            result.transform(b"\x00" * 16),
            expected,
        )

    def test_context_cannot_be_reused_after_tag(self):
        context = GCMContext(KEY, NONCE, io.BytesIO())
        self.assertEqual(len(context.tag()), 16)

        with self.assertRaises(ValueError):
            context.tag()

        with self.assertRaises(ValueError):
            context.update(b"x")

    def test_text_length_limit(self):
        context = GCMContext(KEY, NONCE, io.BytesIO())

        with patch(
            "cryptocore.aead.gcm.MAX_TEXT_BYTES",
            3,
        ):
            context.update(b"123")

            with self.assertRaises(ValueError):
                context.update(b"4")

    def test_aad_length_limit(self):
        with patch(
            "cryptocore.aead.gcm.MAX_LENGTH_BYTES",
            12,
        ):
            with self.assertRaises(ValueError):
                GCMContext(
                    KEY,
                    NONCE,
                    io.BytesIO(b"A" * 13),
                )

    def test_invalid_detached_tag(self):
        result = GCM(KEY, NONCE)
        ciphertext, tag = result.encrypt_detached(
            b"message", b"header"
        )

        for invalid in (b"", tag[:-1], tag + b"\x00"):
            with self.subTest(tag_length=len(invalid)):
                with self.assertRaises(AuthenticationError):
                    result.decrypt_detached(
                        ciphertext,
                        invalid,
                        b"header",
                    )


class ETMValidationTests(unittest.TestCase):
    def test_invalid_master_key(self):
        for size in (0, 16, 31, 33):
            with self.subTest(size=size):
                with self.assertRaises(ValueError):
                    derive_keys(b"K" * size)

    def test_invalid_nonce(self):
        for size in (0, 11, 13, 16):
            with self.subTest(size=size):
                with self.assertRaises(ValueError):
                    ETMContext(
                        MASTER,
                        b"N" * size,
                        io.BytesIO(),
                    )

    def test_context_cannot_be_reused_after_tag(self):
        context = ETMContext(
            MASTER, NONCE, io.BytesIO(b"header")
        )
        self.assertEqual(len(context.tag()), 32)

        with self.assertRaises(ValueError):
            context.tag()

        with self.assertRaises(ValueError):
            context.update(b"x")

    def test_text_length_limit(self):
        context = ETMContext(
            MASTER, NONCE, io.BytesIO()
        )

        with patch(
            "cryptocore.aead.etm.MAX_TEXT_BYTES",
            3,
        ):
            context.update(b"123")

            with self.assertRaises(ValueError):
                context.update(b"4")


class AEADCLIValidationTests(unittest.TestCase):
    def test_parse_hex(self):
        self.assertEqual(parse_hex("Aa00"), b"\xaa\x00")
        self.assertEqual(parse_hex(""), b"")

        for value in ("a", "zz", "aa bb"):
            with self.subTest(value=value):
                with self.assertRaises(argparse.ArgumentTypeError):
                    parse_hex(value)

    def test_invalid_decryption_options(self):
        cases = (
            [],
            ["--key", KEY.hex(), "--nonce", "aa"],
            ["--key", "aa"],
        )

        for extra in cases:
            with self.subTest(extra=extra):
                arguments = [
                    "--algorithm", "aes",
                    "--mode", "gcm",
                    "--decrypt",
                    "--input", "unused.bin",
                    *extra,
                ]

                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as error:
                        aead_main(arguments)

                self.assertEqual(error.exception.code, 2)

    def test_random_source_failure(self):
        stdout = io.StringIO()
        stderr = io.StringIO()

        with patch(
            "cryptocore.csprng.generate_random_bytes",
            side_effect=RandomSourceError("source unavailable"),
        ):
            with contextlib.redirect_stdout(stdout):
                with contextlib.redirect_stderr(stderr):
                    code = aead_main([
                        "--algorithm", "aes",
                        "--mode", "gcm",
                        "--encrypt",
                        "--input", "unused.bin",
                    ])

        self.assertEqual(code, 1)
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn("source unavailable", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()