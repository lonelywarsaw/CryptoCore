"""Проверки PBKDF2-HMAC-SHA256 и иерархии ключей."""

import hashlib
import hmac
import unittest

from cryptocore.kdf import derive_key
from cryptocore.kdf import pbkdf2_hmac_sha256


class PBKDF2Tests(unittest.TestCase):
    def test_known_answers_sha256(self):
        # Это ответы для SHA256, а не SHA1 из RFC 6070.
        vectors = (
            (
                1,
                "120fb6cffcf8b32c43e7225256c4f837a"
                "86548c92ccc35480805987cb70be17b",
            ),
            (
                2,
                "ae4d0c95af6b46d32d0adff928f06dd0"
                "2a303f8ef3c251dfd6e2d85a95474c43",
            ),
            (
                4096,
                "c5e478d59288c841aa530db6845c4c8d"
                "962893a001ce4e11a4963873aa98134a",
            ),
        )

        for iterations, expected in vectors:
            with self.subTest(iterations=iterations):
                actual = pbkdf2_hmac_sha256(
                    b"password",
                    b"salt",
                    iterations,
                    32,
                )
                self.assertEqual(actual.hex(), expected)

    def test_all_lengths_1_to_100(self):
        for length in range(1, 101):
            with self.subTest(length=length):
                actual = pbkdf2_hmac_sha256(
                    b"password",
                    b"salt",
                    2,
                    length,
                )
                expected = hashlib.pbkdf2_hmac(
                    "sha256",
                    b"password",
                    b"salt",
                    2,
                    length,
                )

                self.assertEqual(len(actual), length)
                self.assertEqual(actual, expected)

    def test_password_and_salt_boundaries(self):
        sizes = (0, 1, 63, 64, 65, 129)

        for password_size in sizes:
            for salt_size in sizes:
                with self.subTest(
                    password_size=password_size,
                    salt_size=salt_size,
                ):
                    password = bytes(
                        index % 256
                        for index in range(password_size)
                    )
                    salt = bytes(
                        (index + 17) % 256
                        for index in range(salt_size)
                    )

                    actual = pbkdf2_hmac_sha256(
                        password, salt, 2, 33
                    )
                    expected = hashlib.pbkdf2_hmac(
                        "sha256", password, salt, 2, 33
                    )

                    self.assertEqual(actual, expected)

    def test_embedded_zero_bytes(self):
        password = b"pass\x00word"
        salt = b"sa\x00lt"

        self.assertEqual(
            pbkdf2_hmac_sha256(password, salt, 3, 48),
            hashlib.pbkdf2_hmac(
                "sha256", password, salt, 3, 48
            ),
        )

    def test_unicode_password(self):
        password = "Пароль с пробелами!"
        salt = b"salt"

        self.assertEqual(
            pbkdf2_hmac_sha256(password, salt, 2, 32),
            hashlib.pbkdf2_hmac(
                "sha256",
                password.encode("utf-8"),
                salt,
                2,
                32,
            ),
        )

    def test_bytes_like_inputs(self):
        expected = pbkdf2_hmac_sha256(
            b"password", b"salt", 2, 32
        )

        for wrapper in (bytearray, memoryview):
            with self.subTest(wrapper=wrapper.__name__):
                self.assertEqual(
                    pbkdf2_hmac_sha256(
                        wrapper(b"password"),
                        wrapper(b"salt"),
                        2,
                        32,
                    ),
                    expected,
                )

    def test_deterministic(self):
        results = [
            pbkdf2_hmac_sha256(
                b"password", b"salt", 7, 48
            )
            for _ in range(3)
        ]

        self.assertEqual(results[0], results[1])
        self.assertEqual(results[1], results[2])

    def test_invalid_iterations(self):
        for value in (0, -1):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    pbkdf2_hmac_sha256(
                        b"password", b"salt", value, 32
                    )

        for value in (True, False, 1.5, "2", None):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    pbkdf2_hmac_sha256(
                        b"password", b"salt", value, 32
                    )

    def test_invalid_length(self):
        for value in (0, -1, ((1 << 32) - 1) * 32 + 1):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    pbkdf2_hmac_sha256(
                        b"password", b"salt", 1, value
                    )

        for value in (True, False, 1.5, "32", None):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    pbkdf2_hmac_sha256(
                        b"password", b"salt", 1, value
                    )

    def test_invalid_input_types(self):
        for password in (None, 123, True):
            with self.subTest(password=password):
                with self.assertRaises(TypeError):
                    pbkdf2_hmac_sha256(
                        password, b"salt", 1, 32
                    )

        for salt in (None, 123, True, "73616c74"):
            with self.subTest(salt=salt):
                with self.assertRaises(TypeError):
                    pbkdf2_hmac_sha256(
                        b"password", salt, 1, 32
                    )


class KeyHierarchyTests(unittest.TestCase):
    def test_reference_formula(self):
        master = bytes(range(32))
        context = "encryption"

        expected = b"".join(
            hmac.new(
                master,
                context.encode("utf-8")
                + counter.to_bytes(4, "big"),
                hashlib.sha256,
            ).digest()
            for counter in range(1, 5)
        )[:100]

        self.assertEqual(
            derive_key(master, context, 100),
            expected,
        )

    def test_all_lengths_1_to_100(self):
        master = b"M" * 32
        context = "authentication"

        reference = b"".join(
            hmac.new(
                master,
                context.encode("utf-8")
                + counter.to_bytes(4, "big"),
                hashlib.sha256,
            ).digest()
            for counter in range(1, 5)
        )

        for length in range(1, 101):
            with self.subTest(length=length):
                actual = derive_key(master, context, length)

                self.assertEqual(len(actual), length)
                self.assertEqual(actual, reference[:length])

    def test_deterministic(self):
        master = b"M" * 32

        self.assertEqual(
            derive_key(master, "encryption", 48),
            derive_key(master, "encryption", 48),
        )

    def test_context_separation(self):
        master = b"M" * 32
        contexts = (
            "encryption",
            "authentication",
            "application/session",
        )

        keys = {
            derive_key(master, context, 32)
            for context in contexts
        }

        self.assertEqual(len(keys), len(contexts))

    def test_master_key_separation(self):
        self.assertNotEqual(
            derive_key(b"A" * 32, "encryption", 32),
            derive_key(b"B" * 32, "encryption", 32),
        )

    def test_unicode_context(self):
        master = b"M" * 32
        context = "шифрование"

        expected = hmac.new(
            master,
            context.encode("utf-8") + b"\x00\x00\x00\x01",
            hashlib.sha256,
        ).digest()

        self.assertEqual(
            derive_key(master, context),
            expected,
        )

    def test_empty_inputs_match_formula(self):
        expected = hmac.new(
            b"",
            b"\x00\x00\x00\x01",
            hashlib.sha256,
        ).digest()

        self.assertEqual(derive_key(b"", ""), expected)

    def test_invalid_inputs(self):
        for master in ("master", None, 123):
            with self.subTest(master=master):
                with self.assertRaises(TypeError):
                    derive_key(master, "encryption")

        for context in (b"encryption", None, 123):
            with self.subTest(context=context):
                with self.assertRaises(TypeError):
                    derive_key(b"M" * 32, context)

    def test_invalid_length(self):
        for value in (0, -1, ((1 << 32) - 1) * 32 + 1):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    derive_key(b"M" * 32, "encryption", value)

        for value in (True, False, 1.5, "32", None):
            with self.subTest(value=value):
                with self.assertRaises(TypeError):
                    derive_key(b"M" * 32, "encryption", value)


if __name__ == "__main__":
    unittest.main()