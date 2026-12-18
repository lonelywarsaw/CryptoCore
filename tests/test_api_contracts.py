"""Дополнительные проверки контрактов библиотечного API."""

import hashlib
import hmac
import io
from pathlib import Path
import tempfile
import unittest

from Crypto.Cipher import AES

from cryptocore.aead.etm import derive_keys
from cryptocore.aead.etm import ETMContext
from cryptocore.aead.files import atomic_output
from cryptocore.aead.files import create_context
from cryptocore.aead.files import open_aad
from cryptocore.hashes import create_hasher
from cryptocore.hashes import SHA256
from cryptocore.hashes import SHA3_256
from cryptocore.mac import create_mac
from cryptocore.mac.cmac import CMAC
from cryptocore.mac.hmac import HMAC
from cryptocore.modes import cbc
from cryptocore.modes import streaming


KEY = bytes(range(16))
MASTER = bytes(range(32))
NONCE = bytes(range(12))


class HashContractTests(unittest.TestCase):
    def test_copy_is_independent(self):
        for constructor, reference in (
            (SHA256, hashlib.sha256),
            (SHA3_256, hashlib.sha3_256),
        ):
            with self.subTest(algorithm=constructor.__name__):
                original = constructor(b"prefix")
                copied = original.copy()

                original.update(b"-one")
                copied.update(b"-two")

                self.assertEqual(
                    original.digest(),
                    reference(b"prefix-one").digest(),
                )
                self.assertEqual(
                    copied.digest(),
                    reference(b"prefix-two").digest(),
                )

    def test_update_types_and_return_value(self):
        for constructor in (SHA256, SHA3_256):
            with self.subTest(algorithm=constructor.__name__):
                result = constructor()

                self.assertIs(
                    result.update(bytearray(b"abc")),
                    result,
                )
                self.assertIs(
                    result.update(memoryview(b"def")),
                    result,
                )
                self.assertEqual(
                    result.digest(),
                    constructor(b"abcdef").digest(),
                )

                before = result.digest()

                for invalid in ("text", None, 123):
                    with self.subTest(value=invalid):
                        with self.assertRaises(TypeError):
                            result.update(invalid)

                        self.assertEqual(result.digest(), before)

    def test_sha256_length_limit_preserves_state(self):
        result = SHA256(b"prefix")

        # Проверяем границу без создания огромного сообщения.
        result._length = (1 << 61) - 1
        before = (
            result._state.copy(),
            result._buffer,
            result._length,
        )

        with self.assertRaises(ValueError):
            result.update(b"x")

        self.assertEqual(
            (
                result._state,
                result._buffer,
                result._length,
            ),
            before,
        )


class FactoryContractTests(unittest.TestCase):
    def test_factories_and_unknown_names(self):
        self.assertIsInstance(create_hasher("sha256"), SHA256)
        self.assertIsInstance(create_hasher("sha3-256"), SHA3_256)
        self.assertIsInstance(create_mac("hmac", KEY), HMAC)
        self.assertIsInstance(create_mac("cmac", KEY), CMAC)

        with self.assertRaises(ValueError):
            create_hasher("unknown")

        with self.assertRaises(ValueError):
            create_mac("unknown", KEY)

        with self.assertRaises(ValueError):
            create_context(
                "unknown",
                KEY,
                NONCE,
                io.BytesIO(),
            )

    def test_mac_invalid_types_and_algorithm(self):
        with self.assertRaises(ValueError):
            HMAC(KEY, hash_function="sha3-256")

        for constructor in (HMAC, CMAC):
            for invalid in ("text", None, 123):
                with self.subTest(
                    implementation=constructor.__name__,
                    value=invalid,
                ):
                    with self.assertRaises(TypeError):
                        constructor(invalid)

            result = constructor(KEY)
            before = result.digest()

            with self.assertRaises(TypeError):
                result.update("text")

            self.assertEqual(result.digest(), before)


class ModeContractTests(unittest.TestCase):
    def test_invalid_iv_and_cbc_ciphertext(self):
        functions = (
            cbc.encrypt,
            cbc.decrypt,
            streaming.cfb_encrypt,
            streaming.cfb_decrypt,
            streaming.ofb_crypt,
            streaming.ctr_crypt,
        )

        for function in functions:
            for size in (0, 15, 17):
                with self.subTest(
                    function=function.__name__,
                    iv_size=size,
                ):
                    with self.assertRaises(ValueError):
                        function(b"\x00" * 16, KEY, b"I" * size)

        for size in (0, 1, 15, 17):
            with self.subTest(ciphertext_size=size):
                with self.assertRaises(ValueError):
                    cbc.decrypt(b"\x00" * size, KEY, b"I" * 16)


class FileHelperContractTests(unittest.TestCase):
    def test_atomic_output_rollback_and_success(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            output = root / "result.bin"

            for existing in (False, True):
                with self.subTest(existing=existing):
                    if existing:
                        output.write_bytes(b"KEEP")

                    with self.assertRaisesRegex(
                        RuntimeError,
                        "simulated failure",
                    ):
                        with atomic_output(output) as destination:
                            destination.write(b"PARTIAL")
                            raise RuntimeError("simulated failure")

                    if existing:
                        self.assertEqual(output.read_bytes(), b"KEEP")
                    else:
                        self.assertFalse(output.exists())

                    self.assertEqual(
                        list(root.glob(".cryptocore-*")),
                        [],
                    )

            with atomic_output(output) as destination:
                destination.write(b"COMPLETE")

            self.assertEqual(output.read_bytes(), b"COMPLETE")
            self.assertEqual(
                list(root.glob(".cryptocore-*")),
                [],
            )

    def test_aad_sources_and_conflict(self):
        with open_aad(b"header") as source:
            self.assertEqual(source.read(), b"header")

        self.assertTrue(source.closed)

        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "aad.bin"
            path.write_bytes(b"file header")

            with open_aad(aad_path=path) as source:
                self.assertEqual(source.read(), b"file header")

            self.assertTrue(source.closed)

            with self.assertRaises(ValueError):
                with open_aad(b"conflict", path):
                    self.fail("Conflicting AAD sources accepted")


class ETMReferenceTests(unittest.TestCase):
    def test_independent_reference_formula(self):
        # Ожидаемые ключи получаем стандартным HMAC,
        # не используя derive_keys для построения эталона.
        material = b"".join(
            hmac.new(
                MASTER,
                counter.to_bytes(4, "big")
                + b"CryptoCore-ETM-v1"
                + b"\x00"
                + (384).to_bytes(4, "big"),
                hashlib.sha256,
            ).digest()
            for counter in (1, 2)
        )[:48]

        encryption_key = material[:16]
        mac_key = material[16:]

        self.assertEqual(
            derive_keys(MASTER),
            (encryption_key, mac_key),
        )

        plaintext = bytes(range(37))
        aad = b"reference header"

        reference_cipher = AES.new(
            encryption_key,
            AES.MODE_CTR,
            nonce=NONCE,
            initial_value=1,
        )
        expected_ciphertext = reference_cipher.encrypt(plaintext)

        expected_tag = hmac.new(
            mac_key,
            b"CryptoCore-ETM-v1\x00"
            + NONCE
            + expected_ciphertext
            + aad
            + (len(expected_ciphertext) * 8).to_bytes(8, "big")
            + (len(aad) * 8).to_bytes(8, "big"),
            hashlib.sha256,
        ).digest()

        context = ETMContext(MASTER, NONCE, io.BytesIO(aad))

        ciphertext = (
            context.counter.transform(plaintext[:7])
            + context.counter.transform(plaintext[7:])
        )
        context.update(ciphertext[:11])
        context.update(ciphertext[11:])

        self.assertEqual(ciphertext, expected_ciphertext)
        self.assertEqual(context.tag(), expected_tag)


if __name__ == "__main__":
    unittest.main()