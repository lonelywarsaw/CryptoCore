"""Векторы AES-128 из приложения F NIST SP 800-38A."""

import unittest

from Crypto.Cipher import AES

from cryptocore.modes.cbc import decrypt as cbc_decrypt
from cryptocore.modes.cbc import encrypt as cbc_encrypt
from cryptocore.modes.ecb import decrypt as ecb_decrypt
from cryptocore.modes.ecb import encrypt as ecb_encrypt
from cryptocore.modes.streaming import cfb_decrypt
from cryptocore.modes.streaming import cfb_encrypt
from cryptocore.modes.streaming import ctr_crypt
from cryptocore.modes.streaming import ofb_crypt


KEY = bytes.fromhex(
    "2b7e151628aed2a6abf7158809cf4f3c"
)

IV = bytes.fromhex(
    "000102030405060708090a0b0c0d0e0f"
)

CTR_INITIAL = bytes.fromhex(
    "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff"
)

PLAINTEXT = bytes.fromhex(
    "6bc1bee22e409f96e93d7e117393172a"
    "ae2d8a571e03ac9c9eb76fac45af8e51"
    "30c81c46a35ce411e5fbc1191a0a52ef"
    "f69f2445df4f9b17ad2b417be66c3710"
)

ECB_CIPHERTEXT = bytes.fromhex(
    "3ad77bb40d7a3660a89ecaf32466ef97"
    "f5d3d58503b9699de785895a96fdbaaf"
    "43b1cd7f598ece23881b00e3ed030688"
    "7b0c785e27e8ad3f8223207104725dd4"
)

CBC_CIPHERTEXT = bytes.fromhex(
    "7649abac8119b246cee98e9b12e9197d"
    "5086cb9b507219ee95db113a917678b2"
    "73bed6b8e3c1743b7116e69e22229516"
    "3ff1caa1681fac09120eca307586e1a7"
)

CFB_CIPHERTEXT = bytes.fromhex(
    "3b3fd92eb72dad20333449f8e83cfb4a"
    "c8a64537a0b3a93fcde3cdad9f1ce58b"
    "26751f67a3cbb140b1808cf187a4f4df"
    "c04b05357c5d1c0eeac4c66f9ff7f2e6"
)

OFB_CIPHERTEXT = bytes.fromhex(
    "3b3fd92eb72dad20333449f8e83cfb4a"
    "7789508d16918f03f53c52dac54ed825"
    "9740051e9c5fecf64344f7a82260edcc"
    "304c6528f659c77866a510d9c1d6ae5e"
)

CTR_CIPHERTEXT = bytes.fromhex(
    "874d6191b620e3261bef6864990db6ce"
    "9806f66b7970fdff8617187bb9fffdff"
    "5ae4df3edbd5d35e5b4f09020db03eab"
    "1e031dda2fbe03d1792170a0f3009cee"
)


class AESNISTTests(unittest.TestCase):
    def test_ecb_nist(self):
        encrypted = ecb_encrypt(PLAINTEXT, KEY)

        self.assertEqual(len(encrypted), 80)
        self.assertEqual(encrypted[:64], ECB_CIPHERTEXT)

        # NIST задаёт четыре блока без padding.
        # Пятый блок нужен только для интерфейса CryptoCore.
        padding_block = AES.new(
            KEY, AES.MODE_ECB
        ).encrypt(b"\x10" * 16)

        self.assertEqual(encrypted[64:], padding_block)
        self.assertEqual(
            ecb_decrypt(
                ECB_CIPHERTEXT + padding_block,
                KEY,
            ),
            PLAINTEXT,
        )

    def test_cbc_nist(self):
        encrypted = cbc_encrypt(PLAINTEXT, KEY, IV)

        self.assertEqual(len(encrypted), 80)
        self.assertEqual(encrypted[:64], CBC_CIPHERTEXT)

        # Последний блок PKCS#7 смешивается с последним
        # фиксированным блоком шифртекста из NIST.
        mixed = bytes(
            value ^ 0x10
            for value in CBC_CIPHERTEXT[-16:]
        )
        padding_block = AES.new(
            KEY, AES.MODE_ECB
        ).encrypt(mixed)

        self.assertEqual(encrypted[64:], padding_block)
        self.assertEqual(
            cbc_decrypt(
                CBC_CIPHERTEXT + padding_block,
                KEY,
                IV,
            ),
            PLAINTEXT,
        )

    def test_cfb128_nist(self):
        self.assertEqual(
            cfb_encrypt(PLAINTEXT, KEY, IV),
            CFB_CIPHERTEXT,
        )
        self.assertEqual(
            cfb_decrypt(CFB_CIPHERTEXT, KEY, IV),
            PLAINTEXT,
        )

    def test_ofb_nist(self):
        self.assertEqual(
            ofb_crypt(PLAINTEXT, KEY, IV),
            OFB_CIPHERTEXT,
        )
        self.assertEqual(
            ofb_crypt(OFB_CIPHERTEXT, KEY, IV),
            PLAINTEXT,
        )

    def test_ctr_nist(self):
        self.assertEqual(
            ctr_crypt(PLAINTEXT, KEY, CTR_INITIAL),
            CTR_CIPHERTEXT,
        )
        self.assertEqual(
            ctr_crypt(CTR_CIPHERTEXT, KEY, CTR_INITIAL),
            PLAINTEXT,
        )


if __name__ == "__main__":
    unittest.main()