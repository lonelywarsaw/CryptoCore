"""AES-128-CBC с обязательным дополнением PKCS#7.

Функции работают с данными целиком в памяти.
IV передаётся отдельно и не добавляется к результату.
CBC не обеспечивает аутентификацию.
"""

from Crypto.Cipher import AES

from cryptocore.modes.ecb import add_padding
from cryptocore.modes.ecb import remove_padding
from cryptocore.modes.ecb import validate_key

BLOCK_SIZE = 16


def validate_iv(iv: bytes) -> None:
    """Проверить длину IV.

    iv должен содержать 16 байт.
    Возвращает None. При неверной длине вызывает ValueError.
    Тип байтовых данных отдельно не проверяется.
    """
    if len(iv) != BLOCK_SIZE:
        raise ValueError("IV должен содержать ровно 16 байт.")


def xor_blocks(first: bytes, second: bytes) -> bytes:
    """Вернуть побайтовый XOR двух последовательностей.

    Длина результата равна длине более короткого аргумента.
    Равенство размеров вызывающая сторона обеспечивает сама.
    """
    return bytes(
        left ^ right
        for left, right in zip(first, second)
    )


def encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    """Зашифровать данные AES-128-CBC с PKCS#7.

    data содержит открытый текст произвольной длины.
    key и iv должны содержать по 16 байт.
    Возвращает непустой шифртекст длиной, кратной 16 байтам,
    без префикса IV.

    При неверной длине ключа или IV вызывает ValueError.
    Для нового сообщения нужен новый непредсказуемый IV.
    Подлинность данных не обеспечивается.
    """
    validate_key(key)
    validate_iv(iv)

    cipher = AES.new(key, AES.MODE_ECB)
    padded_data = add_padding(data)

    previous_block = iv
    result = bytearray()

    for offset in range(0, len(padded_data), BLOCK_SIZE):
        plaintext_block = padded_data[
            offset:offset + BLOCK_SIZE
        ]

        mixed_block = xor_blocks(
            plaintext_block,
            previous_block,
        )

        ciphertext_block = cipher.encrypt(mixed_block)
        result.extend(ciphertext_block)
        previous_block = ciphertext_block

    return bytes(result)


def decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    """Расшифровать AES-128-CBC и удалить PKCS#7.

    data содержит шифртекст без префикса IV.
    Он должен быть непустым и иметь длину, кратную 16 байтам.
    key и iv должны содержать по 16 байт.
    Возвращает открытый текст без дополнения.

    При неверных размерах или некорректном padding вызывает
    ValueError. Успешное выполнение не подтверждает подлинность.
    """
    validate_key(key)
    validate_iv(iv)

    if not data or len(data) % BLOCK_SIZE != 0:
        raise ValueError(
            "Шифртекст CBC должен иметь длину, кратную 16 байтам."
        )

    cipher = AES.new(key, AES.MODE_ECB)

    previous_block = iv
    result = bytearray()

    for offset in range(0, len(data), BLOCK_SIZE):
        ciphertext_block = data[
            offset:offset + BLOCK_SIZE
        ]

        decrypted_block = cipher.decrypt(ciphertext_block)

        plaintext_block = xor_blocks(
            decrypted_block,
            previous_block,
        )

        result.extend(plaintext_block)
        previous_block = ciphertext_block

    return remove_padding(bytes(result))