"""AES-128-ECB с обязательным дополнением PKCS#7.

Функции работают с данными целиком в памяти.
ECB не скрывает повторение блоков и не проверяет подлинность данных.
"""

from Crypto.Cipher import AES


BLOCK_SIZE = 16


def validate_key(key: bytes) -> None:
    """Проверить длину ключа AES-128.

    key должен содержать 16 байт.
    Возвращает None. При неверной длине вызывает ValueError.
    Тип байтовых данных отдельно не проверяется.
    """
    if len(key) != BLOCK_SIZE:
        raise ValueError(
            "Ключ AES-128 должен содержать ровно 16 байт."
        )


def add_padding(data: bytes) -> bytes:
    """Вернуть данные с дополнением PKCS#7 до границы 16 байт.

    data содержит исходные байты.
    Для выровненного или пустого ввода добавляется полный блок.
    Исходные данные не изменяются.
    """
    padding_size = BLOCK_SIZE - len(data) % BLOCK_SIZE
    return data + bytes([padding_size]) * padding_size


def remove_padding(data: bytes) -> bytes:
    """Проверить и удалить дополнение PKCS#7.

    data должен быть непустым и иметь длину, кратную 16 байтам.
    Возвращает байты без дополнения.
    При неверной длине или некорректном padding вызывает ValueError.

    Корректное дополнение не подтверждает подлинность сообщения.
    """
    if not data or len(data) % BLOCK_SIZE != 0:
        raise ValueError(
            "Данные должны иметь длину, кратную 16 байтам."
        )

    padding_size = data[-1]

    if not 1 <= padding_size <= BLOCK_SIZE:
        raise ValueError(
            "Некорректное дополнение PKCS#7."
        )

    expected_padding = bytes([padding_size]) * padding_size

    if data[-padding_size:] != expected_padding:
        raise ValueError(
            "Некорректное дополнение PKCS#7."
        )

    return data[:-padding_size]


def encrypt(data: bytes, key: bytes) -> bytes:
    """Зашифровать данные AES-128-ECB с PKCS#7.

    data содержит открытый текст произвольной длины.
    key должен содержать 16 байт.
    Возвращает непустой шифртекст длиной, кратной 16 байтам.
    При неверной длине ключа вызывает ValueError.

    Функция не обеспечивает аутентификацию.
    """
    validate_key(key)

    cipher = AES.new(key, AES.MODE_ECB)
    padded_data = add_padding(data)
    result = bytearray()

    for offset in range(0, len(padded_data), BLOCK_SIZE):
        block = padded_data[offset:offset + BLOCK_SIZE]
        result.extend(cipher.encrypt(block))

    return bytes(result)


def decrypt(data: bytes, key: bytes) -> bytes:
    """Расшифровать AES-128-ECB и удалить PKCS#7.

    data содержит непустой шифртекст длиной, кратной 16 байтам.
    key должен содержать 16 байт.
    Возвращает открытый текст без дополнения.

    При неверной длине ключа или шифртекста, а также при
    некорректном padding вызывает ValueError.
    Успешное выполнение не подтверждает подлинность данных.
    """
    validate_key(key)

    if not data or len(data) % BLOCK_SIZE != 0:
        raise ValueError(
            "Шифртекст ECB должен иметь длину, кратную 16 байтам."
        )

    cipher = AES.new(key, AES.MODE_ECB)
    result = bytearray()

    for offset in range(0, len(data), BLOCK_SIZE):
        block = data[offset:offset + BLOCK_SIZE]
        result.extend(cipher.decrypt(block))

    return remove_padding(bytes(result))