"""AES-128-CFB128, OFB и CTR без дополнения.

Функции принимают данные целиком и возвращают результат в памяти.
Название модуля не означает наличие файлового потокового API.
Состояние между отдельными вызовами функций не сохраняется.
Ни один из этих режимов не обеспечивает аутентификацию.
"""

from Crypto.Cipher import AES

from cryptocore.modes.ecb import validate_key


BLOCK_SIZE = 16


def validate_iv(iv: bytes) -> None:
    """Проверить длину IV или начального блока счётчика.

    iv должен содержать 16 байт.
    Возвращает None. При неверной длине вызывает ValueError.
    Тип байтовых данных отдельно не проверяется.
    """
    if len(iv) != BLOCK_SIZE:
        raise ValueError(
            "IV должен содержать ровно 16 байт."
        )


def xor_bytes(first: bytes, second: bytes) -> bytes:
    """Вернуть побайтовый XOR до конца более короткого аргумента.

    Размеры аргументов явно не проверяются.
    """
    return bytes(
        left ^ right
        for left, right in zip(first, second)
    )


def cfb_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    """Зашифровать данные AES-128-CFB с обратной связью 128 бит.

    data может иметь произвольную длину.
    key и iv должны содержать по 16 байт.
    Возвращает шифртекст той же длины без префикса IV.
    Пустой ввод даёт пустой результат.

    При неверной длине ключа или IV вызывает ValueError.
    Для нового сообщения нужен новый непредсказуемый IV.
    Подлинность данных не обеспечивается.
    """
    validate_key(key)
    validate_iv(iv)

    cipher = AES.new(key, AES.MODE_ECB)
    feedback = iv
    result = bytearray()

    for offset in range(0, len(data), BLOCK_SIZE):
        current_block = data[
            offset:offset + BLOCK_SIZE
        ]

        keystream = cipher.encrypt(feedback)
        ciphertext_block = xor_bytes(
            current_block,
            keystream,
        )

        result.extend(ciphertext_block)

        if len(ciphertext_block) == BLOCK_SIZE:
            feedback = ciphertext_block

    return bytes(result)


def cfb_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    """Расшифровать AES-128-CFB с обратной связью 128 бит.

    data содержит шифртекст без префикса IV.
    key и iv должны содержать по 16 байт.
    Возвращает открытый текст той же длины.
    Пустой ввод даёт пустой результат.

    При неверной длине ключа или IV вызывает ValueError.
    Повреждение шифртекста или неверный ключ не обязаны
    приводить к исключению.
    """
    validate_key(key)
    validate_iv(iv)

    cipher = AES.new(key, AES.MODE_ECB)
    feedback = iv
    result = bytearray()

    for offset in range(0, len(data), BLOCK_SIZE):
        current_block = data[
            offset:offset + BLOCK_SIZE
        ]

        keystream = cipher.encrypt(feedback)
        plaintext_block = xor_bytes(
            current_block,
            keystream,
        )

        result.extend(plaintext_block)

        if len(current_block) == BLOCK_SIZE:
            feedback = current_block

    return bytes(result)


def ofb_crypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    """Преобразовать данные AES-128-OFB в любом направлении.

    data может иметь произвольную длину.
    key и iv должны содержать по 16 байт.
    Возвращает результат той же длины без префикса IV.
    Пустой ввод даёт пустой результат.

    При неверной длине ключа или IV вызывает ValueError.
    Повторять IV под одним ключом нельзя.
    Подлинность данных не проверяется.
    """
    validate_key(key)
    validate_iv(iv)

    cipher = AES.new(key, AES.MODE_ECB)
    feedback = iv
    result = bytearray()

    for offset in range(0, len(data), BLOCK_SIZE):
        feedback = cipher.encrypt(feedback)

        current_block = data[
            offset:offset + BLOCK_SIZE
        ]

        result.extend(
            xor_bytes(current_block, feedback)
        )

    return bytes(result)


def ctr_crypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    """Преобразовать данные AES-128-CTR в любом направлении.

    data может иметь произвольную длину.
    key и iv должны содержать по 16 байт.
    iv задаёт начальный 128-битный счётчик в big-endian.
    Возвращает результат той же длины без префикса счётчика.
    Пустой ввод даёт пустой результат.

    При неверной длине ключа или IV вызывает ValueError.
    Счётчик увеличивается по модулю 2^128 без отказа
    при переполнении. Вызывающая сторона обязана исключить
    повторение блоков счётчика под одним ключом.
    Подлинность данных не проверяется.
    """
    validate_key(key)
    validate_iv(iv)

    cipher = AES.new(key, AES.MODE_ECB)

    counter = int.from_bytes(
        iv,
        byteorder="big",
    )

    result = bytearray()

    for offset in range(0, len(data), BLOCK_SIZE):
        counter_block = counter.to_bytes(
            BLOCK_SIZE,
            byteorder="big",
        )

        keystream = cipher.encrypt(counter_block)

        current_block = data[
            offset:offset + BLOCK_SIZE
        ]

        result.extend(
            xor_bytes(current_block, keystream)
        )

        counter = (counter + 1) % (1 << 128)

    return bytes(result)