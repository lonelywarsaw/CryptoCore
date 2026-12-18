"""Инкрементальный AES-128-CMAC по NIST SP 800-38B.

AES-ECB из PyCryptodome используется как блочный примитив.
CMAC проверяет подлинность данных, но не шифрует их.
"""

from hmac import compare_digest

from Crypto.Cipher import AES


BLOCK_SIZE = 16


def xor_blocks(first: bytes, second: bytes) -> bytes:
    """Вернуть XOR до конца более короткого аргумента.

    Равенство размеров вызывающая сторона обеспечивает сама.
    """
    return bytes(
        left ^ right
        for left, right in zip(first, second)
    )


def double_block(block: bytes) -> bytes:
    """Удвоить 128-битный блок в поле CMAC.

    block должен содержать 16 байт.
    Возвращает 16 байт с редукцией через константу 0x87.
    Размер входа явно не проверяется.
    """
    value = int.from_bytes(block, "big")
    high_bit = value >> 127

    value = (value << 1) & ((1 << 128) - 1)

    if high_bit:
        value ^= 0x87

    return value.to_bytes(BLOCK_SIZE, "big")


class CMAC:
    """Вычисление полного AES-128-CMAC.

    Размер блока и размер тега равны 16 байтам.
    Последний блок сообщения сохраняется до вычисления тега.
    Объект не предназначен для одновременного изменения из потоков.
    """
    block_size = BLOCK_SIZE
    digest_size = BLOCK_SIZE

    def __init__(self, key: bytes):
        """Подготовить CMAC с 16-байтовым ключом AES.

        key принимает bytes, bytearray или memoryview.
        Неподходящий тип вызывает TypeError.
        Длина ключа, отличная от 16 байт, вызывает ValueError.
        """
        if not isinstance(key, (bytes, bytearray, memoryview)):
            raise TypeError("Ключ должен быть байтовой строкой.")

        self._key = bytes(key)

        if len(self._key) != BLOCK_SIZE:
            raise ValueError(
                "Ключ AES-CMAC должен содержать ровно 16 байт."
            )

        self._cipher = AES.new(self._key, AES.MODE_ECB)

        first = self._cipher.encrypt(b"\x00" * BLOCK_SIZE)
        self._subkey1 = double_block(first)
        self._subkey2 = double_block(self._subkey1)

        self._state = b"\x00" * BLOCK_SIZE
        self._buffer = b""

    def _process_block(self, block: bytes) -> None:
        """Обработать один полный блок и изменить состояние.

        Внутренний метод ожидает 16 байт без дополнения.
        Ошибки размера блока передаются из AES.
        """
        self._state = self._cipher.encrypt(
            xor_blocks(self._state, block)
        )

    def update(self, data: bytes):
        """Добавить данные сообщения и вернуть текущий объект.

        data принимает bytes, bytearray или memoryview.
        Неподходящий тип вызывает TypeError.
        Последний блок сохраняется для финальной обработки.
        """
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("Ожидались байтовые данные.")

        data = self._buffer + bytes(data)
        position = 0

        # Последний блок сохраняется до вычисления digest.
        while position + BLOCK_SIZE < len(data):
            self._process_block(
                data[position:position + BLOCK_SIZE]
            )
            position += BLOCK_SIZE

        self._buffer = data[position:]
        return self

    def copy(self):
        """Вернуть независимую копию состояния CMAC."""
        result = CMAC(self._key)
        result._state = self._state
        result._buffer = self._buffer
        return result

    def digest(self) -> bytes:
        """Вернуть полный 16-байтовый тег без изменения объекта.

        Для полного последнего блока применяется первый подключ.
        Для неполного или пустого блока применяется дополнение
        и второй подключ.
        """
        if len(self._buffer) == BLOCK_SIZE:
            last_block = xor_blocks(
                self._buffer,
                self._subkey1,
            )
        else:
            padded = (
                self._buffer
                + b"\x80"
                + b"\x00" * (BLOCK_SIZE - len(self._buffer) - 1)
            )
            last_block = xor_blocks(padded, self._subkey2)

        return self._cipher.encrypt(
            xor_blocks(self._state, last_block)
        )

    def hexdigest(self) -> str:
        """Вернуть 32 hex-символа тега без изменения объекта."""
        return self.digest().hex()

    def verify(self, expected: bytes) -> bool:
        """Сравнить текущий бинарный тег с expected.

        Возвращает True при совпадении полного тега, иначе False.
        Использует compare_digest и не изменяет состояние.
        Неподходящий тип expected может вызвать TypeError.
        Исключение аутентификации при несовпадении не вызывается.
        """
        return compare_digest(self.digest(), expected)

    def compute(self, message: bytes) -> str:
        """Вернуть hex-тег состояния с добавленным сообщением.

        message передаётся в update независимой копии.
        Исходный объект не изменяется.
        Ошибки входных данных передаются из update.
        """
        result = self.copy()
        result.update(message)
        return result.hexdigest()