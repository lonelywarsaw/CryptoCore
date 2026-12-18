"""Инкрементальный HMAC-SHA256 на собственной SHA256.

Вычисление тега сохраняет состояние объекта.
Сравнение тегов выполняется через hmac.compare_digest.
"""

from hmac import compare_digest

from cryptocore.hashes.sha256 import SHA256


class HMAC:
    """Вычисление HMAC-SHA256 с копированием состояния.

    Размер блока равен 64 байтам, размер полного тега равен 32 байтам.
    Объект не предназначен для одновременного изменения из потоков.
    """
    block_size = 64
    digest_size = 32

    def __init__(self, key: bytes, hash_function: str = "sha256"):
        """Подготовить HMAC с заданным секретным ключом.

        key принимает bytes, bytearray или memoryview.
        Ключ длиннее 64 байт предварительно хешируется.
        hash_function должен быть равен sha256.

        Неподходящий тип ключа вызывает TypeError.
        Неподдерживаемая хеш-функция вызывает ValueError.
        """
        if hash_function != "sha256":
            raise ValueError("HMAC поддерживает только sha256.")

        if not isinstance(key, (bytes, bytearray, memoryview)):
            raise TypeError("Ключ должен быть байтовой строкой.")

        key = bytes(key)

        if len(key) > self.block_size:
            key = SHA256(key).digest()

        key = key.ljust(self.block_size, b"\x00")

        inner_pad = bytes(byte ^ 0x36 for byte in key)
        outer_pad = bytes(byte ^ 0x5C for byte in key)

        self._inner = SHA256(inner_pad)
        self._outer = SHA256(outer_pad)

    def update(self, data: bytes):
        """Добавить данные сообщения и вернуть текущий объект.

        data принимает bytes, bytearray или memoryview.
        Неподходящий тип вызывает TypeError.
        Ограничение длины и ValueError передаются из SHA256.
        """
        self._inner.update(data)
        return self

    def copy(self):
        """Вернуть независимую копию состояния HMAC."""
        result = object.__new__(HMAC)
        result._inner = self._inner.copy()
        result._outer = self._outer.copy()
        return result

    def digest(self) -> bytes:
        """Вернуть полный 32-байтовый тег без изменения объекта."""
        outer = self._outer.copy()
        outer.update(self._inner.digest())
        return outer.digest()

    def hexdigest(self) -> str:
        """Вернуть 64 hex-символа тега без изменения объекта."""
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