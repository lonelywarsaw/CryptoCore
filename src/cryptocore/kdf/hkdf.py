"""Иерархия ключей на HMAC-SHA256 со счётчиком.

Реализует формулу спринта 7, а не HKDF из RFC 5869.
"""

from cryptocore.kdf.pbkdf2 import BYTES_TYPES
from cryptocore.kdf.pbkdf2 import DIGEST_SIZE
from cryptocore.kdf.pbkdf2 import validate_length
from cryptocore.mac.hmac import HMAC


def derive_key(
    master_key: bytes,
    context: str,
    length: int = 32,
) -> bytes:
    """Получить дочерний ключ из master key и контекста.

    master_key принимает bytes, bytearray или memoryview.
    context должен быть строкой и кодируется в UTF-8.
    length задаёт длину результата от 1 до MAX_DERIVED_LENGTH.
    Возвращает bytes длиной length.

    Блоки вычисляются как HMAC-SHA256 от контекста и счётчика.
    Счётчик начинается с 1 и занимает 4 байта в big-endian.
    Это не HKDF Extract-and-Expand из RFC 5869.

    Неподходящие типы вызывают TypeError.
    Недопустимая длина вызывает ValueError.
    Ошибки кодирования и выделения памяти передаются вызывающей
    стороне.

    Для разных назначений используйте разные контексты.
    При одинаковых master key и контексте короткий результат
    является префиксом длинного.
    Функция не повышает энтропию слабого master key.
    """

    if not isinstance(master_key, BYTES_TYPES):
        raise TypeError(
            "Master key должен быть байтовыми данными."
        )

    if not isinstance(context, str):
        raise TypeError("Контекст должен быть строкой.")

    validate_length(length)

    template = HMAC(bytes(master_key))
    template.update(context.encode("utf-8"))

    blocks_needed = (length + DIGEST_SIZE - 1) // DIGEST_SIZE
    derived = bytearray()

    for counter in range(1, blocks_needed + 1):
        current = template.copy()
        current.update(counter.to_bytes(4, "big"))

        remaining = length - len(derived)
        derived.extend(current.digest()[:remaining])

    return bytes(derived)