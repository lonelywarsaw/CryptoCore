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
    """Получить дочерний ключ для заданного контекста."""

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