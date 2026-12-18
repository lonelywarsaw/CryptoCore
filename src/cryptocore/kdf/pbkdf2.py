"""PBKDF2-HMAC-SHA256 на собственной реализации HMAC."""

from cryptocore.mac.hmac import HMAC


DIGEST_SIZE = 32
MAX_DERIVED_LENGTH = ((1 << 32) - 1) * DIGEST_SIZE
BYTES_TYPES = (bytes, bytearray, memoryview)


def validate_length(length: int) -> None:
    """Проверить допустимость длины получаемого ключа.

    length должен быть целым числом от 1 до MAX_DERIVED_LENGTH.
    Возвращает None.

    Неподходящий тип, включая bool, вызывает TypeError.
    Значение вне диапазона вызывает ValueError.
    """
    if isinstance(length, bool) or not isinstance(length, int):
        raise TypeError("Длина ключа должна быть целым числом.")

    if not 1 <= length <= MAX_DERIVED_LENGTH:
        raise ValueError(
            "Длина ключа должна быть от 1 до "
            f"{MAX_DERIVED_LENGTH} байт."
        )


def pbkdf2_hmac_sha256(
    password,
    salt: bytes,
    iterations: int = 100000,
    dklen: int = 32,
) -> bytes:
    """Получить ключ PBKDF2-HMAC-SHA256.

    password принимает str, bytes, bytearray или memoryview.
    Строка кодируется в UTF-8 без нормализации.
    salt принимает bytes, bytearray или memoryview
    и используется буквально.

    iterations должен быть положительным целым числом.
    dklen задаёт длину результата от 1 до MAX_DERIVED_LENGTH.
    Возвращает bytes длиной dklen.

    Неподходящие типы, включая bool вместо числового параметра,
    вызывают TypeError. Недопустимые значения вызывают ValueError.
    Ошибки кодирования и выделения памяти передаются вызывающей
    стороне.

    Функция не генерирует salt и не проверяет стойкость пароля.
    Для новой записи используйте новый случайный salt.
    """

    if isinstance(password, str):
        password = password.encode("utf-8")
    elif isinstance(password, BYTES_TYPES):
        password = bytes(password)
    else:
        raise TypeError(
            "Пароль должен быть строкой или байтовыми данными."
        )

    if not isinstance(salt, BYTES_TYPES):
        raise TypeError("Salt должен быть байтовыми данными.")

    salt = bytes(salt)

    if isinstance(iterations, bool) or not isinstance(iterations, int):
        raise TypeError(
            "Число итераций должно быть целым числом."
        )

    if iterations < 1:
        raise ValueError(
            "Число итераций должно быть положительным."
        )

    validate_length(dklen)

    # Подготовка ключа HMAC выполняется один раз.
    template = HMAC(password)

    # Состояние после salt можно переиспользовать для всех блоков.
    salted_template = template.copy()
    salted_template.update(salt)

    blocks_needed = (dklen + DIGEST_SIZE - 1) // DIGEST_SIZE
    derived = bytearray()

    for counter in range(1, blocks_needed + 1):
        first = salted_template.copy()
        first.update(counter.to_bytes(4, "big"))

        previous = first.digest()
        accumulator = int.from_bytes(previous, "big")

        for _ in range(1, iterations):
            current = template.copy()
            current.update(previous)
            previous = current.digest()

            accumulator ^= int.from_bytes(previous, "big")

        block = accumulator.to_bytes(DIGEST_SIZE, "big")
        remaining = dklen - len(derived)
        derived.extend(block[:remaining])

    return bytes(derived)