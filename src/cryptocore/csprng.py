"""Получение криптографических случайных байтов от ОС.

При отказе источника операция завершается ошибкой.
Переход на незащищённый генератор не выполняется.
"""

import os


class RandomSourceError(RuntimeError):
    """Источник ОС недоступен или вернул неверное число байтов."""


def generate_random_bytes(num_bytes: int) -> bytes:
    """Получить ровно num_bytes случайных байтов через os.urandom.

    num_bytes должен быть неотрицательным целым числом.
    Нулевой размер возвращает пустые байты.

    Неподходящий тип, включая bool, вызывает TypeError.
    Отрицательный размер вызывает ValueError.
    Отказ источника ОС или неверная длина его ответа вызывает
    RandomSourceError. Прочие ошибки выделения ресурсов
    передаются вызывающей стороне.
    """
    if isinstance(num_bytes, bool) or not isinstance(num_bytes, int):
        raise TypeError("Количество байтов должно быть целым числом.")

    if num_bytes < 0:
        raise ValueError("Количество байтов не может быть отрицательным.")

    try:
        data = os.urandom(num_bytes)
    except (OSError, NotImplementedError) as error:
        raise RandomSourceError(
            "Не удалось получить случайные байты от операционной системы."
        ) from error

    if len(data) != num_bytes:
        raise RandomSourceError(
            "Источник случайности вернул неверное количество байтов."
        )

    return data