"""Создание MAC и порционная обработка файлов и потоков.

Поддерживаются HMAC-SHA256 и AES-128-CMAC.
Файловые обёртки возвращают бинарные теги.
"""

from cryptocore.mac.cmac import CMAC
from cryptocore.mac.hmac import HMAC


CHUNK_SIZE = 8192


def create_mac(kind: str, key: bytes):
    """Создать новый объект HMAC или CMAC.

    kind должен быть равен hmac или cmac.
    key передаётся соответствующему конструктору.
    Возвращает экземпляр HMAC или CMAC.

    Неизвестный вид MAC вызывает ValueError.
    Ошибки ключа передаются из конструктора.
    """
    if kind == "hmac":
        return HMAC(key)

    if kind == "cmac":
        return CMAC(key)

    raise ValueError(f"Неизвестный вид MAC: {kind}")


def mac_stream(stream, kind: str, key: bytes) -> bytes:
    """Вычислить MAC бинарного потока с текущей позиции до конца.

    stream должен поддерживать read с размером порции в байтах.
    kind выбирает hmac или cmac, key задаёт секретный ключ.
    Читает порциями по CHUNK_SIZE байт и не закрывает поток.

    Возвращает 32 байта для HMAC или 16 байт для CMAC.
    Ошибки создания MAC и чтения передаются вызывающей стороне.
    """
    result = create_mac(kind, key)

    while True:
        chunk = stream.read(CHUNK_SIZE)

        if not chunk:
            break

        result.update(chunk)

    return result.digest()


def mac_file(path, kind: str, key: bytes) -> bytes:
    """Вычислить бинарный MAC файла.

    path задаёт путь, поддерживаемый встроенной функцией open.
    kind выбирает hmac или cmac, key задаёт секретный ключ.
    Файл открывается в бинарном режиме и закрывается после чтения.

    Возвращает 32 байта для HMAC или 16 байт для CMAC.
    Ошибки MAC и файловой системы передаются вызывающей стороне.
    """
    with open(path, "rb") as source:
        return mac_stream(source, kind, key)