"""Создание хешеров и порционное хеширование файлов и потоков.

Поддерживаются sha256 и sha3-256.
Результаты файловых обёрток возвращаются как hex-строки.
"""

from cryptocore.hashes.sha256 import SHA256
from cryptocore.hashes.sha3_256 import SHA3_256


CHUNK_SIZE = 8192

ALGORITHMS = {
    "sha256": SHA256,
    "sha3-256": SHA3_256,
}


def create_hasher(algorithm: str):
    """Создать новый хешер по имени алгоритма.

    algorithm должен быть строкой sha256 или sha3-256.
    Возвращает экземпляр SHA256 или SHA3_256.
    При неизвестном имени вызывает ValueError.
    """
    try:
        constructor = ALGORITHMS[algorithm]
    except KeyError as error:
        raise ValueError(
            f"Неподдерживаемый алгоритм хеширования: {algorithm}"
        ) from error

    return constructor()


def hash_stream(stream, algorithm: str) -> str:
    """Вычислить хеш бинарного потока с текущей позиции до конца.

    stream должен поддерживать read с размером порции в байтах.
    algorithm выбирает sha256 или sha3-256.
    Читает порциями по CHUNK_SIZE байт и не закрывает поток.
    Возвращает 64 hex-символа в нижнем регистре.

    Неизвестный алгоритм вызывает ValueError.
    Ошибки чтения передаются вызывающей стороне.
    """
    hasher = create_hasher(algorithm)

    while True:
        chunk = stream.read(CHUNK_SIZE)

        if not chunk:
            break

        hasher.update(chunk)

    return hasher.hexdigest()


def hash_file(path, algorithm: str) -> str:
    """Вычислить хеш файла и вернуть hex-строку.

    path задаёт путь, поддерживаемый встроенной функцией open.
    algorithm выбирает sha256 или sha3-256.
    Файл открывается в бинарном режиме и закрывается после чтения.
    Возвращает 64 hex-символа в нижнем регистре.

    Неизвестный алгоритм вызывает ValueError.
    Ошибки файловой системы передаются как OSError
    или его подклассы.
    """
    with open(path, "rb") as source:
        return hash_stream(source, algorithm)