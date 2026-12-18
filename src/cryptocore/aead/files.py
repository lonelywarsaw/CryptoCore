"""Потоковые файловые операции GCM и ETM.

Nonce генерируется при каждом шифровании.
Расшифрование начинается после аутентификации снимка шифртекста.
Выходной файл заменяется через временный файл.
"""

from contextlib import contextmanager
from hmac import compare_digest
import io
import os
from pathlib import Path
import tempfile

from cryptocore import csprng
from cryptocore.aead import AuthenticationError
from cryptocore.aead.etm import ETMContext
from cryptocore.aead.gcm import GCMContext


CHUNK_SIZE = 8192


def check_paths(input_path, output_path) -> None:
    """Запретить совпадение входного и выходного файлов.

    Проверяет нормализованные пути и samefile для существующих файлов.
    При совпадении вызывает ValueError, иначе возвращает None.
    Ошибки файловой системы передаются вызывающей стороне.
    Не обеспечивает защиту от всех гонок файловой системы.
    """
    source = os.path.normcase(os.path.realpath(input_path))
    destination = os.path.normcase(os.path.realpath(output_path))

    if source == destination:
        raise ValueError(
            "Входной и выходной файлы должны различаться."
        )

    if os.path.exists(input_path) and os.path.exists(output_path):
        if os.path.samefile(input_path, output_path):
            raise ValueError(
                "Входной и выходной файлы должны различаться."
            )


@contextmanager
def atomic_output(path):
    """Предоставить бинарный временный файл рядом с целевым.

    path задаёт выходной путь.
    После успешного выхода файл закрывается и заменяет целевой.
    При исключении временный файл удаляется без замены целевого.

    Ошибки создания, записи, замены и удаления передаются
    вызывающей стороне. Гарантия сохранности при потере питания
    этим интерфейсом не предоставляется.
    """
    path = Path(path)
    temporary_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=str(path.parent),
            prefix=".cryptocore-",
            delete=False,
        ) as destination:
            temporary_path = destination.name
            yield destination

        os.replace(temporary_path, path)
        temporary_path = None

    finally:
        if temporary_path is not None:
            try:
                os.unlink(temporary_path)
            except FileNotFoundError:
                pass


@contextmanager
def open_aad(aad=b"", aad_path=None):
    """Предоставить и затем закрыть бинарный поток AAD.

    Без aad_path использует байты aad.
    При заданном aad_path открывает файл в бинарном режиме.
    Непустой aad одновременно с aad_path вызывает ValueError.
    Ошибки открытия передаются вызывающей стороне.
    """
    if aad_path is None:
        with io.BytesIO(aad) as source:
            yield source
    else:
        if aad:
            raise ValueError(
                "Нельзя одновременно передавать aad и aad_path."
            )

        with open(aad_path, "rb") as source:
            yield source


def create_context(mode, key, nonce, aad_stream):
    """Создать контекст GCM или ETM.

    mode должен быть равен gcm или etm.
    key, nonce и aad_stream передаются конструктору контекста.
    Возвращает GCMContext или ETMContext.

    Неизвестный режим вызывает ValueError.
    Ошибки конструктора передаются вызывающей стороне.
    """
    if mode == "gcm":
        return GCMContext(key, nonce, aad_stream)

    if mode == "etm":
        return ETMContext(key, nonce, aad_stream)

    raise ValueError(f"Неизвестный AEAD-режим: {mode}")


def encrypt_file(
    input_path,
    output_path,
    key,
    mode="gcm",
    aad=b"",
    aad_path=None,
):
    """Зашифровать файл GCM или ETM с новым случайным nonce.

    input_path и output_path должны задавать разные файлы.
    key содержит 16 байт для GCM или 32 байта для ETM.
    mode выбирает gcm или etm.
    AAD передаётся через aad либо aad_path и в контейнер
    не включается. Выход не должен совпадать с AAD-файлом.

    Возвращает None. Записывает nonce[12], шифртекст и полный тег.
    Данные обрабатываются порциями, результат заменяется атомарно.

    Ошибки параметров вызывают ValueError.
    Ошибки CSPRNG и файловой системы передаются вызывающей стороне.
    """
    check_paths(input_path, output_path)

    if aad_path is not None:
        check_paths(aad_path, output_path)

    nonce = csprng.generate_random_bytes(12)

    with open_aad(aad, aad_path) as associated:
        context = create_context(mode, key, nonce, associated)

        with open(input_path, "rb") as source:
            with atomic_output(output_path) as destination:
                destination.write(nonce)

                while True:
                    chunk = source.read(CHUNK_SIZE)

                    if not chunk:
                        break

                    ciphertext = context.counter.transform(chunk)
                    context.update(ciphertext)
                    destination.write(ciphertext)

                destination.write(context.tag())


def decrypt_file(
    input_path,
    output_path,
    key,
    mode="gcm",
    aad=b"",
    aad_path=None,
    nonce=None,
):
    """Проверить AEAD-файл и восстановить открытый текст.

    input_path и output_path должны задавать разные файлы.
    key содержит 16 байт для GCM или 32 байта для ETM.
    mode выбирает gcm или etm.
    AAD передаётся через aad либо aad_path.

    Без nonce первые 12 байт входа считаются nonce.
    При заданном nonce он должен содержать 12 байт,
    а вход должен содержать только шифртекст и полный тег.
    Возвращает None.

    Сначала проверяет тег снимка шифртекста, затем расшифровывает.
    При отказе вызывает AuthenticationError, не создавая новый
    выходной файл и не заменяя существующий.
    Выход не должен совпадать с AAD-файлом.

    Неверные параметры вызывают ValueError.
    Ошибки файловой системы передаются вызывающей стороне.
    Требуется место для временного шифртекста и результата.
    """
    check_paths(input_path, output_path)

    if aad_path is not None:
        check_paths(aad_path, output_path)

    if nonce is not None and len(nonce) != 12:
        raise ValueError(
            "В файловом интерфейсе nonce должен содержать 12 байт."
        )

    with open(input_path, "rb") as source:
        actual_nonce = (
            source.read(12)
            if nonce is None
            else bytes(nonce)
        )

        if len(actual_nonce) != 12:
            raise AuthenticationError(
                "Слишком короткий AEAD-файл."
            )

        with open_aad(aad, aad_path) as associated:
            context = create_context(
                mode,
                key,
                actual_nonce,
                associated,
            )

            # Снимок шифртекста исключает его замену
            # между проверкой и расшифрованием.
            with tempfile.TemporaryFile(mode="w+b") as snapshot:
                pending = b""

                while True:
                    chunk = source.read(CHUNK_SIZE)

                    if not chunk:
                        break

                    pending += chunk

                    if len(pending) > context.tag_size:
                        part = pending[:-context.tag_size]
                        pending = pending[-context.tag_size:]

                        context.update(part)
                        snapshot.write(part)

                if len(pending) != context.tag_size:
                    raise AuthenticationError(
                        "Отсутствует полный тег аутентификации."
                    )

                if not compare_digest(context.tag(), pending):
                    raise AuthenticationError(
                        "Authentication failed: неверный ключ, "
                        "AAD или изменённые данные."
                    )

                snapshot.seek(0)

                # Создаётся только после успешной аутентификации.
                with atomic_output(output_path) as destination:
                    while True:
                        chunk = snapshot.read(CHUNK_SIZE)

                        if not chunk:
                            break

                        destination.write(
                            context.counter.transform(chunk)
                        )