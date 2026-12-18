"""Командная строка для получения ключей из пароля."""

import argparse
import os
from pathlib import Path
import re
import sys
import tempfile

from cryptocore import csprng
from cryptocore.csprng import RandomSourceError
from cryptocore.kdf import pbkdf2_hmac_sha256
from cryptocore.kdf.pbkdf2 import MAX_DERIVED_LENGTH


HEX_PATTERN = re.compile(r"(?:[0-9a-fA-F]{2})*")


def parse_salt(value: str) -> bytes:
    """Преобразовать hex-строку salt в bytes.

    Пустая строка допустима. Пробелы не допускаются.
    Неверный формат вызывает argparse.ArgumentTypeError.
    """
    if HEX_PATTERN.fullmatch(value) is None:
        raise argparse.ArgumentTypeError(
            "--salt должен содержать чётное число hex-символов."
        )

    return bytes.fromhex(value)


def positive_integer(value: str) -> int:
    """Преобразовать строку в положительное целое число.

    Возвращает int не меньше 1.
    Неверный формат или неположительное значение вызывает
    argparse.ArgumentTypeError.
    """
    try:
        result = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "Ожидалось положительное целое число."
        ) from None

    if result < 1:
        raise argparse.ArgumentTypeError(
            "Значение должно быть положительным."
        )

    return result


def create_parser() -> argparse.ArgumentParser:
    """Создать парсер команды derive без разбора аргументов.

    Требует ровно один источник пароля.
    Возвращает argparse.ArgumentParser.
    """
    parser = argparse.ArgumentParser(
        prog="cryptocore derive",
        description="Получение ключа PBKDF2-HMAC-SHA256.",
    )

    password = parser.add_mutually_exclusive_group(required=True)
    password.add_argument(
        "--password",
        help="Пароль как строка UTF-8.",
    )
    password.add_argument(
        "--password-file",
        metavar="FILE",
        help="Файл с байтами пароля. Переводы строк сохраняются.",
    )
    password.add_argument(
        "--password-env",
        metavar="NAME",
        help="Имя переменной окружения с паролем.",
    )

    parser.add_argument(
        "--algorithm",
        choices=["pbkdf2"],
        default="pbkdf2",
    )
    parser.add_argument("--salt", type=parse_salt)
    parser.add_argument(
        "--iterations",
        type=positive_integer,
        default=100000,
    )
    parser.add_argument(
        "--length",
        type=positive_integer,
        default=32,
    )
    parser.add_argument("--output", metavar="FILE")

    return parser


def check_password_output_paths(password_path, output_path) -> None:
    """Запретить перезапись файла пароля выходным ключом.

    Если один из путей равен None, проверка пропускается.
    Сравнивает нормализованные пути и существующие файлы.
    При совпадении вызывает ValueError, иначе возвращает None.
    Ошибки файловой системы передаются вызывающей стороне.
    """
    if password_path is None or output_path is None:
        return

    source = os.path.normcase(os.path.realpath(password_path))
    destination = os.path.normcase(os.path.realpath(output_path))

    if source == destination:
        raise ValueError(
            "Нельзя перезаписывать файл пароля полученным ключом."
        )

    if os.path.exists(password_path) and os.path.exists(output_path):
        if os.path.samefile(password_path, output_path):
            raise ValueError(
                "Нельзя перезаписывать файл пароля полученным ключом."
            )


def write_key(path, key: bytes) -> None:
    """Атомарно записать бинарный ключ без salt.

    path задаёт выходной путь, key содержит байты ключа.
    Использует временный файл рядом с целевым.
    Возвращает None после успешной замены целевого файла.

    При ошибке до замены существующий целевой файл сохраняется.
    Ошибки файловой системы передаются вызывающей стороне.
    Гарантия сохранности при потере питания не предоставляется.
    """

    destination = Path(path)
    temporary_path = None

    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=str(destination.parent),
            prefix=".cryptocore-key-",
            delete=False,
        ) as output:
            temporary_path = output.name
            output.write(key)

        os.replace(temporary_path, destination)
        temporary_path = None

    finally:
        if temporary_path is not None:
            try:
                os.unlink(temporary_path)
            except FileNotFoundError:
                pass


def read_password(args) -> bytes:
    """Получить байты пароля из разобранных аргументов derive.

    args должен содержать один выбранный источник пароля.
    Строка и переменная окружения кодируются в UTF-8.
    Файл читается буквально, включая переводы строк.

    Отсутствующая переменная окружения вызывает ValueError.
    Ошибки чтения и кодирования передаются вызывающей стороне.
    """
    if args.password is not None:
        return args.password.encode("utf-8")

    if args.password_file is not None:
        return Path(args.password_file).read_bytes()

    value = os.environ.get(args.password_env)

    if value is None:
        raise ValueError(
            "Переменная окружения с паролем не найдена."
        )

    return value.encode("utf-8")


def main(argv=None) -> int:
    """Выполнить получение ключа PBKDF2-HMAC-SHA256.

    argv содержит аргументы без имени программы и команды derive.
    При None используются аргументы процесса.

    Возвращает 0 при успехе и 1 при обработанной ошибке.
    Ошибки аргументов и запрос справки вызывают SystemExit.

    Выводит hex-ключ и salt в stdout с двумя пробелами между ними.
    При заданном output дополнительно записывает бинарный ключ.
    Предупреждения и ошибки выводятся в stderr.
    Гарантированное стирание пароля из памяти не обеспечивается.
    """
    parser = create_parser()
    args = parser.parse_args(argv)

    if args.length > MAX_DERIVED_LENGTH:
        parser.error(
            f"--length не должен превышать {MAX_DERIVED_LENGTH}."
        )

    password = None

    try:
        check_password_output_paths(
            args.password_file,
            args.output,
        )
        password = read_password(args)

        salt = args.salt

        if salt is None:
            salt = csprng.generate_random_bytes(16)

        if args.iterations < 100000:
            print(
                "Предупреждение: число итераций ниже "
                "значения по умолчанию 100000.",
                file=sys.stderr,
            )

        if len(salt) < 16:
            print(
                "Предупреждение: рекомендуется случайный salt "
                "длиной не менее 16 байт.",
                file=sys.stderr,
            )

        key = pbkdf2_hmac_sha256(
            password,
            salt,
            args.iterations,
            args.length,
        )

        if args.output is not None:
            write_key(args.output, key)

        print(f"{key.hex()}  {salt.hex()}")
        return 0

    except RandomSourceError as error:
        print(
            f"Ошибка генерации случайных данных: {error}",
            file=sys.stderr,
        )
        return 1
    except (OSError, ValueError) as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        return 1
    finally:
        # Убираем локальные ссылки, но не обещаем
        # гарантированное стирание объектов из памяти Python.
        password = None
        args.password = None