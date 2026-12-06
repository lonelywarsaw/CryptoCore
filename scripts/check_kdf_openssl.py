"""Сравнение PBKDF2 с OpenSSL и измерение времени."""

import argparse
import csv
import hashlib
from pathlib import Path
import shutil
import subprocess
import sys
import time

from cryptocore.kdf import pbkdf2_hmac_sha256


def positive_integer(value):
    result = int(value)

    if result < 1:
        raise argparse.ArgumentTypeError(
            "Значение должно быть положительным."
        )

    return result


def openssl_pbkdf2(executable, password, salt, iterations, length):
    result = subprocess.run(
        [
            executable,
            "kdf",
            "-binary",
            "-keylen", str(length),
            "-kdfopt", "digest:SHA256",
            "-kdfopt", f"hexpass:{password.hex()}",
            "-kdfopt", f"hexsalt:{salt.hex()}",
            "-kdfopt", f"iter:{iterations}",
            "PBKDF2",
        ],
        capture_output=True,
        check=False,
    )

    if result.returncode != 0:
        message = result.stderr.decode(
            "utf-8", errors="replace"
        )
        raise RuntimeError(
            f"OpenSSL завершился с ошибкой: {message.strip()}"
        )

    if len(result.stdout) != length:
        raise RuntimeError(
            "OpenSSL вернул неверную длину ключа."
        )

    return result.stdout


def main():
    parser = argparse.ArgumentParser(
        description="Проверка PBKDF2-HMAC-SHA256 через OpenSSL."
    )
    parser.add_argument(
        "--iterations",
        nargs="+",
        type=positive_integer,
        default=[1000],
    )
    parser.add_argument(
        "--length",
        type=positive_integer,
        default=32,
    )
    parser.add_argument(
        "--openssl",
        default="openssl",
        help="Имя команды или путь к openssl.exe.",
    )
    args = parser.parse_args()

    executable = shutil.which(args.openssl)

    if executable is None:
        print(
            "ERROR: OpenSSL не найден. Добавьте его в PATH "
            "или укажите --openssl.",
            file=sys.stderr,
        )
        return 1

    # Публичные тестовые данные, не реальные секреты.
    password = b"CryptoCore PBKDF2 test"
    salt = bytes.fromhex("00112233445566778899aabbccddeeff")

    try:
        version = subprocess.run(
            [executable, "version"],
            capture_output=True,
            text=True,
            check=True,
        )
        print(version.stdout.strip(), file=sys.stderr)
        print(
            f"Python: {sys.version.split()[0]}",
            file=sys.stderr,
        )
        print(
            f"Executable: {Path(sys.executable)}",
            file=sys.stderr,
        )
        print(
            "OpenSSL time includes subprocess startup. "
            "One run per iteration count.",
            file=sys.stderr,
        )

        writer = csv.writer(sys.stdout, lineterminator="\n")
        writer.writerow([
            "iterations",
            "length",
            "cryptocore_seconds",
            "openssl_seconds",
            "match_openssl",
            "match_hashlib",
        ])
        sys.stdout.flush()

        for iterations in args.iterations:
            print(
                f"RUN iterations={iterations} length={args.length}",
                file=sys.stderr,
                flush=True,
            )

            started = time.perf_counter()
            actual = pbkdf2_hmac_sha256(
                password,
                salt,
                iterations,
                args.length,
            )
            own_seconds = time.perf_counter() - started

            started = time.perf_counter()
            reference = openssl_pbkdf2(
                executable,
                password,
                salt,
                iterations,
                args.length,
            )
            openssl_seconds = time.perf_counter() - started

            standard = hashlib.pbkdf2_hmac(
                "sha256",
                password,
                salt,
                iterations,
                args.length,
            )

            match_openssl = actual == reference
            match_hashlib = actual == standard

            writer.writerow([
                iterations,
                args.length,
                f"{own_seconds:.6f}",
                f"{openssl_seconds:.6f}",
                str(match_openssl).lower(),
                str(match_hashlib).lower(),
            ])
            sys.stdout.flush()

            if not match_openssl or not match_hashlib:
                print(
                    f"FAIL iterations={iterations}",
                    file=sys.stderr,
                    flush=True,
                )
                return 1

            print(
                f"PASS iterations={iterations}",
                file=sys.stderr,
                flush=True,
            )

    except (OSError, ValueError, RuntimeError,
            subprocess.CalledProcessError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())