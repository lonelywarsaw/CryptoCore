"""Измерение пропускной способности библиотечных режимов AES-128.

Подготовка входа, генерация ключа и проверка расшифрования
не включаются в измеряемое время. Результаты сохраняются в CSV.
"""

import argparse
import csv
import platform
import secrets
import statistics
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import Crypto

from cryptocore.aead.gcm import GCM
from cryptocore.modes.cbc import decrypt as cbc_decrypt
from cryptocore.modes.cbc import encrypt as cbc_encrypt
from cryptocore.modes.ecb import decrypt as ecb_decrypt
from cryptocore.modes.ecb import encrypt as ecb_encrypt
from cryptocore.modes.streaming import ctr_crypt


MIB = 1024 * 1024
ROOT = Path(__file__).resolve().parents[1]
FIELDS = [
    "record_type",
    "mode",
    "input_bytes",
    "repeat",
    "seconds",
    "mib_per_second",
    "verified",
    "measured_repeats",
    "warmups",
    "timestamp_utc",
    "python",
    "pycryptodome",
    "platform",
    "processor",
    "git_commit",
    "git_dirty",
]


def git_value(*arguments):
    """Получить сведения Git без изменения репозитория."""
    try:
        result = subprocess.run(
            ["git", "-C", str(ROOT), *arguments],
            capture_output=True,
            text=True,
            check=True,
        )
    except (OSError, subprocess.CalledProcessError):
        return "unknown"
    return result.stdout.strip()


def positive_int(value):
    """Проверить положительный целочисленный аргумент."""
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("Требуется число не меньше 1.")
    return number


def nonnegative_int(value):
    """Проверить неотрицательный целочисленный аргумент."""
    number = int(value)
    if number < 0:
        raise argparse.ArgumentTypeError("Требуется число не меньше 0.")
    return number


def encrypt(mode, data, key, iv, nonce):
    """Зашифровать сообщение через библиотечный API."""
    if mode == "ecb":
        return ecb_encrypt(data, key)
    if mode == "cbc":
        return cbc_encrypt(data, key, iv)
    if mode == "ctr":
        return ctr_crypt(data, key, iv)
    if mode == "gcm":
        return GCM(key, nonce).encrypt_detached(data)
    raise ValueError(f"Неизвестный режим {mode}")


def verify(mode, encrypted, data, key, iv, nonce):
    """Проверить расшифрование, включая тег GCM."""
    if mode == "ecb":
        restored = ecb_decrypt(encrypted, key)
    elif mode == "cbc":
        restored = cbc_decrypt(encrypted, key, iv)
    elif mode == "ctr":
        restored = ctr_crypt(encrypted, key, iv)
    elif mode == "gcm":
        ciphertext, tag = encrypted
        restored = GCM(key, nonce).decrypt_detached(ciphertext, tag)
    else:
        raise ValueError(f"Неизвестный режим {mode}")

    if restored != data:
        raise RuntimeError(f"Не совпало расшифрование режима {mode}")


def main():
    """Выполнить измерения и сохранить проверенные результаты."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--sizes-mib",
        nargs="+",
        type=positive_int,
        default=[1, 10, 100],
    )
    parser.add_argument(
        "--modes",
        nargs="+",
        choices=["ecb", "cbc", "ctr", "gcm"],
        default=["ecb", "cbc", "ctr", "gcm"],
    )
    parser.add_argument("--repeats", type=positive_int, default=3)
    parser.add_argument("--warmups", type=nonnegative_int, default=1)
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "reports" / "s8" / "aes-performance.csv",
    )
    args = parser.parse_args()

    # Снимок состояния репозитория берётся до создания CSV.
    status = git_value("status", "--porcelain")
    metadata = {
        "measured_repeats": args.repeats,
        "warmups": args.warmups,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "python": sys.version.replace("\n", " "),
        "pycryptodome": Crypto.__version__,
        "platform": platform.platform(),
        "processor": platform.processor() or "unknown",
        "git_commit": git_value("rev-parse", "HEAD"),
        "git_dirty": (
            "unknown" if status == "unknown" else str(bool(status)).lower()
        ),
    }

    args.output.parent.mkdir(parents=True, exist_ok=True)

    # Режим x защищает предыдущие результаты от перезаписи.
    with args.output.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=FIELDS)
        writer.writeheader()
        stream.flush()

        for size_mib in args.sizes_mib:
            # Данные создаются отдельно для каждого размера вне таймера.
            data = bytes(range(256)) * (size_mib * MIB // 256)

            for mode in args.modes:
                times = []
                count = args.warmups + args.repeats

                for index in range(count):
                    warmup = index < args.warmups
                    repeat = index - args.warmups + 1
                    label = "warmup" if warmup else f"repeat {repeat}"

                    # Новый случайный ключ для каждого шифрования.
                    # Счётчик nonce различается между повторами.
                    key = secrets.token_bytes(16)
                    iv = secrets.token_bytes(16)
                    nonce = index.to_bytes(12, "big")

                    print(
                        f"{mode.upper()} {size_mib} MiB {label}",
                        flush=True,
                    )

                    started = time.perf_counter()
                    encrypted = encrypt(mode, data, key, iv, nonce)
                    elapsed = time.perf_counter() - started

                    # Для GCM decrypt_detached проверяет тег.
                    verify(mode, encrypted, data, key, iv, nonce)
                    del encrypted

                    if elapsed <= 0:
                        raise RuntimeError("Некорректное время измерения.")

                    speed = size_mib / elapsed
                    print(
                        f"  {elapsed:.6f} s, {speed:.6f} MiB/s, verified",
                        flush=True,
                    )

                    if warmup:
                        continue

                    times.append(elapsed)
                    writer.writerow({
                        **metadata,
                        "record_type": "sample",
                        "mode": mode,
                        "input_bytes": len(data),
                        "repeat": repeat,
                        "seconds": f"{elapsed:.9f}",
                        "mib_per_second": f"{speed:.9f}",
                        "verified": "true",
                    })
                    stream.flush()

                median_seconds = statistics.median(times)
                median_speed = size_mib / median_seconds
                writer.writerow({
                    **metadata,
                    "record_type": "median",
                    "mode": mode,
                    "input_bytes": len(data),
                    "repeat": "",
                    "seconds": f"{median_seconds:.9f}",
                    "mib_per_second": f"{median_speed:.9f}",
                    "verified": "true",
                })
                stream.flush()
                print(
                    f"  median {median_speed:.6f} MiB/s",
                    flush=True,
                )

            del data

    print(f"CSV saved to {args.output}", flush=True)


if __name__ == "__main__":
    main()