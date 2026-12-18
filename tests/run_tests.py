"""Запуск всех автоматических unittest-тестов проекта."""

import argparse
from pathlib import Path
import sys
import unittest


PROJECT_ROOT = Path(__file__).resolve().parents[1]
TEST_DIRECTORY = PROJECT_ROOT / "tests"


def run_all_tests(pattern: str = "test_*.py", verbosity: int = 2) -> bool:
    """Найти тесты и вернуть признак успешного выполнения."""

    loader = unittest.TestLoader()
    suite = loader.discover(
        start_dir=str(TEST_DIRECTORY),
        pattern=pattern,
        top_level_dir=str(TEST_DIRECTORY),
    )

    if suite.countTestCases() == 0:
        print(
            "Ошибка: не найдено ни одного теста.",
            file=sys.stderr,
        )
        return False

    runner = unittest.TextTestRunner(verbosity=verbosity)
    result = runner.run(suite)

    return result.wasSuccessful()


def main(argv=None) -> int:
    """Обработать аргументы и вернуть код завершения."""

    parser = argparse.ArgumentParser(
        description="Запуск автоматических тестов CryptoCore."
    )
    parser.add_argument(
        "--pattern",
        default="test_*.py",
        help="Шаблон имён тестовых файлов.",
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Сократить подробность вывода.",
    )
    args = parser.parse_args(argv)

    success = run_all_tests(
        pattern=args.pattern,
        verbosity=1 if args.quiet else 2,
    )

    return 0 if success else 1


if __name__ == "__main__":
    sys.exit(main())