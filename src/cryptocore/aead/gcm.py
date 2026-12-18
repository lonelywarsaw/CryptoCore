"""AES-128-GCM по NIST SP 800-38D.

Содержит GHASH, счётчик inc32 и интерфейсы сообщений в памяти.
Полный тег имеет длину 16 байт.
Постоянное время выполнения Python-реализации не гарантируется.
"""

from hmac import compare_digest
import io

from Crypto.Cipher import AES

from cryptocore import csprng
from cryptocore.aead import AuthenticationError


REDUCTION = 0xE1000000000000000000000000000000
MAX_TEXT_BYTES = (1 << 36) - 32
MAX_LENGTH_BYTES = (1 << 61) - 1


def xor_bytes(first: bytes, second: bytes) -> bytes:
    """Вернуть XOR до конца более короткого аргумента.

    Равенство размеров вызывающая сторона обеспечивает сама.
    """
    return bytes(
        left ^ right
        for left, right in zip(first, second)
    )


def multiply_gf(first: int, second: int) -> int:
    """Вернуть произведение двух 128-битных элементов поля GHASH.

    first и second должны быть неотрицательными числами меньше 2^128.
    Диапазоны явно не проверяются.
    Побитовая реализация используется для проверки табличной.
    """
    result = 0
    value = second

    for position in range(127, -1, -1):
        if (first >> position) & 1:
            result ^= value

        if value & 1:
            value = (value >> 1) ^ REDUCTION
        else:
            value >>= 1

    return result


def multiplication_table(hash_key: int):
    """Построить таблицы умножения на ключ GHASH.

    hash_key должен быть неотрицательным числом меньше 2^128.
    Возвращает кортеж из 16 кортежей по 256 произведений.
    Диапазон входа явно не проверяется.
    """
    basis = []
    value = hash_key

    for _ in range(128):
        basis.append(value)

        if value & 1:
            value = (value >> 1) ^ REDUCTION
        else:
            value >>= 1

    tables = []

    for position in range(16):
        row = [0] * 256

        for byte in range(1, 256):
            lowest = byte & -byte
            bit = lowest.bit_length() - 1

            row[byte] = (
                row[byte ^ lowest]
                ^ basis[position * 8 + 7 - bit]
            )

        tables.append(tuple(row))

    return tuple(tables)


class GHASH:
    """Инкрементальная обработка блоков GHASH.

    Неполный блок сохраняется до update или pad.
    GHASH сам по себе не является безопасной заменой MAC.
    """
    def __init__(self, hash_key: bytes):
        """Подготовить GHASH с 16-байтовым ключом.

        Неверная длина hash_key вызывает ValueError.
        """
        if len(hash_key) != 16:
            raise ValueError("GHASH требует ключ из 16 байт.")

        self._tables = multiplication_table(
            int.from_bytes(hash_key, "big")
        )
        self._value = 0
        self._buffer = b""

    def multiply(self, value: int) -> int:
        """Умножить 128-битное значение на ключ GHASH.

        Возвращает целое число, не изменяя состояние.
        Значение вне диапазона 128 бит вызывает OverflowError.
        """
        result = 0

        for position, byte in enumerate(
            value.to_bytes(16, "big")
        ):
            result ^= self._tables[position][byte]

        return result

    def _block(self, block: bytes) -> None:
        """Обработать один 16-байтовый блок и изменить состояние.

        Внутренний метод не проверяет размер блока.
        """
        self._value = self.multiply(
            self._value ^ int.from_bytes(block, "big")
        )

    def update(self, data: bytes) -> None:
        """Добавить байтовые данные и обработать полные блоки.

        data преобразуется через bytes.
        Неполный остаток сохраняется. Возвращает None.
        """
        data = self._buffer + bytes(data)
        end = len(data) - len(data) % 16

        for position in range(0, end, 16):
            self._block(data[position:position + 16])

        self._buffer = data[end:]

    def pad(self) -> None:
        """Дополнить неполный блок нулями и обработать его.

        Если остатка нет, состояние не меняется.
        Возвращает None.
        """
        if self._buffer:
            self._block(self._buffer.ljust(16, b"\x00"))
            self._buffer = b""

    def digest(self) -> bytes:
        """Вернуть 16 байт текущего состояния без его изменения.

        Наличие неполного блока вызывает ValueError.
        Метод не добавляет padding автоматически.
        """
        if self._buffer:
            raise ValueError("GHASH содержит неполный блок.")

        return self._value.to_bytes(16, "big")


def make_j0(hash_key: bytes, nonce: bytes) -> bytes:
    """Получить 16-байтовый начальный блок GCM.

    hash_key должен содержать 16 байт.
    nonce должен быть непустым и не длиннее MAX_LENGTH_BYTES.
    Недопустимая длина nonce вызывает ValueError.

    Для 12-байтового nonce используется прямое построение,
    иначе GHASH. На прямом пути длина hash_key не проверяется.
    """
    if not nonce:
        raise ValueError("Nonce не должен быть пустым.")

    if len(nonce) > MAX_LENGTH_BYTES:
        raise ValueError("Nonce слишком длинный.")

    if len(nonce) == 12:
        return nonce + b"\x00\x00\x00\x01"

    result = GHASH(hash_key)
    result.update(nonce)
    result.pad()
    result.update(
        b"\x00" * 8
        + (len(nonce) * 8).to_bytes(8, "big")
    )
    return result.digest()


class Counter:
    """Состояние CTR с увеличением младших 32 бит.

    Сохраняет неиспользованные байты гаммы между вызовами.
    Не обеспечивает аутентификацию.
    """

    def __init__(self, key: bytes, initial: bytes):
        """Создать счётчик из ключа AES и начального блока.

        initial должен содержать 16 байт, иначе ValueError.
        Допустимость key проверяется конструктором AES.
        Младшие 32 бита увеличиваются перед первым блоком гаммы.
        """
        if len(initial) != 16:
            raise ValueError("Начальный блок должен содержать 16 байт.")

        self._aes = AES.new(key, AES.MODE_ECB)
        self._prefix = initial[:12]
        self._counter = int.from_bytes(initial[12:], "big")
        self._pending = b""
        self._blocks = 0

    def transform(self, data: bytes) -> bytes:
        """Преобразовать данные и вернуть bytes той же длины.

        Последовательные вызовы продолжают один поток гаммы.
        При попытке превысить 2^32 минус 2 блока вызывает ValueError.
        После ошибки контекст следует отбросить.
        """
        output = bytearray()
        position = 0

        while position < len(data):
            if not self._pending:
                if self._blocks >= (1 << 32) - 2:
                    raise ValueError("Превышен лимит блоков CTR.")

                self._counter = (
                    self._counter + 1
                ) & 0xFFFFFFFF

                self._pending = self._aes.encrypt(
                    self._prefix
                    + self._counter.to_bytes(4, "big")
                )
                self._blocks += 1

            size = min(
                len(self._pending),
                len(data) - position,
            )

            output.extend(
                xor_bytes(
                    data[position:position + size],
                    self._pending[:size],
                )
            )

            self._pending = self._pending[size:]
            position += size

        return bytes(output)


class GCMContext:
    """Потоковый контекст аутентификации одного сообщения GCM.

    counter предоставляет преобразование CTR.
    update принимает шифртекст, tag завершает контекст.
    """

    tag_size = 16

    def __init__(self, key: bytes, nonce: bytes, aad_stream):
        """Подготовить GCM и прочитать AAD из бинарного потока.

        key должен содержать 16 байт, nonce должен быть непустым.
        aad_stream читается с текущей позиции порциями по 8192 байта
        и не закрывается.

        Недопустимые размеры и превышение лимита AAD вызывают
        ValueError. Ошибки чтения передаются вызывающей стороне.
        """
        if len(key) != 16:
            raise ValueError("AES-128 требует ключ из 16 байт.")

        self._aes = AES.new(key, AES.MODE_ECB)
        hash_key = self._aes.encrypt(b"\x00" * 16)

        self._j0 = make_j0(hash_key, nonce)
        self.counter = Counter(key, self._j0)
        self._ghash = GHASH(hash_key)

        self._aad_length = 0
        self._text_length = 0
        self._finished = False

        while True:
            chunk = aad_stream.read(8192)

            if not chunk:
                break

            self._aad_length += len(chunk)

            if self._aad_length > MAX_LENGTH_BYTES:
                raise ValueError("AAD слишком длинный.")

            self._ghash.update(chunk)

        self._ghash.pad()

    def update(self, ciphertext: bytes) -> None:
        """Добавить шифртекст в GHASH и вернуть None.

        Превышение MAX_TEXT_BYTES или завершённый контекст
        вызывает ValueError. После ошибки контекст следует отбросить.
        """
        if self._finished:
            raise ValueError("Контекст GCM уже завершён.")

        self._text_length += len(ciphertext)

        if self._text_length > MAX_TEXT_BYTES:
            raise ValueError("Превышен лимит длины GCM.")

        self._ghash.update(ciphertext)

    def tag(self) -> bytes:
        """Завершить контекст и вернуть полный 16-байтовый тег.

        Повторный вызов вызывает ValueError.
        После завершения update также запрещён.
        """
        if self._finished:
            raise ValueError("Контекст GCM уже завершён.")

        self._finished = True
        self._ghash.pad()
        self._ghash.update(
            (self._aad_length * 8).to_bytes(8, "big")
            + (self._text_length * 8).to_bytes(8, "big")
        )

        return xor_bytes(
            self._aes.encrypt(self._j0),
            self._ghash.digest(),
        )


class GCM:
    """AES-128-GCM для сообщений целиком в памяти.

    Объект хранит один nonce и не обновляет его при шифровании.
    Для каждого нового сообщения создавайте новый объект
    с новым nonce. Повторение nonce под одним ключом недопустимо.
    """

    def __init__(self, key: bytes, nonce=None):
        """Создать объект с ключом AES-128 и nonce.

        key преобразуется через bytes и должен содержать 16 байт.
        Если nonce не задан, генерируются случайные 12 байт.
        Явно переданный nonce преобразуется через bytes.

        Неверная длина ключа или пустой nonce вызывает ValueError.
        Ошибки CSPRNG передаются вызывающей стороне.
        """
        self.key = bytes(key)

        if len(self.key) != 16:
            raise ValueError("AES-128 требует ключ из 16 байт.")

        self.nonce = (
            csprng.generate_random_bytes(12)
            if nonce is None
            else bytes(nonce)
        )

        if not self.nonce:
            raise ValueError("Nonce не должен быть пустым.")

    def encrypt_detached(
        self,
        plaintext: bytes,
        aad: bytes = b"",
    ):
        """Вернуть пару из шифртекста и 16-байтового тега.

        plaintext содержит открытый текст, aad содержит
        дополнительные аутентифицируемые байты.
        AAD не включается в шифртекст.

        Превышение ограничений GCM вызывает ValueError.
        Повторно использовать nonce для нового сообщения нельзя.
        """
        context = GCMContext(
            self.key,
            self.nonce,
            io.BytesIO(aad),
        )

        ciphertext = context.counter.transform(plaintext)
        context.update(ciphertext)

        return ciphertext, context.tag()

    def decrypt_detached(
        self,
        ciphertext: bytes,
        tag: bytes,
        aad: bytes = b"",
    ) -> bytes:
        """Проверить полный тег и вернуть открытый текст.

        ciphertext, tag и aad передаются отдельно.
        При несовпадении тега вызывает AuthenticationError.
        Открытый текст вычисляется только после проверки.
        Превышение ограничений GCM вызывает ValueError.
        """
        context = GCMContext(
            self.key,
            self.nonce,
            io.BytesIO(aad),
        )
        context.update(ciphertext)

        if not compare_digest(context.tag(), tag):
            raise AuthenticationError(
                "Authentication failed: неверный ключ, "
                "AAD или изменённые данные."
            )

        return context.counter.transform(ciphertext)

    def encrypt(
        self,
        plaintext: bytes,
        aad: bytes = b"",
    ) -> bytes:
        """Вернуть контейнер nonce, шифртекст и полный тег.

        plaintext содержит открытый текст, aad передаётся отдельно
        и в контейнер не включается.
        Nonce объекта должен содержать 12 байт, иначе ValueError.

        Формат результата имеет вид nonce[12] || ciphertext || tag[16].
        Для нового сообщения нужен новый объект с новым nonce.
        """
        if len(self.nonce) != 12:
            raise ValueError(
                "Для формата nonce || ciphertext || tag "
                "требуется nonce из 12 байт."
            )

        ciphertext, tag = self.encrypt_detached(plaintext, aad)
        return self.nonce + ciphertext + tag

    def decrypt(
        self,
        data: bytes,
        aad: bytes = b"",
    ) -> bytes:
        """Проверить контейнер и вернуть открытый текст.

        data имеет формат nonce[12] || ciphertext || tag[16].
        aad должен совпадать с AAD при шифровании.
        Nonce берётся из контейнера, а не из текущего объекта.

        Короткий контейнер или неверный тег вызывает
        AuthenticationError. Открытый текст до проверки
        не вычисляется.
        """
        if len(data) < 28:
            raise AuthenticationError("Слишком короткий GCM-файл.")

        result = GCM(self.key, data[:12])

        return result.decrypt_detached(
            data[12:-16],
            data[-16:],
            aad,
        )