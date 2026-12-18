# Документация API CryptoCore

## Версия и совместимость

Документация описывает CryptoCore версии 0.2.0.

Поддерживается Python 3.9 и новее. Для AES используется блочный примитив из PyCryptodome. Режимы шифрования, хеш-функции и конструкции получения ключей реализованы в проекте.

Здесь приведены программные интерфейсы библиотеки. Командная строка описана в [руководстве пользователя](USERGUIDE.md).

Криптографические функции принимают ключи и данные в байтах. Строковые hex-параметры CLI не являются форматом программного API, кроме явно описанных случаев.

Реализация не проходила независимый аудит. Постоянное время выполнения и гарантированное стирание секретов из памяти Python не заявляются.

## Границы программного интерфейса

Основной библиотечный API включает функции режимов AES, хешеры, MAC, KDF и файловые операции AEAD.

Низкоуровневые компоненты GHASH и криптографических контекстов описаны отдельно. Их использование требует соблюдения порядка операций и ограничений безопасности.

Модули `cli`, `aead_cli`, `digest_cli` и `derive_cli` реализуют командную строку. Их функции разбора аргументов и маршрутизации являются служебными интерфейсами, а не стабильным библиотечным API. Пользовательский контракт CLI описан в руководстве пользователя.

Служебные функции проверяются непосредственно или через сценарии CLI. Отсутствие начального подчёркивания в имени само по себе не означает обещания совместимости такого интерфейса между версиями.

## Структура модулей

| Модуль | Назначение |
|---|---|
| `cryptocore.modes.ecb` | AES-128-ECB и PKCS#7 |
| `cryptocore.modes.cbc` | AES-128-CBC |
| `cryptocore.modes.streaming` | CFB128, OFB и обычный CTR |
| `cryptocore.hashes` | Файловое и потоковое хеширование |
| `cryptocore.hashes.sha256` | SHA-256 |
| `cryptocore.hashes.sha3_256` | SHA3-256 и Keccak-f |
| `cryptocore.mac` | Файловые и потоковые MAC |
| `cryptocore.mac.hmac` | HMAC-SHA256 |
| `cryptocore.mac.cmac` | AES-128-CMAC |
| `cryptocore.aead` | Исключение аутентификации |
| `cryptocore.aead.gcm` | GCM и его составные части |
| `cryptocore.aead.etm` | Контекст Encrypt-then-MAC |
| `cryptocore.aead.files` | Потоковые файловые операции AEAD |
| `cryptocore.kdf` | Экспорт функций получения ключей |
| `cryptocore.kdf.pbkdf2` | PBKDF2-HMAC-SHA256 |
| `cryptocore.kdf.hkdf` | Иерархия ключей со счётчиком |
| `cryptocore.csprng` | Случайные байты от ОС |
| `cryptocore.file_io` | Чтение и запись файлов целиком |

Отдельного модуля `cryptocore.aes` нет. AES-ECB из PyCryptodome используется внутри реализаций режимов.

GCM находится в `cryptocore.aead.gcm`. Хеш-функции находятся в `cryptocore.hashes`.

## Связи между компонентами

```text
cli
├── обычные режимы
│   ├── ECB / CBC / CFB128 / OFB / CTR
│   └── AES-ECB из PyCryptodome
├── aead_cli
│   └── файловый AEAD
│       ├── GCM → CTR inc32 + GHASH + AES-ECB
│       └── ETM → CTR inc32 + HMAC-SHA256
├── digest_cli
│   ├── SHA256 / SHA3_256
│   └── HMAC / CMAC
└── derive_cli
    └── PBKDF2 → HMAC → SHA256

HMAC → SHA256
CMAC → AES-ECB
Иерархия ключей → HMAC → SHA256
Генерация ключей, IV, nonce и salt → csprng → os.urandom
```

```mermaid
flowchart TD
    CLI["cryptocore.cli"] --> MODES["ECB / CBC / CFB128 / OFB / CTR"]
    CLI --> AEADCLI["aead_cli"]
    CLI --> DGST["digest_cli"]
    CLI --> DERIVE["derive_cli"]

    MODES --> AES["AES-ECB из PyCryptodome"]
    AEADCLI --> FILES["aead.files"]
    FILES --> GCM["GCMContext"]
    FILES --> ETM["ETMContext"]

    GCM --> GHASH["GHASH"]
    GCM --> COUNTER["CTR inc32"]
    GCM --> AES
    ETM --> COUNTER
    ETM --> HMAC["HMAC-SHA256"]
    COUNTER --> AES

    DGST --> HASHES["SHA256 / SHA3_256"]
    DGST --> HMAC
    DGST --> CMAC["AES-128-CMAC"]
    CMAC --> AES

    DERIVE --> PBKDF2["PBKDF2-HMAC-SHA256"]
    PBKDF2 --> HMAC
    HIERARCHY["derive_key"] --> HMAC
    HMAC --> SHA256["SHA256"]

    CLI --> RANDOM["csprng"]
    AEADCLI --> RANDOM
    DERIVE --> RANDOM
    FILES --> RANDOM
    RANDOM --> OS["os.urandom"]
```

Диаграмма показывает основные зависимости, а не все импорты исходников. Интерфейс GCM для сообщений в памяти также использует CSPRNG, если nonce не передан явно.

## Общие соглашения

Размеры ключей и данных указываются в байтах, если не написано иное.

Обычные функции режимов работают с данными в памяти. Они не добавляют файловые заголовки и не генерируют IV.

Для ECB и CBC применяется PKCS#7. Для CFB128, OFB и CTR дополнение отсутствует.

ECB, CBC, CFB128, OFB и CTR не аутентифицируют данные. Успешное выполнение не подтверждает подлинность сообщения.

Пути файлов могут вызывать исключения файловой системы. Они не преобразуются в коды завершения внутри библиотечных функций.

Имена, начинающиеся с `_`, обозначают внутренние детали реализации. Их прямое использование не является стабильным контрактом.

## Модуль cryptocore.modes.ecb

### Шифрование

```python
encrypt(data: bytes, key: bytes) -> bytes
```

Шифрует данные AES-128-ECB после добавления PKCS#7.

`data` содержит открытый текст произвольной длины. `key` должен содержать ровно 16 байт.

Возвращает шифртекст длиной, кратной 16 байтам. Даже для пустого ввода создаётся один блок.

Вызывает `ValueError` при неверной длине ключа.

```python
from cryptocore.modes.ecb import encrypt

ciphertext = encrypt(b"example", b"K" * 16)
```

ECB раскрывает повторяющиеся блоки. Для нового файлового шифрования используйте аутентифицированный режим.

### Расшифрование

```python
decrypt(data: bytes, key: bytes) -> bytes
```

Расшифровывает AES-128-ECB и удаляет PKCS#7.

`data` должен быть непустым и иметь длину, кратную 16. `key` должен содержать ровно 16 байт.

Возвращает открытый текст без дополнения.

Вызывает `ValueError` при неверном ключевом размере, неподходящей длине шифртекста или некорректном padding.

```python
from cryptocore.modes.ecb import decrypt, encrypt

key = b"K" * 16
restored = decrypt(encrypt(b"example", key), key)
assert restored == b"example"
```

Корректный padding не является проверкой подлинности.

### Вспомогательные функции

```python
validate_key(key: bytes) -> None
add_padding(data: bytes) -> bytes
remove_padding(data: bytes) -> bytes
```

`validate_key` проверяет длину ключа AES-128. При длине, отличной от 16, вызывает `ValueError`.

`add_padding` добавляет PKCS#7 до следующей границы 16 байт. Если ввод уже выровнен, добавляет полный блок.

`remove_padding` удаляет PKCS#7. Вызывает `ValueError` для пустого ввода, невыровненной длины или неверных байтов дополнения.

```python
from cryptocore.modes.ecb import (
    add_padding,
    remove_padding,
    validate_key,
)

validate_key(b"K" * 16)
assert remove_padding(add_padding(b"example")) == b"example"
```

## Модуль cryptocore.modes.cbc

### Шифрование и расшифрование

```python
encrypt(data: bytes, key: bytes, iv: bytes) -> bytes
decrypt(data: bytes, key: bytes, iv: bytes) -> bytes
```

`encrypt` шифрует AES-128-CBC с PKCS#7. `decrypt` выполняет обратное преобразование и удаляет дополнение.

`key` и `iv` должны содержать по 16 байт. Шифртекст для `decrypt` должен быть непустым и иметь длину, кратную 16.

Возвращают преобразованные данные. IV в результат `encrypt` не добавляется.

Вызывают `ValueError` при неверных размерах ключа или IV. `decrypt` также вызывает `ValueError` при неверной длине шифртекста или padding.

```python
from cryptocore.csprng import generate_random_bytes
from cryptocore.modes.cbc import decrypt, encrypt

key = generate_random_bytes(16)
iv = generate_random_bytes(16)

ciphertext = encrypt(b"example", key, iv)
assert decrypt(ciphertext, key, iv) == b"example"
```

Для каждого нового CBC-сообщения используйте новый непредсказуемый IV. CBC самостоятельно не защищает от подмены.

### Вспомогательные функции

```python
validate_iv(iv: bytes) -> None
xor_blocks(first: bytes, second: bytes) -> bytes
```

`validate_iv` проверяет длину IV и вызывает `ValueError`, если она отличается от 16.

`xor_blocks` возвращает побайтовый XOR. Длина результата равна длине более короткого аргумента, поэтому равенство размеров вызывающая сторона обеспечивает сама.

```python
from cryptocore.modes.cbc import validate_iv, xor_blocks

validate_iv(b"I" * 16)
assert xor_blocks(b"\x01", b"\x03") == b"\x02"
```

## Модуль cryptocore.modes.streaming

Название модуля обозначает режимы без дополнения. Его функции не являются файловыми потоковыми интерфейсами и возвращают весь результат в памяти.

### CFB128

```python
cfb_encrypt(data: bytes, key: bytes, iv: bytes) -> bytes
cfb_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes
```

Шифруют и расшифровывают AES-128-CFB с размером обратной связи 128 бит.

`data` может иметь произвольную длину. `key` и `iv` должны содержать по 16 байт.

Возвращают результат той же длины, что и вход. Пустой ввод даёт пустой результат.

Вызывают `ValueError` при неверной длине ключа или IV.

```python
from cryptocore.csprng import generate_random_bytes
from cryptocore.modes.streaming import cfb_decrypt, cfb_encrypt

key = generate_random_bytes(16)
iv = generate_random_bytes(16)

ciphertext = cfb_encrypt(b"example", key, iv)
assert cfb_decrypt(ciphertext, key, iv) == b"example"
```

Для нового сообщения используйте новый непредсказуемый IV.

### OFB

```python
ofb_crypt(data: bytes, key: bytes, iv: bytes) -> bytes
```

Выполняет шифрование или расшифрование AES-128-OFB.

`key` и `iv` должны содержать по 16 байт. Вход может иметь произвольную длину.

Возвращает байты той же длины, что и вход. Вызывает `ValueError` при неверном размере ключа или IV.

```python
from cryptocore.csprng import generate_random_bytes
from cryptocore.modes.streaming import ofb_crypt

key = generate_random_bytes(16)
iv = generate_random_bytes(16)

ciphertext = ofb_crypt(b"example", key, iv)
assert ofb_crypt(ciphertext, key, iv) == b"example"
```

Повторять IV с одним ключом нельзя.

### CTR

```python
ctr_crypt(data: bytes, key: bytes, iv: bytes) -> bytes
```

Выполняет шифрование или расшифрование AES-128-CTR.

`key` и `iv` должны содержать по 16 байт. IV интерпретируется как начальное значение 128-битного счётчика в big-endian.

Возвращает результат той же длины, что и вход. Вызывает `ValueError` при неверном размере ключа или IV.

```python
from cryptocore.csprng import generate_random_bytes
from cryptocore.modes.streaming import ctr_crypt

key = generate_random_bytes(16)
iv = generate_random_bytes(16)

ciphertext = ctr_crypt(b"example", key, iv)
assert ctr_crypt(ciphertext, key, iv) == b"example"
```

Счётчик увеличивается по модулю 2^128. Вызывающая сторона обязана исключить повторение блоков счётчика под одним ключом, включая пересечение диапазонов разных сообщений.

### Вспомогательные функции

```python
validate_iv(iv: bytes) -> None
xor_bytes(first: bytes, second: bytes) -> bytes
```

`validate_iv` вызывает `ValueError`, если длина IV отличается от 16.

`xor_bytes` возвращает XOR до конца более короткого аргумента. Размеры самостоятельно не проверяются.

```python
from cryptocore.modes.streaming import validate_iv, xor_bytes

validate_iv(b"I" * 16)
assert xor_bytes(b"\x01", b"\x03") == b"\x02"
```

## Модуль cryptocore.hashes

### Создание хешера

```python
create_hasher(algorithm: str) -> SHA256 | SHA3_256
```

Создаёт новый объект для `sha256` или `sha3-256`.

Возвращает экземпляр соответствующего класса. При неизвестном названии вызывает `ValueError`.

Обозначение объединения типов в этой документации не требует синтаксиса Python 3.10 в исходниках проекта.

```python
from cryptocore.hashes import create_hasher

hasher = create_hasher("sha256")
hasher.update(b"example")
digest_hex = hasher.hexdigest()
```

### Потоковое хеширование

```python
hash_stream(stream: BinaryIO, algorithm: str) -> str
```

Читает бинарный поток с текущей позиции порциями по 8192 байта до конца. Сам поток не закрывает.

Возвращает hex-хеш в нижнем регистре длиной 64 символа.

Вызывает `ValueError` при неизвестном алгоритме. Ошибки чтения передаются вызывающей стороне.

```python
import io
from cryptocore.hashes import hash_stream

digest_hex = hash_stream(io.BytesIO(b"example"), "sha256")
```

### Хеширование файла

```python
hash_file(path: str | PathLike, algorithm: str) -> str
```

Открывает файл в бинарном режиме, вычисляет хеш и закрывает файл.

Возвращает 64-символьную hex-строку. Возможны `ValueError` для неизвестного алгоритма и `OSError` для ошибок файловой системы.

```python
from cryptocore.hashes import hash_file

digest_hex = hash_file("document.bin", "sha3-256")
```

Хеш не подтверждает подлинность данных без доверенного эталона.

## Классы SHA256 и SHA3_256

```python
SHA256(data: bytes = b"")
SHA3_256(data: bytes = b"")
```

Классы находятся в `cryptocore.hashes.sha256` и `cryptocore.hashes.sha3_256`. Также экспортируются из `cryptocore.hashes`.

Начальные данные необязательны. Для штатного использования передавайте байтовые данные.

У обоих классов `digest_size` равен 32. Размер блока SHA256 равен 64 байтам, SHA3_256 равен 136 байтам.

### Методы

```python
update(data: bytes) -> Self
copy() -> Self
digest() -> bytes
hexdigest() -> str
```

`update` добавляет данные и возвращает текущий объект. Принимает `bytes`, `bytearray` и `memoryview`; иначе вызывает `TypeError`.

`copy` возвращает независимую копию состояния.

`digest` возвращает 32 байта и не изменяет текущий объект. `hexdigest` возвращает 64 hex-символа в нижнем регистре.

SHA256 вызывает `ValueError`, если суммарная длина сообщения достигает 2^64 бит. Для SHA3_256 аналогичная программная проверка длины не установлена.

Обозначение `Self` описывает возврат экземпляра того же класса и не требует импорта `typing.Self` в Python 3.9.

```python
from cryptocore.hashes import SHA256, SHA3_256

for constructor in (SHA256, SHA3_256):
    hasher = constructor(b"first")
    branch = hasher.copy()

    hasher.update(b"-one")
    branch.update(b"-two")

    assert hasher.digest() != branch.digest()
    assert len(hasher.digest()) == 32
```

### Низкоуровневые функции SHA256

```python
rotate_right(value: int, count: int) -> int
```

Выполняет циклический сдвиг 32-битного слова вправо. Для штатного применения используйте неотрицательное 32-битное значение и число сдвига от 0 до 31.

Возвращает число в диапазоне от 0 до 2^32 − 1. Явной проверки диапазонов нет; некорректные типы или отрицательные сдвиги могут приводить к исключениям Python.

```python
from cryptocore.hashes.sha256 import rotate_right

assert rotate_right(1, 1) == 0x80000000
```

### Низкоуровневые функции SHA3_256

```python
rotate_left(value: int, count: int) -> int
keccak_f(state: list[int]) -> None
```

`rotate_left` выполняет циклический сдвиг 64-битного слова влево. Для штатного применения используйте неотрицательное 64-битное значение и число сдвига от 0 до 63.

`keccak_f` выполняет Keccak-f[1600] и изменяет переданный список из 25 неотрицательных 64-битных слов. Результат отдельно не возвращается.

Явной проверки структуры состояния нет. Неподходящие типы или размеры могут приводить к `TypeError`, `ValueError` или `IndexError`.

```python
from cryptocore.hashes.sha3_256 import keccak_f, rotate_left

assert rotate_left(1, 1) == 2

state = [0] * 25
keccak_f(state)
assert len(state) == 25
```

Эти функции являются деталями построения хеш-функций. Их не следует использовать как самостоятельные схемы защиты данных.

## Модуль cryptocore.csprng

### Случайные байты

```python
generate_random_bytes(num_bytes: int) -> bytes
```

Получает случайные байты через `os.urandom`.

`num_bytes` должен быть неотрицательным целым числом. Значения `bool` не принимаются.

Возвращает ровно запрошенное число байтов. Для нуля возвращает пустые байты.

| Исключение | Условие |
|---|---|
| `TypeError` | Размер не является целым числом или является `bool` |
| `ValueError` | Отрицательный размер |
| `RandomSourceError` | Сбой источника ОС или неверная длина ответа |

```python
from cryptocore.csprng import generate_random_bytes

key = generate_random_bytes(16)
salt = generate_random_bytes(16)

assert len(key) == 16
assert len(salt) == 16
```

Функция не переключается на незащищённый генератор при сбое.

### Исключение источника случайности

```python
class RandomSourceError(RuntimeError)
```

Обозначает невозможность получить корректный ответ от источника случайности.

```python
from cryptocore.csprng import (
    RandomSourceError,
    generate_random_bytes,
)

try:
    key = generate_random_bytes(16)
except RandomSourceError:
    raise SystemExit("Операция отменена")
```

## Модуль cryptocore.file_io

```python
read_file(path: str) -> bytes
write_file(path: str, data: bytes) -> None
```

`read_file` открывает файл в бинарном режиме и возвращает всё содержимое. Потребление памяти растёт с размером файла.

`write_file` записывает байты в бинарном режиме. Существующий файл обрезается при открытии; атомарная запись этим интерфейсом не обеспечивается.

Обе функции закрывают файл после операции и передают ошибки файловой системы как `OSError` или его подклассы.

```python
from cryptocore.file_io import read_file, write_file

write_file("example.bin", b"example")
assert read_file("example.bin") == b"example"
```

Для больших файлов используйте специализированные потоковые интерфейсы. Для секретных данных вызывающая сторона должна обеспечить подходящие права доступа.

## Модуль cryptocore.mac

### Создание объекта MAC

```python
create_mac(kind: str, key: bytes) -> Union[HMAC, CMAC]
```

Создаёт новый объект MAC. Поддерживаемые значения `kind` – `hmac` и `cmac`.

Для HMAC используется SHA256. CMAC требует ключ AES-128 длиной 16 байт.

Возвращает объект соответствующего класса. При неизвестном виде MAC вызывает `ValueError`. Ошибки ключа передаются из конструктора класса.

```python
from cryptocore.mac import create_mac

mac = create_mac("hmac", b"K" * 32)
mac.update(b"example")
tag = mac.digest()
```

### Потоковый MAC

```python
mac_stream(stream: BinaryIO, kind: str, key: bytes) -> bytes
```

Читает бинарный поток с текущей позиции порциями по 8192 байта до конца. Сам поток не закрывает.

Возвращает 32 байта для HMAC или 16 байт для CMAC.

Возможны исключения конструктора MAC и ошибки чтения потока.

```python
import io
from cryptocore.mac import mac_stream

tag = mac_stream(io.BytesIO(b"example"), "hmac", b"K" * 32)
assert len(tag) == 32
```

### MAC файла

```python
mac_file(path: Union[str, PathLike], kind: str, key: bytes) -> bytes
```

Открывает файл в бинарном режиме, вычисляет MAC и закрывает файл.

Возвращает бинарный тег. Ошибки файловой системы передаются как `OSError` или его подклассы.

```python
from cryptocore.mac import mac_file

tag = mac_file("document.bin", "cmac", b"K" * 16)
```

MAC не обеспечивает конфиденциальность. Любой владелец общего секретного ключа может создать корректный тег.

## Класс cryptocore.mac.hmac.HMAC

```python
HMAC(key: bytes, hash_function: str = "sha256")
```

Реализует HMAC-SHA256 на собственной SHA256.

Ключ принимает типы `bytes`, `bytearray` и `memoryview`. Ключи длиннее 64 байт предварительно хешируются, остальные дополняются нулями до размера блока.

`hash_function` должен быть равен `sha256`.

Вызывает `TypeError` для неподходящего типа ключа и `ValueError` для неподдерживаемой хеш-функции.

Атрибут `block_size` равен 64, `digest_size` равен 32.

### Методы

```python
update(data: bytes) -> HMAC
copy() -> HMAC
digest() -> bytes
hexdigest() -> str
verify(expected: bytes) -> bool
compute(message: bytes) -> str
```

`update` добавляет данные и возвращает текущий объект. Допускает байтовые типы, поддерживаемые SHA256; для других типов вызывает `TypeError`.

`copy` возвращает независимую копию состояния.

`digest` возвращает полный 32-байтовый тег без изменения текущего объекта. `hexdigest` возвращает 64 hex-символа в нижнем регистре.

`verify` сравнивает текущий бинарный тег с `expected` через `compare_digest`. При несовпадении возвращает `False`, а не возбуждает исключение аутентификации. Некорректный тип аргумента может вызвать `TypeError`.

`compute` вычисляет hex-тег для текущего состояния с дополнительно добавленным `message`, не изменяя исходный объект.

```python
from cryptocore.mac.hmac import HMAC

key = b"K" * 32
mac = HMAC(key)
mac.update(b"first")

branch = mac.copy()
branch.update(b"-second")

assert mac.verify(mac.digest())
assert not mac.verify(branch.digest())
assert mac.compute(b"-second") == branch.hexdigest()
```

Для новых применений используйте случайный секретный ключ достаточной длины. Усечение тега метод `verify` не выполняет.

## Класс cryptocore.mac.cmac.CMAC

```python
CMAC(key: bytes)
```

Реализует AES-128-CMAC по NIST SP 800-38B. Для шифрования блоков используется AES-ECB из PyCryptodome.

Ключ должен содержать 16 байт. Принимаются `bytes`, `bytearray` и `memoryview`.

Вызывает `TypeError` для неподходящего типа ключа и `ValueError` для неверной длины.

Атрибуты `block_size` и `digest_size` равны 16.

### Методы

```python
update(data: bytes) -> CMAC
copy() -> CMAC
digest() -> bytes
hexdigest() -> str
verify(expected: bytes) -> bool
compute(message: bytes) -> str
```

`update` добавляет байтовые данные и возвращает текущий объект. Неподходящий тип вызывает `TypeError`.

`copy` возвращает независимую копию состояния.

`digest` возвращает полный 16-байтовый тег. `hexdigest` возвращает 32 hex-символа. Оба метода сохраняют текущее состояние.

`verify` сравнивает бинарный тег через `compare_digest` и возвращает `bool`. Неподходящий тип может вызвать `TypeError`.

`compute` возвращает hex-тег для текущего состояния с добавленным сообщением, не изменяя исходный объект.

```python
from cryptocore.mac.cmac import CMAC

mac = CMAC(b"K" * 16)
mac.update(b"example")

assert len(mac.digest()) == 16
assert mac.verify(mac.digest())
```

Для шифрования и CMAC используйте разные ключи.

### Вспомогательные функции CMAC

```python
xor_blocks(first: bytes, second: bytes) -> bytes
double_block(block: bytes) -> bytes
```

`xor_blocks` возвращает XOR до конца более короткого аргумента. Размеры самостоятельно не проверяются.

`double_block` выполняет операцию удвоения 128-битного блока в поле CMAC с редукцией через `0x87`. Для штатного использования передавайте 16 байт. Возвращает 16 байт.

Входные размеры `double_block` явно не проверяются. Использование неподходящих данных находится вне контракта функции.

```python
from cryptocore.mac.cmac import double_block, xor_blocks

assert xor_blocks(b"\x01", b"\x03") == b"\x02"
assert double_block(b"\x00" * 16) == b"\x00" * 16
```

## Модуль cryptocore.aead

```python
class AuthenticationError(ValueError)
```

Исключение означает невозможность подтвердить подлинность AEAD-сообщения.

Причиной может быть неверный ключ, несовпадение AAD, повреждение контейнера или неполный тег.

```python
from cryptocore.aead import AuthenticationError
from cryptocore.aead.gcm import GCM

try:
    plaintext = GCM(b"K" * 16).decrypt(b"invalid")
except AuthenticationError:
    plaintext = None
```

Отказ нельзя обходить выдачей неподтверждённого открытого текста.

## Класс cryptocore.aead.gcm.GCM

```python
GCM(key: bytes, nonce: Optional[bytes] = None)
```

Предоставляет AES-128-GCM для сообщений в памяти.

Ключ преобразуется в `bytes` и должен содержать 16 байт. Если nonce не задан, создаются случайные 12 байт через CSPRNG проекта.

Явно заданный nonce должен быть непустым. Нестандартные длины обрабатываются в detached-интерфейсе через GHASH.

Неверная длина ключа и пустой nonce вызывают `ValueError`. Ошибка генератора может вызвать `RandomSourceError`.

Атрибуты `key` и `nonce` содержат соответствующие байты.

### Detached-интерфейс

```python
encrypt_detached(
    plaintext: bytes,
    aad: bytes = b"",
) -> Tuple[bytes, bytes]

decrypt_detached(
    ciphertext: bytes,
    tag: bytes,
    aad: bytes = b"",
) -> bytes
```

`encrypt_detached` возвращает пару из шифртекста и полного 16-байтового тега.

`decrypt_detached` сначала проверяет тег, затем восстанавливает открытый текст. При отказе вызывает `AuthenticationError`.

AAD аутентифицируется, но не шифруется. Его нужно передать одинаковым в обоих направлениях.

При превышении ограничений длины вызывается `ValueError`.

```python
from cryptocore.csprng import generate_random_bytes
from cryptocore.aead.gcm import GCM

key = generate_random_bytes(16)
sender = GCM(key)

ciphertext, tag = sender.encrypt_detached(
    b"example",
    b"header",
)

receiver = GCM(key, sender.nonce)
assert receiver.decrypt_detached(
    ciphertext,
    tag,
    b"header",
) == b"example"
```

### Контейнер в памяти

```python
encrypt(plaintext: bytes, aad: bytes = b"") -> bytes
decrypt(data: bytes, aad: bytes = b"") -> bytes
```

`encrypt` возвращает контейнер следующего формата.

```text
nonce[12] || ciphertext || tag[16]
```

Для этого метода nonce объекта должен иметь длину 12 байт. Иначе вызывается `ValueError`.

`decrypt` читает nonce из контейнера. Nonce текущего объекта для расшифрования контейнера не используется.

Контейнер короче 28 байт или неверный тег вызывают `AuthenticationError`.

```python
from cryptocore.csprng import generate_random_bytes
from cryptocore.aead.gcm import GCM

key = generate_random_bytes(16)
sender = GCM(key)
container = sender.encrypt(b"example", b"header")

receiver = GCM(key)
assert receiver.decrypt(container, b"header") == b"example"
```

Объект не генерирует новый nonce при каждом вызове `encrypt`. Создавайте новый объект для каждого нового сообщения.

Повторное шифрование разных сообщений одним объектом повторяет nonce и нарушает безопасность GCM.

## Низкоуровневый интерфейс GCM

Эти компоненты используются при построении файлового AEAD. Неправильная последовательность операций может нарушить безопасность.

### Побайтовый XOR и умножение

```python
xor_bytes(first: bytes, second: bytes) -> bytes
multiply_gf(first: int, second: int) -> int
multiplication_table(hash_key: int) -> Tuple[Tuple[int, ...], ...]
```

`xor_bytes` возвращает XOR до конца более короткого аргумента.

`multiply_gf` выполняет умножение 128-битных элементов поля GHASH. Входы должны быть неотрицательными числами меньше 2^128.

`multiplication_table` принимает 128-битный ключ GHASH и возвращает 16 таблиц по 256 произведений для байтовых позиций.

Диапазоны входов явно не проверяются. Вызовы с неподходящими типами могут приводить к исключениям Python.

```python
from cryptocore.aead.gcm import (
    multiply_gf,
    multiplication_table,
    xor_bytes,
)

assert xor_bytes(b"\x01", b"\x03") == b"\x02"
assert multiply_gf(0, 1) == 0
assert len(multiplication_table(1)) == 16
```

### GHASH

```python
GHASH(hash_key: bytes)
```

Ключ должен содержать ровно 16 байт. Иначе вызывается `ValueError`.

```python
update(data: bytes) -> None
pad() -> None
digest() -> bytes
multiply(value: int) -> int
```

`update` добавляет данные, сохраняя неполный блок.

`pad` дополняет текущий неполный блок нулями до 16 байт и обрабатывает его.

`digest` возвращает 16 байт текущего состояния. Если остался неполный блок, вызывает `ValueError`.

`multiply` умножает 128-битное значение на ключ GHASH с помощью таблиц. Неподходящий диапазон может вызвать `OverflowError`.

```python
from cryptocore.aead.gcm import GHASH

result = GHASH(b"H" * 16)
result.update(b"example")
result.pad()

assert len(result.digest()) == 16
```

Сам по себе GHASH не является безопасной заменой MAC.

### Начальный блок GCM

```python
make_j0(hash_key: bytes, nonce: bytes) -> bytes
```

Возвращает 16-байтовый начальный блок GCM.

Для 12-байтового nonce добавляет фиксированное окончание `00000001`. Для других длин использует GHASH.

Nonce должен быть непустым и иметь длину не больше `MAX_LENGTH_BYTES`. Иначе вызывается `ValueError`.

`hash_key` должен содержать 16 байт. На коротком пути для 12-байтового nonce размер ключа отдельно не проверяется.

```python
from cryptocore.aead.gcm import make_j0

assert make_j0(
    b"H" * 16,
    b"N" * 12,
) == b"N" * 12 + b"\x00\x00\x00\x01"
```

### Счётчик inc32

```python
Counter(key: bytes, initial: bytes)
transform(data: bytes) -> bytes
```

`initial` должен содержать 16 байт. Первые 12 байт сохраняются, младшие 32 бита увеличиваются перед генерацией очередного блока.

`transform` возвращает преобразованные данные той же длины. Последовательные вызовы продолжают один поток, включая остаток блока.

Неверная длина начального блока и превышение лимита блоков вызывают `ValueError`. Ошибки ключа передаются из AES.

Максимально допускается 2^32 − 2 сгенерированных блока.

```python
from cryptocore.aead.gcm import Counter

counter = Counter(
    b"K" * 16,
    b"N" * 12 + b"\x00\x00\x00\x01",
)

part_one = counter.transform(b"first")
part_two = counter.transform(b"second")
assert len(part_one + part_two) == 11
```

Самостоятельное применение CTR не обеспечивает аутентификацию.

### Потоковый контекст GCM

```python
GCMContext(
    key: bytes,
    nonce: bytes,
    aad_stream: BinaryIO,
)

update(ciphertext: bytes) -> None
tag() -> bytes
```

Конструктор принимает 16-байтовый ключ и непустой nonce. AAD читается с текущей позиции потока порциями по 8192 байта. Поток не закрывается.

Атрибут `counter` предоставляет объект `Counter`. Атрибут `tag_size` равен 16.

`update` добавляет именно шифртекст в GHASH. `tag` завершает обработку и возвращает 16-байтовый тег.

После `tag` повторные вызовы `update` и `tag` вызывают `ValueError`.

Длина AAD не должна превышать 2^61 − 1 байт. Длина шифртекста не должна превышать 2^36 − 32 байт. Превышение вызывает `ValueError`.

```python
import io
from cryptocore.aead.gcm import GCMContext

context = GCMContext(
    b"K" * 16,
    b"N" * 12,
    io.BytesIO(b"header"),
)

ciphertext = context.counter.transform(b"example")
context.update(ciphertext)
tag = context.tag()
```

Фиксированные ключ и nonce в примере демонстрируют последовательность вызовов. Для реального нового сообщения используйте новый nonce.

## Модуль cryptocore.aead.etm

### Получение отдельных ключей

```python
derive_keys(master_key: bytes) -> Tuple[bytes, bytes]
```

Master key должен содержать 32 байта. Иначе вызывается `ValueError`.

Возвращает пару из 16-байтового ключа AES и 32-байтового ключа HMAC.

Использует HMAC-конструкцию со счётчиком и меткой протокола CryptoCore-ETM-v1.

```python
from cryptocore.aead.etm import derive_keys

encryption_key, mac_key = derive_keys(b"M" * 32)
assert len(encryption_key) == 16
assert len(mac_key) == 32
```

Эта конструкция определяет формат существующего ETM. Она не заменяется функцией иерархии ключей из седьмого спринта.

### Контекст ETM

```python
ETMContext(
    master_key: bytes,
    nonce: bytes,
    aad_stream: BinaryIO,
)

update(ciphertext: bytes) -> None
tag() -> bytes
```

Master key должен содержать 32 байта, nonce должен содержать 12 байт.

Атрибут `counter` предоставляет AES-CTR со счётчиком inc32. Атрибут `tag_size` равен 32.

`update` добавляет шифртекст в HMAC. `tag` читает AAD с текущей позиции порциями по 8192 байта и завершает тег длиной 32 байта.

Поток AAD не закрывается. Не изменяйте его содержимое и позицию до завершения `tag`.

HMAC охватывает разделитель протокола, nonce, шифртекст, AAD и битовые длины обеих последовательностей данных.

После `tag` повторные вызовы `update` и `tag` вызывают `ValueError`.

Неверные размеры ключа или nonce, превышение длины шифртекста 2^36 − 32 байт и длина AAD от 2^61 байт вызывают `ValueError`.

```python
import io
from cryptocore.aead.etm import ETMContext

context = ETMContext(
    b"M" * 32,
    b"N" * 12,
    io.BytesIO(b"header"),
)

ciphertext = context.counter.transform(b"example")
context.update(ciphertext)
tag = context.tag()
```

На стороне расшифрования сначала вычислите и проверьте тег, затем используйте `counter`. Предпочтителен готовый файловый интерфейс, который обеспечивает этот порядок.

## Модуль cryptocore.aead.files

### Шифрование файла

```python
encrypt_file(
    input_path: Union[str, PathLike],
    output_path: Union[str, PathLike],
    key: bytes,
    mode: str = "gcm",
    aad: bytes = b"",
    aad_path: Optional[Union[str, PathLike]] = None,
) -> None
```

Поддерживает `gcm` и `etm`. Ключ GCM должен содержать 16 байт, master key ETM должен содержать 32 байта.

Генерирует случайный 12-байтовый nonce и записывает контейнер с полным тегом.

Данные читаются порциями по 8192 байта. Результат записывается во временный файл рядом с выходным, затем атомарно заменяет выходной путь.

При заданном `aad_path` AAD читается из файла. Одновременно передавать непустой `aad` нельзя.

Возможны `ValueError`, `OSError` и `RandomSourceError`. Совпадение выходного пути с входным или AAD-файлом запрещено.

```python
from cryptocore.csprng import generate_random_bytes
from cryptocore.aead.files import encrypt_file

key = generate_random_bytes(16)

encrypt_file(
    "plain.bin",
    "encrypted.bin",
    key,
    mode="gcm",
    aad=b"header",
)
```

### Расшифрование файла

```python
decrypt_file(
    input_path: Union[str, PathLike],
    output_path: Union[str, PathLike],
    key: bytes,
    mode: str = "gcm",
    aad: bytes = b"",
    aad_path: Optional[Union[str, PathLike]] = None,
    nonce: Optional[bytes] = None,
) -> None
```

Если `nonce` не задан, читает первые 12 байт контейнера как nonce. Если задан, вход должен содержать только шифртекст и тег.

Тег GCM занимает 16 байт, тег ETM занимает 32 байта.

Сначала создаётся снимок шифртекста и проверяется аутентификация. Открытый текст вычисляется только после успешной проверки и записывается атомарно.

При отказе аутентификации вызывает `AuthenticationError`. Новый выходной файл не создаётся, существующий остаётся неизменным.

Неверный внешний nonce, неизвестный режим и неподходящие пути могут вызвать `ValueError`. Ошибки файловой системы передаются как `OSError`.

```python
from cryptocore.aead.files import decrypt_file

decrypt_file(
    "encrypted.bin",
    "restored.bin",
    key,
    mode="gcm",
    aad=b"header",
)
```

Должно быть достаточно свободного места для временного шифртекста и выходного файла.

### Вспомогательные интерфейсы файлового AEAD

```python
check_paths(input_path, output_path) -> None

atomic_output(path) -> ContextManager[BinaryIO]

open_aad(
    aad: bytes = b"",
    aad_path=None,
) -> ContextManager[BinaryIO]

create_context(
    mode: str,
    key: bytes,
    nonce: bytes,
    aad_stream: BinaryIO,
) -> Union[GCMContext, ETMContext]
```

`check_paths` запрещает совпадение нормализованных путей и совпадение существующих файлов через `samefile`. При совпадении вызывает `ValueError`.

`atomic_output` предоставляет бинарный временный файл. При успешном выходе заменяет целевой путь, при исключении удаляет временный файл.

`open_aad` предоставляет поток из байтов или AAD-файла и закрывает созданный поток при выходе. Непустой `aad` одновременно с `aad_path` вызывает `ValueError`.

`create_context` создаёт контекст GCM или ETM. При неизвестном режиме вызывает `ValueError`.

Ошибки файловой системы в этих функциях не скрываются.

```python
from cryptocore.aead.files import (
    atomic_output,
    check_paths,
    create_context,
    open_aad,
)

check_paths("source.bin", "destination.bin")

with atomic_output("destination.bin") as output:
    output.write(b"example")

with open_aad(b"header") as associated:
    context = create_context(
        "gcm",
        b"K" * 16,
        b"N" * 12,
        associated,
    )
```

Проверка путей не является защитой от всех возможных гонок файловой системы в каталоге, контролируемом злоумышленником.

## Модуль cryptocore.kdf.pbkdf2

### Получение ключа из пароля

```python
pbkdf2_hmac_sha256(
    password: Union[str, bytes, bytearray, memoryview],
    salt: bytes,
    iterations: int = 100000,
    dklen: int = 32,
) -> bytes
```

Реализует PBKDF2-HMAC-SHA256 на собственном HMAC.

Строковый пароль кодируется в UTF-8 без нормализации. Байтовый пароль используется буквально.

Salt принимается как `bytes`, `bytearray` или `memoryview`. Hex-строку нужно декодировать до вызова.

`iterations` должен быть положительным целым числом. `dklen` должен находиться в диапазоне от 1 до 32 × 4294967295 байт.

Возвращает ровно `dklen` байт.

Неподходящие типы, включая `bool` вместо числового параметра, вызывают `TypeError`. Недопустимые значения вызывают `ValueError`. Практически недоступный объём результата может привести к `MemoryError`.

```python
from cryptocore.csprng import generate_random_bytes
from cryptocore.kdf import pbkdf2_hmac_sha256

salt = generate_random_bytes(16)
key = pbkdf2_hmac_sha256(
    "ExamplePassword",
    salt,
    iterations=100000,
    dklen=32,
)

assert len(key) == 32
```

Функция не генерирует salt самостоятельно и не печатает предупреждения. Проверка политики безопасности остаётся за вызывающей стороной.

Пустые пароль и salt математически допустимы, но не рекомендуются для реального использования.

### Проверка длины

```python
validate_length(length: int) -> None
```

Проверяет положительную длину в пределах четырёхбайтового счётчика блоков SHA256.

Вызывает `TypeError` для неподходящего типа и `ValueError` для значения вне допустимого диапазона.

```python
from cryptocore.kdf.pbkdf2 import validate_length

validate_length(32)
```

## Модуль cryptocore.kdf.hkdf

```python
derive_key(
    master_key: bytes,
    context: str,
    length: int = 32,
) -> bytes
```

Получает дочерний ключ по формуле HMAC-SHA256 от UTF-8-контекста и четырёхбайтового счётчика в big-endian.

Master key принимает `bytes`, `bytearray` и `memoryview`. Контекст должен быть строкой.

Счётчик начинается с 1. Полученные блоки объединяются и обрезаются до `length`.

Ограничения длины совпадают с `validate_length`. Возвращает ровно запрошенное число байтов.

Неподходящие типы вызывают `TypeError`, неверная длина вызывает `ValueError`. Очень большой результат может привести к `MemoryError`. Невозможность кодирования строки в UTF-8 может вызвать `UnicodeEncodeError`.

```python
from cryptocore.csprng import generate_random_bytes
from cryptocore.kdf import derive_key

master = generate_random_bytes(32)

encryption_key = derive_key(master, "encryption", 16)
authentication_key = derive_key(master, "authentication", 32)
```

Это счётчиковая конструкция из ТЗ, а не HKDF Extract-and-Expand из RFC 5869.

Для независимых назначений используйте разные контексты. При одинаковом master key и контексте короткий результат является префиксом длинного.

Функция не повышает энтропию слабого master key. Для паролей сначала используйте подходящую парольную KDF.

## Экспорт cryptocore.kdf

```python
from cryptocore.kdf import derive_key
from cryptocore.kdf import pbkdf2_hmac_sha256
```

Пакет экспортирует обе основные функции. Их поведение совпадает с описанием соответствующих модулей.

## Обозначения типов

`BinaryIO` обозначает бинарный поток с методом чтения или записи.

`PathLike` обозначает объект пути, поддерживаемый файловыми функциями Python.

`Union`, `Optional`, `Tuple` и `ContextManager` используются как обозначения контрактов. `Self` в описании хеш-функций обозначает экземпляр того же класса.

Типы в документации не означают, что реализация выполняет полную проверку каждого аргумента во время исполнения. Передавайте значения в пределах описанных контрактов.