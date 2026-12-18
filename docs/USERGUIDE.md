# Руководство пользователя CryptoCore

## Возможности и ограничения

CryptoCore предоставляет файловое шифрование AES-128, хеширование, вычисление MAC и получение ключей из паролей.

Поддерживаются ECB, CBC, CFB128, OFB и CTR. Для аутентифицированного шифрования доступны AES-128-GCM и Encrypt-then-MAC на AES-CTR с HMAC-SHA256.

Хеширование поддерживает SHA-256 и SHA3-256. Для MAC используются HMAC-SHA256 и AES-128-CMAC.

Получение ключей из паролей выполняется через PBKDF2-HMAC-SHA256.

Проект не проходил независимый аудит безопасности. Реализация на Python не гарантирует постоянного времени выполнения и стирания всех копий секретов из памяти.

## Установка

### Windows

В PowerShell из каталога проекта выполните:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install .
```

Если активация запрещена политикой PowerShell, можно использовать интерпретатор напрямую:

```powershell
.\.venv\Scripts\python.exe -m cryptocore.cli --help
```

### Linux и macOS

Из каталога проекта выполните:

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
```

### Требования

Для работы необходим Python 3.9 или новее. AES-примитив предоставляется библиотекой PyCryptodome.

OpenSSL и cryptography нужны для отдельных проверок совместимости, но не для обычной работы CLI.

Команды далее предполагают установленный пакет и активированное виртуальное окружение. Вместо `cryptocore` можно использовать `python -m cryptocore.cli`.

Справка доступна через следующие команды.

```sh
cryptocore --help
cryptocore --mode gcm --help
cryptocore dgst --help
cryptocore derive --help
```

## Форматы ключей и параметров

Ключ AES-128 передаётся через `--key` как 32 hex-символа, представляющих 16 байт.

Для ETM требуется master key из 32 байт, то есть 64 hex-символа.

HMAC принимает ключ переменной длины. Для нового применения рекомендуется случайный секретный ключ длиной 32 байта.

Примеры в этом руководстве используют публичные тестовые ключи. Для реальных данных их применять нельзя.

Обычный IV имеет длину 16 байт. Nonce файловых GCM и ETM имеет длину 12 байт.

Параметры `--aad` и `--salt` также принимают hex, а не произвольный текст.

## Шифрование файлов

### ECB

```sh
cryptocore --algorithm aes --mode ecb --encrypt --key 00112233445566778899aabbccddeeff --input plaintext.bin --output ecb.enc
cryptocore --algorithm aes --mode ecb --decrypt --key 00112233445566778899aabbccddeeff --input ecb.enc --output ecb.dec
```

ECB использует PKCS#7 и не имеет IV. Одинаковые блоки открытого текста дают одинаковые блоки шифртекста.

Для обычного файлового шифрования выбирайте AEAD, а не ECB.

### CBC

```sh
cryptocore --algorithm aes --mode cbc --encrypt --key 00112233445566778899aabbccddeeff --input plaintext.bin --output cbc.enc
cryptocore --algorithm aes --mode cbc --decrypt --key 00112233445566778899aabbccddeeff --input cbc.enc --output cbc.dec
```

CBC использует PKCS#7. При шифровании генерируется случайный IV, который записывается перед шифртекстом.

### CFB128

```sh
cryptocore --algorithm aes --mode cfb --encrypt --key 00112233445566778899aabbccddeeff --input plaintext.bin --output cfb.enc
cryptocore --algorithm aes --mode cfb --decrypt --key 00112233445566778899aabbccddeeff --input cfb.enc --output cfb.dec
```

Реализован CFB с размером обратной связи 128 бит. Дополнение не используется.

### OFB

```sh
cryptocore --algorithm aes --mode ofb --encrypt --key 00112233445566778899aabbccddeeff --input plaintext.bin --output ofb.enc
cryptocore --algorithm aes --mode ofb --decrypt --key 00112233445566778899aabbccddeeff --input ofb.enc --output ofb.dec
```

Одна функция преобразования используется для обоих направлений. Повторять IV под одним ключом нельзя.

### CTR

```sh
cryptocore --algorithm aes --mode ctr --encrypt --key 00112233445566778899aabbccddeeff --input plaintext.bin --output ctr.enc
cryptocore --algorithm aes --mode ctr --decrypt --key 00112233445566778899aabbccddeeff --input ctr.enc --output ctr.dec
```

Обычный CTR использует 128-битный счётчик в big-endian. Счётчик GCM является отдельной реализацией с увеличением младших 32 бит.

### IV и выходной путь

В CBC, CFB, OFB и CTR первые 16 байт файла содержат IV.

Если при расшифровании указан `--iv`, входной файл считается шифртекстом без префикса IV.

```sh
cryptocore --algorithm aes --mode cbc --decrypt --key 00112233445566778899aabbccddeeff --iv aabbccddeeff00112233445566778899 --input ciphertext-only.bin --output restored.bin
```

Передавать IV при шифровании через CLI запрещено. Программа генерирует его сама.

Если `--output` не указан, к входному пути добавляется `.enc` при шифровании или `.dec` при расшифровании.

Входной и выходной файлы должны различаться. Существующий выходной файл при успешной операции может быть перезаписан.

ECB, CBC, CFB, OFB и CTR не проверяют подлинность данных. Успешное расшифрование в этих режимах не подтверждает правильность ключа или отсутствие подмены.

## Аутентифицированное шифрование

### GCM

```sh
cryptocore --algorithm aes --mode gcm --encrypt --key 00112233445566778899aabbccddeeff --input plaintext.bin --output gcm.enc
cryptocore --algorithm aes --mode gcm --decrypt --key 00112233445566778899aabbccddeeff --input gcm.enc --output gcm.dec
```

Формат файла содержит nonce длиной 12 байт, шифртекст и тег длиной 16 байт.

```text
nonce[12] || ciphertext || tag[16]
```

Nonce генерируется автоматически для каждого шифрования. Его повторение с одним ключом недопустимо.

### Дополнительные аутентифицируемые данные

AAD проверяется вместе с шифртекстом, но не шифруется и не сохраняется в контейнер.

```sh
cryptocore --algorithm aes --mode gcm --encrypt --key 00112233445566778899aabbccddeeff --input plaintext.bin --output gcm.enc --aad aabbcc
cryptocore --algorithm aes --mode gcm --decrypt --key 00112233445566778899aabbccddeeff --input gcm.enc --output gcm.dec --aad aabbcc
```

Для произвольного текста или большого объёма AAD используйте файл.

```sh
cryptocore --algorithm aes --mode gcm --encrypt --key 00112233445566778899aabbccddeeff --input plaintext.bin --output gcm.enc --aad-file metadata.bin
cryptocore --algorithm aes --mode gcm --decrypt --key 00112233445566778899aabbccddeeff --input gcm.enc --output gcm.dec --aad-file metadata.bin
```

Нужно передать точно те же байты AAD. Параметры `--aad` и `--aad-file` взаимоисключающие.

### Encrypt-then-MAC

```sh
cryptocore --algorithm aes --mode etm --encrypt --key 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f --input plaintext.bin --output etm.enc --aad aabbcc
cryptocore --algorithm aes --mode etm --decrypt --key 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f --input etm.enc --output etm.dec --aad aabbcc
```

Из master key выводятся отдельные ключи шифрования и MAC.

Формат файла содержит nonce длиной 12 байт и тег длиной 32 байта.

```text
nonce[12] || ciphertext || tag[32]
```

HMAC охватывает разделитель протокола, nonce, шифртекст, AAD и длины данных.

### Отдельный nonce при расшифровании

Для GCM и ETM можно передать `--nonce` или совместимый параметр `--iv`. Тогда входной файл должен содержать только шифртекст и тег.

Передача nonce при шифровании через CLI запрещена.

### Отказ аутентификации

При неверном ключе, изменении AAD или подмене контейнера возвращается ненулевой код. Сообщение об ошибке выводится в stderr.

Аутентификация выполняется до восстановления открытого текста. При отказе новый выходной файл не создаётся, а существующий остаётся неизменным.

Для защиты от изменения шифртекста между проверкой и расшифрованием используется временная копия. На диске должно быть достаточно места для неё и временного выходного файла.

## Автоматическая генерация ключа

При шифровании `--key` можно не указывать.

```sh
cryptocore --algorithm aes --mode gcm --encrypt --input plaintext.bin --output encrypted.bin
```

Ключ выводится один раз в stdout.

```text
Generated random key: HEX_KEY
```

Для обычных режимов и GCM создаётся 16-байтовый ключ. Для ETM создаётся 32-байтовый master key.

Ключ не записывается в контейнер. Его нужно сохранить отдельно в защищённом месте.

При расшифровании `--key` обязателен. Потерянный ключ восстановить средствами программы нельзя.

## Хеширование и сравнение хешей

```sh
cryptocore dgst --algorithm sha256 --input document.bin
cryptocore dgst --algorithm sha3-256 --input document.bin
```

Формат результата содержит два пробела между хешем и путём.

```text
HASH_HEX  INPUT_PATH
```

Для записи результата в файл используйте `--output`. В этом случае stdout остаётся пустым.

```sh
cryptocore dgst --algorithm sha256 --input document.bin --output document.sha256
```

Обычный хеш не имеет флага `--verify`. Для проверки повторно вычислите хеш и сравните его с доверенным эталоном.

В PowerShell можно сравнить первое поле сохранённых результатов.

```powershell
cryptocore dgst --algorithm sha256 --input document.bin --output current.sha256
$expected = (Get-Content document.sha256 -TotalCount 1).Split()[0]
$actual = (Get-Content current.sha256 -TotalCount 1).Split()[0]
$actual -eq $expected
```

В Linux можно проверить файл результата SHA-256 системной утилитой.

```sh
sha256sum --check document.sha256
```

Эталон должен быть получен из доверенного источника. Возможность заменить файл и его эталонный хеш обходит такую проверку.

Для чтения данных из stdin укажите `--input -`.

## HMAC и CMAC

### HMAC-SHA256

Создание MAC:

```sh
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input document.bin --output document.hmac
```

Проверка:

```sh
cryptocore dgst --algorithm sha256 --hmac --key 00112233445566778899aabbccddeeff --input document.bin --verify document.hmac
```

### AES-CMAC

```sh
cryptocore dgst --algorithm aes --cmac --key 00112233445566778899aabbccddeeff --input document.bin --output document.cmac
cryptocore dgst --algorithm aes --cmac --key 00112233445566778899aabbccddeeff --input document.bin --verify document.cmac
```

Формат результата MAC использует один пробел между тегом и путём.

```text
MAC_HEX INPUT_PATH
```

При проверке требуется полный тег. Имя файла в строке эталона игнорируется.

Успех сопровождается сообщением в stdout и кодом 0. Несовпадение сопровождается сообщением в stderr и ненулевым кодом.

Параметры `--verify` и `--output` нельзя использовать вместе.

HMAC и CMAC не шифруют данные. Для шифрования и отдельного MAC следует применять разные ключи.

## Получение ключей из паролей

```sh
cryptocore derive --password "ExamplePassword123!" --iterations 100000 --length 32
```

По умолчанию используется PBKDF2-HMAC-SHA256, 100000 итераций и результат длиной 32 байта. Если salt не указан, создаются случайные 16 байт.

Для воспроизведения результата укажите сохранённый salt.

```sh
cryptocore derive --password "ExamplePassword123!" --salt 00112233445566778899aabbccddeeff --iterations 100000 --length 32
```

Результат содержит два поля, разделённых двумя пробелами.

```text
KEY_HEX  SALT_HEX
```

### Альтернативные источники пароля

```sh
cryptocore derive --password-file password.bin --iterations 100000 --length 32
cryptocore derive --password-env CRYPTOCORE_PASSWORD --iterations 100000 --length 32
```

Нужно выбрать ровно один источник пароля.

Файл читается как байты, включая перевод строки в конце. Строковый пароль и значение переменной окружения кодируются в UTF-8 без нормализации Unicode.

Файл и переменная окружения позволяют не включать пароль непосредственно в аргументы процесса, но сами требуют защиты.

### Сохранение ключа

```sh
cryptocore derive --password-file password.bin --iterations 100000 --length 32 --output app.key
```

В `app.key` сохраняются только бинарные байты ключа. Salt не добавляется, а строка с ключом и salt по-прежнему выводится в stdout.

Бинарный `app.key` нельзя передать обычному CLI через `--key` как имя файла. Параметр `--key` принимает hex-строку, а не путь.

### Безопасность PBKDF2

Salt не является секретом. Для новой записи используйте новый случайный salt длиной не менее 16 байт.

Для повторного получения ключа сохраните salt и параметры PBKDF2. Число итераций не компенсирует слабый пароль.

Значение 100000 установлено согласно ТЗ. Подбирайте стоимость вычислений по актуальным рекомендациям и условиям эксплуатации.

Собственная SHA256 на Python работает значительно медленнее OpenSSL. В измерении проекта получение 32 байт при миллионе итераций заняло около 490 секунд.

Малые числа итераций разрешены для тестовых векторов, но сопровождаются предупреждением.

## Размеры файлов и ресурсы

Хеширование и MAC читают файлы порциями по 8192 байта.

Файловые GCM и ETM обрабатывают данные потоково. AAD также может читаться из файла порциями.

Обычный CLI для ECB, CBC, CFB, OFB и CTR читает весь входной файл в память. Его потребление памяти растёт с размером файла.

Проверки хеширования файла больше 1 ГиБ не означают, что все режимы шифрования имеют такое же ограниченное потребление памяти.

## Устранение неполадок

| Симптом | Причина и действие |
|---|---|
| `cryptocore` не найден | Активируйте окружение или используйте `python -m cryptocore.cli` |
| Ошибка длины ключа | Для AES-128 нужно 16 байт, для ETM нужно 32 байта |
| Ошибка hex | Удалите пробелы, используйте hex-символы и чётное число символов |
| Запрещён `--iv` при шифровании | Уберите параметр, IV или nonce создаётся автоматически |
| `Authentication failed` | Проверьте ключ и AAD, убедитесь в целостности контейнера |
| Ошибка PKCS#7 | Возможны неверный ключ, повреждение данных или неподходящий формат |
| Файл не найден | Проверьте путь и текущий рабочий каталог |
| Отказ в доступе | Выберите доступный каталог и проверьте права |
| PBKDF2 выполняется долго | Учитывайте стоимость собственной реализации SHA256 и число итераций |
| Получается другой ключ из файла пароля | Проверьте переводы строк и остальные байты файла |
| Файл слишком короткий | Проверьте наличие IV или nonce и полного тега |

Не удаляйте тег и не обходите аутентификацию для восстановления данных. При отказе проверки подлинность результата не подтверждена.

## Практики безопасности

- Для новых файлов выбирайте GCM или ETM, если протокол не требует другого режима.
- Храните ключи отдельно от шифртекста с ограниченным доступом.
- Не публикуйте stdout операций, которые выводят секретный ключ.
- Не повторяйте nonce под одним ключом и ограничивайте число сообщений до смены ключа.
- Используйте разные назначения ключей и разные контексты при построении иерархии.
- Не сохраняйте реальные пароли и ключи в исходниках или Git.

Предупреждение о простом шаблоне ключа не является полной проверкой его качества. Отсутствие предупреждения не доказывает случайность.

## Сравнение с OpenSSL и GPG

OpenSSL предоставляет криптографические примитивы и команды проверки. При сравнении необходимо согласовать ключ, IV, padding и представление salt.

CryptoCore добавляет IV перед шифртекстом обычных режимов. Для прямого сравнения с `openssl enc` этот префикс нужно обработать отдельно.

Команда `openssl enc` не поддерживает AEAD. Проверка GCM в проекте выполняется через AESGCM из cryptography с backend OpenSSL.

GPG использует собственные форматы сообщений и поддерживает управление ключами. Контейнеры CryptoCore не являются форматом OpenPGP и не расшифровываются командой GPG напрямую.

### Сопоставление с OpenSSL

| Операция | CryptoCore | OpenSSL | Условия сравнения |
|---|---|---|---|
| AES-128-ECB | ECB с PKCS#7 | `openssl enc -aes-128-ecb` | Одинаковый бинарный ключ, без парольного получения ключа |
| AES-128-CBC | Случайный IV в первых 16 байтах, PKCS#7 | `openssl enc -aes-128-cbc` | IV передаётся отдельно; префикс CryptoCore нужно отделить |
| AES-128-CFB128 | Режим `cfb`, без padding | `openssl enc -aes-128-cfb` | Одинаковые ключ и IV; не подменять CFB128 вариантами CFB8 или CFB1 |
| AES-128-OFB | IV в первых 16 байтах | `openssl enc -aes-128-ofb` | Сравнивается шифртекст без префикса IV |
| AES-128-CTR | 128-битный счётчик big-endian | `openssl enc -aes-128-ctr` | Одинаковые начальный счётчик и ключ |
| AES-128-GCM | Контейнер nonce, шифртекст и тег | `openssl enc` не поддерживает AEAD | В проекте сравнение выполняется через cryptography AESGCM с backend OpenSSL |
| ETM | Собственный формат AES-CTR и HMAC-SHA256 | Прямого аналога контейнера в `openssl enc` нет | Нужны точное воспроизведение KDF и порядка аутентифицируемых полей |
| SHA-256 | `dgst --algorithm sha256` | `openssl dgst -sha256` | Сравниваются значения хешей, а не формат всей строки |
| SHA3-256 | `dgst --algorithm sha3-256` | `openssl dgst -sha3-256` | Входные байты должны совпадать |
| HMAC-SHA256 | Полный 32-байтовый тег | `openssl dgst -sha256 -mac HMAC` | Ключ передаётся как те же байты, например через `-macopt hexkey` |
| AES-128-CMAC | Полный 16-байтовый тег | `openssl mac` с CMAC | Нужны одинаковый ключ и выбор AES-128-CBC как параметра CMAC |
| PBKDF2-HMAC-SHA256 | Команда `derive` | `openssl kdf` с PBKDF2 | Должны совпадать пароль, salt, число итераций и длина |

Таблица описывает способы сопоставления, а не отдельный журнал успешных запусков каждой команды. Доступность команд зависит от версии и конфигурации OpenSSL.

При сравнении используйте явно заданные тестовые ключи. Парольный режим `openssl enc` может добавлять собственный заголовок и использовать получение ключа, не совпадающее с форматом CryptoCore.

Наличие одинакового названия алгоритма не делает файловые форматы автоматически совместимыми.

## Краткая справка

| Задача | Команда |
|---|---|
| Шифрование с новым ключом | `cryptocore --algorithm aes --mode gcm --encrypt --input plain.bin --output encrypted.bin` |
| Расшифрование | `cryptocore --algorithm aes --mode gcm --decrypt --key HEX_KEY --input encrypted.bin --output plain.bin` |
| AAD из файла | Добавьте `--aad-file metadata.bin` при шифровании и расшифровании |
| SHA-256 | `cryptocore dgst --algorithm sha256 --input file.bin` |
| SHA3-256 | `cryptocore dgst --algorithm sha3-256 --input file.bin` |
| Создать HMAC | `cryptocore dgst --algorithm sha256 --hmac --key HEX_KEY --input file.bin --output file.hmac` |
| Проверить HMAC | `cryptocore dgst --algorithm sha256 --hmac --key HEX_KEY --input file.bin --verify file.hmac` |
| Получить ключ | `cryptocore derive --password-file password.bin --iterations 100000 --length 32` |

Вместо `HEX_KEY` необходимо подставить сохранённый ключ в hex-формате.