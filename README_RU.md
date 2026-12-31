# Discord Drover

Заставляет Windows-Discord ходить через ваш HTTP/SOCKS5-прокси и разблокирует голосовой UDP на сетях с ограничениями. Без драйверов и системных изменений — работает только на уровне процесса. Перепись на Rust, проверено вживую на Electron Discord 1.0.9273/1.0.9274 и Phoenix 2.0.101321 (x64).

## Быстрый старт

**Обычный Discord (Stable):**

1. Закрой Discord.
2. Скопируй `version.dll`, `drover.ini` и `drover-packet.bin` в `%LOCALAPPDATA%\Discord\app-<версия>\` (папка, где лежит `Discord.exe`).
3. Открой `drover.ini`, укажи свой прокси в строке `proxy =`.
4. Запусти Discord как обычно. Всё.

**Phoenix:**

1. Закрой Discord.
2. Скопируй `CoreMessaging.dll`, `drover.ini` и `drover-packet.bin` в `%LOCALAPPDATA%\Discord\phoenix-<версия>\`. Укажи свой прокси в `drover.ini`. (Carrier `CoreMessaging.dll` грузится в main-процессе Phoenix при старте; обновления Discord его не затирают, потому что Discord не поставляет файл с таким именем.)
3. Запусти `Discord.exe` как обычно. Всё.

Никакие лаунчеры и инжекторы не нужны. `drover-packet.bin` — пакетик для разблокировки войса: без него голос может не подключаться на сетях с ограничениями (если файл потеряется, программа сама пересоздаст дефолтный при запуске).

## Установка

1. Полностью закрыть Discord.
2. Найти папку с `Discord.exe`: `%LOCALAPPDATA%\Discord\app-<версия>\` (не корневой стаб `Update.exe`).
3. Скопировать туда `version.dll` и `drover.ini` (при желании — и `drover-packet.bin`).
4. Запустить Discord как обычно.

После обновления Discord DLL сама пересаживается в новую папку `app-<версия>` при следующем запуске.

### Phoenix (Rust-клиент)

В папку `phoenix-<версия>` положить `CoreMessaging.dll`, `drover.ini` и (при желании) `drover-packet.bin`, затем запускать `Discord.exe` как обычно. Carrier CoreMessaging грузится в main-процессе Phoenix при старте (динамическая загрузка для DispatcherQueue, плюс как зависимость dcomp), форвардит все экспорты в родную системную CoreMessaging и ставит хуки — лаунчер и инжект не нужны, а обновления Discord carrier не затирают, потому что Discord не поставляет файл с таким именем.

```ini
; drover.ini
[drover]
proxy = socks5://127.0.0.1:2080
```

Форматы `proxy`: `http://[login:pass@]host:port`, `socks5://host:port`, `socks4://[login@]host:port`, `socks4a://[login@]host:port`, пусто = Direct-режим (без прокси, но с войс-трюком). TLS-до-прокси (`https://`) отклоняется вместо тихого понижения до открытого HTTP. HTTP-auth работает; SOCKS-auth работает для туннельного/bridge-трафика (сам флаг Chromium логин/пароль в socks5 не несёт). Значение в двойных кавычках читается буквально (например, пароль с `" ;"` внутри).

Удаление: закрыть Discord, удалить `version.dll`, `drover.ini`, `drover-packet.bin` из папок `app-*`. Для Phoenix удалить `CoreMessaging.dll`, `drover.ini`, `drover-packet.bin` из папки `phoenix-*`.

## Опции в drover.ini

- `logs = true` — писать `drover-<pid>.log` рядом с `Discord.exe` (один на каждый процесс Discord), очищать при каждом запуске. Нет аргумента или `false` (по умолчанию) = логирование полностью выключено: ничего не пишется и не считается. Значение-путь (`logs = C:\path\file.log`) — лог в этот файл.
- `on_proxy_error = block` — поведение, если `proxy` задан, но хост прокси не резолвится: `block` (по умолчанию) роняет соединение вместо утечки трафика напрямую; `direct` возвращает старое fail-open поведение.
- `voice_packet_len = 74`, `voice_prefix_delay_ms = 50`, `voice_port_min = 19250`, `voice_port_max = 19600` — опциональная настройка префикса голосового UDP (размер первого пакета / задержка в мс / диапазон портов-триггеров); нужна только если обновление Discord изменит первый голосовой пакет или порты голосовых серверов.

## Как устроено

- Drover — это прокси-`version.dll`: Discord грузит её вместо системной, все 17 настоящих экспортов форвардятся без изменений в `System32\version.dll`.
- Хуки (MinHook):
  - дописывают `--proxy-server=...` в командную строку — Chromium подхватывает сам;
  - отвечают на запросы `http_proxy`/`https_proxy` — для SOCKS5 вместо сырого эндпоинта возвращается локальный bridge-URL с токеном (перевод HTTP→SOCKS внутри DLL);
  - встраивают `Proxy-Authorization: Basic ...` в HTTP CONNECT для прокси с auth (заголовок перезаписывается на месте, размер пакета не меняется);
  - перенаправляют прямые TCP-соединения в обход Chromium (например, апдейтер в главном процессе) на прокси и туннелируют их (SOCKS5-handshake или HTTP CONNECT при первом send/recv);
  - сами пересаживаются в новые папки версий того же клиента после обновлений Discord (Electron и Phoenix никогда не пишут в папки друг друга);
  - прокидывают proxy-env в дочерний `updater_bootstrap.exe`, чтобы загрузки обновлений Discord тоже шли через прокси (наследование окружения — отдельный carrier для updater'а не нужен).
- Голос идёт по UDP напрямую (UDP-прокси у Discord нет), но перед первым голосовым пакетом каждого сокета Drover шлёт опциональный пакет-файл и байты `0x00`, `0x01` — этот префикс и пропускает войс через фильтрующие сети.

## Сборка

Нужны Rust (таргет MSVC) и Visual Studio 2022 Build Tools.

```powershell
.\build.ps1 test --workspace                                # юнит-тесты
.\build.ps1 build --release -p drover-dll -p drover-coremsg # -> version.dll, CoreMessaging.dll
```

CI (`.github/workflows/build.yml`) на каждый пуш/PR гоняет проверку форматирования, clippy, тесты workspace, проверку экспортов и сборки, а по тегам `v*` публикует `drover-discord-stable-<tag>.zip`, `drover-discord-phoenix-<tag>.zip`, `drover-<tag>.zip` и `SHA256SUMS.txt`.

## Ограничения

- Phoenix (Rust-клиент): main-процесс пропускает app-dir *статические* импорты DLL (флаг «только System32»), поэтому carrier цепляется через динамическую загрузку — `CoreMessaging.dll` в main-процессе. Трафик gateway туннелируется на уровне сокетов (без proxy-env; HTTP-proxy путь gateway у Phoenix отдаёт 400). Electron по-прежнему использует `version.dll` обычной загрузкой.
- Аутентификация SOCKS5 работает для туннелируемого и env-bridge трафика; сам Chromium-флаг `--proxy-server=socks5://` логин/пароль нести не умеет — для вкладок Chromium используйте HTTP-прокси с auth.
- Пароли в `drover.ini` лежат в открытом виде.

## Структура

`crates/drover-core` (прокси/конфиг/поиск папок) · `crates/drover-hooks` (общее ядро перехвата: сокетные туннели, env/cmdline-хуки, войс-UDP-триггер, посадка деплоя только в свои папки, наследование proxy-env для updater'а) · carrier'ы: `crates/drover-dll` (`version.dll`, Electron), `crates/drover-coremsg` (`CoreMessaging.dll`, Phoenix main) · `third_party/minhook` (вендорная библиотека хуков, собирается через cc) · `dist/` (сэмпл `drover.ini` + `drover-packet.bin`)
