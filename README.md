**RU** | [EN](README.en.md)

# Sandbox

[![Демо](1.webp)](1.mp4)

**Изолированные песочницы для Linux.** Приложение внутри бокса видит отдельную «машину»: подменённое железо, управляемую сеть, чистую файловую систему. Всё — без root, поверх штатных механизмов ядра.

## Возможности

| | |
|---|---|
| 🧱 **Изоляция** | namespaces + seccomp + Landlock + лимиты cgroup; copy-on-write: изменения остаются в боксе и по желанию коммитятся на хост |
| 🌐 **Сеть** | isolated / host / managed — firewall default-deny, DNS-политика, HTTP/SOCKS5-прокси, проброс портов |
| 🖥 **Desktop** | Wayland (включая nested), X11, аудио, GPU — только выбранные сокеты; фильтр D-Bus, изоляция clipboard, запрет скриншотов |
| 🎭 **Спуфинг** | CPU, RAM, DMI/SMBIOS, диски, GPU, монитор, ОС (Ubuntu/Windows/Android/…), CPUID, RDTSC, TCP-фингерпринт |
| 🌍 **Браузер** | TLS/HTTP2-фингерпринт (JA3/JA4), User-Agent/Client Hints, JS (navigator/WebGL) — профили Chrome/Edge/Firefox/Android |
| 🔐 **Данные** | шифрованный контейнер (AES-256-GCM), снапшоты (CoW/инкрементальные/шифрованные), образы `.box`, secure erase |
| 🚀 **MicroVM** | отдельное гостевое ядро на QEMU/KVM — граница уровня ядра |
| ⌨️ **Управление** | TUI со встроенным терминалом, CLI, JSON-RPC-демон, пресеты, аддоны, триггеры |

## Два режима

```
              ┌───────────────────────────┐
 TUI / CLI ─► │  sandboxd (JSON-RPC)      │
              └─────────────┬─────────────┘
                    ┌───────┴────────┐
                    ▼                ▼
              Namespace          MicroVM
              (bubblewrap)       (QEMU/KVM)
```

| | Namespace | MicroVM |
|---|---|---|
| Ядро | общее с хостом | отдельное (KVM) |
| Граница | syscall-уровень | уровень ядра |
| GUI | Wayland/X11/GPU/аудио | headless |
| Спуфинг | fake-ФС + LD_PRELOAD | то же + CPUID/SMBIOS/TSC через QEMU |
| Скорость старта | мгновенно | секунды |

Пресеты: `hardened`, `security-only`, `private`, `compat`, `virtual` (=MicroVM), `vault` (шифрование) — `$CLI presets` покажет матрицу сравнения.

## Быстрый старт

```sh
# Arch Linux (пример)
sudo pacman -S --needed bubblewrap passt nftables util-linux tar gcc dbus fuse3
curl -fsSL https://bun.sh/install | bash     # Bun 1.3.14+

cd Sandbox && bun install && bun run typecheck
bun run tui                # TUI — демон запустится сам
bun run cli -- list        # CLI
./sandbox-audit            # проверить свою защиту: 72 пункта
```

| Зависимости | |
|---|---|
| Обязательные | bubblewrap 0.9+, passt, nftables, util-linux, tar, gcc, libdbus, fuse3 |
| MicroVM | QEMU/KVM, гостевое ядро, zstd, e2fsprogs |
| Опционально | slirp4netns, btrfs/zfs (native-снапшоты), wlroots 0.20 (nested Wayland), Go 1.24 (пересборка TLS-хелпера) |

```sh
# опциональные setuid-хелперы: veth/tap-сеть и порты <1024
gcc -O2 -o packages/daemon/bin/sandbox-nethelper packages/daemon/native/sandbox-nethelper.c
sudo install -o root -g root -m 4755 packages/daemon/bin/sandbox-nethelper /usr/local/libexec/sandbox-nethelper
# то же для packages/daemon/native/sandbox-privhelper.c
```

## TUI

```
┌──────────────┬────────────────────────────────────────────┐
│ Песочницы    │ Карточка: Isolation · Runtime · Network    │
│ ▸ demo       ├────────────────────────────────────────────┤
│ ▸ win        │ Preview: [ log ] [ files ] [ net ]         │
└──────────────┴────────────────────────────────────────────┘
```

| Клавиша | Действие |
|---|---|
| `↑/↓` `Enter` | выбор, раскрытие групп настроек |
| `Tab` | вкладки log / files / net (таблица ↔ граф — `g`) |
| `r` / `s` / `c` | запустить / остановить / команда |
| `t` | встроенный PTY-терминал (`F10` — отсоединиться) |
| `S` / `e` / `n` / `d` | снапшоты / редактировать / создать / удалить |
| `p` / `Ctrl+F` / `?` / `q` | пресеты / поиск / справка / выход |

## CLI

```sh
CLI="bun run cli --"

$CLI create demo --net --no-gui          # бокса с managed-сетью
$CLI start demo
$CLI exec demo -- 'id; uname -a'
$CLI changes demo && $CLI commit demo    # diff с хостом → коммит

# примеры профилей
$CLI create web --net --rules "allow 0.0.0.0/0 443 tcp" --dns-mode allow --dns-allow example.com
$CLI create win --microvm --net --spoof --spoof-os-preset windows --spoof-browser
$CLI create secret --preset vault --password 's3cret'
$CLI snapshot create demo --incremental
$CLI export demo demo.box --encrypt --password 'img-pw'
```

## Как это устроено

**Изоляция** — ro `/` + overlay (запись остаётся в боксе), seccomp deny/allowlist, Landlock по путям и портам, cgroup-лимиты, маски приватности (`~/.ssh`, machine-id, MAC/IP), confidential-режим.

**Сеть** — режимы `isolated` (без сети) / `host` / `managed` (nftables default-deny + правила + DNS allow/deny + прокси + порты); бэкенды `pasta` (по умолчанию), `slirp4netns`, `veth`, `tap`.

**Desktop** — тумблеры `wayland / x11 / audio / gpu / dbus`; D-Bus-прокси режет secrets/keyring/порталы, `protect` запрещает скриншоты и захват ввода, clipboard `host/private/none`.

**Спуфинг** — seed-модель железа + OS/hardware-пресеты; в браузере — подмена TLS/HTTP2 и JS через per-box CA и профиль uTLS; anti-VM в MicroVM.

**Данные** — шифрованный контейнер с auto-lock, снапшоты (в т.ч. CoW-reflink и инкрементальные цепочки) с выборочным восстановлением, образы `.box`, secure erase.

## Ограничения

- Namespace делит ядро с хостом; полная (kernel-level) граница — только MicroVM.
- MicroVM headless; RAM ≥ 2 GB автоматически переключает машину QEMU.
- Статические бинарники: спуфинг ограничен (uname/sysinfo/statfs/открытия через seccomp user-notif, CPUID через ptrace) — LD_PRELOAD-шим их не видит.
- Спуфинг монитора не меняет текущее разрешение — приложения рисуют на реальном экране.
- Точный TCP-стек (за пределами релеев) и нативные GPU/WebGL-строки не подменяются.
- JS-патч — только Chromium/Firefox; ECH/pinning/mTLS-сайты — через `bypass`/`fail-open`.
- X11 небезопасен (clipboard/скриншоты) — используйте nested Wayland + `protect`.

## Документация

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — архитектура: компоненты, сеть, спуфинг, RPC, native-хелперы.
- [`docs/PLAN.md`](docs/PLAN.md) — план и журнал изменений.
- `./sandbox-audit --help`, `bun run cli -- --help` — справка.
