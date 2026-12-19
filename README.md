# Sandbox

> **Linux-native менеджер изолированных песочниц** с TUI (OpenTUI + SolidJS), CLI, JSON-RPC демоном, сетевым firewall, шифрованными контейнерами, снапшотами и автономным тестером безопасности.

```
┌──────────────────────────────────────────────────────────────────────────────┐
│  Sandbox = namespaces + overlayfs + seccomp + Landlock + cgroups + сеть     │
│            + GUI-изоляция + шифрование + снапшоты + microVM (опционально)   │
└──────────────────────────────────────────────────────────────────────────────┘
```

**Статус:** MVP+ — основные возможности реализованы и проверяются `./sandbox-audit`.

## Содержание

- [Что умеет Sandbox](#что-умеет-sandbox)
- [Архитектура](#архитектура)
- [Быстрый старт](#быстрый-старт)
- [Зависимости](#зависимости)
- [TUI](#tui)
- [CLI](#cli)
- [Модель изоляции](#модель-изоляции)
  - [Слои защиты](#слои-защиты)
  - [Seccomp](#seccomp)
  - [Файловая система](#файловая-система)
  - [Сеть](#сеть)
  - [GUI / Desktop](#gui--desktop)
  - [Privileged helper и UID/GID](#privileged-helper-и-uidgid)
  - [Автоматизация](#автоматизация)
  - [MicroVM](#microvm)
  - [Приватность и лимиты](#приватность-и-лимиты)
- [Конфигурация](#конфигурация)
- [Хранилище](#хранилище)
- [Шифрование, снапшоты, образы](#шифрование-снапшоты-образы)
- [Тестер безопасности `sandbox-audit`](#тестер-безопасности-sandbox-audit)
  - [Как он работает](#как-он-работает)
  - [Запуск и режимы](#запуск-и-режимы)
  - [Формат вывода](#формат-вывода)
  - [Что именно проверяется](#что-именно-проверяется)
  - [Как проверяются syscall-ы](#как-проверяются-syscall-ы)
  - [Проверка `--box NAME`](#проверка---box-name)
  - [Меню `--menu`](#меню---menu)
  - [Ограничения тестера](#ограничения-тестера)
- [Примеры](#примеры)
- [Ограничения и отложенное](#ограничения-и-отложенное)
- [Документация](#документация)

---

## Что умеет Sandbox

| Область | Возможности |
|---|---|
| **Изоляция процессов** | `bwrap`: user, pid, ipc, uts, net, mount, cgroup namespaces; `no_new_privs`; `--cap-drop ALL`; hostname и чистый env |
| **Файловая система** | read-only `/` + overlayfs (`overlay`), tmpfs (`ephemeral`), `readonly`; `changes` / `commit`; кастомный `data path`; RAM-disk |
| **Seccomp** | deny-list (compat / strict) и allowlist; блокировка `mount`, `bpf`, `keyctl`, `io_uring`, `userfaultfd`, `perf_event_open` и др. |
| **Landlock** | allowlist/denylist путей, права `read/write/full`, ограничение TCP connect/bind портов |
| **Сеть** | `isolated`, `host`, `managed`; backend `pasta` / `slirp4netns` / `veth`; nftables default-deny, DNS allow/deny, TCP/UDP порты, proxy env/transparent/both, IPv4/IPv6, SOCKS5 UDP |
| **GUI / Desktop** | независимые Wayland/X11/audio/GPU/D-Bus; фильтрующий D-Bus proxy; вложенный Wayland-композитор; защита от скриншотов/кейлоггинга; clipboard `host/private/none` |
| **Приватность** | маскировка `~/.ssh`, `~/.gnupg`, keyrings и своих путей; подмена machine-id, passwd/group, hostname, MAC/IP |
| **Лимиты** | cgroup v2: memory, high, swap, pids, cpu, cpu.weight, io.weight, io.max, cpuset; `RLIMIT_AS` на процесс |
| **Шифрование** | встроенный AES-256-GCM/scrypt контейнер (upper → `data.enc`), auto-lock, backup master key, шифрованные снапшоты |
| **Снапшоты и образы** | full, incremental, native btrfs/zfs, encrypted; selective recovery; `.box` (plain/encrypted), tar/tar.gz/tar.xz/7z |
| **Автоматизация** | триггеры жизненного цикла, `programs.start`, force-правила + `sandbox launch`, пресеты со сравнением профилей, аддоны |
| **Kernel boundary** | опциональный KVM microVM (QEMU `-M microvm`) со своим гостевым ядром и ext4-диском |
| **Интерфейс** | TUI (SolidJS/OpenTUI), CLI, JSON-RPC, event stream, встроенный PTY-терминал |
| **Аудит** | автономный `./sandbox-audit` (PEAS-style): проверяет защиты реальными пробами, показывает `isolated` / `Not isolated` / `skipped`, `где` и `как` |

---

## Архитектура

```
┌──────────────────────────┐        ┌──────────────────────────┐
│  TUI (OpenTUI + SolidJS) │        │  CLI (sandbox)           │
│  packages/tui            │        │  packages/cli            │
└────────────┬─────────────┘        └────────────┬─────────────┘
             │                                   │
             └──────────────┬────────────────────┘
                            │  Unix socket · JSON-RPC (NDJSON)
                            ▼
                 ┌──────────────────────┐
                 │  sandboxd            │
                 │  packages/daemon     │
                 │  реестр боксов, RPC, │
                 │  runtime, сеть, PTY, │
                 │  события, снапшоты   │
                 └──────────┬───────────┘
                            │
          ┌─────────────────┴──────────────────┐
          ▼                                    ▼
┌──────────────────────────────┐     ┌──────────────────────────────┐
│ namespace backend (default)  │     │ microVM backend (optional)   │
│ bwrap + overlayfs + seccomp  │     │ QEMU -M microvm + KVM        │
│ + Landlock + cgroups + netns │     │ своё гостевое ядро           │
│ [ sandboxed process ]        │     │ [ guest kernel + process ]   │
└──────────────────────────────┘     └──────────────────────────────┘
```

### Компоненты

| Путь | Назначение |
|---|---|
| `packages/daemon` | `sandboxd`: реестр конфигов/состояний, bwrap runtime, сеть, cgroups, desktop, PTY, события, снапшоты, microVM |
| `packages/client` | JSON-RPC клиент и автозапуск демона |
| `packages/cli` | команда `sandbox` |
| `packages/tui` | TUI на `@opentui/solid` |
| `packages/shared` | общие типы, defaults, нормализация конфигов, пресеты |
| `scripts/sandbox-audit.ts` + `./sandbox-audit` | автономный консольный аудит безопасности |
| `docs/ARCHITECTURE.md` | архитектура и RPC-справочник |
| `docs/PLAN.md`, `docs/AGENTS.md` | локальные рабочие заметки/контекст |

### Поток данных

```
TUI/CLI ──RPC──▶ sandboxd ──▶ boxes.create/start ──▶ bwrap или QEMU
                    │                                  │
                    │◀── events.subscribe (tick) ──────┤ лог, процессы, файлы, сеть
                    │
                    └──▶ Unix socket $XDG_RUNTIME_DIR/sandbox/sandboxd.sock
```

---

## Быстрый старт

```sh
# 1. Зависимости (пример для Arch Linux)
sudo pacman -S --needed bubblewrap passt gcc util-linux tar wl-clipboard \
  dbus wlroots0.20 wayland-protocols libxkbcommon

# 2. Bun
curl -fsSL https://bun.sh/install | bash
export PATH="$HOME/.bun/bin:$PATH"

# 3. Зависимости проекта
cd sandbox
bun install

# 4. Проверка окружения
bwrap --version && pasta --version && nft --version && gcc --version
bun run typecheck
bwrap --unshare-all --unshare-user --ro-bind / / --proc /proc --dev /dev true

# 5. Запуск
bun run tui                 # TUI (sandboxd поднимется сам)
bun run cli -- list         # CLI
./sandbox-audit             # полный аудит защит (временный портативный экземпляр)
```

> Не запускайте TUI/CLI от root: демон работает от пользователя, а боксы используют
> unprivileged user namespaces. Для привилегированных портов/UID есть отдельные helper'ы.

---

## Зависимости

### Обязательные

| Компонент | Зачем |
|---|---|
| **Linux** с unprivileged user namespaces и overlayfs в userns (ядро 5.11+) | namespaces и copy-on-write |
| **Bun** 1.4.x (OpenTUI требует >= 1.3.14) | runtime демона, CLI, TUI, аудита |
| **bubblewrap** (`bwrap`) 0.9+ с `--overlay` (проверено на 0.13) | изоляция namespace-бэкенда |
| **passt** (`pasta`) | rootless managed-сеть по умолчанию (`--net`) |
| **util-linux**: `nsenter`, `setpriv` | команды в уже запущенном боксе |
| **nftables** (`nft`) + NFQUEUE | firewall, DNS redirect, transparent TCP, UDP queue |
| **tar** (GNU tar с `--listed-incremental`) | снапшоты и `.box`/архивы |
| **Bun crypto** (`node:crypto`) | AES-256-GCM + scrypt; отдельный `gocryptfs`/`openssl` не нужен |
| **gcc** + libc headers | автосборка нативных helper'ов при первом использовании: audit/trace shim, `sandbox-launcher`, `sandbox-transproxy`, `sandbox-nethelper`, `sandbox-dbusproxy`, `sandbox-wayland-comp` |
| **libdbus-1** | сборка `sandbox-dbusproxy` (фильтрующий D-Bus proxy) |
| **cgroup v2** в `/sys/fs/cgroup` с делегированными контроллерами | лимиты памяти/CPU/PID/IO; опционально — без него боксы работают без лимитов |

### Опциональные

| Компонент | Когда нужен / как включить |
|---|---|
| **slirp4netns** | fallback managed-сети (`--net-backend slirp4netns` или если нет `pasta`). IPv4-only, IP `10.0.2.100/24`, gateway `10.0.2.2`; `staticIp`/IPv6 не поддерживаются; TCP/UDP hostfwd через API |
| **veth helper** | `--net-backend veth`: setuid-root `sandbox-nethelper`, bridge `sandbox0`, veth `sbx<hash>`/`sbxp<hash>`, IPv4/IPv6 gateway, masquerade, user-space TCP/UDP relays |
| **wlroots 0.20 + wayland + xkbcommon** | сборка `sandbox-wayland-comp` для `gui.nestedWayland`, `gui.protect`, `gui.clipboard != host` |
| **btrfs-progs / ZFS** | нативные снапшоты `snapshot create --native` (нужны права/поддержка ФС; иначе используйте `--incremental`) |
| **bsdtar / 7z/7zz/7za** | архивы `.7z` (tar/tar.gz/tar.xz — GNU tar) |
| **sandbox-privhelper** | setuid-root helper для портов `<1024` и `privileged.enabled`; polkit policy в `packaging/polkit/` |
| **QEMU/KVM + kernel + zstd + e2fsprogs** | microVM backend: QEMU `-M microvm`, `/dev/kvm`, гостевое ядро из `/usr/lib/modules/$(uname -r)/vmlinuz` (или `SANDBOX_VM_KERNEL` / `isolation.microvm.kernel`), модули, `zstd`, `mkfs.ext4`; `SANDBOX_QEMU` переопределяет QEMU |
| **wl-clipboard / xclip** | системный clipboard для TUI (иначе OSC 52 / файл) |
| **Wayland/X11, PipeWire/Pulse, `/dev/dri`, session D-Bus** | пробрасываются только если включены в конфиге бокса |

### Установка helper'ов (опционально)

```sh
# veth/bridge backend
gcc -O2 -o packages/daemon/bin/sandbox-nethelper packages/daemon/native/sandbox-nethelper.c
sudo install -o root -g root -m 4755 packages/daemon/bin/sandbox-nethelper /usr/local/libexec/sandbox-nethelper

# privileged ports / privileged mode
gcc -O2 -o packages/daemon/bin/sandbox-privhelper packages/daemon/native/sandbox-privhelper.c
sudo install -o root -g root -m 4755 packages/daemon/bin/sandbox-privhelper /usr/local/libexec/sandbox-privhelper
sudo install -Dm644 packaging/polkit/org.sandbox.privhelper.policy \
  /usr/share/polkit-1/actions/org.sandbox.privhelper.policy

# audit/trace shim (обычно собирается автоматически)
mkdir -p packages/daemon/bin
gcc -shared -fPIC -O2 -o packages/daemon/bin/libsandbox-audit.so \
  packages/daemon/native/sandbox-audit.c -ldl
```

`SANDBOX_NETHELPER`, `SANDBOX_PRIVHELPER`, `SANDBOX_QEMU`, `SANDBOX_VM_KERNEL`,
`SANDBOX_VM_MODULES`, `SANDBOX_VETH_BRIDGE` переопределяют пути/параметры.

### Пакеты по дистрибутивам

```sh
# Arch Linux
sudo pacman -S --needed bubblewrap passt gcc util-linux tar wl-clipboard dbus \
  wlroots0.20 wayland-protocols libxkbcommon
# опционально:
sudo pacman -S --needed qemu-system-x86 zstd e2fsprogs slirp4netns

# Debian / Ubuntu
sudo apt update
sudo apt install -y bubblewrap passt gcc libc6-dev util-linux tar wl-clipboard \
  libdbus-1-dev libwayland-dev libxkbcommon-dev
# опционально:
sudo apt install -y qemu-system-x86 zstd e2fsprogs slirp4netns

# Fedora
sudo dnf install -y bubblewrap passt gcc glibc-devel util-linux tar wl-clipboard \
  dbus-devel wayland-devel libxkbcommon-devel
```

Проверка cgroup v2 (опционально):

```sh
stat -fc %T /sys/fs/cgroup    # должно быть cgroup2fs
```

---

## TUI

```
┌──────────────────────────────────────────────────────────────────────────────┐
│ Sandbox                                                                      │
├───────────────────────┬──────────────────────────────────────────────────────┤
│ Песочницы             │ Карточка выбранной песочницы                         │
│ ▸ demo                │  Isolation: backend, FS mode, seccomp, Landlock      │
│ ▸ vault               │  Runtime: status, PID, сеть, память                  │
│   └ процессы         │  Network: mode/backend/proxy/DNS                     │
│                       │                                                      │
├───────────────────────┴──────────────────────────────────────────────────────┤
│ Preview:  [ log ]  [ files ]  [ net ]          g — graph / таблица           │
├──────────────────────────────────────────────────────────────────────────────┤
│ Подсказки: n new · e edit · r start · s stop · t terminal · S snapshots · ?  │
└──────────────────────────────────────────────────────────────────────────────┘
```

### Горячие клавиши

| Клавиша | Действие |
|---|---|
| `↑/↓` | выбор песочницы / строки формы |
| `Enter` / `→` | раскрыть группу настроек в форме |
| `←` | свернуть группу настроек |
| `Tab` / `Shift+Tab` | переключение вкладок `log / files / net`; в форме — переход по полям |
| `Ctrl+F` | поиск: по песочницам в главном экране; по настройкам в формах (раскрывает нужную группу и переходит к полю) |
| `n` | новая песочница (компактное иерархическое меню) |
| `e` | редактировать выбранную |
| `r` | запустить (при шифрованном контейнере спросит пароль) |
| `s` | остановить |
| `c` | выполнить команду в запущенной песочнице (через `nsenter`) |
| `t` | встроенный PTY-терминал; отсоединение `F10` или `Ctrl+]` |
| `S` | окно Snapshots & Container: снапшоты, restore, файлы, unlock/lock, backup key |
| `d` | удалить песочницу |
| `l` | полные логи |
| `g` | переключить таблицу ↔ граф в `files` / `net` |
| `Shift+C` | commit изменённых файлов на хост (вкладка `files`) |
| `y` | копировать активную вкладку / выделение / последнюю ошибку |
| `p` | сравнение пресетов (Security / Data / Compat / Encrypted / Confidential; `y` копирует таблицу) |
| `?` | справка |
| `q` | выход |
| `Shift+↑/↓`, `PgUp/PgDn`, `Home/End`, колесо | прокрутка панели |
| `Esc` | снять выделение / закрыть модалку |
| `Ctrl+Shift+C`, `Ctrl+C`, `Super+C`, `Ctrl+Insert` | копировать выделение (wl-copy → xclip → OSC 52 → файл) |

Мышь: drag выделяет текст и копирует при отпускании. TUI получает данные по
**event stream** (`events.subscribe` / `events.setFilter`, события `tick`), без polling-таймера;
при обрыве переподключается.

### Вкладки preview

| Вкладка | Что показывает |
|---|---|
| `log` | `log.txt` выбранной песочницы |
| `files` | изменения overlay (`changes`) или trace-события; таблица/граф `process chain → file` |
| `net` | активные соединения (`boxes.connections`) + trace-события; таблица/граф `app → endpoint` |

`trace: true` (`--trace`) включает расширенный LD_PRELOAD trace в `trace.log`: чтения/записи,
`fopen`, rename/unlink/mkdir/rmdir/symlink/link, `socket`/`bind`/`connect`/`listen`/`accept`/
`sendto`/`recvfrom` (IPv4/IPv6/Unix), DNS `getaddrinfo`, `execve`. Данные показываются в тех же
вкладках `files` и `net` (без отдельного trace-viewer). Ограничение: трассируются только
libc-вызовы динамически слинкованных программ; статические бинарники попадают в `overlay (no audit)`.

### Формы создания/редактирования

Компактное иерархическое меню с прокруткой длинных групп; сверху — основные поля, ниже —
раскрывающиеся группы с живыми summary:

```
Новая / Редактирование песочницы
├─ Основное
│  ├─ Name, Description, Command
│  ├─ Hostname, Work dir, Data dir
│  ├─ RAM disk, Encrypt, Auto-lock, Encrypt snapshots
│  ├─ Filesystem (overlay / ephemeral / readonly)
│  └─ Preset
├─ Network
│  ├─ Enabled, Mode (isolated / host / managed), Backend
│  ├─ Proxy, Proxy mode (off / env / transparent / both)
│  ├─ DNS: enabled, mode (any / allow / deny), allow, deny, servers
│  ├─ Rules (allow/deny CIDR/port/proto)
│  ├─ Ports (8080:80, 5353:53/udp)
│  ├─ Static IP, Static MAC
│  └─ Incoming (deny / allow)
├─ Desktop
│  └─ Wayland, X11, Audio, GPU, D-Bus
├─ Protect
│  ├─ Portal deny (protect)
│  ├─ D-Bus filter, D-Bus allow, D-Bus deny
│  ├─ Nested Wayland
│  ├─ Clipboard (host / private / none)
│  └─ Pulse only
├─ Hardening
│  ├─ Strict, Seccomp, Seccomp mode (deny / allowlist), Drop caps
│  └─ Landlock: enabled, mode, allow, deny, access, net, connect ports, bind ports
├─ Privacy
│  ├─ Mask secrets, Mask paths
│  └─ Anti-fingerprint: master, machine-id, passwd, MAC, IP
├─ Triggers
│  ├─ Init, Start, Stop, Exit, Recovery (команды через ` ;; `)
│  └─ Timeout, ms
├─ Programs
│  └─ Force rules, Start commands
├─ Privileged
│  └─ Enabled, UID, GID
├─ Isolation
│  └─ Backend (namespace / microvm), vCPUs, memory MB, disk MB, kernel
├─ Audit
│  └─ Audit (LD_PRELOAD filegraph), Trace
└─ Limits
   ├─ Memory MB, Memory high MB, Swap max MB, Process memory MB
   ├─ PIDs max, CPU %
   ├─ CPU weight, IO weight, IO max
   └─ cpuset CPUs, cpuset memory nodes
```

`Tab/↑↓` — перемещение, `Enter/→` — раскрыть, `←` — свернуть. При включении `Encrypt` в
редактировании запрашивается пароль и создаётся контейнер. Пресет применяет патч, после чего
отдельные поля можно переопределить перед сохранением.

---

## CLI

Все примеры ниже используют `CLI="bun run cli --"` (или полный путь
`bun run packages/cli/src/index.ts`). Демон запускается автоматически.

### Карта команд

| Категория | Команды |
|---|---|
| **Жизненный цикл** | `list`, `create <name>`, `info <name>`, `update <name>`, `start <name>`, `stop <name>`, `logs <name>`, `exec <name> -- <cmd>`, `launch -- <cmd>` |
| **Наблюдение** | `network <name> [--reset]`, `connections <name>`, `filegraph <name>`, `trace <name> [--lines N] [--clear]` |
| **Изменения** | `changes <name>`, `commit <name>` |
| **Снапшоты** | `snapshots <name>`, `snapshot create <name>`, `snapshot files <name> <id>`, `snapshot restore <name> <id>`, `snapshot delete <name> <id>` |
| **Контейнер** | `container <name> status / init / unlock / lock / backup-key` |
| **Образы** | `export <name> [file.box]`, `import <file>`, `archive export / import` |
| **Конфигурация** | `presets`, `addons`, `addon apply <box> <addon>`, `privileged`, `microvm` |
| **Обслуживание** | `erase <name> [--snapshots] [--logs] [--passes N]` |
| **Портативный режим** | глобальный флаг `--portable <dir>` или `SANDBOX_HOME=<dir>` |

### Базовый сценарий

```sh
CLI="bun run cli --"

$CLI create demo --net --no-gui
$CLI start demo
$CLI exec demo -- 'cat /etc/os-release; id; hostname'
$CLI logs demo --lines 50
$CLI changes demo
$CLI commit demo
$CLI stop demo
$CLI info demo
```

### Изоляция и харденинг

```sh
# strict seccomp + Landlock + маскировка секретов + лимиты
$CLI create hardened --no-gui \
  --strict --seccomp-mode deny \
  --landlock --landlock-mode denylist --landlock-deny "~/.ssh,~/.gnupg" \
  --landlock-net --landlock-connect-ports 443,80 \
  --mask-secrets --mask-paths "~/.aws,~/.kube" \
  --anti-fingerprint \
  --process-memory 256 --memory 512 --pids 128 --cpu 80

# allowlist для недоверенного кода (всё, чего нет в allow-list, → EPERM)
$CLI create untrusted --no-gui --strict --seccomp-mode allowlist

# вернуть compat-профиль (ptrace/unshare/chroot разрешены для Chromium/Electron)
$CLI update hardened --compat --seccomp-mode deny
```

### Сеть

```sh
# managed netns: разрешён только HTTPS, DNS только example.com, порт 8080→80
$CLI create web --net \
  --rules "allow 0.0.0.0/0 443 tcp" \
  --dns-mode allow --dns-allow example.com --dns-deny example.org \
  --ports "8080:80" --incoming deny

# SOCKS5 + transparent proxy + UDP через SOCKS5 UDP ASSOCIATE
$CLI create proxied --net \
  --proxy socks5://127.0.0.1:9050 --proxy-mode transparent \
  --ports "5353:53/udp"

# HTTP CONNECT proxy (UDP остаётся заблокирован — fail-closed)
$CLI create webproxy --net --proxy http://127.0.0.1:8080 --proxy-mode both

# альтернативные backend'ы
$CLI create legacy --net --net-backend slirp4netns
$CLI create routed --net --net-backend veth
$CLI create isolated --no-net --net-mode isolated

# диагностика: identity, backend, proxy, DNS-статистика, nftables/counters
$CLI network web
$CLI network web --reset
```

### Desktop / Protect

```sh
# пресет защиты: вложенный Wayland, без X11, фильтруемый D-Bus, Pulse-only, private clipboard
$CLI create secured --protect --no-gpu

# тонкая настройка
$CLI update secured --clipboard private --audio-policy pulse \
  --dbus-allow org.example.App --dbus-deny org.example.Bad
$CLI update secured --no-wayland --no-x11 --no-audio --no-gpu --no-dbus
$CLI update secured --nested-wayland --dbus-filter --protect
```

### Триггеры, программы, пресеты, аддоны

```sh
$CLI create hooked --no-gui \
  --trigger-init "echo init >> ~/trig.log" \
  --trigger-start "notify-send 'box started'" \
  --trigger-stop "echo stopped >> ~/trig.log" \
  --trigger-exit "echo exited >> ~/trig.log" \
  --trigger-recovery "git -C ~/backup commit -am recovery" \
  --trigger-timeout 10000

$CLI create work --force-programs "firefox,code" --start-programs "xterm"
$CLI launch -- firefox --new-window      # найдёт force-правило и запустит в work
$CLI presets                               # таблица сравнения пресетов (профили)
$CLI presets --json                        # те же пресеты с traits для автоматизации
$CLI create private --preset private
$CLI update private --preset hardened --x11
$CLI create vault --preset vault --password 's3cret' --no-gui   # требует пароль
$CLI addons
$CLI addon apply demo privacy-hardened
```

### Шифрование, снапшоты, образы

```sh
# шифрованный контейнер (upper → container/data.enc, auto-lock при stop)
$CLI create vault --encrypt --password 's3cret' --no-gui
$CLI start vault
$CLI stop vault
SANDBOX_CONTAINER_PASSWORD='s3cret' $CLI start vault
$CLI container vault status
$CLI container vault unlock --password 's3cret'
$CLI container vault lock
$CLI container vault backup-key --password 's3cret' --out vault-recovery.json

# снапшоты
$CLI snapshot create demo
$CLI snapshot create demo --incremental
$CLI snapshot create demo --native
$CLI snapshot create demo --encrypt --password 'snap-pw'
$CLI snapshots demo
$CLI snapshot files demo <id> [--password 'snap-pw']
$CLI snapshot restore demo <id> [--path 0/home/user/file] [--password 'snap-pw']
$CLI snapshot delete demo <id>

# образы и архивы
$CLI export demo demo.box [--snapshots] [--encrypt --password 'img-pw']
$CLI import demo.box --name demo-copy [--password 'img-pw']
$CLI archive export demo demo.tar.gz --snapshots
$CLI archive export demo demo.7z
$CLI archive import demo.tar.gz --name demo-copy
```

### RAM disk, data path, очистка, portable

```sh
$CLI create scratch --ram-disk --no-gui
$CLI update scratch --no-ram-disk           # миграция данных на диск (бокс остановлен)
$CLI update scratch --data-dir /mnt/boxes/scratch
$CLI erase demo --snapshots --logs --passes 2
$CLI --portable /media/usb/sandbox list     # SANDBOX_HOME=/media/usb/sandbox тоже работает
```

### MicroVM

```sh
$CLI microvm                                # диагностика QEMU/KVM/kernel/agent
$CLI create vmbox --microvm --no-gui --no-audit --vm-cpus 2 --vm-memory 1024 --vm-disk 2048
$CLI create vmweb --microvm --no-gui --net --ports 8080:80 --no-audit
$CLI start vmbox
$CLI exec vmbox -- 'uname -r; id; cat /proc/cmdline'
$CLI update vmbox --isolation namespace     # обратно на bwrap
$CLI update vmbox --isolation microvm --vm-memory 2048 --vm-kernel /path/to/vmlinuz
$CLI stop vmbox
```

### Privileged helper

```sh
$CLI privileged
$CLI create webpriv --net --ports 80:8080 --privileged
$CLI create customid --no-gui --priv-uid 12345 --priv-gid 12345
```

---

## Модель изоляции

### Слои защиты

```
                     ┌─────────────────────────────────────┐
                     │         sandboxed process           │
                     └─────────────────┬───────────────────┘
                                       │
   ┌───────────────────────────────────┼───────────────────────────────────┐
   │ 1. Namespaces (bwrap --unshare-all)                                   │
   │    user · pid · ipc · uts · net · mount · cgroup                      │
   ├───────────────────────────────────────────────────────────────────────┤
   │ 2. Filesystem                                                         │
   │    ro-bind /  +  overlay / tmpfs / ro  +  privacy masks               │
   ├───────────────────────────────────────────────────────────────────────┤
   │ 3. Seccomp-bpf                                                        │
   │    deny-list (compat/strict)  или  allowlist                          │
   ├───────────────────────────────────────────────────────────────────────┤
   │ 4. Landlock                                                           │
   │    пути (allow/deny) + TCP connect/bind порты                         │
   ├───────────────────────────────────────────────────────────────────────┤
   │ 5. Привилегии                                                         │
   │    user namespace · NoNewPrivs · CapEff=0 · dropCaps                  │
   ├───────────────────────────────────────────────────────────────────────┤
   │ 6. Ресурсы                                                            │
   │    cgroup v2 (memory/pids/cpu/io/cpuset) + RLIMIT_AS                 │
   ├───────────────────────────────────────────────────────────────────────┤
   │ 7. Сеть                                                               │
   │    isolated / managed netns (pasta/slirp/veth) + nftables + DNS/proxy │
   ├───────────────────────────────────────────────────────────────────────┤
   │ 8. Desktop                                                            │
   │    выборочные сокеты + D-Bus proxy + nested Wayland + clipboard       │
   ├───────────────────────────────────────────────────────────────────────┤
   │ 9. Опционально: KVM microVM (QEMU -M microvm) — своё гостевое ядро    │
   └───────────────────────────────────────────────────────────────────────┘
```

> **Важно:** namespace-бэкенд использует общее ядро хоста. Для границы именно по ядру
> используйте `isolation.backend = "microvm"` (см. раздел [MicroVM](#microvm)).

### Seccomp

| Режим | Что блокируется | Когда использовать |
|---|---|---|
| `deny` + `disableUserns: false` (**compat**, по умолчанию) | Базовый deny-list: `mount`, `umount2`, `pivot_root`, `bpf`, `perf_event_open`, `userfaultfd`, `keyctl`/`add_key`/`request_key`, `io_uring_*`, `setns`, `init_module`/`finit_module`/`delete_module`, `kexec_*`, `clock_settime`/`settimeofday`/`adjtimex`, `reboot`, `syslog`, `open_by_handle_at`, `memfd_secret`, `process_vm_readv/writev`, `swapon/swapoff`, `sethostname/setdomainname`, `iopl/ioperm`, `fanotify_*` и др. `unshare`, `chroot`, `ptrace` **разрешены** для Chromium/Electron | браузеры, обычные GUI-приложения |
| `deny` + `disableUserns: true` (**strict**, `--strict`) | То же + `ptrace`, `chroot`, `unshare` + `bwrap --disable-userns` | недоверенный код, максимальная изоляция; Chromium может не запуститься |
| `allowlist` (`--seccomp-mode allowlist`) | Разрешён только сгенерированный безопасный набор syscall-ов; всё остальное → `EPERM` | запуск заведомо недоверенного кода |

Дополнительно всегда: `--cap-drop ALL` (`security.dropCaps`), `no_new_privs`, user namespace;
внутри userns можно получить `uid=0` (`--priv-uid 0`), но `CapEff` остаётся `0`, и это не даёт
прав на хост. Для команд `exec`/`spawn`/PTY в уже запущенном боксе тот же seccomp-фильтр
применяется через `setpriv`.

### Файловая система

| Режим | Корень `/` | Записи | Сохранение |
|---|---|---|---|
| `overlay` (по умолчанию) | read-only bind + overlay на выбранные пути (`overlayPaths`, по умолчанию `$HOME`) | в `upper/` песочницы | сохраняются; `changes` показывает diff, `commit` переносит на хост |
| `ephemeral` (`--ephemeral`) | read-only bind + tmpfs overlay | в tmpfs | исчезают после остановки |
| `readonly` (`--readonly`) | read-only bind | запрещены | — |

- `overlayPaths`, `rwPaths`, `roPaths`, `tmpfs` задаются в JSON/RPC.
- `storagePath` (`--data-dir`) и `ramDisk` (`--ram-disk`) меняют место хранения данных;
  переключение при остановленном боксе мигрирует каталог.
- Состояние Sandbox (`dataDir`, `$XDG_RUNTIME_DIR`, `~/.local/share/sandbox`) скрыто внутри бокса.
- `/tmp` — отдельный tmpfs; `/proc`, `/dev` — приватные.
- Landlock (`sandbox-launcher --landlock`) применяется и к основному процессу, и к `nsenter`-командам;
  `denylist` реализован перечислением соседей вдоль deny-пути (файлы внутри недоступны).

### Сеть

```
┌──────────────────── managed netns бокса ─────────────────────┐
│                                                              │
│  app ──▶ nftables table inet sandbox (default-deny)          │
│            │                                                 │
│            ├─ DNS :53 ──▶ 127.0.0.1:15353 ──▶ daemon (policy,│
│            │                                  cache, upstream)│
│            ├─ TCP ──▶ transparent proxy :9040 (IPv4/IPv6)    │
│            │            └─ HTTP CONNECT / SOCKS5             │
│            └─ UDP (socks5) ──▶ NFQUEUE 0 ──▶ UDP ASSOCIATE   │
│                                                              │
└──────────────────────────────┬───────────────────────────────┘
                               ▼
                 pasta  /  slirp4netns  /  veth
                               ▼
                    host / internet / proxy
```

#### Режимы сети

| Режим | Описание |
|---|---|
| `isolated` (по умолчанию без `--net`) | отдельный netns без внешних интерфейсов; только loopback |
| `host` | общий netns хоста (`--share-net`); MAC/IP не подменяются, firewall/DNS-политика не применяются |
| `managed` (по умолчанию с `--net`) | отдельный netns на бокс + backend + nftables + DNS relay + proxy + порты |

#### Backend'ы managed-сети

| Backend | IPv4 | IPv6 | Static IP/MAC | Порты host→box | Примечание |
|---|---|---|---|---|---|
| `pasta` (по умолчанию) | `10.0.2.x/24` | `fd00:2::x/64` | да | TCP + UDP (`--tcp-ports`/`--udp-ports`) | rootless, рекомендуется |
| `slirp4netns` | `10.0.2.100/24`, gw `10.0.2.2` | нет | нет | TCP + UDP через API `add_hostfwd` | fallback |
| `veth` | bridge `sandbox0` | да | да | user-space TCP/UDP relays | нужен setuid `sandbox-nethelper` |
| `auto` | — | — | — | — | `pasta`, иначе `slirp4netns` |

#### Firewall, DNS, порты

- `table inet sandbox`: input default-deny (loopback, established, опубликованные guest-порты),
  output default-deny с упорядоченными allow/deny правилами и counters, forward drop.
- Правила: `--rules "allow 0.0.0.0/0 443 tcp; deny 10.0.0.0/8; allow 2001:db8::/32 443 tcp"`.
- DNS: `--dns-mode any|allow|deny`, `--dns-allow`, `--dns-deny`, `--dns-servers`; deny имеет
  приоритет. Resolver слушает `127.0.0.1:15353` и `[::1]:15353`, ходит в daemon по Unix-socket.
  Кэш ответов: 512 записей, TTL до 1h, negative 30s; статистика (`queries/allowed/denied/failed/
  cacheHits/cacheMisses`) сохраняется в `<box>/dns-stats.json`.
- Порты: `--ports "8080:80,5353:53/udp"`; по умолчанию bind на `127.0.0.1`; `incoming` по
  умолчанию `deny`, открываются только опубликованные порты.
- Статические identity: `--static-ip 10.0.2.55/24 --static-mac 02:42:0a:00:02:37`.

#### Proxy

| `proxyMode` | Поведение |
|---|---|
| `off` | proxy не используется |
| `env` | в окружение бокса выставляются `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`; loopback/`localhost` переписываются на gateway netns |
| `transparent` | TCP (IPv4 и IPv6) перенаправляется nftables в `sandbox-transproxy` (`:9040`), который делает HTTP CONNECT или SOCKS5 CONNECT и проверяет правила |
| `both` | env + transparent |

- HTTP-прокси не умеет UDP: UDP остаётся заблокирован (fail-closed).
- С `socks5://` UDP (IPv4/IPv6) уходит в NFQUEUE 0 → `sandbox-transproxy` → SOCKS5 UDP
  ASSOCIATE; ответы возвращаются через `IP_TRANSPARENT`-сокеты.
- IPv6 NDP разрешён; IPv6 proxy endpoint/loopback (`[::1]`) переписывается на `gateway6`.
- При недоступном прокси трафик не выпускается (fail-closed).
- **Нюанс:** в `transparent`-режиме TCP-ответы для host→box port forward тоже могут попадать
  под redirect transparent proxy. Если TCP-портфорвард не работает при включённом transparent
  proxy, используйте `proxyMode=env`/`off` или отдельные правила/проверьте это тестером.

### GUI / Desktop

| Тумблер | Что пробрасывается |
|---|---|
| `gui.wayland` | Wayland-сокет (или вложенный compositor при `nestedWayland`) |
| `gui.x11` | `/tmp/.X11-unix` (небезопасен: общий clipboard/скриншоты) |
| `gui.audio` | PulseAudio; при `audioPolicy=pulse` — только `pulse/native`, без PipeWire |
| `gui.gpu` | `/dev/dri/renderD*` (рендеринг; можно отключить `--no-gpu`) |
| `gui.dbus` | session D-Bus (через фильтрующий proxy при `dbusFilter=true`) |

- **Фильтрующий D-Bus proxy** (`sandbox-dbusproxy`, `gui.dbusFilter=true` по умолчанию):
  разрешены `org.freedesktop.DBus`, `org.freedesktop.portal.*`, Notifications, FileManager1,
  ScreenSaver, StatusNotifierWatcher/Item-*; свои allow/deny через `--dbus-allow/--dbus-deny`.
  Всегда запрещены `org.freedesktop.secrets*`, `org.gnome.keyring*`, `org.kde.kwalletd*`,
  `org.freedesktop.impl.portal.*`, secret-интерфейсы. Отказы пишутся в `desktop/dbus-proxy.log`.
- **Nested Wayland** (`sandbox-wayland-comp`, wlroots): безопасные глобалы `wl_compositor`,
  `wl_subcompositor`, `xdg_wm_base`, `wl_seat`, `wl_output`, `wl_shm`, опционально
  `wl_data_device_manager`; нет screencopy/data-control/virtual-keyboard/input-capture.
- **Protect** (`--protect`): добавляет deny для portal-интерфейсов ScreenCast, Screenshot,
  RemoteDesktop, InputCapture, GlobalShortcuts, Camera, Location; в TUI/CLI включает пресет
  (`nestedWayland`, private clipboard, pulse-only, D-Bus filter, X11 off), поля можно менять отдельно.
- **Clipboard**: `host` — общий с хостом (совместимость), `private` — только внутри вложенного
  Wayland, `none` — без `wl_data_device_manager`. X11, если включён, всё равно даёт общий clipboard.
- Ограничения: вложенное окно видно host-композитору; X11 по своей природе допускает
  скриншоты/кейлоггинг — отключайте его для защиты.

### Privileged helper и UID/GID

- `sandbox-privhelper` (setuid root; `SANDBOX_PRIVHELPER` / `privileged.status`):
  `relay --proto tcp|udp --listen ADDR --port PORT --target-host ADDR --target-port PORT`
  биндит сокет, сбрасывает привилегии до вызывающего uid/gid, печатает `READY` и проксирует трафик.
  Не-root пользователи могут биндить порты `<1024` только на loopback.
- `privileged.enabled` (`--privileged`) направляет все managed host-портфорварды через helper;
  порты `<1024` всегда требуют helper. Для `pasta`/`slirp4netns` backend получает
  непривилегированный loopback-порт, а helper слушает привилегированный; veth-релеи идут через helper.
- `privileged.uid/gid` (`--priv-uid/--priv-gid`) задают UID/GID процесса внутри user namespace
  (`bwrap --uid/--gid`); файлы на хосте остаются принадлежать вызывающему пользователю.
- veth/bridge по-прежнему требует отдельный setuid `sandbox-nethelper`.
- `sandbox privileged` / RPC `privileged.status` показывает helper, nethelper, polkit policy и capabilities.

### Автоматизация

- **Триггеры** (`triggers.{init,start,stop,exit,recovery}`, `timeoutMs` = 10000): host-команды
  `/bin/sh -c` с окружением `SANDBOX_BOX`, `SANDBOX_EVENT`, `SANDBOX_BOX_ROOT`,
  `SANDBOX_TRIGGER_TIMEOUT_MS`. `init` — после создания/импорта, `start` — после запуска,
  `stop` — после явной остановки, `exit` — при завершении процесса, `recovery` — после `commit`
  или restore снапшота. Вывод и код возврата пишутся в `log.txt`; ошибки/таймаут не блокируют операцию.
  Несколько команд на событие: повторяющиеся `--trigger-*`, JSON/RPC или ` ;; ` в TUI.
- **Programs / force rules:** `programs.force` (точная команда, basename или glob `*`/`?`)
  проверяются `sandbox launch -- <cmd>` по всем боксам в порядке имён; первое совпадение
  запускает бокс при необходимости и спавнит команду через `boxes.spawn`. `programs.start`
  выполняются внутри бокса сразу после успешного старта (nsenter, лог в `log.txt`).
- **Пресеты и аддоны:** см. раздел [Конфигурация](#конфигурация); `update --preset X` применяет
  патч, затем явные флаги переопределяют поля.

### MicroVM

```
┌──────────────────────────── host ────────────────────────────┐
│  sandboxd ── virtio-serial (control: exec/spawn/PTY/procs)   │
│      │                                                       │
│      ├─ QEMU -M microvm -enable-kvm                          │
│      │    ├─ virtio-9p: host root read-only                  │
│      │    ├─ virtio-blk: <box>/microvm/root.img (ext4 upper) │
│      │    └─ virtio-net: user-net NAT или без NIC            │
│      ▼                                                       │
│  ┌──────────────── guest kernel (своё ядро) ───────────────┐ │
│  │  sandbox-vm-init (PID 1) + процесс бокса                 │ │
│  │  overlayfs: 9p lower + ext4/tmpfs upper                  │ │
│  └──────────────────────────────────────────────────────────┘ │
└──────────────────────────────────────────────────────────────┘
```

- Включается `isolation.backend = "microvm"` (`--microvm` / `--isolation microvm`).
- Работают: start/stop, `exec`/`spawn`/PTY, `programs.start`, триггеры, логи, export/import;
  host root шарится read-only через virtio-9p, изменения — в `root.img` (или tmpfs для
  `ephemeral`, ro-bind для `readonly`).
- `privacy.maskSecrets`/`maskPaths` и `fingerprint.machineId` применяются внутри гостя.
- Сеть: `isolated` (без NIC) или QEMU user-net NAT (`host`/`managed`): guest `10.0.2.15/24`,
  gateway `10.0.2.2`, DNS `10.0.2.3`, hostfwd; `proxyMode=env` работает, но nftables/DNS-политика/
  transparent proxy/static IP (кроме `10.0.2.15`)/`incoming=allow`/порты `<1024` — нет.
  QEMU user-net может достучаться до сервисов хоста через `10.0.2.2`.
- Ограничения: **headless** (Wayland/X11/GPU/D-Bus/audio не пробрасываются), шифрование
  контейнера отклоняется, `changes`/`commit` и tar-снапшоты не покрывают `root.img`,
  `seccomp`/Landlock/audit/trace/`overlayPaths`/`rwPaths`/`roPaths` — особенности namespace-бэкенда
  (в microVM граница — само гостевое ядро).
- Требования: QEMU >= 5.1 (`-M microvm`), `/dev/kvm`, гостевое ядро и модули, `zstd`, `mkfs.ext4`,
  `gcc` со статической libc для `sandbox-vm-init`. Первый старт собирает initramfs в
  `<dataDir>/microvm/initramfs-*.cpio.gz`; `sandbox microvm` показывает доступность.

### Приватность и лимиты

**Приватность:**

- `privacy.maskSecrets` (`--mask-secrets`): `~/.ssh`, `~/.gnupg`, `~/.local/share/keyrings`
  заменяются пустым tmpfs (0700) или пустым ro-файлом; `privacy.maskPaths` — свои пути.
  Записи внутри масок исчезают, хост не меняется.
- `privacy.antiFingerprint` (`--anti-fingerprint`) + части `fingerprint.{machineId,passwd,mac,ip}`:
  - `machineId`: детерминированный 32-hex из `sha256("sandbox-machine-id:" + name)` для
    `/etc/machine-id` и `/var/lib/dbus/machine-id`;
  - `passwd`: минимальные `/etc/passwd` (root, текущий пользователь, nobody), `/etc/group`,
    пустые `/etc/shadow` и `/etc/gshadow`;
  - `hostname`: `/etc/hostname` совпадает с hostname бокса;
  - `mac`/`ip`: identity в managed-сети (детерминированные или static); `/sys/class/net` скрыт
    пустым tmpfs. В `network.mode=host` подменить MAC/IP нельзя — нужен `managed`.

**Лимиты (cgroup v2 + RLIMIT_AS):**

| Параметр | Что делает |
|---|---|
| `limits.memoryMb` | `memory.max` |
| `limits.memoryHighMb` | `memory.high` |
| `limits.memorySwapMaxMb` | `memory.swap.max` |
| `limits.pidsMax` | `pids.max` |
| `limits.cpuPercent` | `cpu.max` (например 50 → `50000 100000`) |
| `limits.cpuWeight` | `cpu.weight` |
| `limits.ioWeight` | `io.weight` |
| `limits.ioMax` | `io.max` (например `"8:0 rbps=1048576 wbps=524288"`) |
| `limits.cpusetCpus` / `cpusetMems` | `cpuset.cpus` / `cpuset.mems` |
| `limits.processMemoryMb` | `RLIMIT_AS` через `sandbox-launcher --mem-mb` |

Дерево процессов переносится в leaf-cgroup под `app.slice`; остановка убивает через `cgroup.kill`.
Команды `exec`/`spawn`/PTY в запущенном боксе входят в cgroup namespace и при `dropCaps` сбрасывают
capabilities через `sandbox-launcher --drop-caps`.

---

## Конфигурация

Конфиг хранится в `~/.config/sandbox/boxes/<name>.json` (или `<SANDBOX_HOME>/config/boxes/`).
TUI, CLI-флаги и RPC `boxes.create`/`boxes.update` работают с одной и той же нормализованной
схемой `BoxConfig`.

### Иерархия настроек

```
BoxConfig
├─ name, description, command, workingDir, hostname, preset
├─ filesystem
│  ├─ mode: overlay | ephemeral | readonly
│  ├─ overlayPaths[], rwPaths[], roPaths[], tmpfs[]
├─ network
│  ├─ enabled, mode: isolated | host | managed
│  ├─ backend: auto | pasta | slirp4netns | veth
│  ├─ proxy, proxyMode: off | env | transparent | both
│  ├─ dns { enabled, mode: any|allow|deny, allow[], deny[], servers[] }
│  ├─ rules[] { action: allow|deny, cidr?, port?, protocol?, comment? }
│  ├─ ports[] { host, guest, protocol: tcp|udp, hostAddress? }
│  ├─ staticIp, staticMac, incoming: deny | allow
├─ gui
│  ├─ enabled, wayland, x11, audio, gpu, dbus
│  ├─ dbusFilter, dbusAllow[], dbusDeny[]
│  ├─ audioPolicy: full | pulse
│  ├─ clipboard: host | private | none
│  └─ nestedWayland, protect
├─ security
│  ├─ seccomp, seccompMode: deny | allowlist
│  ├─ disableUserns, dropCaps
│  └─ landlock { enabled, mode: denylist|allowlist, allow[], deny[], access: read|write|full,
│                network { enabled, connectPorts[], bindPorts[] } }
├─ privacy
│  ├─ maskSecrets, maskPaths[]
│  └─ antiFingerprint, fingerprint { machineId, passwd, mac, ip }
├─ isolation
│  ├─ backend: namespace | microvm
│  └─ microvm { vcpus, memoryMb, diskMb, kernel? }
├─ limits
│  └─ memoryMb, memoryHighMb, memorySwapMaxMb, processMemoryMb, pidsMax,
│     cpuPercent, cpuWeight, ioWeight, ioMax, cpusetCpus, cpusetMems
├─ privileged { enabled, uid?, gid? }
├─ encryption { enabled, autoLock, encryptSnapshots }
├─ triggers { init[], start[], stop[], exit[], recovery[], timeoutMs }
├─ programs { force[], start[] }
├─ audit, trace, env{}
├─ ramDisk, storagePath?
└─ createdAt, updatedAt
```

### Пример JSON

```json
{
  "name": "web-hardened",
  "description": "Изолированный браузер/веб-клиент",
  "command": "/bin/bash",
  "hostname": "web-hardened",
  "filesystem": {
    "mode": "overlay",
    "overlayPaths": ["/home/user"],
    "rwPaths": [],
    "roPaths": [],
    "tmpfs": []
  },
  "network": {
    "enabled": true,
    "mode": "managed",
    "backend": "auto",
    "proxy": "socks5://127.0.0.1:9050",
    "proxyMode": "transparent",
    "dns": {
      "enabled": true,
      "mode": "allow",
      "allow": ["example.com"],
      "deny": ["example.org"],
      "servers": []
    },
    "rules": [
      { "action": "allow", "cidr": "0.0.0.0/0", "port": "443", "protocol": "tcp" }
    ],
    "ports": [
      { "host": 8080, "guest": 80, "protocol": "tcp" },
      { "host": 5353, "guest": 53, "protocol": "udp" }
    ],
    "staticIp": "",
    "staticMac": "",
    "incoming": "deny"
  },
  "gui": {
    "enabled": true,
    "wayland": true,
    "x11": false,
    "audio": true,
    "gpu": true,
    "dbus": true,
    "dbusFilter": true,
    "dbusAllow": [],
    "dbusDeny": [],
    "audioPolicy": "pulse",
    "clipboard": "private",
    "nestedWayland": true,
    "protect": true
  },
  "security": {
    "seccomp": true,
    "seccompMode": "deny",
    "disableUserns": true,
    "dropCaps": true,
    "landlock": {
      "enabled": true,
      "mode": "denylist",
      "allow": [],
      "deny": ["~/.ssh", "~/.gnupg", "~/.local/share/keyrings"],
      "access": "full",
      "network": { "enabled": true, "connectPorts": [443], "bindPorts": [] }
    }
  },
  "privacy": {
    "maskSecrets": true,
    "maskPaths": ["~/.aws", "~/.kube"],
    "antiFingerprint": true,
    "fingerprint": { "machineId": true, "passwd": true, "mac": true, "ip": true }
  },
  "isolation": {
    "backend": "namespace",
    "microvm": { "vcpus": 2, "memoryMb": 1024, "diskMb": 2048 }
  },
  "limits": {
    "memoryMb": 512,
    "memoryHighMb": 384,
    "memorySwapMaxMb": 0,
    "processMemoryMb": 256,
    "pidsMax": 128,
    "cpuPercent": 80,
    "cpuWeight": 100,
    "ioWeight": 250,
    "ioMax": "8:0 rbps=1048576 wbps=524288",
    "cpusetCpus": "0-3",
    "cpusetMems": "0"
  },
  "privileged": { "enabled": false },
  "encryption": { "enabled": false, "autoLock": true, "encryptSnapshots": false },
  "triggers": { "init": [], "start": [], "stop": [], "exit": [], "recovery": [], "timeoutMs": 10000 },
  "programs": { "force": [], "start": [] },
  "audit": true,
  "trace": false,
  "env": {},
  "ramDisk": false
}
```

### Пресеты (сравнение профилей)

Пресеты — это готовые профили бокса. Сравнение доступно тремя способами:

- CLI: `sandbox presets` (таблица) или `sandbox presets --json` (машинночитаемые `traits`);
- TUI: клавиша `p` открывает модалку **Presets — comparison** (Esc/q — закрыть, `y` — копировать);
- RPC: `presets.list` возвращает `PresetDefinition[]` с полями `traits` и `requiresPassword`.

| Пресет | Label | Security Hardened | Data Protection | Compatibility | Encrypted | Confidential |
|---|---|:---:|:---:|:---:|:---:|:---:|
| `hardened` | Security Hardened | ✅ | ✅ | — | — | — |
| `security-only` | Security Only | ✅ | — | — | — | — |
| `private` | Data Protection | — | ✅ | — | — | — |
| `headless` | Headless (Baseline) | — | — | — | — | — |
| `private-compat` | Data + Compatibility | — | ✅ | ✅ | — | — |
| `compat` | Compatibility | — | — | ✅ | — | — |
| `vault` | Confidential Vault | — | — | ✅ | ✅ | ✅ |

Старые имена (`security`, `privacy`, `compat-chromium`, `compat-headless`, `privacy-compat`)
поддерживаются как **deprecated-алиасы** с предупреждением в CLI и автоматически преобразуются
в новые (`security → hardened`, `privacy → private`, `compat-chromium → compat`,
`compat-headless → headless`, `privacy-compat → private-compat`).

Что означают колонки:

| Колонка | Что даёт пресет |
|---|---|
| **Security Hardened** | strict userns (`--disable-userns`), seccomp allowlist, Landlock, `dropCaps`; у `hardened`/`security-only` |
| **Data Protection** | `maskSecrets`, `antiFingerprint` (machine-id/passwd/MAC/IP), nested Wayland, `protect`, private clipboard, pulse-only, фильтруемый D-Bus |
| **Compatibility** | compat seccomp (`unshare`/`chroot`/`ptrace` разрешены), полный GUI (Wayland/X11/audio/GPU/D-Bus), host clipboard и full audio |
| **Encrypted** | `encryption.enabled=true` — контейнер AES-256-GCM/scrypt; требует `--password` / `SANDBOX_CONTAINER_PASSWORD` (в TUI — запрос пароля) |
| **Confidential** | `vault`: шифрованный контейнер + `autoLock` + `encryptSnapshots` (шифрованные снапшоты) |

Описания профилей:

- **`hardened`** — максимум защиты и приватности: strict seccomp allowlist + Landlock + маскировка
  секретов + anti-fingerprinting + nested Wayland/protect/private clipboard/pulse-only/D-Bus filter.
- **`security-only`** — только security hardening: strict seccomp allowlist + Landlock, GUI выключен,
  сеть isolated; без маскировки данных и anti-fingerprinting.
- **`private`** — только защита данных: `maskSecrets`, anti-fingerprint, nested Wayland, `protect`,
  private clipboard, pulse-only, фильтруемый D-Bus; seccomp compat, Landlock выключен.
- **`headless`** — базовый headless-профиль: compat seccomp, GUI выключен, сеть isolated,
  без дополнительных защит.
- **`private-compat`** — защита данных + совместимость: маскировка секретов и anti-fingerprint,
  фильтруемый D-Bus, но полный GUI (Wayland/X11/audio/GPU, host clipboard, full audio).
- **`compat`** — совместимость: compat seccomp, полный GUI, фильтруемый D-Bus, без strict userns
  (Chromium/Electron и обычные desktop-приложения).
- **`vault`** — конфиденциальный сейф: совместимый GUI + шифрованный контейнер (AES-256-GCM/scrypt),
  `autoLock` и шифрованные снапшоты. При создании/применении к нешифрованному боксу требует пароль
  (`--password`, `SANDBOX_CONTAINER_PASSWORD`, либо запрос в TUI); контейнер инициализируется сразу.

```sh
$CLI presets
$CLI presets --json
$CLI create hardened --preset hardened
$CLI create secure-headless --preset security-only --no-gui
$CLI create private --preset private
$CLI create compat --preset private-compat
$CLI create work --preset compat
$CLI create vault --preset vault --password 's3cret'
$CLI update work --preset hardened --x11
$CLI update legacy --preset privacy                  # старый алиас → private (warning)
```

`update --preset X` сначала применяет пресет, затем явные флаги переопределяют поля. Пресет
`vault` при применении к уже зашифрованному инициализированному боксу пароль не требует; при
применении к нешифрованному — требует и инициализирует контейнер.

**Аддоны:** встроенные `gpu-dev`, `browser-compat`, `privacy-hardened`, `tracing`. Пользовательские
аддоны — `<configDir>/addons/<name>.json` с `{ "name", "description", "patch": { ... } }`;
`addon apply <box> <addon>` мержит патч (массивы programs/triggers объединяются).

---

## Хранилище

```
~/.config/sandbox/                         # конфиги (или <SANDBOX_HOME>/config)
├─ boxes/
│  └─ <name>.json
└─ addons/
   └─ <name>.json

~/.local/share/sandbox/                    # данные (или <SANDBOX_HOME>/data)
├─ daemon.log
├─ microvm/
│  └─ initramfs-*.cpio.gz
└─ boxes/<name>/
   ├─ upper/0/...  work/0/...              # overlayfs
   ├─ log.txt  audit.log  trace.log        # + .1 ... .N (ротация)
   ├─ runtime.json  dns-stats.json  netns.json
   ├─ seccomp.bpf  landlock.conf
   ├─ machine-id  passwd  group  hostname  mask-empty
   ├─ snapshots/
   │  ├─ *.tar.gz  *.tar.gz.enc  *.json
   │  ├─ .incremental.snar
   │  └─ *.btrfs/...
   ├─ container/
   │  ├─ header.json  state.json
   │  ├─ data.enc                         # зашифрованный upper
   │  └─ master-key.backup?               # опционально
   ├─ desktop/
   │  ├─ wayland.sock  dbus.sock
   │  └─ wayland-comp.log  dbus-proxy.log
   └─ microvm/
      └─ root.img                         # ext4 upper для microVM

$XDG_RUNTIME_DIR/sandbox/sandboxd.sock     # сокет демона
```

- **Portable mode:** `SANDBOX_HOME=<dir>` или `--portable <dir>` → `<dir>/{config,data,run}`,
  независимый сокет и демон. Держите путь коротким (Unix socket ≈108 байт); namespaces/overlayfs
  всё равно требуются от хоста.
- **RAM disk:** `ramDisk: true` → `/dev/shm/sandbox-<uid>/boxes/<name>/` (tmpfs, данные исчезают
  после перезагрузки, занимают `/dev/shm`).
- **Кастомный data path:** `storagePath` / `--data-dir`; переключение при остановленном боксе
  переносит весь каталог (work/ пересоздаётся).
- **Логи:** `SANDBOX_LOG_MAX_MB` (по умолчанию 10), `SANDBOX_LOG_KEEP` (по умолчанию 3; `0` —
  удалять старые); `daemon.log` ротируется при (пере)запуске демона.
- **slirp4netns:** API-сокеты в `/tmp/sandbox-net-<uid>/`.

---

## Шифрование, снапшоты, образы

| Возможность | Формат / поведение |
|---|---|
| **Шифрованный контейнер** | `encryption.enabled`; пароль → scrypt → ключ, оборачивающий случайный 256-битный master key (AES-256-GCM). При lock `upper/` → `container/data.enc`, plaintext удаляется. `autoLock` (по умолчанию true) блокирует при stop/exit. `backup-key` пишет 0600 recovery-файл. Пароль не хранится; после рестарта демона ключ нужно ввести снова (`--password` / `SANDBOX_CONTAINER_PASSWORD` / TUI) |
| **Снапшоты** | только для остановленного бокса: `full` (tar.gz), `incremental` (GNU tar `--listed-incremental`), `native` (btrfs/zfs), `encrypted` (пароль или ключ контейнера). Selective recovery через `--path 0/home/user/file`; отсутствующие пути удаляются из upper. Удаление родителя incremental-цепочки запрещено |
| **`.box` образ** | один файл: `SBXBOX0\n` + tar.gz (plain) или `SBXENC1` (scrypt+AES-256-GCM, `--password` / `SANDBOX_BOX_PASSWORD`); manifest + config + upper/container (+ snapshots). Импорт проверяет пути, умеет `--name`, сохраняет locked-состояние; `storagePath` не экспортируется |
| **Архивы** | `tar`, `tar.gz`, `tar.xz`, `7z` (`bsdtar` или `7z/7zz/7za`); `manifest.json`, `box.json`, `data/upper`, `data/container`, опционально `data/snapshots`; шифрование только для `.box` |
| **Secure erase** | `erase <name> [--snapshots] [--logs] [--passes N]`: перезапись regular-файлов в `upper/`, `work/`, `container/data.enc` случайными байтами, затем unlink; пересоздаёт пустые upper/work; best effort (CoW/SSD wear-leveling могут сохранять старые блоки) |

---

## Тестер безопасности `sandbox-audit`

`./sandbox-audit` (или `bun run audit`) — **автономный консольный аудит в стиле PEAS**.
Он не просто читает конфиг, а поднимает временный портативный Sandbox, создаёт временные
песочницы и выполняет в них реальные проверки. Ваши существующие песочницы, конфиги и демон
не затрагиваются.

```
┌──────────────────────────────────────────────────────────────────────────────┐
│                        ./sandbox-audit  (запуск)                            │
└───────────────────────────────────┬──────────────────────────────────────────┘
                                    ▼
        ┌───────────────────────────────────────────────────────────┐
        │ 1. Создать временный SANDBOX_HOME=/tmp/sandbox-audit-XXXX │
        │ 2. Запустить отдельный sandboxd (свой Unix-сокет)         │
        │ 3. Создать временные боксы: audit_ns, audit_strict, ...   │
        │ 4. Выполнить реальные пробы внутри боксов                 │
        │ 5. Напечатать отчёт: isolated / Not isolated / skipped    │
        │    + «где:» и «как:» для каждого пункта                   │
        │ 6. Удалить боксы, демон и временный каталог               │
        └───────────────────────────────────────────────────────────┘
                                    │
                                    ▼
              реальные боксы и ваш sandboxd — НЕ трогаются
```

### Как он работает

1. **Изоляция запуска.** Создаётся временный `SANDBOX_HOME` (по умолчанию
   `/tmp/sandbox-audit-XXXXXX`), в нём запускается собственный `sandboxd` со своим сокетом.
   Переменные окружения `SANDBOX_SOCKET` сбрасываются, чтобы не подключиться к рабочему демону.
2. **Временные боксы.** Для каждой группы проверок создаются боксы с нужной конфигурацией
   (`audit_ns`, `audit_strict`, `audit_allow`, `audit_ll_*`, `audit_net`, `audit_udp`,
   `audit_proxy_v6`, `audit_desk`, `audit_vm` и т.д.).
3. **Реальные пробы.** Тестер запускает команды внутри боксов через RPC (`boxes.exec`,
   `boxes.start/stop`, `boxes.network`, `boxes.filegraph`, `boxes.trace`, `boxes.spawn`), а на
   хосте — вспомогательные серверы (HTTP, UDP echo, SOCKS5 UDP, IPv6 HTTP CONNECT proxy) и
   проверяет фактические результаты: коды возврата, `/proc/self/status`, содержимое файлов,
   сетевые ответы, nftables, cgroup-файлы, логи.
4. **Отчёт.** Каждый пункт получает статус и пояснения:
   - `[isolated]` — защита подтверждена;
   - `[Not isolated]` — не работает / не включена / не подтверждена;
   - `[skipped]` — нет зависимости или проверка неприменима (с причиной).
5. **Очистка.** В `finally` удаляются все временные боксы, останавливается временный демон,
   удаляются `HOME_AUDIT` (`~/.cache/sandbox-audit-<id>`) и рабочий каталог (если не `--keep`).
   При `SIGINT`/`SIGTERM` очистка тоже выполняется.

### Запуск и режимы

```sh
./sandbox-audit                     # полный цветной отчёт (временный портативный экземпляр)
bun run audit --no-color            # то же через package.json script
./sandbox-audit --quick             # пропустить медленные проверки
./sandbox-audit --json              # машиночитаемый JSON (для CI)
./sandbox-audit --keep              # сохранить временный портативный home
./sandbox-audit --workdir DIR       # использовать указанный SANDBOX_HOME
./sandbox-audit --box mybox         # аудит настроек существующей песочницы (на клоне)
./sandbox-audit --box mybox --menu  # интерактивное меню «что включить / выключить»
SANDBOX_HOME=/media/usb/sbx ./sandbox-audit --box mybox   # песочница из portable-экземпляра
```

| Опция | Описание |
|---|---|
| `--no-color` / `--color`, `NO_COLOR=1` | управление ANSI-цветами |
| `--json` | вывод `{ host, workdir, target, results[], summary }`; `results[]` содержит `section`, `name`, `status`, `where`, `how`, `remediation` |
| `--quick` | пропускает microVM, архивы (tar/7z), native btrfs/zfs, IPv6 transparent proxy, SOCKS5 UDP |
| `--workdir DIR` | свой портативный `SANDBOX_HOME` вместо временного |
| `--box NAME` | аудит конкретной настроенной песочницы на безопасном клоне (см. ниже) |
| `--menu` | после отчёта открыть интерактивное меню регулировки защит |
| `--keep` | не удалять временный каталог после проверки |
| `-h`, `--help` | справка |

**Коды выхода:** `0` — нет ни одного `Not isolated`; `1` — есть хотя бы один `Not isolated`;
`2` — ошибка запуска/неверные аргументы.

### Формат вывода

```
══════════════════════════════════════════════════════════════════════════════
[+] 1. Namespaces, seccomp, capabilities, Landlock, cgroup, privacy
══════════════════════════════════════════════════════════════════════════════
  [isolated]      Пространства имён (user, pid, ipc, uts, net, mount, cgroup)
      где: процесс внутри бокса: /proc/self/ns/*, hostname
      как: все 7 namespace inode отличаются от хостовых; hostname=audit_ns

  [isolated]      seccomp deny-list: mount заблокирован
      где: python3 ctypes.syscall(mount) внутри бокса audit_ns (некорректные аргументы...)
      как: mount → EPERM (seccomp); на хосте без seccomp: EFAULT(14)

  [Not isolated]  ...
      где: ...
      как: ...

  [skipped]       ...
      где: ...
      как: ...

══════════════════════════════════════════════════════════════════════════════
[+] SUMMARY
══════════════════════════════════════════════════════════════════════════════
  isolated: 59   Not isolated: 0   skipped: 3   total: 62

  Skipped:
    • [2. ...] Нативные btrfs/zfs снапшоты: ...
    • [6. ...] sandbox-privhelper ...: helper не найден ...
    • [6. ...] sandbox-nethelper ...: helper не установлен setuid root ...
```

Что важно знать о выводе:

- В подробном отчёте по разделам видны **все** пункты с `где:` и `как:`.
- В финальном `SUMMARY` по именам перечисляются только `Not isolated` и `Skipped`; успешные
  `isolated` входят в счётчик `isolated` и в `total` (в `--menu` и `--json` они доступны).
- В `--box NAME` дополнительно печатается блок **«Регулировка: что включить / выключить»**:
  для `Not isolated` — как включить, для `isolated` — как выключить; для непереключаемых
  встроенных защит (namespaces, setuid/file caps, root-притворство) команда не предлагается.
- `--json` содержит полный массив `results` и `summary`; удобно для CI и сравнения прогонов.

### Что именно проверяется

Полный прогон на тестовом хосте: **62 пункта** (59 `isolated`, 0 `Not isolated`, 3 `skipped`;
число может меняться в зависимости от наличия `pacman`/`apt-get` и helper'ов).

#### Раздел 1. Namespaces, seccomp, capabilities, Landlock, cgroup, privacy

| Проверка | Как проверяется |
|---|---|
| Пространства имён (user, pid, ipc, uts, net, mount, cgroup) | Внутри `audit_ns` читаются inode `/proc/self/ns/*` и сравниваются с хостом; проверяется `hostname` |
| `no_new_privs` + сброс capabilities | `/proc/self/status`: `NoNewPrivs: 1`, `CapEff: 0000000000000000` |
| seccomp deny-list (compat) | `/proc/self/status` → `Seccomp: 2`; `unshare -Ur` в compat разрешён (`COMPAT_UNSHARE=0`) |
| seccomp deny-list: `mount`, `keyctl`, `bpf`, `userfaultfd`, `io_uring_setup`, `perf_event_open` (6 пунктов) | Python `ctypes.syscall()` с некорректными аргументами; на хосте без seccomp ядро возвращает `EFAULT`/`EINVAL`/`ENOTSUP`, внутри бокса должен быть `EPERM` (подробнее ниже) |
| strict: запрет вложенных user namespaces | В `audit_strict` (`disableUserns=true`): `unshare -Ur` блокируется, `Seccomp: 2` |
| seccomp strict: `ptrace` заблокирован | `ptrace(PTRACE_TRACEME)` внутри strict-бокса возвращает `EPERM` |
| seccomp strict: матрица опасных syscall | Все 6 syscall-ов из матрицы возвращают `EPERM` в strict-профиле |
| seccomp allowlist для недоверенного кода | `echo ALLOW_OK` выполняется, `Seccomp: 2`; профиль allowlist |
| seccomp allowlist: `ptrace` заблокирован | `ptrace(PTRACE_TRACEME)` → `EPERM` |
| seccomp allowlist: матрица опасных syscall | Все 6 syscall-ов возвращают `EPERM` в allowlist-профиле |
| Landlock denylist | `cat` разрешённого файла успешен; файл в deny-пути недоступен (EACCES) |
| Landlock allowlist | Разрешённый путь читается; путь вне allowlist недоступен |
| Landlock network (TCP connect/bind) | Локальный TCP-сервер: connect на порт заблокирован при `connectPorts=[1]` и успешен при `connectPorts=[port]` |
| RLIMIT_AS на процесс | `ulimit -v` внутри бокса = `processMemoryMb * 1024` KiB |
| cgroup v2 лимиты | Читаются `memory.max`, `memory.high`, `memory.swap.max`, `pids.max`, `cpu.max`, `cpu.weight`, `io.weight`, `io.max`, `cpuset.cpus/mems` из runtime cgroup |
| LD_PRELOAD audit/trace | Запись файла → `boxes.filegraph` видит активность, `boxes.trace` непустой |
| Privacy: маскировка секретов, machine-id, passwd/group, hostname | `machine-id` отличается от хоста; `passwd` ≤ 4 строк; hostname = имя бокса; secret/maskSecrets недоступны; `~/.ssh` пуст |
| Root/capabilities не дают прав на хост | Запись в `/usr/local/bin/.sandbox-audit-install-<id>` внутри бокса: на хосте файл не появляется; `CapEff=0`, `NoNewPrivs=1` |
| setuid/sudo: привилегии не повышаются | `sudo -n id -u` (setuid-root) завершается ошибкой, uid 0 не получен; `NoNewPrivs=1`, `CapEff=0` |
| File capabilities: caps не выдаются | `getcap` внутри бокса видит xattr; долгоживущий capped-бинарник (`ksgrd_network_helper` или `btop` через `script`) запускается с `CapEff=0000000000000000` |
| Root-притворство и установка пакетов | Бокс с `privileged.uid=0`: `uid=0`, но `CapEff=0`, `NoNewPrivs=1`; выполняется `pacman -Sw iana-etc` (или `apt-get -s install`), проверяется, что host package DB/cache, lock-файлы и `/usr/local/bin`-маркер не изменились |

#### Раздел 2. Filesystem, recovery, encryption, snapshots, archives

| Проверка | Как проверяется |
|---|---|
| Overlay copy-on-write + changes + commit | Запись в overlay-путь не меняет хост до `commit`; `boxes.changes` видит файл; `boxes.commit` переносит его на хост |
| Ephemeral: записи исчезают | Файл читается внутри, но отсутствует на хосте и в постоянном `upper` |
| Readonly: корень только для чтения | Запись в `/` запрещена, чтение работает |
| Кастомный data path + перенос | Смена `--data-dir`/`storagePath` у остановленного бокса переносит данные |
| RAM-disk data path + миграция | Данные под `/dev/shm/sandbox-<uid>/boxes/<name>`; переключение на диск переносит их |
| Шифрованный контейнер | Создание с паролем, неверный пароль отклоняется, lock/unlock и `backup-key` работают |
| Снапшоты: full + incremental + listFiles + restore | Создаются, перечисляются файлы, restore возвращает содержимое |
| Выборочный recovery | Восстанавливается только выбранный путь |
| Шифрованные снапшоты | Создание/восстановление с паролем |
| Нативные btrfs/zfs снапшоты | Проверяются при поддержке ФС/прав; на tmpfs/без прав — `skipped` |
| `.box` образ | Plain и encrypted export/import, проверка содержимого |
| Архивы tar / tar.gz / tar.xz / 7z | Export/import каждого формата |
| Secure erase | Перезапись upper/work/container, опционально snapshots/logs; upper пуст |

#### Раздел 3. Network isolation, firewall, DNS, proxy

| Проверка | Как проверяется |
|---|---|
| Isolated network | В боксе только loopback, 0 внешних интерфейсов и маршрутов |
| Managed netns + nftables | `pasta` запущен, `table inet sandbox` присутствует; HTTPS 443 разрешён, HTTP 80 заблокирован |
| Anti-fingerprinting MAC/IP | Детерминированный MAC `02:42:...` и IP из identity |
| DNS-политика allow/deny | `getent hosts example.com` успешен, `example.org` заблокирован (deny приоритетнее) |
| TCP-проброс host→box | `python3 -m http.server` в боксе; HTTP-запрос с хоста на `127.0.0.1:<hostPort>` → 200 |
| UDP-проброс host→box | UDP echo-сервер в боксе; датаграмма с хоста → ответ `PONG:PING` через `pasta --udp-ports` |
| Статические IP/MAC | `ip -o link/addr show` внутри netns показывает заданные значения |
| Proxy env mode | `HTTP_PROXY` переписан на gateway netns (`127.0.0.1:9` → `10.0.2.1:9`) |
| Transparent proxy fail-closed | Мёртвый прокси `127.0.0.1:9`: curl не выпускает трафик |
| IPv6 transparent proxy | In-process HTTP CONNECT proxy на `[::1]`; `proxy=http://[::1]:port` → `gateway6`; IPv6 connect `[2001:db8::1]:80` → `table ip6 sandbox_nat6` → `[::1]:9040` → `IP6T_SO_ORIGINAL_DST` → `CONNECT [2001:db8::1]:80` → `IPV6_PROXY_OK` |
| UDP через SOCKS5 | In-process SOCKS5 UDP ASSOCIATE сервер; UDP на `1.1.1.1:5353` (allow-правило) проходит через NFQUEUE/transproxy и получает `PONG` |

#### Раздел 4. Desktop, Wayland, D-Bus, audio, clipboard

| Проверка | Как проверяется |
|---|---|
| Nested Wayland + private clipboard + Pulse-only + X11/GPU off | В боксе `WAYLAND_DISPLAY=sandbox-wayland-*`, сокет композитора создан; clipboard=private; `PULSE_SERVER` задан, `PIPEWIRE_RUNTIME_DIR` пуст; `/tmp/.X11-unix` и `/dev/dri` отсутствуют |
| Фильтрующий D-Bus proxy + запрет secrets/keyring | `ListNames` через proxy разрешён; `org.freedesktop.secrets` отклонён; в `dbus-proxy.log` есть DENY |
| Защита от скриншотов/кейлоггинга (protect) | D-Bus proxy запущен с `--protect`; portal ScreenCast/Screenshot/RemoteDesktop/InputCapture/GlobalShortcuts/Camera/Location deny |

#### Раздел 5. Automation, presets, addons, force/start rules

| Проверка | Как проверяется |
|---|---|
| Триггеры init/start/stop/exit/recovery | Все 5 событий срабатывают, вывод в `log.txt` |
| `programs.start` | Команда автозапуска выполняется внутри бокса и пишет файл в overlay |
| Force rules + `sandbox launch` | `sandbox launch -- echo FORCE_RULE_OK` находит правило и запускает команду в нужном боксе |
| Пресеты/шаблоны (сравнение профилей) | `presets.list` + `boxes.applyPreset`: 7 пресетов (`hardened`, `security-only`, `private`, `headless`, `private-compat`, `compat`, `vault`) с матрицей `traits` (Security Hardened / Data Protection / Compatibility / Encrypted / Confidential), старые имена работают как алиасы, `compat-firefox` отсутствует, `vault` помечен `requiresPassword`; алиас `privacy → private` применяет protect/nested/private/maskSecrets |
| Аддоны | Встроенные + пользовательский JSON-аддон применяют patch (`env`, `gui`, `programs`) |

#### Раздел 6. MicroVM (QEMU/KVM), privileged helpers

| Проверка | Как проверяется |
|---|---|
| MicroVM: отдельное ядро + изолированный диск | Гость загружен со своим cmdline (`sandbox.root=overlay`), `/dev/kvm` не проброшен; запись уходит в `microvm/root.img` (не на host overlay) и сохраняется после stop/start |
| `sandbox-privhelper` | Если helper найден: relay TCP-порт и HTTP 200; если не установлен setuid — `skipped` с инструкцией |
| Polkit policy | Наличие `packaging/polkit/org.sandbox.privhelper.policy` |
| `sandbox-nethelper` | Если установлен setuid — доступен veth backend; иначе `skipped` |

### Как проверяются syscall-ы

Для каждого из `mount`, `keyctl`, `bpf`, `userfaultfd`, `io_uring_setup`, `perf_event_open`
выполняется Python-проба через `ctypes` с заведомо некорректными аргументами, чтобы исключить
побочные эффекты:

```
без seccomp на хосте:      ядро возвращает EFAULT / EINVAL / ENOTSUP
внутри бокса с seccomp:    фильтр срабатывает раньше ядра и возвращает EPERM
```

Тестер сначала снимает **host baseline** (какие errno возвращает хост без seccomp), затем
сравнивает с результатом внутри бокса. Если на хосте syscall уже возвращает `EPERM` (например,
из-за sysctl), проба помечается как неинформативная (`skipped`), чтобы не выдавать ложный
`isolated`. В compat-профиле каждый syscall выводится отдельным пунктом; в strict и allowlist —
сводной строкой с расшифровкой по каждому syscall-у. Аналогично `ptrace(PTRACE_TRACEME)`
проверяется отдельно: в compat он разрешён (нужен Chromium/Electron), в strict и allowlist
должен вернуть `EPERM`.

### Проверка `--box NAME`

```
~/.config/sandbox/boxes/NAME.json  (read-only)
              │
              ▼
      buildTargetCloneInput()
      ├─ command = "sleep 45"
      ├─ overlayPaths → временный каталог
      ├─ storagePath = undefined, ramDisk = false
      ├─ triggers/programs очищены
      ├─ encryption: тестовый пароль "audit-pw" (если включено)
      └─ protection-настройки скопированы как есть
              │
              ▼
      временный клон audit_target
              │
              ├─ запуск и проверки разделов Target 1..6
              ├─ disabled-защиты → Not isolated с причиной
              └─ исходный конфиг/данные/демон не изменяются
```

- **Read-only:** `NAME.json` только читается; sha256 конфига после аудита не меняется.
- **Безопасный клон:** исходные данные, триггеры, `programs`, `storagePath` и `ramDisk` не
  используются; `overlayPaths` заменяются на временный каталог.
- **Что проверяется в target-режиме:** namespaces/hostname, `no_new_privs`, `dropCaps`,
  seccomp + `ptrace` + матрица syscall-ов, strict userns, Landlock пути/сеть, RLIMIT_AS,
  cgroup v2, audit/trace, privacy masks/anti-fingerprint, root/capabilities, setuid/sudo
  (пропускается, если внутри уже `uid=0`, например в managed netns), file capabilities,
  пакетный менеджер, режим ФС, сеть (isolated/managed, DNS-политика и **фактические**
  `getent hosts` по allow/deny-доменам из конфига, `incoming=deny`/nft input drop,
  nftables-правила, статические IP/MAC, proxy env/transparent fail-closed, IPv6 nftables
  `table ip6 sandbox_nat6`, TCP/UDP порты), desktop (X11/GPU/Wayland/nested/audio/D-Bus/protect),
  microVM/privileged, шифрование контейнера.
- Отключённые в конфиге защиты показываются как `Not isolated` с указанием поля (например,
  `security.landlock.enabled=false`), а не пропускаются.
- **Важно:** target-аудит проверяет **фактическую работу** настроек. Если, например, Landlock
  `bindPorts` не разрешает bind порта HTTP-сервера или transparent proxy перехватывает ответы
  TCP-портфорварда, пункт «Проброс портов host→box» честно станет `Not isolated` — это результат
  проверки, а не обязательно ошибка изоляции. UDP-портфорвард при этом может работать.

### Меню `--menu`

`./sandbox-audit --menu` (или `--menu --box NAME`) открывает интерактивное меню
**«Регулировка защит: что включить / выключить»**:

```
Sandbox Audit — Регулировка защит: что включить / выключить
Фильтр: Not isolated   (f — переключить: Not isolated → isolated → skipped → all)   пунктов: 3

  ▸ [Not isolated]  Privacy: маскировка доп. путей (maskPaths)
    [Not isolated]  Проброс портов host→box
    [isolated]      ...

──────────────────────────────────────────────────────────────────────────────
Пункт: Privacy: маскировка доп. путей (maskPaths) [Target 1...]
Где: ...
Как: ...
Настройка: privacy.maskPaths
Включить: sandbox update mybox --mask-paths "~/.aws,~/.kube"
Выключить: sandbox update mybox --no-mask-paths
TUI: e → Privacy → Mask paths

↑/↓ или j/k — выбор · PgUp/PgDn — страница · f — фильтр · q/Esc — выход
```

- Навигация: `↑/↓` или `j/k`, `PgUp/PgDn`, `g`/`G` — начало/конец, `f`/`Tab` — фильтр,
  `q`/`Esc`/`Ctrl+C` — выход.
- Для каждого пункта показывает статус, раздел, `где`, `как`, настройку, команды
  `sandbox update <box> ...` «включить»/«выключить» и путь в TUI.
- **Ничего не изменяет** — только показывает команды; конфиг не редактируется.
- Если stdout/stdin не TTY, печатает тот же список статически.

### Ограничения тестера

`sandbox-audit` — это **функциональный security smoke/аудит по пунктам**, а не доказательство
безопасности и не замена пентесту/аудиту ядра:

- проверяются конкретные syscall-пробы (`ptrace`, `unshare` и матрица из 6 опасных syscall-ов),
  а не перебор всех syscall-ов ядра; kernel-эксплойты не запускаются;
- `seccomp`-проба различает блокировку по `EPERM` против host-baseline; если на хосте syscall
  уже запрещён ядром, пункт помечается `skipped` как неинформативный;
- `file capabilities` проверяются на доступном долгоживущем capped-бинарнике
  (`ksgrd_network_helper` или `btop`); если такого нет — `skipped`;
- `setuid/sudo` в `--box` пропускается, если внутри клона уже `uid=0` (managed netns); при этом
  `CapEff=0`/`NoNewPrivs=1` проверяются отдельно;
- пакетный менеджер проверяется тот, что есть на хосте (`pacman` и/или `apt-get`); при
  отсутствии обоих — `skipped`; `pacman -Sw` может завершиться ошибкой из-за отсутствия
  CAP_CHOWN/read-only root — это ожидаемо, главное, что хост не изменён;
- не проверяются все комбинации правил/портов, IPv6 UDP, успешный SOCKS5 TCP/auth-сценарий,
  все варианты DNS-политики, реальный захват экрана/буфера обмена (проверяются настройки и
  отсутствие протоколов/сокетов);
- `microVM` проверяется базово (cmdline, `/dev/kvm`, диск, персистентность); user-net/hostfwd,
  GUI-ограничения и несовместимость шифрования проверяются статически/в target-режиме;
- `--quick` пропускает microVM, архивы, native snapshots, IPv6 proxy и SOCKS5 UDP;
- окружение влияет на `skipped`: QEMU/KVM, setuid helper'ы, btrfs/zfs, `slirp4netns`,
  `sandbox-nethelper`.

---

## Примеры

### Полностью изолированный браузер

```sh
CLI="bun run cli --"
$CLI create browser --no-gui \
  --strict --seccomp-mode deny \
  --landlock --landlock-mode denylist --landlock-deny "~/.ssh,~/.gnupg" \
  --landlock-net --landlock-connect-ports 443,80 \
  --mask-secrets --anti-fingerprint \
  --memory 1024 --process-memory 512 --pids 256
```

### Сетевой клиент через SOCKS5 с DNS-политикой

```sh
$CLI create netclient --net \
  --proxy socks5://127.0.0.1:9050 --proxy-mode both \
  --dns-mode allow --dns-allow example.com --dns-deny example.org \
  --rules "allow 0.0.0.0/0 443 tcp" \
  --ports "1080:1080" --incoming deny
$CLI start netclient
$CLI network netclient
```

### Проверка существующей песочницы

```sh
./sandbox-audit --box browser --no-color
./sandbox-audit --box browser --menu
./sandbox-audit --box browser --json > browser-audit.json
```

### CI-прогон аудита

```sh
./sandbox-audit --quick --json --no-color > audit.json
# exit code 0 — все проверки isolated/skipped, 1 — есть Not isolated
```

### Шифрованная переносимая песочница

```sh
$CLI create vault --encrypt --password 's3cret' --no-gui --net --ports 8080:80
$CLI start vault
$CLI stop vault                         # auto-lock → container/data.enc
$CLI export vault vault.box --encrypt --password 'img-pw' --snapshots
$CLI import vault.box --name vault-copy --password 'img-pw'
```

### Отладка сети

```sh
$CLI network demo
$CLI connections demo
$CLI exec demo -- 'ip -o addr show; ip route; cat /etc/resolv.conf; nft list ruleset'
$CLI logs demo --lines 100
```

---

## Ограничения и отложенное

### Известные ограничения

- **Namespace-бэкенд** использует общее ядро хоста; для границы по ядру нужен microVM.
- **MicroVM** — headless; сеть только `isolated` или QEMU user-net NAT; nftables/DNS-политика/
  transparent proxy/static IP (кроме `10.0.2.15`)/`incoming=allow`/порты `<1024` не поддерживаются;
  шифрование контейнера отклоняется; `changes`/`commit` и tar-снапшоты не покрывают `root.img`;
  `seccomp`/Landlock/audit/trace/`overlayPaths`/`rwPaths`/`roPaths` — только namespace-бэкенд.
- **slirp4netns**: IPv4-only, фиксированный IP `10.0.2.100/24`, без `staticIp` и IPv6.
- **Transparent proxy + TCP hostfwd:** TCP-ответы host→box port forward могут перехватываться
  transparent proxy; для TCP-портфорварда используйте `proxyMode=env`/`off` или проверяйте
  фактическую работу тестером.
- **LD_PRELOAD audit/trace:** трассируются только libc-вызовы динамически слинкованных программ;
  статические бинарники не трассируются (для файлов остаётся fallback по overlay).
- **Landlock denylist:** Landlock не имеет прямых deny-правил; реализация перечисляет соседей
  вдоль deny-пути (файлы внутри недоступны, но listing каталога может оставаться видимым).
- **X11** небезопасен по своей природе (скриншоты/кейлоггинг/общий clipboard); для защиты
  отключайте `--no-x11` и используйте nested Wayland + `--protect`.
- **Secure erase** — best effort: CoW-ФС, SSD wear-leveling и снапшоты могут сохранять старые
  блоки; для строгих гарантий нужно полнодисковое шифрование.
- **Шифрованный контейнер:** пароль не хранится; после рестарта демона ключ нужно ввести снова;
  остановленный после рестарта бокс остаётся разблокированным до lock/unlock с паролем
  (auto-lock не может зашифровать без кэшированного master key).
- **Порты `<1024` и privileged mode** требуют setuid `sandbox-privhelper`; veth — `sandbox-nethelper`.
- **Native snapshots btrfs/zfs** требуют прав и подходящей ФС; иначе используйте incremental.
- **Portable mode:** путь должен быть коротким (Unix socket ≈108 байт); namespaces/overlayfs
  всё равно нужны на хосте.

### Отложено по решению пользователя

- группы/цвета/иконки песочниц;
- кастомизация темы/шрифта;
- уведомления и отдельный UI для trigger/recovery логов (вывод триггеров пока идёт в `log.txt`).

---

## Документация

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — подробная архитектура, RPC-методы, runtime,
  сеть, desktop, audit, TUI.
- [`docs/PLAN.md`](docs/PLAN.md) — локальный план и журнал выполненного.
- [`docs/AGENTS.md`](docs/AGENTS.md) — контекст проекта для AI-агентов.
- `./sandbox-audit --help` — справка по тестеру.
- `bun run cli -- --help` / `bun run packages/cli/src/index.ts --help` — справка CLI.
