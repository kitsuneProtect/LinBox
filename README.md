# Sandbox

**Linux-native менеджер изолированных песочниц**: TUI, CLI, JSON-RPC демон, сетевой firewall, GUI-изоляция, шифрованные контейнеры, снапшоты и автономный аудит безопасности.

```
┌──────────────────────────────────────────────────────────────────────┐
│ namespaces · overlayfs · seccomp · Landlock · cgroups · сеть         │
│ GUI-изоляция · шифрование · снапшоты · microVM (пресет virtual)      │
└──────────────────────────────────────────────────────────────────────┘
```

## Содержание

- [Быстрый старт](#быстрый-старт)
- [Зависимости](#зависимости)
- [TUI](#tui)
- [CLI](#cli)
- [Пресеты](#пресеты)
- [Модель изоляции](#модель-изоляции)
- [Конфигурация и хранилище](#конфигурация-и-хранилище)
- [Шифрование, снапшоты, образы](#шифрование-снапшоты-образы)
- [Аудит `sandbox-audit`](#аудит-sandbox-audit)
- [Примеры](#примеры)
- [Ограничения](#ограничения)

---

## Быстрый старт

```sh
# Arch Linux (пример)
sudo pacman -S --needed bubblewrap passt gcc util-linux tar wl-clipboard \
  dbus wlroots0.20 wayland-protocols libxkbcommon

# Bun
curl -fsSL https://bun.sh/install | bash
export PATH="$HOME/.bun/bin:$PATH"

cd Sandbox
bun install
bun run typecheck

bun run tui                 # TUI; sandboxd запустится автоматически
bun run cli -- list         # CLI
./sandbox-audit             # автономный аудит защит
```

Не запускайте TUI/CLI от root: демон работает от пользователя, а песочницы используют unprivileged user namespaces.

## Зависимости

| Компонент | Назначение |
|---|---|
| Linux с unprivileged user namespaces и overlayfs в userns | namespaces и copy-on-write |
| Bun 1.3.14+ | демон, CLI, TUI, аудит |
| bubblewrap 0.9+ с `--overlay` | namespace-бэкенд |
| passt (`pasta`) | rootless managed-сеть по умолчанию |
| util-linux (`nsenter`, `setpriv`) | команды в запущенной песочнице |
| nftables + NFQUEUE | firewall, DNS redirect, transparent proxy |
| GNU tar | снапшоты, `.box`, архивы |
| gcc + libc-заголовки | сборка helper'ов при первом использовании |
| libdbus-1 | фильтрующий D-Bus proxy |
| fuse3 (`libfuse3`, `fusermount3`) + OpenSSL `libcrypto` | `sandbox-fuse` для `encryption.rootProtection` |
| cgroup v2 (опционально) | лимиты памяти/CPU/PID/IO |

Опционально: `slirp4netns` (fallback сети), `wlroots 0.20` + Wayland (вложенный Wayland), `btrfs-progs`/ZFS (native-снапшоты), `7z` (архивы), setuid `sandbox-privhelper` (порты `<1024`), `sandbox-nethelper` (veth), QEMU/KVM + гостевое ядро + `zstd` + `e2fsprogs` (microVM).

Установка helper'ов:

```sh
gcc -O2 -o packages/daemon/bin/sandbox-nethelper packages/daemon/native/sandbox-nethelper.c
sudo install -o root -g root -m 4755 packages/daemon/bin/sandbox-nethelper /usr/local/libexec/sandbox-nethelper

gcc -O2 -o packages/daemon/bin/sandbox-privhelper packages/daemon/native/sandbox-privhelper.c
sudo install -o root -g root -m 4755 packages/daemon/bin/sandbox-privhelper /usr/local/libexec/sandbox-privhelper
```

---

## TUI

```
┌──────────────────────────────────────────────────────────────────────┐
│ Sandbox                                                              │
├───────────────────────┬──────────────────────────────────────────────┤
│ Песочницы             │ Карточка выбранной песочницы                 │
│ ▸ demo                │  Isolation · Runtime · Network               │
│ ▸ vault               │                                              │
├───────────────────────┴──────────────────────────────────────────────┤
│ Preview: [ log ] [ files ] [ net ]                                   │
└──────────────────────────────────────────────────────────────────────┘
```

| Клавиша | Действие |
|---|---|
| `↑/↓` | выбор песочницы / поля формы |
| `Enter` / `→` / `←` | раскрыть / свернуть группу настроек |
| `Tab` / `Shift+Tab` | вкладки `log / files / net`; в форме — переход по полям |
| `n` / `e` / `d` | создать / редактировать / удалить |
| `r` / `s` | запустить / остановить (пароль спрашивается, если контейнер заблокирован) |
| `c` | команда в песочнице: в запущенной — через `nsenter`, в остановленной — запустит её; вывод в `log.txt` |
| `t` | встроенный PTY-терминал (`F10` / `Ctrl+]` — отсоединиться) |
| `S` | снапшоты и контейнер: create/restore/files/unlock/lock/backup key |
| `l` | полные логи |
| `g` | таблица ↔ граф в `files` / `net` |
| `Shift+C` | commit изменений на хост (вкладка `files`) |
| `y` | копировать активную вкладку / выделение / ошибку |
| `p` | сравнение пресетов (включая Virtualization; `y` копирует таблицу) |
| `Ctrl+F` | поиск по песочницам или настройкам формы |
| `?` | справка |
| `q` | выход |

TUI получает обновления через event stream (`events.subscribe`), без polling-таймера. Формы создания и редактирования — иерархическое меню с поиском; пресет применяет значения к полям формы (имя пресета в конфиг не записывается).

---

## CLI

Все примеры ниже используют `CLI="bun run cli --"` (или установленную команду `sandbox`). Демон запускается автоматически; глобальный флаг `--portable <dir>` или `SANDBOX_HOME=<dir>` создаёт независимый экземпляр.

| Категория | Команды |
|---|---|
| Жизненный цикл | `list`, `create`, `info`, `update`, `start`, `stop`, `logs`, `exec`, `launch`, `rm` |
| Наблюдение | `network`, `connections`, `filegraph`, `trace`, `changes`, `commit` |
| Снапшоты | `snapshots`, `snapshot create/files/restore/delete` |
| Контейнер | `container <name> status/init/unlock/lock/backup-key` |
| Образы | `export`, `import`, `archive export/import` |
| Конфигурация | `presets [--json]`, `addons`, `addon apply`, `privileged`, `microvm` |
| Обслуживание | `erase`, `tui` |

### Базовый сценарий

```sh
CLI="bun run cli --"

$CLI create demo --net --no-gui
$CLI start demo
$CLI exec demo -- 'id; hostname; cat /etc/os-release'
$CLI logs demo --lines 50
$CLI changes demo
$CLI commit demo
$CLI stop demo
```

### Харденинг, сеть, desktop

```sh
# strict seccomp + Landlock + маскировка секретов + лимиты
$CLI create strictbox --no-gui \
  --strict --seccomp-mode deny \
  --landlock --landlock-mode denylist --landlock-deny "~/.ssh,~/.gnupg" \
  --landlock-net --landlock-connect-ports 443,80 \
  --mask-secrets --mask-paths "~/.aws,~/.kube" --anti-fingerprint \
  --process-memory 256 --memory 512 --pids 128 --cpu 80

# managed netns: HTTPS, DNS-политика, порт 8080→80
$CLI create web --net \
  --rules "allow 0.0.0.0/0 443 tcp" \
  --dns-mode allow --dns-allow example.com --dns-deny example.org \
  --ports "8080:80" --incoming deny

# SOCKS5 + transparent proxy + UDP через SOCKS5
$CLI create proxied --net \
  --proxy socks5://127.0.0.1:9050 --proxy-mode transparent \
  --ports "5353:53/udp"

# защита desktop: вложенный Wayland, private clipboard, pulse-only, D-Bus filter, X11 off
$CLI create secured --protect --no-gpu
$CLI update secured --clipboard private --audio-policy pulse \
  --dbus-allow org.example.App --dbus-deny org.example.Bad

$CLI network web
$CLI connections web
```

### Триггеры, программы, аддоны

```sh
$CLI create hooked --no-gui \
  --trigger-start "notify-send 'box started'" \
  --trigger-stop "echo stopped >> ~/trig.log"

$CLI create work --force-programs "firefox,code" --start-programs "xterm"
$CLI launch -- firefox --new-window      # найдёт force-правило и запустит в work

$CLI addons
$CLI addon apply demo privacy-hardened
```

### Шифрование, снапшоты, образы

```sh
# шифрованный контейнер (upper → container/data.enc, auto-lock при stop)
$CLI create secret --encrypt --password 's3cret' --no-gui
$CLI start secret
$CLI stop secret
SANDBOX_CONTAINER_PASSWORD='s3cret' $CLI start secret
$CLI container secret status
$CLI container secret backup-key --password 's3cret' --out secret-recovery.json

# снапшоты (только для остановленной песочницы)
$CLI snapshot create demo
$CLI snapshot create demo --incremental
$CLI snapshot create demo --encrypt --password 'snap-pw'
$CLI snapshots demo
$CLI snapshot restore demo <id> [--path 0/home/user/file] [--password 'snap-pw']
$CLI snapshot delete demo <id>

# образы и архивы
$CLI export demo demo.box --snapshots
$CLI export demo demo.box --encrypt --password 'img-pw'
$CLI import demo.box --name demo-copy --password 'img-pw'
$CLI archive export demo demo.tar.gz --snapshots
$CLI archive export demo demo.7z
$CLI archive import demo.tar.gz --name demo-copy
```

### RAM disk, data path, portable, microVM

```sh
$CLI create scratch --ram-disk --no-gui
$CLI update scratch --no-ram-disk           # миграция данных на диск
$CLI update scratch --data-dir /mnt/boxes/scratch
$CLI erase demo --snapshots --logs --passes 2
$CLI --portable /media/usb/sandbox list

$CLI microvm                                # диагностика QEMU/KVM/ядра
$CLI create vmbox --preset virtual
$CLI start vmbox
$CLI exec vmbox -- 'uname -r; cat /proc/cmdline'
```

---

## Пресеты

Пресеты — готовые профили песочницы. Доступны в CLI (`--preset`), TUI (поле Preset и клавиша `p` для сравнения), RPC (`presets.list`, `boxes.applyPreset`).

| Пресет | Label | Security Hardened | Data Protection | Compatibility | Virtualization | Encrypted | Confidential |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|
| `hardened` | Security Hardened | ✅ | ✅ | — | — | — | — |
| `security-only` | Security Only | ✅ | — | — | — | — | — |
| `private` | Data Protection | — | ✅ | — | — | — | — |
| `headless` | Headless (Baseline) | — | — | — | — | — | — |
| `private-compat` | Data + Compatibility | — | ✅ | ✅ | — | — | — |
| `compat` | Compatibility | — | — | ✅ | — | — | — |
| `virtual` | Virtual | — | — | — | ✅ | — | — |
| `vault` | Confidential Vault | — | — | ✅ | — | ✅ | ✅ |

Что означают колонки:

| Колонка | Значение |
|---|---|
| **Security Hardened** | strict userns (`--disable-userns`), seccomp allowlist, Landlock |
| **Data Protection** | `maskSecrets` + `antiFingerprint`; у `private`/`hardened` также nested Wayland, `protect`, private clipboard, pulse-only |
| **Compatibility** | compat seccomp и полный GUI (Wayland/X11/audio/GPU/D-Bus), host clipboard, full audio |
| **Virtualization** | `isolation.backend = "microvm"` — KVM microVM (QEMU `-M microvm`) со своим гостевым ядром и ext4-диском; пресет `virtual` |
| **Encrypted** | шифрованный контейнер AES-256-GCM/scrypt; требует пароль |
| **Confidential** | шифрованный контейнер + `autoLock` + шифрованные снапшоты + `rootProtection` (FUSE) + `confidential` (dumpable=0, `sandbox-init`) |

Кратко о профилях:

- **`hardened`** — strict userns + seccomp allowlist + Landlock, маскировка секретов, anti-fingerprint, nested Wayland, `protect`, private clipboard, pulse-only, D-Bus filter; X11 выключен.
- **`security-only`** — strict userns + seccomp allowlist + Landlock; GUI выключен, сеть isolated, без маскировки данных.
- **`private`** — маскировка секретов, anti-fingerprint, nested Wayland, `protect`, private clipboard, pulse-only, D-Bus filter; compat seccomp.
- **`headless`** — базовый headless-профиль: compat seccomp, GUI выключен, сеть isolated.
- **`private-compat`** — маскировка секретов и anti-fingerprint + полный GUI (Wayland/X11/audio/GPU, host clipboard, full audio), D-Bus filter.
- **`compat`** — compat seccomp + полный GUI, D-Bus filter; для Chromium/Electron и desktop-приложений.
- **`virtual`** — microVM-бэкенд (QEMU `-M microvm`, KVM): отдельное гостевое ядро, ext4-диск `root.img`, headless, сеть isolated. Требует `/dev/kvm`, QEMU и гостевое ядро; подробности — в разделе [Ограничения](#ограничения) и `sandbox microvm`.
- **`vault`** — compat GUI + шифрованный контейнер, `autoLock`, шифрованные снапшоты, `rootProtection` (FUSE) и `confidential` (dumpable=0 + `sandbox-init`); требует `--password` / `SANDBOX_CONTAINER_PASSWORD` (в TUI — запрос пароля).

```sh
$CLI presets
$CLI presets --json
$CLI create hardened --preset hardened
$CLI create private --preset private
$CLI create compat --preset compat
$CLI create virtual --preset virtual
$CLI create vault --preset vault --password 's3cret'
$CLI create prot --encrypt --root-protection --password 's3cret'
$CLI create conf --confidential --cmdline-rule 'exe=echo;action=add;args=--x;at=start'
$CLI update compat --preset hardened --no-gpu    # update: явные флаги переопределяют поля пресета
$CLI update private --preset privacy             # deprecated-алиас → private (warning)
```

`update --preset X` сначала применяет пресет, затем явные флаги переопределяют поля. `create --preset X` применяет патч пресета поверх флагов создания: например, `--no-gui` вместе с `--preset vault` будет проигнорирован — создастся GUI-бокс. Для headless-шифрованного бокса используйте `create secret --encrypt --password '...' --no-gui` без пресета.

Deprecated-алиасы: `security → hardened`, `privacy → private`, `compat-chromium → compat`, `compat-headless → headless`, `privacy-compat → private-compat`. CLI печатает предупреждение и использует каноническое имя; `applyPreset` сохраняет его в `config.preset`.

> В `hardened`/`security-only` Chromium/Helium запускайте с `--no-sandbox`. В `compat`, `private-compat`, `vault` и `private` используется compat seccomp. Изменения конфига или пресета применяются после stop → start: `exec` и `c` в TUI входят в уже запущенные namespace'ы.

**Аддоны:** встроенные `gpu-dev`, `browser-compat`, `privacy-hardened`, `tracing`; пользовательские — `<configDir>/addons/<name>.json` с `{ "name", "description", "patch": {...} }`.

---

## Модель изоляции

### Слои защиты

```
namespaces (user, pid, ipc, uts, net, mount, cgroup)
  └─ filesystem: ro-bind / + overlay / tmpfs / readonly + privacy masks
      └─ seccomp-bpf: deny-list (compat/strict) или allowlist
          └─ Landlock: пути + TCP connect/bind порты
              └─ привилегии: user namespace, no_new_privs, cap-drop ALL
                  └─ cgroup v2: memory / pids / cpu / io / cpuset + RLIMIT_AS
                      └─ сеть: isolated / managed netns + nftables + DNS/proxy
                          └─ desktop: сокеты + D-Bus proxy + nested Wayland
                              └─ опционально: KVM microVM (пресет virtual)
```

### Seccomp

| Режим | Поведение |
|---|---|
| `deny` + `disableUserns: false` (**compat**) | deny-list опасных syscall-ов (`mount`, `bpf`, `keyctl`, `io_uring_*`, `userfaultfd`, `perf_event_open` и др.); `unshare`, `chroot`, `ptrace` разрешены для Chromium/Electron |
| `deny` + `disableUserns: true` (**strict**, `--strict`) | то же + `ptrace`, `chroot`, `unshare` + `bwrap --disable-userns`; Chromium/Helium — с `--no-sandbox` |
| `allowlist` (`--seccomp-mode allowlist`) | только разрешённый набор syscall-ов, остальное → `EPERM` |

Всегда: `--cap-drop ALL` (`dropCaps`), `no_new_privs`, user namespace. Внутри userns можно получить `uid=0` (`--priv-uid 0`), но `CapEff=0` и прав на хост это не даёт.

### Файловая система

| Режим | Поведение |
|---|---|
| `overlay` (по умолчанию) | read-only `/` + overlay на `overlayPaths` (по умолчанию `$HOME`); изменения в `upper/`, `changes` показывает diff, `commit` переносит на хост |
| `ephemeral` (`--ephemeral`) | tmpfs overlay; изменения исчезают после остановки |
| `readonly` (`--readonly`) | корень только для чтения |

`storagePath` (`--data-dir`) и `ramDisk` (`--ram-disk`) меняют место хранения; каталоги Sandbox (`~/.local/share/sandbox`, runtime) внутри песочницы скрыты.

### Сеть

| Режим | Описание |
|---|---|
| `isolated` (по умолчанию) | отдельный netns без внешних интерфейсов, только loopback |
| `host` | общий netns хоста (`--share-net`), без firewall/DNS-политики |
| `managed` (`--net`) | отдельный netns + backend + nftables default-deny + DNS relay + proxy + порты |

Backend'ы: `pasta` (по умолчанию, IPv4/IPv6, rootless), `slirp4netns` (fallback, IPv4-only), `veth` (нужен setuid `sandbox-nethelper`). Правила: `--rules "allow 0.0.0.0/0 443 tcp; deny 10.0.0.0/8"`; DNS: `--dns-mode any|allow|deny`, `--dns-allow`, `--dns-deny`; порты: `--ports "8080:80,5353:53/udp"`, по умолчанию bind на `127.0.0.1`. Proxy: `--proxy-mode off|env|transparent|both`; HTTP-прокси не поддерживает UDP (fail-closed), SOCKS5 поддерживает UDP ASSOCIATE.

### GUI / Desktop

| Тумблер | Что даёт |
|---|---|
| `gui.wayland` | Wayland-сокет или вложенный композитор (`nestedWayland`) |
| `gui.x11` | `/tmp/.X11-unix` (небезопасен: общий clipboard/скриншоты) |
| `gui.audio` | PulseAudio; при `audioPolicy=pulse` — только `pulse/native`, без PipeWire |
| `gui.gpu` | `/dev/dri/renderD*` |
| `gui.dbus` | session D-Bus; при `dbusFilter=true` — через фильтрующий proxy |

- **D-Bus proxy** разрешает базовые интерфейсы и portal/notifications, блокирует `secrets`/keyring/portal backend; свои allow/deny — `--dbus-allow`, `--dbus-deny`.
- **Nested Wayland** (`sandbox-wayland-comp`): только безопасные глобалы, без screencopy/data-control/input-capture.
- **Protect** (`--protect`): запрет portal-интерфейсов ScreenCast, Screenshot, RemoteDesktop, InputCapture, GlobalShortcuts, Camera, Location; в CLI/TUI при включении также включает nested Wayland, private clipboard, pulse-only, D-Bus filter и выключает X11 (поля можно менять отдельно).
- **Clipboard**: `host` — общий с хостом, `private` — только внутри вложенного Wayland, `none` — без clipboard.

### Автоматизация, приватность, лимиты

- **Триггеры** (`triggers.{init,start,stop,exit,recovery}`, `timeoutMs`): host-команды `/bin/sh -c` с окружением `SANDBOX_BOX`, `SANDBOX_EVENT`, `SANDBOX_BOX_ROOT`; вывод и код возврата пишутся в `log.txt`.
- **Programs / force rules**: `programs.force` сопоставляются с `sandbox launch -- <cmd>` (точная команда, basename или glob), `programs.start` запускаются внутри песочницы после старта.
- **CustomProcessCommandLine** (`programs.commandLine`): правила `exe` (glob по basename), `action: add|remove|replace|set|clear`, `args`, `match`, `at: start|end`, условия `ifArg/skipArg/ifParent/skipParent/ifEmpty/ifNotEmpty`, `order`; применяются LD_PRELOAD-шимом к динамическим бинарникам (`execve/execvp/execvpe/execveat/execl*/posix_spawn*`). CLI: `--cmdline-rule 'exe=echo;action=add;args=--x;at=start'` (повторяемый) или JSON; `--no-cmdline-rules`; TUI: `Programs → Cmdline rules`.
- **Приватность**: `--mask-secrets` маскирует `~/.ssh`, `~/.gnupg`, keyrings; `--mask-paths` — свои пути; `--anti-fingerprint` подменяет machine-id, passwd/group, hostname, MAC/IP (MAC/IP — только в managed-сети).
- **Лимиты cgroup v2**: `--memory`, `--memory-high`, `--swap-max`, `--pids`, `--cpu`, `--cpu-weight`, `--io-weight`, `--io-max`, `--cpuset-cpus`, `--cpuset-mems`; `--process-memory` — `RLIMIT_AS` через `sandbox-launcher`.
- **Privileged helper**: setuid `sandbox-privhelper` для портов `<1024` и `--privileged`; `--priv-uid/--priv-gid` задают UID/GID внутри userns.
- **Confidential Box**: `--confidential` / `--no-confidential`, TUI `Hardening → Confidential`; включается в пресете `vault`.
- **Root protection**: `--root-protection` / `--no-root-protection`, TUI `Root protect`; включается в пресете `vault`.

### MicroVM (пресет `virtual`)

```
host: sandboxd ── QEMU -M microvm + KVM ── virtio-9p (host root ro)
                                      ├── virtio-blk (root.img ext4 upper)
                                      └── virtio-net (user-net NAT или без NIC)
guest: своё ядро → sandbox-vm-init (PID 1) → процесс песочницы
```

- Включается `isolation.backend = "microvm"` или пресетом `virtual`.
- Работают start/stop, `exec`/spawn/PTY, `programs.start`, триггеры, логи, export/import; изменения сохраняются в `root.img` (или tmpfs для `ephemeral`, ro-bind для `readonly`).
- Ограничения: headless (Wayland/X11/GPU/D-Bus/audio не пробрасываются), сеть только `isolated` или QEMU user-net NAT, nftables/DNS-политика/transparent proxy/static IP (кроме `10.0.2.15`)/порты `<1024` недоступны, шифрование контейнера отклоняется, `changes`/`commit` и tar-снапшоты не покрывают `root.img`; `seccomp`/Landlock/audit/trace/`overlayPaths` — только namespace-бэкенд.
- Требования: QEMU >= 5.1, `/dev/kvm`, гостевое ядро и модули, `zstd`, `mkfs.ext4`. Диагностика: `sandbox microvm`.

---

## Конфигурация и хранилище

Конфиг: `~/.config/sandbox/boxes/<name>.json` (или `<SANDBOX_HOME>/config/boxes/`). TUI, CLI и RPC работают с одной схемой `BoxConfig`.

```
BoxConfig
├─ name, description, command, workingDir, hostname, preset
├─ filesystem { mode: overlay|ephemeral|readonly, overlayPaths[], rwPaths[], roPaths[], tmpfs[] }
├─ network { enabled, mode: isolated|host|managed, backend, proxy, proxyMode,
│            dns { enabled, mode, allow[], deny[], servers[] }, rules[], ports[],
│            staticIp, staticMac, incoming: deny|allow }
├─ gui { enabled, wayland, x11, audio, gpu, dbus, dbusFilter, dbusAllow[], dbusDeny[],
│        audioPolicy: full|pulse, clipboard: host|private|none, nestedWayland, protect }
├─ security { seccomp, seccompMode: deny|allowlist, disableUserns, dropCaps, confidential,
│             landlock { enabled, mode: denylist|allowlist, allow[], deny[],
│                        access: read|write|full, network { enabled, connectPorts[], bindPorts[] } } }
├─ privacy { maskSecrets, maskPaths[], antiFingerprint, fingerprint { machineId, passwd, mac, ip } }
├─ isolation { backend: namespace|microvm, microvm { vcpus, memoryMb, diskMb, kernel? } }
├─ limits { memoryMb, memoryHighMb, memorySwapMaxMb, processMemoryMb, pidsMax,
│           cpuPercent, cpuWeight, ioWeight, ioMax, cpusetCpus, cpusetMems }
├─ privileged { enabled, uid?, gid? }
├─ encryption { enabled, autoLock, encryptSnapshots, rootProtection }
├─ triggers { init[], start[], stop[], exit[], recovery[], timeoutMs }
├─ programs { force[], start[], commandLine[] { exe, action, args?, match?, at?,
│             ifArg?, skipArg?, ifParent?, skipParent?, ifEmpty?, ifNotEmpty?, order? } }
├─ audit, trace, env{}, ramDisk, storagePath?
└─ createdAt, updatedAt
```

Хранилище:

```
~/.config/sandbox/
├─ boxes/<name>.json
└─ addons/<name>.json

~/.local/share/sandbox/
├─ daemon.log
├─ microvm/initramfs-*.cpio.gz
└─ boxes/<name>/
   ├─ upper/0/...  work/0/...        # overlayfs (без rootProtection)
   ├─ overlay/                       # FUSE-монт upper/ + work/ при rootProtection
   ├─ log.txt  audit.log  trace.log  cmdline.rules  protected-mount.log
   ├─ runtime.json  dns-stats.json  seccomp.bpf  landlock.conf
   ├─ machine-id  passwd  group  hostname  mask-empty
   ├─ snapshots/                     # *.tar.gz, *.tar.gz.enc, *.json
   ├─ container/                     # header.json, state.json, data.enc
   ├─ desktop/                       # wayland.sock, dbus.sock, логи
   └─ microvm/root.img               # ext4 upper для microVM

$XDG_RUNTIME_DIR/sandbox/sandboxd.sock
```

- **Portable mode:** `--portable <dir>` или `SANDBOX_HOME=<dir>` → `<dir>/{config,data,run}`; путь должен быть коротким (Unix socket ≈108 байт).
- **RAM disk:** `ramDisk: true` → `/dev/shm/sandbox-<uid>/boxes/<name>/`.
- **Кастомный data path:** `storagePath` / `--data-dir`; переключение при остановленной песочнице переносит каталог.

---

## Шифрование, снапшоты, образы

| Возможность | Поведение |
|---|---|
| **Шифрованный контейнер** | `encryption.enabled`; пароль → scrypt → ключ, оборачивающий случайный 256-битный master key (AES-256-GCM). При lock `upper/` → `container/data.enc`; `autoLock` блокирует при stop/exit; `backup-key` сохраняет recovery-файл (0600). Пароль не хранится; после рестарта демона ключ нужно ввести снова |
| **Root protection while mounted** | `encryption.rootProtection`: `sandbox-fuse` (FUSE/fuse3) держит plaintext `upper/` и `work/` в private tmpfs и отдаёт их через mount `<box>/overlay` только daemon и его потомкам (box, tar/cp); host-процессы получают EACCES; `container/data.enc` остаётся на диске. `unlock` монтирует, `lock`/`autoLock` снимает mount. Требует `fuse3`, `libcrypto`, `gcc`; значение фиксируется при создании контейнера |
| **Confidential Box** | `security.confidential`: LD_PRELOAD shim ставит `PR_SET_DUMPABLE=0` процессам бокса; dumpable `sandbox-init` остаётся точкой входа для `nsenter`/exec/PTY. Host-процессы того же UID не читают `/proc/<pid>/fd`, `mem`, `environ`; Yama `ptrace_scope=1` усиливает защиту |
| **Снапшоты** | только для остановленной песочницы: `full`, `incremental`, `native` (btrfs/zfs), `encrypted`; selective recovery через `--path 0/home/user/file`; удаление родителя incremental-цепочки запрещено |
| **`.box` образ** | один файл: `SBXBOX0\n` + tar.gz (plain) или `SBXENC1` (scrypt+AES-256-GCM); manifest + config + upper/container + snapshots; импорт умеет `--name`, сохраняет locked-состояние |
| **Архивы** | `tar`, `tar.gz`, `tar.xz`, `7z`; шифрование только для `.box` |
| **Secure erase** | `erase <name> [--snapshots] [--logs] [--passes N]`: перезапись regular-файлов случайными байтами и unlink; best effort |

---

## Аудит `sandbox-audit`

`./sandbox-audit` — автономный консольный аудит: поднимает временный портативный Sandbox, создаёт временные песочницы и проверяет защиты реальными пробами. Ваши песочницы, конфиги и демон не затрагиваются.

```
./sandbox-audit
  ├─ временный SANDBOX_HOME=/tmp/sandbox-audit-XXXXXX
  ├─ отдельный sandboxd со своим сокетом
  ├─ временные песочницы (audit_ns, audit_strict, audit_net, ...)
  ├─ реальные пробы внутри + серверы на хосте (HTTP/UDP/SOCKS5/proxy)
  └─ отчёт: isolated / Not isolated / skipped + «где» и «как», затем очистка
```

### Запуск

```sh
./sandbox-audit                     # полный цветной отчёт
bun run audit --no-color            # через package.json script
./sandbox-audit --quick             # пропустить медленные проверки
./sandbox-audit --json              # JSON: { host, workdir, target, results[], summary }
./sandbox-audit --box mybox         # аудит настроек существующей песочницы на клоне
./sandbox-audit --box mybox --menu  # интерактивное меню «что включить / выключить»
./sandbox-audit --keep              # сохранить временный каталог
```

| Опция | Описание |
|---|---|
| `--quick` | пропускает microVM, архивы, native btrfs/zfs, IPv6 transparent proxy, SOCKS5 UDP |
| `--workdir DIR` | использовать указанный `SANDBOX_HOME` |
| `--box NAME` | клон существующей песочницы: конфиг читается только для чтения, данные/триггеры не используются |
| `--menu` | интерактивное меню регулировки защит (только показывает команды, ничего не меняет) |
| `--keep` | не удалять временный каталог |

Коды выхода: `0` — нет `Not isolated`; `1` — есть `Not isolated`; `2` — ошибка запуска/аргументов.

### Что проверяется

| Раздел | Примеры проверок |
|---|---|
| Namespaces, seccomp, capabilities, Landlock, cgroup, privacy | 7 namespace inode, `NoNewPrivs`, `CapEff=0`, compat/strict/allowlist seccomp, матрица syscall-ов (`mount`, `keyctl`, `bpf`, `userfaultfd`, `io_uring_setup`, `perf_event_open`), `ptrace`, Landlock пути/сеть, RLIMIT_AS, cgroup-лимиты, audit/trace, маскировка секретов, machine-id/passwd/hostname, setuid/sudo, file capabilities, root-притворство и пакетный менеджер |
| Filesystem, encryption, snapshots, archives | overlay + changes/commit, ephemeral, readonly, data path и RAM-disk, шифрованный контейнер, full/incremental/encrypted снапшоты, selective recovery, `.box`, tar/tar.gz/tar.xz/7z, secure erase |
| Network | isolated netns, managed netns + nftables, DNS allow/deny, MAC/IP identity, TCP/UDP hostfwd, статические IP/MAC, proxy env, transparent proxy fail-closed, IPv6 proxy, SOCKS5 UDP |
| Desktop | nested Wayland + private clipboard + pulse-only + X11/GPU off, фильтрующий D-Bus proxy, запрет secrets/keyring, protect |
| Automation | триггеры, `programs.start`, force rules, пресеты (8 профилей, матрица traits включая Virtualization, `virtual → microvm`), аддоны |
| MicroVM, helpers | microVM с отдельным ядром и диском, `sandbox-privhelper`, polkit policy, `sandbox-nethelper` |

- **Как проверяются syscall-ы:** Python `ctypes.syscall()` с некорректными аргументами; сначала снимается host baseline (какие errno возвращает хост без seccomp), затем внутри песочницы ожидается `EPERM`. Если на хосте syscall уже возвращает `EPERM`, пункт помечается `skipped`.
- **`--box NAME`:** создаётся безопасный клон `audit_target` с временным overlay и тестовым паролем; отключённые защиты показываются как `Not isolated` с указанием поля и команды включения.
- **Ограничения:** это функциональный smoke/аудит по пунктам, а не доказательство безопасности и не замена пентесту; проверяются конкретные syscall-пробы, а не все syscall-ы ядра; часть проверок зависит от окружения (`QEMU/KVM`, setuid helper'ы, btrfs/zfs, `slirp4netns`, `sandbox-nethelper`) и может попадать в `skipped`.

---

## Примеры

### Изолированный браузер с GUI

```sh
CLI="bun run cli --"
$CLI create browser --preset private --command 'helium-browser --no-sandbox'
$CLI start browser
```

В TUI без `--command`: выбрать бокс → `c` → `helium-browser --no-sandbox` (запуск в фоне, вывод в `log.txt`). Для прямого Wayland/X11 — `--preset compat` или `private-compat`; для шифрованного контейнера — `--preset vault --password '...'`; для microVM — `--preset virtual`.

### Сетевой клиент через SOCKS5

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

### Шифрованная переносимая песочница

```sh
$CLI create portable-secret --encrypt --password 's3cret' --no-gui --net --ports 8080:80
$CLI start portable-secret
$CLI stop portable-secret               # auto-lock → container/data.enc
$CLI export portable-secret portable-secret.box --encrypt --password 'img-pw' --snapshots
$CLI import portable-secret.box --name portable-secret-copy --password 'img-pw'
```

---

## Ограничения

- **Namespace-бэкенд** использует общее ядро хоста; граница по ядру даёт только microVM (`--preset virtual` или `--isolation microvm`).
- **MicroVM** — headless; сеть только `isolated` или QEMU user-net NAT; nftables/DNS-политика/transparent proxy/static IP (кроме `10.0.2.15`)/`incoming=allow`/порты `<1024` не поддерживаются; шифрование контейнера отклоняется; `changes`/`commit` и tar-снапшоты не покрывают `root.img`.
- **slirp4netns**: IPv4-only, фиксированный IP `10.0.2.100/24`, без `staticIp` и IPv6.
- **Transparent proxy + TCP hostfwd:** TCP-ответы host→box port forward могут перехватываться transparent proxy; используйте `proxyMode=env`/`off`.
- **LD_PRELOAD audit/trace:** трассируются только libc-вызовы динамически слинкованных программ.
- **Landlock denylist** реализован перечислением соседей вдоль deny-пути; listing каталога может оставаться видимым.
- **X11** небезопасен (скриншоты/кейлоггинг/общий clipboard); для защиты отключайте `--no-x11` и используйте nested Wayland + `--protect`.
- **Secure erase** — best effort (CoW-ФС, SSD wear-leveling, снапшоты).
- **Шифрованный контейнер:** пароль не хранится; после рестарта демона ключ нужно ввести снова.
- **Root protection:** требует `fuse3`/`libfuse3`, `libcrypto` и `gcc`; plaintext `upper/` живёт только в private tmpfs; при аварийном завершении демона незафиксированные изменения теряются (`data.enc` остаётся от последнего lock); `rootProtection` нельзя изменить после создания контейнера; экспорт защищённого бокса возможен только в locked-состоянии; native-снапшоты недоступны; при lock временный tar на диске удаляется после шифрования.
- **Confidential Box:** `PR_SET_DUMPABLE=0` ставится шимом только динамическим бинарникам (статические/musl не защищены); host-процесс того же UID всё ещё видит записи `/proc` и может слать сигналы; полный паритет — отдельный UID/root-хелпер или LSM (`hidepid` требует root); в microVM не применяется.
- **CustomProcessCommandLine:** только динамические бинарники через LD_PRELOAD; статические обходят; не средство безопасности; в microVM не применяется.
- **Порты `<1024` и privileged mode** требуют setuid `sandbox-privhelper`; veth — `sandbox-nethelper`.
- **Native snapshots btrfs/zfs** требуют подходящей ФС и прав; иначе используйте incremental.

---

## Документация

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — архитектура, RPC-справочник, runtime, сеть, desktop, TUI.
- `./sandbox-audit --help` — справка по аудиту.
- `bun run cli -- --help` — справка CLI.
