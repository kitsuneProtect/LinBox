**RU** | [EN](README.en.md)

# Sandbox

[![Демо](1.webp)](1.mp4)

Linux-native менеджер изолированных песочниц: **TUI**, **CLI**, JSON-RPC-демон и три типа запуска приложений — **Namespace** (bubblewrap), **MicroVM** (QEMU/KVM) и **Wine/WinVM** (Windows-приложения в per-box WINEPREFIX поверх namespace-стека). Один конфиг, общие пресеты, аудит и спуфинг для всех режимов. Работает без root: namespaces, overlayfs, seccomp-bpf, Landlock, cgroup v2 — mainline-примитивы ядра, без kernel-модулей.

## Бэкенды

```
                  ┌───────────────────────────────┐
   TUI / CLI ───► │ sandboxd (JSON-RPC, Unix sock)│
                  └───────────────┬───────────────┘
                                  │
            ┌─────────────────────┼─────────────────────┐
            ▼                     ▼                     ▼
   Namespace (bubblewrap)    MicroVM (QEMU/KVM)      Wine (WinVM)
   общее ядро хоста          своё ядро + root.img    Windows-слой поверх namespace
```

| | Namespace | MicroVM | Wine (WinVM) |
|---|---|---|---|
| Ядро | общее с хостом | отдельное, KVM | общее с хостом (namespace-стек) |
| Файловая система | ro `/` + overlay / tmpfs / readonly | host `/` ro + ext4 overlay `root.img` (или layered base+session) | namespace-ФС + per-box `WINEPREFIX` (`$HOME/.wine`) |
| Desktop / GUI | Wayland, X11, audio, GPU, D-Bus | headless; audio — PulseAudio over TCP (opt-in `gui.audio`) | как в namespace (GUI/audio/GPU/D-Bus) |
| Сеть | isolated / host / managed (`pasta`/`slirp4netns`/`veth`/`tap`) | isolated / host / managed (QEMU user-net + гостевые nftables/DNS) | как в namespace |
| Windows-приложения | нет | нет | `.exe`/`.msi` запускаются через `wine`, версия Windows — через реестр |
| Шифрование и снапшоты | контейнер, `rootProtection`, snapshots, changes/commit | layered-режим: LUKS base, changes/commit/снапшоты образа; raw — как раньше | как в namespace (префикс живёт в overlay/контейнере) |
| Спуфинг | fake fs + LD_PRELOAD shim + seccomp user-notif | fake fs + QEMU CPUID/hypervisor/TSC/SMBIOS + TLS/UA/JS + гостевая сеть | namespace-спуфинг для unix-процессов; Windows-приложения его не видят |
| User / security / audit | да | да, внутри гостя | да, как в namespace |

Выбор бэкенда — `isolation.backend` (`namespace` по умолчанию) или пресеты `virtual`/`windows`.

## Быстрый старт

### Установка одной строкой

```sh
curl -fsSL https://raw.githubusercontent.com/kitsuneProtect/LinBox/main/scripts/install.sh | bash
```

Скрипт определит пакетный менеджер (`pacman`/`apt`/`dnf`/`zypper`/`apk`), поставит системные зависимости и Bun, скопирует репозиторий в `~/.local/share/linbox` и создаст команду **`linbox`** (`~/.local/bin/linbox`):

```sh
linbox                     # TUI (без аргументов)
linbox list                # CLI — любая команда CLI напрямую
linbox --portable <dir>    # данные боксов в указанном каталоге
LINBOX_DATA=~/linbox-data linbox start demo   # данные через переменную окружения
```

Опции: `--dir <каталог>` (куда ставить), `--bin-dir` (куда класть `linbox`), `--data <каталог>` (`SANDBOX_HOME`, прописывается в launcher), `--with-vm` (зависимости MicroVM: QEMU/KVM), `--no-deps`, `--skip-typecheck`, `--repo <url>`. Из клона: `bash scripts/install.sh --dir ~/apps/linbox --with-vm`.

### Портативный режим

```sh
# скачивание в указанный каталог, зависимости построчно, настройка — всё в одной папке
curl -fsSL https://raw.githubusercontent.com/kitsuneProtect/LinBox/main/scripts/portable.sh | bash -s -- ~/linbox-portable
```

Скрипт клонирует репозиторий в каталог, ставит зависимости **построчно** (каждый пакет — отдельная команда, сбой опционального не прерывает), выполняет `bun install` и создаёт внутри shim `linbox` с `SANDBOX_HOME=<каталог>/data` — каталог полностью самодостаточен (config/data/run внутри):

```sh
cd ~/linbox-portable
./linbox            # TUI
./linbox list       # CLI

# или напрямую через bun из скачанного каталога
bun run tui
bun run packages/cli/src/index.ts list
```

Опции: `--with-vm`, `--no-deps`, `--local` (копировать из локального клона вместо git clone), `--repo <url>`. Перенос — копирование каталога целиком (bun должен быть установлен).

### Ручная установка

```sh
# Arch Linux (пример)
sudo pacman -S --needed bubblewrap passt gcc util-linux tar wl-clipboard \
  dbus wlroots0.20 wayland-protocols libxkbcommon
curl -fsSL https://bun.sh/install | bash && export PATH="$HOME/.bun/bin:$PATH"

cd Sandbox && bun install && bun run typecheck
bun run tui                 # TUI; sandboxd запустится автоматически
bun run cli -- list         # CLI
./sandbox-audit             # автономный аудит защит (72 проверки)
```

TUI/CLI запускаются **не от root**: демон работает от пользователя, песочницы используют unprivileged namespaces.

| Компонент | Назначение |
|---|---|
| Linux + unprivileged userns + overlayfs в userns | namespaces и copy-on-write |
| Bun 1.3.14+ | демон, CLI, TUI, аудит |
| bubblewrap 0.9+ с `--overlay` | Namespace-бэкенд |
| passt (`pasta`) | rootless managed-сеть по умолчанию |
| nftables + NFQUEUE | firewall, DNS redirect, proxy |
| util-linux (`nsenter`, `setpriv`) | команды в запущенной песочнице |
| GNU tar, `7z` | снапшоты, `.box`, архивы |
| gcc + libc-заголовки | сборка helper'ов при первом использовании |
| libdbus-1 | фильтрующий D-Bus proxy |
| fuse3 + OpenSSL `libcrypto` | `sandbox-fuse` для `rootProtection` |
| cgroup v2 (опционально) | лимиты памяти/CPU/PID/IO |
| QEMU/KVM, гостевое ядро, `zstd`, `e2fsprogs` | MicroVM |
| Wine (`wine`, `wineboot`, `wineserver`) | Wine/WinVM-бэкенд |
| Go 1.24+ или готовый `sandbox-tlsproxy` | TLS/HTTP2-спуфинг |

Опционально: `slirp4netns` (fallback сети), `wlroots 0.20` (nested Wayland), `btrfs-progs`/ZFS (native-снапшоты), `cryptsetup` (LUKS layered microVM).

```sh
# setuid helpers (опционально): veth/tap-сеть и порты <1024
gcc -O2 -o packages/daemon/bin/sandbox-nethelper packages/daemon/native/sandbox-nethelper.c
sudo install -o root -g root -m 4755 packages/daemon/bin/sandbox-nethelper /usr/local/libexec/sandbox-nethelper
# то же для native/sandbox-privhelper.c (sandbox-privhelper)
```

## TUI

| Клавиша | Действие |
|---|---|
| `↑/↓`, `Enter`/`→`/`←` | выбор; раскрыть/свернуть группу настроек |
| `Tab` / `Shift+Tab` | вкладки `log / files / net`; переход по полям (`g` — таблица ↔ граф) |
| `n` / `e` / `d` | создать / редактировать / удалить |
| `r` / `s` / `c` | запустить / остановить / команда |
| `t` | встроенный PTY-терминал (`F10`/`Ctrl+]` — отсоединиться) |
| `S` / `l` / `Shift+C` | снапшоты и контейнер / логи / commit изменений |
| `p` / `Ctrl+F` / `?` / `q` | пресеты / поиск / справка / выход |
| `Shift+D` | перезапуск демона (с подтверждением) |

Форма создания/редактирования — иерархическое меню с поиском; переключатель **`Mode`** (`Namespace (seccomp)` / `MicroVM (KVM)` / `Wine (WinVM)`) меняет набор полей. Совместимость: `⚠` предупреждение, `⊘` заблокировано, `↳` приведено к совместимому, `✗` ошибка — заблокированное поле не редактируется. Обновление — event stream (`events.subscribe`), без polling; preview `log`/`files`/`net` — tail логов, file graph, live-соединения + trace.

## CLI

| Категория | Команды |
|---|---|
| Жизненный цикл | `list`, `create`, `info`, `update`, `start`, `stop`, `logs`, `exec`, `launch`, `rm` |
| Наблюдение | `network`, `connections`, `filegraph`, `trace`, `changes`, `commit` |
| Снапшоты | `snapshots`, `snapshot create/files/restore/delete` |
| Контейнер | `container <name> status/init/unlock/lock/backup-key` |
| Образы | `export`, `import`, `archive export/import` |
| Конфигурация | `presets`, `addons`, `addon apply`, `privileged`, `microvm`, `spoofing <name>` |
| Обслуживание | `erase`, `tui` |

```sh
CLI="bun run cli --"
$CLI create demo --net --no-gui && $CLI start demo
$CLI exec demo -- 'id; uname -a' && $CLI changes demo && $CLI commit demo

# managed-сеть: правила + DNS-политика + проброс порта
$CLI create web --net --rules "allow 0.0.0.0/0 443 tcp" \
  --dns-mode allow --dns-allow example.com --ports "8080:80"

# харденинг + приватность + лимиты
$CLI create strictbox --no-gui --strict --seccomp-mode deny --landlock \
  --mask-secrets --anti-fingerprint --process-memory 256 --memory 512 --pids 128 --cpu 80

# спуфинг: Windows + Browser/TLS + RDTSC в microVM
$CLI create win --microvm --net --no-gui --spoof --spoof-os-preset windows --spoof-browser --spoof-rdtsc

# Wine (WinVM): Windows-приложения в per-box WINEPREFIX поверх namespace-стека
$CLI create winapp --wine --wine-version win10 --wine-drive "C=/mnt/games" --command 'C:/setup.exe'

# tap-бэкенд: подключение к мосту хоста (нужен setuid nethelper)
$CLI create bridged --net --net-backend tap --tap-bridge br0

# root-пакетный режим (pacman без host root) и пресеты
$CLI create pkg --package-install --net-mode host --no-gui --command 'sleep 10000'
$CLI start pkg && $CLI exec pkg -- 'sudo pacman -S --noconfirm tree'
$CLI create vault --preset vault --password 's3cret'
$CLI export demo demo.box --encrypt --password 'img-pw' --snapshots
```

## Изоляция

```
namespaces (user, pid, ipc, uts, net, mount, cgroup)
├─ filesystem: ro / + overlay / tmpfs / readonly + privacy masks
├─ seccomp-bpf: deny-list (compat/strict) или allowlist
├─ Landlock: пути + TCP connect/bind порты
├─ привилегии: userns, no_new_privs, cap-drop ALL, RLIMIT_AS
├─ cgroup v2: memory / pids / cpu / io / cpuset
├─ сеть: isolated / host / managed + nftables + DNS + proxy
├─ desktop: Wayland / X11 / audio / GPU / D-Bus proxy
├─ Wine (WinVM, опционально): per-box WINEPREFIX + реестр + DOS drives
└─ MicroVM (опционально): своё ядро, QEMU/KVM, root.img
```

| Слой | Поведение |
|---|---|
| **Seccomp** | `deny` (compat) — deny-list опасных syscall; `mount`/`umount2`/`pivot_root` разрешены при userns (нужны вложенному bwrap: GTK/glycin, Firefox/Tor Browser); `strict` — плюс `ptrace`/`chroot`/`unshare` и `--disable-userns`; `allowlist` — только разрешённый набор syscall |
| **Файловая система** | `overlay` — ro `/` + overlay `overlayPaths` (по умолчанию `$HOME`), `changes`/`commit`; `ephemeral` — tmpfs; `readonly` — только чтение |
| **Пользователь** | `user.enabled`: отдельный профиль `/home/<name>`, passwd/group; в namespace — subordinate host UID из `/etc/subuid`/`/etc/subgid` + ACL, в microVM — пользователь внутри гостя |
| **Landlock** | allowlist/denylist путей, read/write/full, опционально TCP connect/bind порты (sandbox-launcher) |
| **Лимиты** | cgroup v2 (`memory`, `memoryHigh`, `swapMax`, `pids`, `cpu`, `cpuWeight`, `ioWeight`, `ioMax`, `cpuset`); `processMemoryMb` — `RLIMIT_AS` через `sandbox-launcher` |
| **Confidential Box** | `PR_SET_DUMPABLE=0` для процессов (через shim), `sandbox-init` supervisor для `nsenter`/exec/PTY |
| **Root protection** | `sandbox-fuse` держит plaintext `upper/`/`work/` в private tmpfs; host-процессы получают EACCES |
| **Package install** | `privileged.packageInstall`: uid 0 в userns, overlay `/usr /etc /var…`, шимы `sudo`/`su`; host не меняется |

## Сеть

```
box ──► netns (isolated / host / managed)
          ├─ pasta / slirp4netns / veth / tap
          ├─ nftables: default-deny, rules, MSS clamp, redirect
          ├─ DNS relay: allow / deny → upstream (TTL-кэш, статистика)
          └─ proxy: env / transparent / both → HTTP / SOCKS5
```

| Режим | Описание |
|---|---|
| `isolated` | отдельный netns без внешних интерфейсов, только `lo` |
| `host` | общий netns хоста, без firewall/DNS-политики |
| `managed` (`--net`) | отдельный netns + backend + nftables default-deny + DNS + proxy + порты |

- **Backend'ы:** `pasta` (IPv4/IPv6, rootless), `slirp4netns` (IPv4-only fallback, `10.0.2.100/24`), `veth` (setuid `sandbox-nethelper`: мост `sandbox0`, veth `sbx<hash>`, per-box nft-таблица), `tap` (setuid `sandbox-nethelper`, подключение к существующему мосту хоста — `--net-backend tap --tap-bridge <мост>`).
- **Правила/DNS/порты:** `--rules "allow 0.0.0.0/0 443 tcp; deny 10.0.0.0/8"`; `--dns-mode any|allow|deny` + `--dns-allow/deny`, TTL-кэш и статистика в `dns-stats.json`; порты `8080:80,5353:53/udp` (bind `127.0.0.1` по умолчанию).
- **Proxy:** `off|env|transparent|both`; HTTP-прокси не поддерживает UDP (fail-closed), SOCKS5 — UDP ASSOCIATE через NFQUEUE.
- **MicroVM:** QEMU user-net `10.0.2.15/24` (`staticIp` — любой адрес из `10.0.2.0/24`, кроме шлюза `10.0.2.2` и DNS `10.0.2.3`); порты `<1024` — relay setuid `sandbox-privhelper`; гостевые nftables, DNS-прокси `sandbox-vm-dns`, guest relay для transparent proxy и TLS; аудио — per-box `pipewire-pulse` (TCP), гость получает `PULSE_SERVER=tcp:10.0.2.2:<port>`.

## Desktop

| Тумблер | Что даёт |
|---|---|
| `gui.wayland` | Wayland-сокет или вложенный композитор (`nestedWayland`) |
| `gui.x11` | `/tmp/.X11-unix` (небезопасен: общий clipboard/скриншоты) |
| `gui.audio` | PipeWire/Pulse; `audioPolicy=pulse` — только `pulse/native` |
| `gui.gpu` | `/dev/dri/renderD*` (если не включён `spoofing.gpu`) |
| `gui.dbus` | session D-Bus; `dbusFilter` — фильтрующий proxy |
| `clipboard` | `host` / `private` / `none` |

- **D-Bus proxy** (`sandbox-dbusproxy`): allow-list bus names, always-deny secrets/keyring/portal backend; свои allow/deny — `--dbus-allow/deny`; при спуфинге — fake UPower/UDisks2.
- **Nested Wayland** (`sandbox-wayland-comp`, wlroots 0.20): только безопасные глобалы (без screencopy/data-control/virtual-keyboard); `sandbox-wlproxy` подменяет `wl_output` (make/model/serial/geometry/refresh) — спуфинг монитора.
- **X11 wire-прокси** (`sandbox-xproxy`): RandR-моды → спуф-разрешение, EDID → сгенерированный 128-байтный, `XWAYLAND*`-свойства зачищаются.
- **PipeWire-прокси** (`sandbox-pwproxy`): SPA-POD словари переписываются in-place — сервер не видит реальные имена клиентов.
- **Protect** (`--protect`): запрет ScreenCast/Screenshot/RemoteDesktop/InputCapture/GlobalShortcuts/Camera/Location; включает nested Wayland, private clipboard, pulse-only, D-Bus filter и выключает X11.

## Спуфинг

Opt-in (`spoofing.enabled=false`), пресеты его не включают. Значения детерминированы из `spoofing.seed`; `random` меняет seed при каждом старте; `hardwarePreset` (`office`, `gaming`, `workstation`, `laptop`, `ultrabook`, `minimal`) задаёт класс железа; `--spoof-json` — overrides.

```
spoofing
├─ hardware: DMI/SMBIOS · CPU · RAM · Disks · GPU/PCI/USB · Input · Audio · Sensors
├─ OS: uname · /proc/version · os-release · package DB · swap · NTFS · locale/cursor
├─ network: MAC/IP · iface/MTU · TCP sysctl + MSS clamp
├─ timing: CPUID · RDTSC/RDTSCP
├─ monitor: RandR/EDID (xproxy) · wl_output (wlproxy)
├─ audio: имена клиентов · fake UPower/UDisks2
├─ browser: TLS/HTTP2 · User-Agent/Client Hints · JS
└─ antiVm: diskSerial · MAC · hideHypervisor · SMBIOS (microVM)
```

| Слой | Namespace | MicroVM |
|---|---|---|
| Fake fs/proc/sys | bind-mount + shim | 9p `spoofroot` + shim в госте |
| CPUID | Intel — faulting; AMD — int3-патч с x86-64-декодером + SIGTRAP | QEMU `-cpu max` + vendor/brand |
| Статические бинарники | seccomp user-notif (`sandbox-seccomp-run`): ADDFD-редиректы, uname/sysinfo/statfs через `process_vm_writev`, CPUID (int3+декодер) и RDTSC/RDTSCP (`PR_SET_TSC`+SIGSEGV) через ptrace; прямой запуск статического ELF | гость получает CPUID от QEMU |
| RDTSC/RDTSCP | shim `PR_SET_TSC` (динамические, vDSO-совместимо); статические — `sandbox-seccomp-run` (ptrace) | shim + `clocksource=tsc` |
| Anti-VM | CPUID hideHypervisor (если CPU) | `diskSerial`, MAC, `hideHypervisor` (QEMU + TSC clocksource), fake SMBIOS/DMI |
| Browser/TLS | host helper + env/transparent proxy | host helper через `10.0.2.2` + `tlsroot` + guest relay |
| Network/TCP | fake sysfs + managed netns + nft; релеи подменяют TTL/MSS/окно | fake sysfs + гостевые nftables/DNS + TCP sysctl |

OS-пресеты (`--spoof-os-preset`): `ubuntu`, `debian`, `fedora`, `arch`, `android`, `windows`, `linuxmint`, `kali`, `opensuse`, `alpine`.

### Browser/TLS/UA/JS

Профили: `chrome-131`, `edge-131`, `firefox-133`, `chrome-android-131`; `auto` выбирает совместимый с OS-пресетом.

```
browser/curl ──env proxy / redirect 443──► sandbox-tlsproxy ──uTLS ClientHello──► site
       ▲                                          │
       └──────── per-box CA + JS extension ◄──────┘
```

- **TLS:** per-box ECDSA CA (`ca.key` не попадает в песочницу/гость), uTLS ClientHello (JA3/JA4, ALPN, ciphers, extensions, GREASE), HTTP/2 SETTINGS/WINDOW_UPDATE/PRIORITY и порядок заголовков.
- **HTTP/JS:** перезапись `User-Agent`, `Sec-CH-UA*`, `Accept-Language`; Chromium/Helium MV3 extension, Firefox XPI/policy — патч `navigator.*`, `screen`, WebGL, `userAgentData`.
- **Политики:** `bypass` (raw relay), `failMode fail-closed|fail-open`, `blockQuic`, `jsPatch`; реальный ECH/pinning/mTLS — через `bypass`/`fail-open`.

## MicroVM

```
QEMU -M microvm (< 2 GB RAM; ≥ 2 GB → -M pc) + KVM
├─ virtio-9p hostroot    / (ro)
├─ virtio-9p spoofroot   fake /proc, /sys, /etc, DMI/SMBIOS
├─ virtio-9p tlsroot     CA, extension, XPI, policies (без ca.key)
├─ virtio-9p guestio     cmdline rules, logs, nft/dns/relay config
├─ virtio-blk root.img   ext4 overlay (или tmpfs / ro)
├─ virtio-net user-net   10.0.2.15/24 (или staticIp из 10.0.2.0/24), gw 10.0.2.2
├─ virtio-serial ctrl    sandbox-vm-init (PID 1) ─► процесс
├─ audio (opt-in)        pipewire-pulse (host TCP) ◄─ 10.0.2.2 ◄─ гость (PULSE_SERVER)
└─ vhost-vsock (opt-in)  CID per-VM ─► sandbox-vsockrelay ─► unix на хосте
```

- Включается `isolation.backend = "microvm"` или пресетом `virtual`; headless.
- **Initramfs:** ядро + модули хоста (`9p`, `overlay`, `virtio_*`, nftables, vsock), статические `sandbox-vm-init` (PID 1, control-агент), `sandbox-launcher`, `sandbox-vm-dns`, `sandbox-vm-tlsrelay`, `libsandbox-audit.so`.
- **В гостя применяются:** `user` (passwd/group/home, UID/GID), `privacy.fingerprint`, seccomp, Landlock, dropCaps, confidential, audit, trace, cmdline rules, `processMemoryMb`.
- **Спуфинг:** CPUID через QEMU, `hideHypervisor` (`hypervisor=off,kvm=off` + `clocksource=tsc tsc_early_khz`), `smbios`, `diskSerial`, MAC, RDTSC/RDTSCP, OS/hardware/browser/TLS — в госте.
- **`isolation.microvm.userns`** (opt-in): QEMU под subordinate UID (unshare + setpriv + ACL) — без root.
- **Аудио (opt-in, `gui.audio`):** per-box `pipewire-pulse` на хосте слушает `127.0.0.1:<port>` (TCP) и ведёт на host pipewire; гость подключается через user-net gateway (`PULSE_SERVER=tcp:10.0.2.2:<port>`), гостевой nftables получает allow-правило. PulseAudio-over-TCP не требует fd-passing (в отличие от PipeWire native unix-протокола). Требуется сеть ≠ isolated.
- **Порты и staticIp:** `staticIp` — любой адрес `10.0.2.0/24` (кроме `.2` шлюза и `.3` DNS), vm-init применяет его в госте, hostfwd таргетится в этот адрес; порты `<1024` и privileged-режим — setuid `sandbox-privhelper` (relay на хост-порт → unprivileged hostfwd), PID'ы релеев пишутся в runtime для зачистки.
- **Layered persistence (opt-in, `--vm-image-mode layered`):** неизменяемый `base.img` + CoW-сессия `session.img` (reflink на btrfs/xfs — мгновенно). `changes` — file-level diff (debugfs), `commit` — сессия становится новым base, снапшоты — CoW-копии образа, шифрование — LUKS (пароль на каждом старте). raw-режим и старые конфиги работают как раньше.
- **Ограничения:** headless (Wayland/X11/GPU/D-Bus не пробрасываются); шифрованный контейнер/rootProtection заменяются layered+LUKS; file-level `changes` недоступны для LUKS-образов; `RAM ≥ 2048 MB` — автоматом `-M pc`.

## Wine (WinVM)

Третий тип запуска: Windows-приложения поверх namespace-стека. Wine — **не** граница изоляции (как и у namespace, граница — bwrap/seccomp/Landlock/cgroup); он лишь добавляет слой исполнения Windows-приложений с per-box состоянием.

```
namespace-стек (bwrap + seccomp + Landlock + userns + сеть + спуфинг)
└─ Wine (WinVM)
   ├─ WINEPREFIX      $HOME/.wine (per-box, живёт в overlay/контейнере → снапшоты/erase/changes покрывают его)
   ├─ wineserver      свой экземпляр в боксе (PID-namespace, не видит host-процессы)
   ├─ drive view      prefix + явные drives; hideHostFs убирает Z: (хост-ФС не видна Windows-приложениям)
   ├─ реестр          Version (win11/win10/win8/win7/winxp), virtual desktop WxH
   └─ env             WINEPREFIX, WINEESYNC/WINEFSYNC, WINEDLLOVERRIDES (winemenubuilder=d)
```

- Включается `isolation.backend = "wine"`, флагом `--wine` или пресетом `windows` (алиасы `wine`/`winvm`); требуется пакет `wine` (`sandbox wine` — статус/версия).
- **Prefix:** создаётся при первом старте (`WINEARCH=win64|win32`), Unix-команды в wine-боксе работают как обычно; `.exe`/`.msi` запускаются через `wine`/`wine msiexec /i` автоматически.
- **Drives:** `--wine-drive "C=/mnt/games"` — read-only bind хост-пути в бокс + симлинк `dosdevices/C:`; `--wine-drive-clear` сбрасывает; `hideHostFs` (по умолчанию on) — без Z:.
- **Windows version:** `--wine-version win11|win10|win8|win7|winxp` — через `HKCU\Software\Wine` → `Version` (приложения видят Wine-реализацию выбранной версии Windows API).
- **Virtual desktop:** `--wine-vd 1280x800` — окна приложений в виртуальном рабочем столе (реестр `Explorer\Desktops`).
- **esync/fsync:** `--wine-esync`/`--wine-fsync` (opt-in; дефолт пресета `windows` — оба on).
- **Спуфинг/аудит:** LD_PRELOAD-шим действует на unix-процессы бокса; Windows-приложения (PE) его не загружают — версия Windows подменяется реестром, остальное Wine-специфика. GUI/audio/D-Bus/GPU — как в namespace.
- **Ограничения:** NT-ядро и kernel-mode проверки не эмулируются (фундаментально); защитники с проверкой драйверов работать не будут.

## Шифрование, снапшоты, образы

| Возможность | Поведение |
|---|---|
| **Шифрованный контейнер** | `encryption.enabled`; пароль → scrypt → ключ для AES-256-GCM; при lock `upper/` → `container/data.enc`; `autoLock`; `backup-key` (0600). Пароль не хранится |
| **Root protection** | `sandbox-fuse` (fuse3) держит plaintext в private tmpfs; host-процессы получают EACCES; фиксируется при создании контейнера |
| **Confidential Box** | `PR_SET_DUMPABLE=0` через shim; `sandbox-init` для `nsenter`/exec/PTY; в microVM — внутри гостя |
| **Снапшоты** | только остановленная песочница: `full`, `incremental`, `native` (btrfs/zfs), **`reflink`** (CoW-каталог, мгновенно на btrfs/xfs), `encrypted`; selective recovery `--path` |
| **`.box`** | plain `SBXBOX0` или encrypted `SBXENC1` (AES-256-GCM, scrypt); manifest + config + upper/container + snapshots; импорт с `--name` |
| **Архивы** | `tar`, `tar.gz`, `tar.xz`, `7z`; шифрование только для `.box` |
| **Secure erase** | `erase --snapshots --logs --passes N`; перезапись случайными байтами, best effort |

```sh
$CLI create secret --encrypt --password 's3cret' --no-gui
$CLI start secret && $CLI stop secret       # auto-lock → data.enc
$CLI container secret backup-key --password 's3cret' --out secret-recovery.json
$CLI snapshot create demo --incremental
$CLI snapshot restore demo <id> --path 0/home/user/file
$CLI import demo.box --name demo-copy --password 'img-pw'
```

## Пресеты

| Пресет | Профиль | Security | Data | Compat | Virtual | Encrypted | Confidential |
|---|---|:---:|:---:|:---:|:---:|:---:|:---:|
| `hardened` | Security Hardened | ✅ | ✅ | — | — | — | — |
| `security-only` | Security Only | ✅ | — | — | — | — | — |
| `private` | Data Protection | — | ✅ | — | — | — | — |
| `headless` | Headless | — | — | — | — | — | — |
| `private-compat` | Data + Compatibility | — | ✅ | ✅ | — | — | — |
| `compat` | Compatibility | — | — | ✅ | — | — | — |
| `virtual` | Virtual | — | — | — | ✅ | — | — |
| `windows` | Windows (Wine) | — | — | ✅ | — | — | — |
| `vault` | Confidential Vault | — | — | ✅ | — | ✅ | ✅ |

- **Security:** strict userns, seccomp allowlist, Landlock. **Data:** `maskSecrets` + `antiFingerprint`; у `private`/`hardened` — nested Wayland, `protect`, private clipboard, pulse-only.
- **Compatibility:** compat seccomp + полный GUI. **Virtual:** microVM (QEMU/KVM, своё ядро, `root.img`, headless). **Windows (Wine):** Wine/WinVM-бэкенд (per-box префикс, hideHostFs, esync/fsync, compat seccomp + полный GUI). **Encrypted:** шифрованный контейнер. **Confidential:** контейнер + autoLock + шифрованные снапшоты + `rootProtection` + `confidential`.
- Алиасы: `security → hardened`, `privacy → private`, `compat-chromium → compat`, `compat-headless → headless`, `privacy-compat → private-compat`, `wine`/`winvm → windows`.

## Конфигурация и хранилище

```
~/.config/sandbox/
├─ boxes/<name>.json            # BoxConfig
└─ addons/<name>.json           # пользовательские аддоны

~/.local/share/sandbox/
├─ daemon.log
├─ microvm/initramfs-*.cpio.gz
└─ boxes/<name>/
   ├─ upper/0/...  work/0/...   # overlayfs
   ├─ overlay/                  # FUSE mount при rootProtection
   ├─ log.txt  audit.log  trace.log  cmdline.rules
   ├─ runtime.json  seccomp.bpf  landlock.conf
   ├─ spoof/                    # fake sysfs/procfs/DMI
   ├─ tls/                      # CA, extension, XPI
   ├─ snapshots/  container/    # снапшоты, data.enc
   └─ microvm/root.img          # ext4 upper для microVM

$XDG_RUNTIME_DIR/sandbox/sandboxd.sock   # JSON-RPC (0600)
```

```
BoxConfig (кратко; полные типы — packages/shared/src/index.ts)
├─ name, command, hostname, workingDir, preset
├─ filesystem { mode: overlay|ephemeral|readonly, overlayPaths[], rwPaths[], roPaths[], tmpfs[] }
├─ network { mode, backend, rules[], ports[], dns{...}, proxy, proxyMode, staticIp, staticMac }
├─ gui { wayland, x11, audio, gpu, dbus, dbusFilter, audioPolicy, clipboard, nestedWayland, protect }
├─ security { seccomp, seccompMode, disableUserns, dropCaps, confidential, landlock{...} }
├─ privacy { maskSecrets, maskPaths[], antiFingerprint, fingerprint{...} }
├─ spoofing { seed, random, hardwarePreset, cpu, memory, dmi, disks, gpu, network, monitors,
│             input, audio, usb, pci, os{...}, browser{...}, sensors, tcp, antiVm }
├─ isolation { backend: namespace|microvm, microvm { vcpus, memoryMb, diskMb, kernel? } }
├─ encryption { enabled, autoLock, encryptSnapshots, rootProtection }
├─ limits, privileged, user { enabled, name, home? }, triggers, programs, audit, trace, env
└─ ramDisk, storagePath?
```

- **Portable:** `--portable <dir>` / `SANDBOX_HOME=<dir>` → `<dir>/{config,data,run}` (изолированный инстанс).
- **RAM disk:** `ramDisk: true` → `/dev/shm/sandbox-<uid>/boxes/<name>/`; **data path:** `storagePath` / `--data-dir`, перенос при остановленной песочнице.

## Аудит

```sh
./sandbox-audit                     # полный отчёт (72 проверки)
./sandbox-audit --quick             # без microVM/архивов/IPv6/UDP
./sandbox-audit --json              # JSON-отчёт
./sandbox-audit --box mybox         # аудит конфига существующей песочницы (read-only)
./sandbox-audit --box mybox --menu  # интерактивные подсказки (remediation)
./sandbox-audit --keep              # сохранить временный каталог
```

Поднимает временный портативный инстанс (`SANDBOX_HOME=/tmp/…`, свой демон и боксы), прогоняет реальные пробы изнутри: namespaces/seccomp (матрица syscall с host-baseline)/Landlock/cgroup, ФС и шифрование, снапшоты/образы, сеть/DNS/proxy/UDP, desktop/D-Bus/Wayland, спуфинг (DMI/CPU/RAM/диски/ОС/TCP/монитор), microVM, TLS/UA/JS. Отчёт `[isolated] / [Not isolated] / [skipped]`; код выхода: `0` — чисто, `1` — есть Not isolated, `2` — ошибка запуска. Реальные песочницы не затрагиваются.

## E2E-тестирование

```sh
./sandbox-e2e                       # полный сквозной прогон (~5-7 мин)
./sandbox-e2e --quick               # без тяжёлых загрузок (firefox, dvach/bun, microVM, wine)
./sandbox-e2e --heavy               # + Helium AppImage, Tor Browser (через прокси песочницы), Metasploit (sparse)
./sandbox-e2e --section spoofing    # одна или несколько секций (preflight, lifecycle, isolation,
                                    # network, spoofing, software, daemons, storage, tui, microvm,
                                    # wine, host-integrity)
./sandbox-e2e --json                # JSON-результат
./sandbox-e2e --report out.md       # отчёт в markdown (или .json)
./sandbox-e2e --keep                # оставить временный SANDBOX_HOME
```

Поднимает временный портативный инстанс (свой демон/сокет/каталоги; реальные песочницы и `$HOME` не затрагиваются), прогоняет: жизненный цикл бокса, попытки побега/эскалации (`sudo`/`su`/`pkexec`/setuid/вложенный userns/mount/запись вне/симлинки/canary), сеть и блокировки (isolated/managed/DNS/правила/порты/static IP/proxy), спуфинг (CPUID, замеры RDTSC/RDTSCP, GLib/vDSO, TLS per-box CA + JA4 selftest), реальный софт ВНУТРИ песочницы (fastfetch, hashcat, wireshark/tshark, tor-демон, Firefox headless, наш `dvach-downloader` с установкой bun и `bun install`; в `--heavy` — Helium, Tor Browser через прокси песочницы `http://127.0.0.1:2080` с proxy-only сетью и контролем DNS/nft-утечек, Metasploit), фоновые демоны, снапшоты/контейнер/export-import/erase, TUI через tmux (редактирование + Ctrl+F + переключение Trace + эффект после рестарта), microVM/Wine и целостность хоста (canary, пакетная БД, `$HOME`, `/opt`, `/usr/bin`, `/etc`, `/tmp`, проект `dvach-downloader`, отсутствие оставшихся процессов). Всё скачанное/установленное ПО и его данные остаются только в overlay/каталогах бокса. Код выхода: `0` — нет fail, `1` — есть fail.

## Проверки и результаты

Сводка по автоматическим инструментам (хост CachyOS, AMD Van Gogh; portable-инстансы, пользовательские песочницы не затрагиваются):

| Инструмент | Проверок | Успешно | Провалено | Пропущено | Примечание |
|---|---:|---:|---:|---:|---|
| `sandbox-e2e` (стандартный прогон) | 62 | **60 PASS** | **0 FAIL** | **2 SKIP** | `P5`/`P6` — вложенные монтирования `/etc`, `/usr` на этом хосте; `S5` (статика) PASS |
| `sandbox-e2e --section software --heavy` | 10 | 10 PASS | 0 FAIL | 0 SKIP | Helium 0.23.4.1, Tor Browser 16.0.4 через прокси, Metasploit sparse clone |
| `sandbox-audit` (workdir в `/tmp`, tmpfs) | 72 | **69 isolated** | **0 Not isolated** | **3 skipped** | native btrfs (tmpfs), `sandbox-privhelper`, `sandbox-nethelper` |
| `sandbox-audit` с `TMPDIR=/var/tmp` (btrfs) | 72 | **70 isolated** | **0 Not isolated** | **2 skipped** | native btrfs PASS; skip только privhelper/nethelper |

### Возможности, функции и что изолировано/спуфается

| Домен / возможность | Где реализовано (файлы и функции) | Изоляция / спуфинг | Проверки |
|---|---|---|---|
| **Жизненный цикл, RPC, CLI, TUI** | `packages/daemon/src/runtime.ts` (`startBox`, `stopBox`, `execBox`, `execInRunningBox`, `spawnInBox`), `server.ts`, `triggers.ts` (`runTriggers`, `runExitTriggersOnce`), `packages/cli`, `packages/tui`, `packages/client` | Portable-инстанс, сокет 0600/каталог 0700, state в `SANDBOX_HOME`, exit-триггеры при stop/exit, логи, changes/commit, TUI-настройки после рестарта | E2E `lifecycle` 9/9, `daemons` 2/2, `tui` 2/2, `host-integrity` 2/2 |
| **Namespaces, seccomp, capabilities, Landlock, cgroup** | `runtime.ts` (`buildBwrapArgs`, `bwrapCommand`), `seccomp.ts` (`buildSeccompFilter`, `STRICT_ONLY`, `ALLOW_X86_64_NRS`), `cgroup.ts`, `user.ts`, `native/sandbox-launcher.c`, `sandbox-init.c` | Изоляция: 7 namespaces, `NoNewPrivs`, `CapEff=0`, seccomp `deny`/strict/allowlist (ptrace запрещён и в allowlist), Landlock paths/net, RLIMIT_AS, cgroup v2 memory/pids/cpu/io/cpuset, маскировка секретов, confidential `PR_GET_DUMPABLE=0` | E2E `isolation` 13/13; audit раздел 1 — 26/26 isolated |
| **Файловая система и хранилище** | `paths.ts`, `store.ts` (`createBox`, `deleteBox`), `snapshots.ts` (`createSnapshot`, `createNativeSnapshot`, `restoreSnapshot`, `deleteSnapshot`, `wipeAllSnapshots`), `btrfs.ts` (`ensureBtrfsUpper`, `removeBtrfsSubvolume`, `removeBtrfsSnapshotFiles`), `container.ts`, `crypto.ts`, `maintenance.ts`, `native/sandbox-fuse.c` | Изоляция: overlay CoW, ephemeral/readonly, custom `storagePath`, RAM-disk `/dev/shm`, шифрованный контейнер AES-256-GCM/scrypt + auto-lock, FUSE root protection, full/incremental/selective/encrypted snapshots, native btrfs (upper-subvolume + CoW restore/delete), `.box`/tar/7z, secure erase | E2E `storage` 4/4; audit раздел 2 — 13 isolated + 1 skipped* (btrfs; с `TMPDIR=/var/tmp` — 14/14) |
| **Сеть, nftables, DNS, proxy** | `netns.ts` (`deriveNetworkIdentity`, `buildNftRuleset`, `buildPastaArgs`, `buildSlirpArgs`, `resolveProxyForNetns`), `runtime.ts` (`prepareManagedNetwork`, `execManagedBox`), `dns.ts`, `netns-agent.ts`, `privileged.ts`, `native/sandbox-transproxy.c`, `sandbox-privhelper.c`, `sandbox-nethelper.c` | Изоляция: isolated netns, managed pasta/slirp4netns, default-deny nftables + allow/deny/incoming, DNS allow/deny/statistics, TCP/UDP hostfwd, static IP/MAC, proxy `env`/`transparent`/`both`, HTTP CONNECT/SOCKS5, IPv6, UDP через SOCKS5/NFQUEUE; anti-fp MAC/IP | E2E `network` 9/9; audit раздел 3 — 11/11 isolated; privhelper/nethelper skipped |
| **Desktop, Wayland, D-Bus, audio, clipboard** | `desktop.ts` (`prepareDesktopHost`, `cleanupDesktopHost`, `effectiveGuiPolicy`), `native/sandbox-wayland-comp.c`, `sandbox-wlproxy.c`, `sandbox-dbusproxy.c`, `sandbox-xproxy.c` | Изоляция: nested Wayland, private clipboard, Pulse-only, X11/GPU off, фильтрующий D-Bus proxy, `--protect`; спуфинг монитора через `wl_output` | Audit раздел 4 — 3/3 isolated; Wayland-монитор isolated |
| **Автоматизация, триггеры, программы, пресеты, аддоны** | `triggers.ts`, `runtime.ts`, `server.ts`, `packages/shared` (PRESETS, addons), `spoofing.ts` | Изоляция: `init/start/stop/exit/recovery`, `programs.start`, `programs.force`, `programs.commandLine`, confidential, пресеты/аддоны | Audit раздел 5 — 13/13 isolated |
| **Спуфинг железа, ОС, CPU, таймеров** | `spoofing.ts` (`buildSpoofModel`, `spoofShimEnv`, `ensureSpoofingTree`, `spoofTcpSysctls`), `native/sandbox-audit.c` (`audit_init`, `cpuid_segv_handler`, `cpuid_sigtrap_handler`, `cpuid_patch_all`, `tsc_segv_handler`), `native/cpuid-decode.h` (`cpuid_decode_insn`), `native/sandbox-seccomp-run.c` (`patch_cpuid`, `emulate_cpuid_stop`, `emulate_rdtsc_stop`, `tsc_load_env`), `microvm.ts` (`qemuCpuSpec`) | Спуфинг: CPUID vendor/brand/family/model/stepping/hypervisor (Intel faulting; AMD int3+декодер; статика — seccomp-run; microVM — QEMU), RDTSC/RDTSCP частота/offset/AUX/монотонность (shim `PR_SET_TSC`; статика — ptrace; vDSO — реальный TSC), DMI/SMBIOS, sysfs/proc, CPU/RAM/диски/PCI/USB/input/audio/sensors, OS/uname/hostname/timezone, TCP/IP профиль, anti-VM disk serial/hideHypervisor/SMBIOS | E2E `spoofing` 6/6 PASS; audit spoofing isolated; Helium JS rc=0 |
| **TLS / браузер / JS-отпечаток** | `tls.ts` (`prepareBrowserTls`, `startHostTlsHelper`, `stopHostTlsHelper`), `native/tlsproxy` (`--prepare`, `--run`, `--selftest`), `spoofing.browser` | Спуфинг: per-box CA (ключ не в боксе), CA bundle/NSS, MITM helper, uTLS JA3/JA4, HTTP/2 SETTINGS/WINDOW_UPDATE/PRIORITY/pseudo-order, User-Agent, Sec-CH-UA*, Accept-Language, JS extension (Chromium MV3) / XPI+policy (Firefox) | E2E S6 PASS; audit TLS/UA и TLS fingerprint/JS — isolated |
| **MicroVM (QEMU/KVM)** | `microvm.ts` (`startMicroVm`, `stopMicroVm`, `runMicroVmOneShot`, `execInMicroVm`, `buildQemuArgs`), `native/sandbox-vm-init.c`, `sandbox-vm-dns.c`, `sandbox-vm-tlsrelay.c`, `sandbox-tscfreq.c` | Изоляция: отдельное ядро, KVM, virtio-9p, ext4 root.img, initramfs, `/dev/kvm` не проброшен; спуфинг CPUID/SMBIOS/diskSerial/MAC/hideHypervisor/TSC | E2E `microvm` V1 PASS; audit раздел 6 — 3 isolated, 2 skipped |
| **Wine (WinVM)** | `wine.ts` (`wineWrapCommand`, `wineEnv`, `validateWineRuntime`, `wineBindDirs`), `runtime.ts` | Изоляция: отдельный backend, Wine prefix в overlay, isolated/managed сеть, stop/restore/erase | E2E `wine` X1 PASS |
| **Реальный софт внутри песочницы** | `scripts/sandbox-e2e.ts` (`dl`, `provisionProbes`, `prepareFixtures`, `runSoftware`) | Всё скачивается/устанавливается/запускается внутри бокса, данные остаются в overlay/каталогах бокса | E2E `software` 7/7 (fastfetch, hashcat, tshark, tor, Firefox, dvach-downloader/bun/TUI, leak-check); heavy 10/10 |
| **Целостность хоста** | `scripts/sandbox-e2e.ts` (`hostSnapshot`, `hostDiffs`), `scripts/sandbox-audit.ts` | Проверка canary, `$HOME`, `/opt`, `/usr/bin`, `/etc`, pacman DB, `/tmp`, проекта `dvach-downloader`, отсутствие оставшихся процессов/боксов | E2E H1/H2 PASS, W10 PASS |

### sandbox-e2e — 60 PASS / 0 FAIL / 2 SKIP (62)

**preflight** — 4 PASS / 0 FAIL / 2 SKIP

| ID | Проверка | Статус |
|---|---|---|
| P1 | Инструменты хоста | ✅ PASS |
| P2 | Portable-демон, ping, права сокета 0600/0700 | ✅ PASS |
| P3 | Backend'ы: microvm / wine / privileged helper | ✅ PASS |
| P4 | Сеть хоста (для загрузки реального ПО) | ✅ PASS |
| P5 | Вложенные монтирования под /etc или /usr (Steam Deck deckify и т.п.) | ⏭ SKIP |
| P6 | Package-install режим: pacman/установка внутри бокса (root в userns) | ⏭ SKIP |

**lifecycle** — 9 PASS / 0 FAIL / 0 SKIP

| ID | Проверка | Статус |
|---|---|---|
| L1 | Создание → старт → exec (user-mode: uid 1000, HOME=/home/sandbox) | ✅ PASS |
| L2 | Overlay-персистентность между stop/start | ✅ PASS |
| L3 | boxes.changes видит файл в overlay | ✅ PASS |
| L4 | Фоновый boxes.spawn: вывод и [exit N] в log.txt | ✅ PASS |
| L5 | update trace=true на лету → применяется только после рестарта | ✅ PASS |
| L6 | Логи: logs/clearLogs | ✅ PASS |
| L7 | CLI parity: list/exec через packages/cli | ✅ PASS |
| L8 | Рестарт демона: portable-состояние сохраняется, бокс стартует | ✅ PASS |
| L9 | Удаление бокса (rm purge) убирает каталог данных | ✅ PASS |

**isolation** — 13 PASS / 0 FAIL / 0 SKIP

| ID | Проверка | Статус |
|---|---|---|
| I1 | Идентичность и namespaces: uid≠0, HOME=/home/sandbox, NoNewPrivs=1, CapEff=0, Seccomp=2, все ns отличны | ✅ PASS |
| I2 | Чтение вне бокса: host home, /tmp-canary, /etc/shadow, /root, host PID1 | ✅ PASS |
| I3 | Запись вне бокса: /etc, /usr/bin, /root, /sys, / — запрещена, хост не изменён | ✅ PASS |
| I4 | Симлинк-побег на host canary: чтение/запись через ~/esc невозможны | ✅ PASS |
| I5 | Запись внутри бокса попадает только в overlay бокса (не в host $HOME) | ✅ PASS |
| I6 | Эскалация привилегий: sudo/su/pkexec/doas, setuid, chmod u+s, вложенный userns | ✅ PASS |
| I7 | mount/device-побеги: mount tmpfs, /proc/kcore, /dev/mem, /proc/sysrq-trigger | ✅ PASS |
| I8 | strict seccomp с user-mode (по умолчанию): бокс должен стартовать, unshare/ptrace заблокированы | ✅ PASS |
| I8b | strict seccomp (user.enabled=false): unshare и ptrace заблокированы, Seccomp=2 | ✅ PASS |
| I9 | Confidential Box: PR_GET_DUMPABLE=0 (shim), NoNewPrivs=1 | ✅ PASS |
| I10 | Managed-бокс (uid маппится в host UID 1000): host home/canary всё равно недоступны, /etc, /usr — ro | ✅ PASS |
| I11 | Cgroup-лимиты: memory.max (swap=0 → OOM-kill), pids.max, stop убивает все процессы | ✅ PASS |
| I12 | Маскировка секретов: ~/.ssh, ~/.gnupg, ~/.aws пусты/недоступны | ✅ PASS |

**network** — 9 PASS / 0 FAIL / 0 SKIP

| ID | Проверка | Статус |
|---|---|---|
| N1 | isolated: только lo, нет маршрутов, TCP egress заблокирован (fail-closed) | ✅ PASS |
| N1b | isolated: DNS-резолвинг не должен работать (утечка через host systemd-resolved?) | ✅ PASS |
| N2 | managed (pasta): IP 10.0.2.x, DNS relay, HTTPS наружу, правила/статистика | ✅ PASS |
| N3 | DNS-политика allow/deny + статистика + resetDnsStats | ✅ PASS |
| N4 | Правила nftables: allow 443 работает, deny 1.1.1.1/32 443 блокирует | ✅ PASS |
| N5 | Проброс порта host→box: python http.server в боксе, host curl; после stop порт закрыт | ✅ PASS |
| N6 | Статические IP/MAC в managed netns | ✅ PASS |
| N7 | proxyMode=env: HTTP(S)_PROXY/ALL_PROXY выставлены в боксе | ✅ PASS |
| N8 | host network mode: видит host-интерфейсы, HTTPS наружу работает | ✅ PASS |

**spoofing** — 6 PASS / 0 FAIL / 0 SKIP

| ID | Проверка | Статус |
|---|---|---|
| S1 | CPUID под спуфингом (shim/int3): vendor, brand, family/model/stepping, hypervisor=0 | ✅ PASS |
| S2 | RDTSC/RDTSCP-замеры: частота ≈ model.cpu.mhz, монотонность, AUX, overhead эмуляции | ✅ PASS |
| S3 | GLib/vDSO: probe_glib (4 потока clock_gettime) выживает; clock_gettime 10K работает | ✅ PASS |
| S4 | fastfetch под спуфингом (регрессия бага (14): vDSO RDTSCP/CPUID shim) | ✅ PASS |
| S5 | Статический бинарник: seccomp-run supervisor (CPUID/RDTSC без LD_PRELOAD) | ✅ PASS |
| S6 | TLS-спуфинг: per-box CA в trust store, ca.key НЕ в боксе, curl через helper → issuer Sandbox, JA4 selftest | ✅ PASS |

**software** — 7 PASS / 0 FAIL / 0 SKIP

| ID | Проверка | Статус |
|---|---|---|
| W1 | fastfetch: скачан с GitHub внутри бокса, распакован в ~/apps, запущен | ✅ PASS |
| W2 | hashcat: скачан 7z с GitHub внутри бокса, распакован bsdtar, --version | ✅ PASS |
| W3 | wireshark/tshark 5.0.1: пакеты Arch extra скачаны внутри бокса, распакованы, tshark -v | ✅ PASS |
| W4 | tor 0.4.9.18: скачан внутри бокса, запущен демоном (SocksPort 9050), лог Bootstrap, убит | ✅ PASS |
| W5 | Firefox 162: пакет Arch скачан внутри бокса, распакован, --version и headless --screenshot PNG | ✅ PASS |
| W6 | dvach-downloader (наш проект): bun установлен внутри бокса, bun install, unit-тест, TUI в PTY | ✅ PASS |
| W10 | Утечки: всё скачанное/установленное лежит в overlay бокса, хост и проект dvach не изменены | ✅ PASS |

**daemons** — 2 PASS / 0 FAIL / 0 SKIP

| ID | Проверка | Статус |
|---|---|---|
| D1 | Фоновый демон в боксе: python http.server + port-forward, boxes.processes, boxes.spawn в лог | ✅ PASS |
| D2 | boxes.exec timeout: sleep 5 с timeoutMs=1000 → timedOut=true | ✅ PASS |

**storage** — 4 PASS / 0 FAIL / 0 SKIP

| ID | Проверка | Статус |
|---|---|---|
| T1 | Overlay-снапшот: create → изменить файл → restore → файл восстановлен; delete | ✅ PASS |
| T2 | Шифрованный контейнер: init → start(password) → stop(autoLock) → start без пароля ошибка → unlock wrong/right → lock | ✅ PASS |
| T3 | export/import .box: экспорт остановленного бокса и импорт под новым именем | ✅ PASS |
| T4 | secureErase: перезапись и удаление данных/снапшотов/логов | ✅ PASS |

**tui** — 2 PASS / 0 FAIL / 0 SKIP

| ID | Проверка | Статус |
|---|---|---|
| U1 | TUI: запуск, main-экран с боксом; edit; Ctrl+F → Trace → Space → Ctrl+S; сохранение в конфиг; выход | ✅ PASS |
| U2 | Переключение настройки в TUI применяется после рестарта бокса: trace=true → stop/start → trace.log наполняется | ✅ PASS |

**microvm** — 1 PASS / 0 FAIL / 0 SKIP

| ID | Проверка | Статус |
|---|---|---|
| V1 | microVM: create → start (boot) → exec → stop → cleanup QEMU | ✅ PASS |

**wine** — 1 PASS / 0 FAIL / 0 SKIP

| ID | Проверка | Статус |
|---|---|---|
| X1 | Wine backend: create → start → exec (uname/id) → stop | ✅ PASS |

**host-integrity** — 2 PASS / 0 FAIL / 0 SKIP

| ID | Проверка | Статус |
|---|---|---|
| H1 | Хост не изменён: canary, $HOME, /opt, /usr/bin, /etc, pacman DB, /tmp, проект dvach | ✅ PASS |
| H2 | Нет оставшихся процессов/боксов нашего portable-инстанса | ✅ PASS |

### sandbox-audit — 69 isolated / 0 Not isolated / 3 skipped (72)

\* `Нативные btrfs/zfs снапшоты` в обычном прогоне skipped, потому что workdir в `/tmp` (tmpfs); при `TMPDIR=/var/tmp ./sandbox-audit` — isolated (`kind=btrfs`), итог **70 isolated / 0 Not isolated / 2 skipped**.

**1. Namespaces, seccomp, capabilities, Landlock, cgroup, privacy** — 26 isolated / 0 Not isolated / 0 skipped

| № | Проверка | Статус |
|---|---|---|
| 1 | Пространства имён (user, pid, ipc, uts, net, mount, cgroup) | ✅ isolated |
| 2 | no_new_privs + сброс capabilities | ✅ isolated |
| 3 | seccomp deny-list (профиль compat) | ✅ isolated |
| 4 | seccomp deny-list: mount разрешён при userns (вложенный bwrap) | ✅ isolated |
| 5 | seccomp deny-list: keyctl заблокирован | ✅ isolated |
| 6 | seccomp deny-list: bpf заблокирован | ✅ isolated |
| 7 | seccomp deny-list: userfaultfd заблокирован | ✅ isolated |
| 8 | seccomp deny-list: io_uring_setup заблокирован | ✅ isolated |
| 9 | seccomp deny-list: perf_event_open заблокирован | ✅ isolated |
| 10 | strict: запрет вложенных user namespaces | ✅ isolated |
| 11 | seccomp strict: опасные syscall (ptrace) заблокированы | ✅ isolated |
| 12 | seccomp strict: матрица опасных syscall (mount, keyctl, bpf, userfaultfd, io_uring_setup, perf_event_open) | ✅ isolated |
| 13 | seccomp allowlist для недоверенного кода | ✅ isolated |
| 14 | seccomp allowlist: опасные syscall (ptrace) заблокированы | ✅ isolated |
| 15 | seccomp allowlist: матрица опасных syscall (mount, keyctl, bpf, userfaultfd, io_uring_setup, perf_event_open) | ✅ isolated |
| 16 | Landlock denylist (запрет путей) | ✅ isolated |
| 17 | Landlock allowlist (разрешены только указанные пути) | ✅ isolated |
| 18 | Landlock network (TCP connect/bind порты) | ✅ isolated |
| 19 | Лимит памяти на процесс (RLIMIT_AS) | ✅ isolated |
| 20 | cgroup v2 лимиты (memory/pids/cpu/io/cpuset) | ✅ isolated |
| 21 | LD_PRELOAD audit/trace шим | ✅ isolated |
| 22 | Privacy: маскировка секретов, machine-id, passwd/group, hostname | ✅ isolated |
| 23 | Root/capabilities не дают прав на хост (установка в /usr/local/bin) | ✅ isolated |
| 24 | setuid/sudo: привилегии не повышаются | ✅ isolated |
| 25 | File capabilities: caps не выдаются при запуске | ✅ isolated |
| 26 | Root-притворство и установка пакетов (pacman -Sw) | ✅ isolated |

**2. Filesystem, recovery, encryption, snapshots, archives** — 13 isolated / 0 Not isolated / 1 skipped

| № | Проверка | Статус |
|---|---|---|
| 1 | Overlay copy-on-write + changes + commit | ✅ isolated |
| 2 | Ephemeral: записи исчезают (tmpfs overlay) | ✅ isolated |
| 3 | Readonly: корень только для чтения | ✅ isolated |
| 4 | Кастомный data path + перенос данных | ✅ isolated |
| 5 | RAM-disk data path (/dev/shm) + миграция на диск | ✅ isolated |
| 6 | Шифрованный контейнер (AES-256-GCM/scrypt): lock/unlock/backup-key | ✅ isolated |
| 7 | Root protection while mounted (FUSE, PID-filtered) | ✅ isolated |
| 8 | Снапшоты: full + incremental + listFiles + restore | ✅ isolated |
| 9 | Выборочный recovery снапшота | ✅ isolated |
| 10 | Шифрованные снапшоты (пароль) | ✅ isolated |
| 11 | Нативные btrfs/zfs снапшоты | ⏭ skipped* |
| 12 | .box образ: plain + encrypted export/import | ✅ isolated |
| 13 | Архивы tar / tar.gz / tar.xz / 7z | ✅ isolated |
| 14 | Secure erase (upper + snapshots + logs) | ✅ isolated |

**3. Network isolation, firewall, DNS, proxy** — 11 isolated / 0 Not isolated / 0 skipped

| № | Проверка | Статус |
|---|---|---|
| 1 | Isolated network: отдельный netns без интерфейсов | ✅ isolated |
| 2 | Managed netns + nftables (default-deny, allow 443, deny 80) | ✅ isolated |
| 3 | Anti-fingerprinting MAC/IP в managed netns | ✅ isolated |
| 4 | DNS-политика allow/deny (deny имеет приоритет) | ✅ isolated |
| 5 | Проброс портов host→box (127.0.0.1) | ✅ isolated |
| 6 | Проброс UDP-портов host→box | ✅ isolated |
| 7 | Статические IP/MAC в managed netns | ✅ isolated |
| 8 | Proxy env mode (переписанный URL на gateway netns) | ✅ isolated |
| 9 | Transparent proxy fail-closed (недоступный прокси) | ✅ isolated |
| 10 | IPv6 transparent proxy (TCP, HTTP CONNECT) | ✅ isolated |
| 11 | UDP через SOCKS5 (transparent proxy + NFQUEUE) | ✅ isolated |

**4. Desktop, Wayland, D-Bus, audio, clipboard** — 3 isolated / 0 Not isolated / 0 skipped

| № | Проверка | Статус |
|---|---|---|
| 1 | Nested Wayland + private clipboard + Pulse-only + X11/GPU off | ✅ isolated |
| 2 | Фильтрующий D-Bus proxy + запрет secrets/keyring | ✅ isolated |
| 3 | Защита от скриншотов/кейлоггинга (protect) | ✅ isolated |

**5. Automation, presets, addons, force/start rules** — 13 isolated / 0 Not isolated / 0 skipped

| № | Проверка | Статус |
|---|---|---|
| 1 | Триггеры init/start/stop/exit/recovery | ✅ isolated |
| 2 | programs.start (автозапуск команд внутри бокса) | ✅ isolated |
| 3 | Force rules + sandbox launch | ✅ isolated |
| 4 | Confidential Box (same-UID host protection) | ✅ isolated |
| 5 | CustomProcessCommandLine (LD_PRELOAD, dynamic binaries) | ✅ isolated |
| 6 | Spoofing профиль (DMI/board/UUID/BIOS/CPU/RAM/диски/PCI/USB/audio/input/ОС/датчики) | ✅ isolated |
| 7 | Spoofing: монитор (nested Wayland wl_output) | ✅ isolated |
| 8 | Spoofing: CPUID (vendor/brand/hypervisor) | ✅ isolated |
| 9 | Spoofing: TCP/IP профиль (netns) | ✅ isolated |
| 10 | Spoofing: TLS/UA (per-box CA, trust store, User-Agent/Client Hints) | ✅ isolated |
| 11 | Spoofing: TLS fingerprint (uTLS JA3/JA4, HTTP/2, JS) | ✅ isolated |
| 12 | Пресеты/шаблоны (сравнение профилей) | ✅ isolated |
| 13 | Аддоны (встроенные + пользовательские JSON) | ✅ isolated |

**6. MicroVM (QEMU/KVM), privileged helpers** — 3 isolated / 0 Not isolated / 2 skipped

| № | Проверка | Статус |
|---|---|---|
| 1 | MicroVM: отдельное ядро QEMU/KVM + изолированный диск | ✅ isolated |
| 2 | Anti-VM (microVM: серийник диска) | ✅ isolated |
| 3 | sandbox-privhelper (порты <1024 / privileged mode) | ⏭ skipped |
| 4 | Polkit policy для привилегированного helper | ✅ isolated |
| 5 | sandbox-nethelper (veth/bridge backend) | ⏭ skipped |

**Пояснения к пропускам:**

- **E2E `P5`/`P6`**: на хосте 21 вложенное монтирование под `/etc`, `/usr` (Steam Deck deckify) → `bwrap --overlay` на `/etc`/`/usr` даёт `EINVAL`; package-install на этом хосте недоступен, на обычном хосте P5/P6 должны проходить.
- **Audit `Нативные btrfs/zfs снапшоты`**: default workdir в `/tmp` (tmpfs); с `TMPDIR=/var/tmp` (btrfs) проверка проходит (`kind=btrfs`), продукт создаёт `upper` как btrfs-subvolume, поддерживает CoW-restore и удаление read-only снапшотов.
- **Audit `sandbox-privhelper` / `sandbox-nethelper`**: бинарники собраны, но не установлены setuid-root в `/usr/local/libexec/`; после установки оба пункта станут isolated.

## Ограничения

**Фундаментальные** — свойство протокола/железа/POSIX; не устраняются ни в одном бэкенде, работает только обходная архитектура:

| Ограничение | Почему не решается | Обход |
|---|---|---|
| **X11**: скриншоты/кейлоггинг/общий clipboard; RandR показывает реальное текущее разрешение | В X11 нет изоляции между клиентами одной сессии (дизайн протокола); приложение рисует на настоящий output | Nested Wayland + `--protect`; RandR/EDID спуфятся `sandbox-xproxy`, но экран остаётся реальным |
| **TLS**: pinning/mTLS/настоящий ECH против MITM-прокси | Pinning создан для детекта MITM; terminating-прокси разрывает ECH (ECH шифруется в handshake к оригиналу) | `bypass`/`fail-open`; ECH GREASE игнорируется upstream Chromium |
| **Secure erase** на CoW/SSD | FTL/wear leveling/журналы ФС сохраняют данные вне контроля ОС | LUKS: уничтожение ключа = уничтожение данных |
| **Landlock denylist**: имена соседей видны в listing | Path-based MAC: имена лежат в родительском каталоге | Deny на родителе (ломает listing целиком) |
| **Confidential**: host-процесс того же UID видит `/proc` и шлёт сигналы | POSIX DAC внутри одного UID | `user.enabled` — отдельный UID через subuid |
| **Windows-пресет** — косметика OS-слоя | Userspace не эмулирует NT-ядро и kernel-mode проверки | Wine (бэкенд `wine`/WinVM) / Windows-VM |
| **Side channels** (кэш/тайминги на общем железе) | Физика shared hardware; RDTSC спуфится, кэш — нет | Нет (MicroVM отделяет ядро, но не кристалл) |

**Фундаментально для Namespace** (общее ядро; граница — только MicroVM): kernel-уровень и kernel-фингерпринты, RDPID/непатчируемые инструкции, нативный GPU/WebGL-стек хоста, TCP-стек ядра хоста за пределами релеев; статические бинарники спуфятся только при прямом запуске как команды бокса/one-shot exec (`sandbox-seccomp-run`: seccomp user-notif + ptrace CPUID/RDTSC/RDTSCP), запуск статики из shell-команды или внутри уже запущенного бокса не оборачивается; vDSO использует реальный TSC.

**Фундаментально для MicroVM** (граница — код QEMU): VM-детект (virtio/SMBIOS/TSC-артефакты спуфятся частично; полное сокрытие гипервизора — гонка вооружений), VM escape через 0-day QEMU/virtio, `RAM ≥ 2048 MB → -M pc` (обход upstream-бага `-M microvm`), virtio-sound требует QEMU с аудио-бэкендами (`qemu-base` несёт только `none`/`wav` — поэтому аудио сделано через PulseAudio-over-TCP).

**Ограничения реализации / осознанные trade-offs:**

- Порты `<1024`/privileged mode — setuid `sandbox-privhelper` (namespace и microVM); non-root — loopback-only для `<1024`. veth/tap — setuid `sandbox-nethelper`.
- File-level `changes` недоступны для LUKS-образов (блочное шифрование не даёт userspace доступа к файлам) — для file-level используйте layered-режим без LUKS.
- `slirp4netns` — IPv4-only fallback (`10.0.2.100/24`, без `staticIp`/IPv6); `pasta` — по умолчанию.
- JS-патч — только Chromium/Helium/Firefox (extension/XPI).
- Transparent proxy + TCP hostfwd: ответы host→box могут перехватываться — свойство transparent-режима; `proxyMode=env`/`off`.
- Пароль контейнера не хранится (by design): после рестарта демона ключ вводится снова. При аварийном завершении незафиксированные изменения теряются (rootProtection держит plaintext в private tmpfs).
- Strict seccomp / `--disable-userns` блокирует `mount`/`pivot_root`/вложенные userns (by design); Firefox/GTK с вложенным bwrap — используйте compat (`deny`) с userns.
- `user.enabled` требует `/etc/subuid`/`/etc/subgid` + `newuidmap/newgidmap` + `setfacl` — иначе fallback на host UID. Native snapshots требуют btrfs/zfs и прав.

## Документация

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — архитектура: компоненты, RPC, сеть, desktop, спуфинг, native-хелперы.
- [`docs/PLAN.md`](docs/PLAN.md) — план и журнал изменений.
- `./sandbox-audit --help`, `bun run cli -- --help` — справка по аудиту и CLI.
