**RU** | [EN](README.en.md)

# Sandbox

[![Демо](1.webp)](1.mp4)

Linux-native менеджер изолированных песочниц: **TUI**, **CLI**, JSON-RPC-демон и два бэкенда — **Namespace** (bubblewrap) и **MicroVM** (QEMU/KVM). Один конфиг, общие пресеты, аудит и спуфинг для обоих режимов.

## Содержание

- [Быстрый старт](#быстрый-старт)
- [Два бэкенда](#два-бэкенда)
- [TUI](#tui)
- [CLI](#cli)
- [Изоляция](#изоляция)
- [Сеть](#сеть)
- [Desktop](#desktop)
- [Спуфинг](#спуфинг)
- [MicroVM](#microvm)
- [Шифрование, снапшоты, образы](#шифрование-снапшоты-образы)
- [Пресеты](#пресеты)
- [Конфигурация и хранилище](#конфигурация-и-хранилище)
- [Аудит](#аудит)
- [Ограничения](#ограничения)
- [Документация](#документация)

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
| Go 1.24+ или готовый `sandbox-tlsproxy` | TLS/HTTP2-спуфинг |

Опционально: `slirp4netns` (fallback сети), `wlroots 0.20` + Wayland (nested Wayland), `btrfs-progs`/ZFS (native-снапшоты), setuid `sandbox-privhelper` (порты `<1024`), `sandbox-nethelper` (veth), `cryptsetup` (LUKS layered microVM).

```sh
# setuid helpers (опционально)
gcc -O2 -o packages/daemon/bin/sandbox-nethelper packages/daemon/native/sandbox-nethelper.c
sudo install -o root -g root -m 4755 packages/daemon/bin/sandbox-nethelper /usr/local/libexec/sandbox-nethelper

gcc -O2 -o packages/daemon/bin/sandbox-privhelper packages/daemon/native/sandbox-privhelper.c
sudo install -o root -g root -m 4755 packages/daemon/bin/sandbox-privhelper /usr/local/libexec/sandbox-privhelper
```

---

## Два бэкенда

```
                  ┌───────────────────────────────┐
   TUI / CLI ───► │ sandboxd (JSON-RPC, Unix sock)│
                  └───────────────┬───────────────┘
                                  │
               ┌──────────────────┴──────────────────┐
               ▼                                     ▼
   Namespace (bubblewrap)                    MicroVM (QEMU/KVM)
   общее ядро хоста                          своё ядро + root.img
```

| | Namespace | MicroVM |
|---|---|---|
| Ядро | общее с хостом | отдельное, KVM |
| Файловая система | ro `/` + overlay / tmpfs / readonly | host `/` ro + ext4 overlay `root.img` (или layered base+session) |
| Desktop / GUI | Wayland, X11, audio, GPU, D-Bus | headless |
| Сеть | isolated / host / managed (`pasta`/`slirp4netns`/`veth`) | isolated / host / managed (QEMU user-net + guest nftables/DNS) |
| Шифрование и снапшоты | контейнер, `rootProtection`, snapshots, changes/commit | layered-режим: LUKS base, changes/commit/снапшоты образа; raw — как раньше |
| Спуфинг | fake fs + LD_PRELOAD shim, CPUID Intel, Wayland-мониторы | fake fs + QEMU CPUID/hypervisor/TSC/SMBIOS + TLS/UA/JS + guest network |
| User / security / audit | да | да, внутри гостя |

---

## TUI

```
┌───────────────────────┬──────────────────────────────────────────────┐
│ Песочницы             │ Карточка выбранной песочницы                 │
│ ▸ demo                │  Isolation · Runtime · Network               │
│ ▸ win                 │                                              │
├───────────────────────┴──────────────────────────────────────────────┤
│ Preview: [ log ] [ files ] [ net ]                                   │
└──────────────────────────────────────────────────────────────────────┘
```

| Клавиша | Действие |
|---|---|
| `↑/↓`, `Enter`/`→`/`←` | выбор; раскрыть/свернуть группу настроек |
| `Tab` / `Shift+Tab` | вкладки `log / files / net`; переход по полям |
| `n` / `e` / `d` | создать / редактировать / удалить |
| `r` / `s` | запустить / остановить |
| `c` | команда в песочнице: история, подсказки, вывод в `log.txt` |
| `t` | встроенный PTY-терминал (`F10`/`Ctrl+]` — отсоединиться) |
| `S` | снапшоты и контейнер |
| `l` / `g` / `Shift+C` | логи / графы / commit изменений |
| `p` / `Ctrl+F` / `?` / `q` | пресеты / поиск / справка / выход |
| `Shift+D` | перезапуск демона (с подтверждением) |

Форма создания/редактирования — иерархическое меню с поиском. Верхний переключатель **`Mode`** меняет набор полей:

```
Namespace (seccomp) ── полный набор: GUI, Protect, Encryption, Hardening, ...
MicroVM (KVM)       ── MicroVM · Network · Hardening · Privacy · Spoofing
                       Triggers · Programs · User · Privileged · Limits · Audit
                       (GUI/Encryption скрыты; monitors форсится off)
```

- **`Spoofing`** в обоих режимах: `enabled`, `profile`, `Hardware preset`, `Random per start`, `seed`, `JSON overrides`, группы `CPU (+ RDTSC spoof)`, `Memory`, `DMI`, `Disks`, `GPU`, `Network`, `Input`, `Audio`, `USB`, `PCI`, `OS`, `Browser/TLS`, `Sensors`, `TCP`, `AntiVM`.
- **`Spoofing → OS`**: поле `OS preset` (`auto`/Ubuntu/Debian/Fedora/Arch/Android/Windows/…), выбор заполняет поля ОС.
- **`Spoofing → Browser/TLS`**: `enabled`, `profile`, `bypass hosts`, `fail mode`, `Block QUIC`, `JS patch`.
- **`Spoofing → CPU`**: `RDTSC spoof` — эмуляция RDTSC/RDTSCP.
- **`Privileged → Package install`** (namespace): root в userns, overlay `/usr /etc /var/lib /var/cache /var/log /opt`, `sudo pacman -S ...` без host root; `User isolation` on → консоль/приложения от пользователя (`uid 1000`, `/home/<name>`), `sudo`/`su` → переключение root ↔ user (`sudo -u <user>`, `sudo -g <group>` поддерживаются); off → консоль сразу root, `su <user>` переключает на пользователя.
- **Совместимость**: `⚠` предупреждение, `⊘` заблокировано, `↳` значение приведено к совместимому, `✗` ошибка. Причина видна в строке; заблокированное поле не редактируется.

---

## CLI

```sh
CLI="bun run cli --"
$CLI --help
$CLI create demo --net --no-gui
$CLI start demo
$CLI exec demo -- 'id; uname -a; cat /etc/os-release'
$CLI logs demo --lines 50
$CLI changes demo && $CLI commit demo
$CLI stop demo
```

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
# сеть + DNS + порт
$CLI create web --net --rules "allow 0.0.0.0/0 443 tcp" \
  --dns-mode allow --dns-allow example.com --ports "8080:80"

# харденинг + приватность + лимиты
$CLI create strictbox --no-gui --strict --seccomp-mode deny \
  --landlock --mask-secrets --anti-fingerprint \
  --process-memory 256 --memory 512 --pids 128 --cpu 80

# спуфинг: Windows + Browser/TLS + RDTSC в microVM
$CLI create win --microvm --net --no-gui --spoof \
  --spoof-os-preset windows --spoof-browser --spoof-rdtsc

# пользователь, триггеры, программы
$CLI create work --user-name sandbox --trigger-start "notify-send 'box started'"
$CLI update work --user-name alice --user-home /home/alice
$CLI create apps --force-programs "firefox,code" --start-programs "xterm"
$CLI launch -- firefox --new-window

# root-пакетный режим в namespace (pacman без host root)
$CLI create pkg --package-install --net-mode host --no-gui \
  --command 'sleep 10000'
$CLI start pkg && $CLI exec pkg -- 'sudo pacman -S --noconfirm tree'

# microVM и пресеты
$CLI microvm && $CLI create vmbox --preset virtual
$CLI start vmbox && $CLI exec vmbox -- 'uname -r; cat /proc/cmdline'
```

---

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
└─ MicroVM (опционально): своё ядро, QEMU/KVM, root.img
```

| Слой | Поведение |
|---|---|
| **Seccomp** | `deny` (compat) — deny-list опасных syscall; `mount`/`umount2`/`pivot_root` разрешены при userns (нужны вложенному bwrap: GTK/glycin, Firefox/Tor Browser); `strict` — плюс `ptrace`/`chroot`/`unshare`/`mount`/`umount2`/`pivot_root` и `--disable-userns`; `allowlist` — только разрешённый набор syscall (плюс `mount`/`umount2`/`pivot_root` при userns) |
| **Файловая система** | `overlay` — ro `/` + overlay `overlayPaths` (по умолчанию `$HOME`), `changes`/`commit`; `ephemeral` — tmpfs; `readonly` — только чтение |
| **Пользователь** | `user.enabled`: отдельный профиль `/home/<name>`, passwd/group, `USER/HOME`; в namespace — subordinate host UID из `/etc/subuid`/`/etc/subgid` + ACL, в microVM — пользователь внутри гостя |
| **Landlock** | allowlist/denylist путей, read/write/full, опционально TCP connect/bind порты |
| **Лимиты** | cgroup v2 (`memory`, `memoryHigh`, `swapMax`, `pids`, `cpu`, `cpuWeight`, `ioWeight`, `ioMax`, `cpuset`); `processMemoryMb` — `RLIMIT_AS` через `sandbox-launcher` |
| **Confidential Box** | `PR_SET_DUMPABLE=0` для процессов (через shim), `sandbox-init` для `nsenter`/exec/PTY |
| **Root protection** | `sandbox-fuse` держит plaintext `upper/`/`work/` в private tmpfs; host-процессы получают EACCES |
| **Package install** | `privileged.packageInstall` / `--package-install`: uid 0 в userns, overlay `/usr /etc /var/lib /var/cache /var/log /opt` с writable-скелетом, патч `/etc/pacman.conf` (без `DownloadUser`/sandbox), шимы `sudo` и `su`; с `user.enabled` консоль идёт от пользователя, `sudo`/`su` переключают root ↔ user внутри userns; ambient `CAP_NET_RAW` для `ping` в netns песочницы; вложенный bwrap получает шим `sandbox-pkg-bwrap`, сбрасывающий ambient caps только для bwrap; host не меняется |

```
box
├─ /              ro host root
├─ overlay        upper/work → changes / commit
├─ /home/<name>   чистый per-box home (user.enabled)
├─ /tmp           tmpfs
└─ privacy masks  tmpfs / пустые файлы
```

---

## Сеть

```
box ──► netns (isolated / host / managed)
          ├─ pasta / slirp4netns / veth
          ├─ nftables: default-deny, rules, MSS clamp, redirect
          ├─ DNS relay: allow / deny → upstream
          └─ proxy: env / transparent / both → HTTP / SOCKS5
```

| Режим | Описание |
|---|---|
| `isolated` | отдельный netns без внешних интерфейсов, только `lo` |
| `host` | общий netns хоста, без firewall/DNS-политики |
| `managed` (`--net`) | отдельный netns + backend + nftables default-deny + DNS + proxy + порты |

- **Backend'ы:** `pasta` (IPv4/IPv6, rootless), `slirp4netns` (IPv4-only fallback), `veth` (setuid `sandbox-nethelper`).
- **Правила:** `--rules "allow 0.0.0.0/0 443 tcp; deny 10.0.0.0/8"`; **DNS:** `any|allow|deny` + `--dns-allow/deny`; **порты:** `8080:80,5353:53/udp` (bind `127.0.0.1` по умолчанию).
- **Proxy:** `off|env|transparent|both`; HTTP-прокси не поддерживает UDP (fail-closed), SOCKS5 — UDP ASSOCIATE.
- **MicroVM:** QEMU user-net `10.0.2.15/24`, gateway `10.0.2.2`; гостевые nftables, DNS-прокси `sandbox-vm-dns`, guest relay для transparent proxy и TLS; `staticIp` фиксирован `10.0.2.15/24`, порты `<1024` требуют privhelper.

---

## Desktop

| Тумблер | Что даёт |
|---|---|
| `gui.wayland` | Wayland-сокет или вложенный композитор (`nestedWayland`) |
| `gui.x11` | `/tmp/.X11-unix` (небезопасен: общий clipboard/скриншоты) |
| `gui.audio` | PulseAudio; `audioPolicy=pulse` — только `pulse/native` |
| `gui.gpu` | `/dev/dri/renderD*` (если не включён `spoofing.gpu`) |
| `gui.dbus` | session D-Bus; `dbusFilter` — фильтрующий proxy |

- **D-Bus proxy** блокирует `secrets`/keyring/portal backend; свои allow/deny — `--dbus-allow/deny`.
- **Nested Wayland** (`sandbox-wayland-comp`): только безопасные глобалы; `sandbox-wlproxy` подменяет `wl_output`.
- **Protect** (`--protect`): запрет ScreenCast/Screenshot/RemoteDesktop/InputCapture/GlobalShortcuts/Camera/Location; включает nested Wayland, private clipboard, pulse-only, D-Bus filter и выключает X11.
- **Clipboard:** `host` / `private` / `none`.

---

## Спуфинг

Opt-in (`spoofing.enabled=false`), пресеты его не включают. Значения детерминированы из `spoofing.seed`; `random` меняет seed при каждом старте; `hardwarePreset` (`office`, `gaming`, `workstation`, `laptop`, `ultrabook`, `minimal`) задаёт класс железа; `--spoof-json` — overrides.

```
spoofing
├─ hardware: DMI/SMBIOS · CPU · RAM · Disks · GPU/PCI/USB · Input · Audio · Sensors
├─ OS: uname · /proc/version · os-release · package DB · swap · NTFS · locale/cursor
├─ network: MAC/IP · iface/MTU · TCP sysctl + MSS clamp
├─ timing: CPUID · RDTSC/RDTSCP
├─ browser: TLS/HTTP2 · User-Agent/Client Hints · JS
└─ antiVm: diskSerial · MAC · hideHypervisor · SMBIOS (microVM)
```

| Слой | Namespace | MicroVM |
|---|---|---|
| Fake fs/proc/sys | bind-mount + shim | 9p `spoofroot` + shim |
| CPUID | shim только Intel (AMD — skip) | QEMU `-cpu max` + vendor/brand/family/model/stepping |
| RDTSC/RDTSCP | shim `PR_SET_TSC` (динамические) | shim `PR_SET_TSC` |
| Anti-VM | CPUID hideHypervisor (если CPU) | `diskSerial`, MAC, `hideHypervisor` (QEMU + TSC clocksource), fake SMBIOS/DMI |
| Browser/TLS | host helper + env/transparent proxy | host helper через `10.0.2.2` + `tlsroot` + guest relay |
| Network/TCP | fake sysfs + managed netns + nft | fake sysfs + guest nftables/DNS + TCP sysctl |

### Browser/TLS/UA/JS

Профили: `chrome-131`, `edge-131`, `firefox-133`, `chrome-android-131`; `auto` выбирает совместимый с OS-пресетом.

```
browser/curl ──env proxy / redirect 443──► sandbox-tlsproxy ──uTLS ClientHello──► site
       ▲                                          │
       └──────── per-box CA + JS extension ◄──────┘
```

- **TLS:** per-box ECDSA CA (`ca.key` не попадает в песочницу/гость), uTLS ClientHello (JA3/JA4, ALPN, ciphers, extensions, GREASE), HTTP/2 SETTINGS/WINDOW_UPDATE/PRIORITY и порядок заголовков.
- **HTTP:** перезапись `User-Agent`, `Sec-CH-UA*`, `Accept-Language`, удаление `Alt-Svc`.
- **JS:** Chromium/Helium MV3 extension (`patch.js` в MAIN world + `background.js` proxy-auth), Firefox XPI/policy; патч `navigator.*`, `screen`, WebGL, `userAgentData`.
- **Политики:** `bypass` (raw relay), `failMode fail-closed|fail-open`, `blockQuic`, `jsPatch`.
- **Ограничения:** реальный ECH/pinning/mTLS — через `bypass`/`fail-open`; ECH GREASE Chromium игнорируется; JS только для браузеров; статические бинарники обходят shim.

### Где что работает

- **Namespace:** fake `/proc`/`/sys`/DMI/SMBIOS, hardware/OS-пресеты, Windows-очистка (package DB, NTFS, swap, `LANG`, `XCURSOR_THEME`), сеть/TCP в managed netns, nested Wayland-монитор, RDTSC, Browser/TLS/UA/JS, GPU `DRM_IOCTL_VERSION` через скрытый render-node.
- **MicroVM:** то же внутри гостя + CPUID через QEMU, `hideHypervisor`, `smbios`, TSC-совместимый clocksource, Browser/TLS/UA/JS через host-хелпер и guest relay, гостевые nftables/DNS.
- **Пока не реализовано полностью:** X RandR/EDID, GPU/WebGL нативные строки, серверная сторона PipeWire-протокола, CPUID/спуфинг в статических бинарниках (fake-монтирования покрывают /proc-пробы). Реализовано: CPUID в namespace на любом x86_64 (Intel — faulting, AMD и остальные — int3-эмуляция инструкций CPUID в памяти процесса), TCP-фингерпринт managed-релеев (TTL/MSS/окно setsockopt по профилю), UPower/UDisks2 fake-сервисы в D-Bus-прокси, маскирование имён аудиоклиентов (PIPEWIRE_PROPS/PULSE_PROP).

```sh
--spoof / --no-spoof · --spoof-os-preset <id|auto> · --spoof-hardware-preset <id|auto>
--spoof-random · --spoof-seed HEX · --spoof-reseed · --spoof-json JSON
--spoof-rdtsc / --no-spoof-rdtsc · --spoof-tcp-profile linux|windows|macos
--spoof-browser / --no-spoof-browser · --spoof-browser-profile auto|chrome-131|edge-131|firefox-133|chrome-android-131
--spoof-browser-bypass HOSTS · --spoof-browser-fail-mode fail-closed|fail-open
--spoof-browser-block-quic · --spoof-browser-js · точечные --spoof-cpu/memory/dmi/disk/gpu/os/...
```

---

## MicroVM

```
QEMU -M microvm + KVM
├─ virtio-9p hostroot    / (ro)
├─ virtio-9p spoofroot   fake /proc, /sys, /etc, DMI/SMBIOS
├─ virtio-9p tlsroot     CA, extension, XPI, policies (без ca.key)
├─ virtio-9p guestio     cmdline rules, logs, nft/dns/relay config
├─ virtio-blk root.img   ext4 overlay (или tmpfs / ro)
├─ virtio-net user-net   10.0.2.15/24, gateway 10.0.2.2
└─ virtio-serial ctrl    sandbox-vm-init (PID 1) ─► процесс
```

- Включается `isolation.backend = "microvm"` или пресетом `virtual`; headless.
- **Initramfs:** ядро + модули (`9p`, `overlay`, `virtio_*`, nftables), статические `sandbox-vm-init`, `sandbox-launcher`, `sandbox-vm-dns`, `sandbox-vm-tlsrelay` и `libsandbox-audit.so`.
- **В гостя применяются:** `user` (passwd/group/home, UID/GID), `privacy.fingerprint` (machine-id, passwd, MAC, IP), seccomp, Landlock, dropCaps, confidential, audit, trace, cmdline rules, `processMemoryMb`.
- **Сеть:** `isolated|host|managed`; QEMU user-net; nftables/rules, DNS-политика (`sandbox-vm-dns`), ports `>=1024`, static MAC, `incoming=allow`, proxy `env|transparent|both` (guest relay); `staticIp` — только `10.0.2.15/24`.
- **Спуфинг:** CPUID, `hideHypervisor` (`hypervisor=off,kvm=off` + `clocksource=tsc tsc_early_khz`), `smbios`, `diskSerial`, MAC, RDTSC/RDTSCP, OS/hardware/browser/TLS — в госте.
- **Browser/TLS:** host-хелпер на loopback (`10.0.2.2:<port>`), env proxy + Chromium flags через cmdline rules, прозрачный TLS 443 через guest relay, CA/trust/NSS/JS в госте.
- **Layered persistence (opt-in, `--vm-image-mode layered` / TUI `Image mode`):** неизменяемый `base.img` + CoW-сессия `session.img` (reflink на btrfs/xfs — мгновенно; иначе sparse-copy). `changes` — file-level diff upper'а (debugfs; для LUKS недоступен), `commit` — сессия становится новым base, снапшоты — CoW-копии образа (kind `image`), шифрование — LUKS2 (пароль на каждом старте). raw-режим и старые конфиги работают как раньше.
- **Ограничения:** нет Wayland/X11/GPU/D-Bus/audio, `monitors` форсится off; `rootProtection` не поддерживается; `overlayPaths` игнорируются; `staticIp` фиксирован; порты `<1024` требуют privhelper. При RAM ≥ `2048` MB QEMU автоматически использует `-M pc` (PCI virtio) вместо `-M microvm` — баг microvm-машины с 2 GB+ RAM обойдён, лимита памяти больше нет.

---

## Шифрование, снапшоты, образы

| Возможность | Поведение |
|---|---|
| **Шифрованный контейнер** | `encryption.enabled`; пароль → scrypt → ключ для AES-256-GCM; при lock `upper/` → `container/data.enc`; `autoLock`; `backup-key` (0600). Пароль не хранится |
| **Root protection** | `sandbox-fuse` (fuse3) держит plaintext в private tmpfs; host-процессы получают EACCES; фиксируется при создании контейнера |
| **Confidential Box** | `PR_SET_DUMPABLE=0` через shim; `sandbox-init` для `nsenter`/exec/PTY; в microVM — внутри гостя |
| **Снапшоты** | только остановленная песочница: `full`, `incremental`, `native` (btrfs/zfs), **`reflink`** (CoW-каталог, мгновенно на btrfs/xfs), `encrypted`; selective recovery `--path` |
| **`.box`** | plain `SBXBOX0` или encrypted `SBXENC1`; manifest + config + upper/container + snapshots; импорт с `--name` |
| **Архивы** | `tar`, `tar.gz`, `tar.xz`, `7z`; шифрование только для `.box` |
| **Secure erase** | `erase --snapshots --logs --passes N`; best effort |

```sh
$CLI create secret --encrypt --password 's3cret' --no-gui
$CLI start secret && $CLI stop secret       # auto-lock → data.enc
$CLI container secret backup-key --password 's3cret' --out secret-recovery.json

$CLI snapshot create demo --encrypt --password 'snap-pw'
$CLI snapshot restore demo <id> --path 0/home/user/file

$CLI export demo demo.box --encrypt --password 'img-pw' --snapshots
$CLI import demo.box --name demo-copy --password 'img-pw'
```

---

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
| `vault` | Confidential Vault | — | — | ✅ | — | ✅ | ✅ |

- **Security:** strict userns, seccomp allowlist, Landlock. **Data:** `maskSecrets` + `antiFingerprint`; у `private`/`hardened` — nested Wayland, `protect`, private clipboard, pulse-only.
- **Compatibility:** compat seccomp + полный GUI. **Virtual:** microVM (QEMU/KVM, своё ядро, `root.img`, headless).
- **Encrypted:** шифрованный контейнер. **Confidential:** контейнер + autoLock + шифрованные снапшоты + `rootProtection` + `confidential`.

```sh
$CLI presets && $CLI create hardened --preset hardened
$CLI create virtual --preset virtual
$CLI create vault --preset vault --password 's3cret'
$CLI update compat --preset hardened --no-gpu
```

Алиасы: `security → hardened`, `privacy → private`, `compat-chromium → compat`, `compat-headless → headless`, `privacy-compat → private-compat`. Firefox-пресета нет.

---

## Конфигурация и хранилище

```
~/.config/sandbox/
├─ boxes/<name>.json
└─ addons/<name>.json

~/.local/share/sandbox/
├─ daemon.log
├─ microvm/initramfs-*.cpio.gz
└─ boxes/<name>/
   ├─ upper/0/...  work/0/...     # overlayfs
   ├─ overlay/                    # FUSE mount при rootProtection
   ├─ log.txt  audit.log  trace.log  cmdline.rules
   ├─ runtime.json  seccomp.bpf  landlock.conf
   ├─ spoof/                      # fake sysfs/procfs/DMI
   ├─ tls/                        # CA, extension, XPI, runtime-profile
   ├─ vmio/                       # cmdline rules, logs, nft/dns/relay config
   ├─ snapshots/                  # *.tar.gz, *.tar.gz.enc, *.json
   ├─ container/                  # header.json, state.json, data.enc
   └─ microvm/root.img            # ext4 upper для microVM

$XDG_RUNTIME_DIR/sandbox/sandboxd.sock
```

```text
BoxConfig
├─ name, description, command, workingDir, hostname, preset
├─ filesystem { mode, overlayPaths[], rwPaths[], roPaths[], tmpfs[] }
├─ network { enabled, mode, backend, proxy, proxyMode, dns{...}, rules[], ports[], staticIp, staticMac, incoming }
├─ gui { enabled, wayland, x11, audio, gpu, dbus, dbusFilter, audioPolicy, clipboard, nestedWayland, protect }
├─ security { seccomp, seccompMode, disableUserns, dropCaps, confidential, landlock{...} }
├─ privacy { maskSecrets, maskPaths[], antiFingerprint, fingerprint { machineId, passwd, mac, ip } }
├─ spoofing { enabled, seed, random, hardwarePreset?, browser{...}, cpu{...rdtsc},
│             memory, dmi, disks, gpu, network, monitors, input, audio, usb, pci, os{...}, sensors, tcp{...}, antiVm{...} }
├─ isolation { backend: namespace|microvm, microvm { vcpus, memoryMb, diskMb, kernel? } }
├─ limits, privileged { enabled, uid?, gid?, packageInstall }, user { enabled, name, home? }, encryption { ... }
└─ triggers, programs, audit, trace, env, ramDisk, storagePath?
```

- **Portable:** `--portable <dir>` / `SANDBOX_HOME=<dir>` → `<dir>/{config,data,run}`.
- **RAM disk:** `ramDisk: true` → `/dev/shm/sandbox-<uid>/boxes/<name>/`.
- **Data path:** `storagePath` / `--data-dir`; перенос при остановленной песочнице.

---

## Аудит

```
./sandbox-audit
  ├─ временный SANDBOX_HOME=/tmp/sandbox-audit-XXXXXX
  ├─ отдельный sandboxd + временные боксы
  ├─ реальные пробы внутри + тестовые серверы на хосте
  └─ отчёт isolated / Not isolated / skipped → очистка
```

```sh
./sandbox-audit                     # полный отчёт
./sandbox-audit --quick             # без microVM/архивов/IPv6/UDP
./sandbox-audit --json              # JSON-отчёт
./sandbox-audit --box mybox         # клон существующей песочницы (read-only конфиг)
./sandbox-audit --box mybox --menu  # что включить/выключить
./sandbox-audit --keep              # сохранить временный каталог
```

Проверяется 72 пункта: namespaces/seccomp/Landlock/cgroup/privacy, ФС и шифрование, снапшоты/образы/архивы, сеть/DNS/proxy/UDP, desktop/D-Bus/Wayland, триггеры/программы/пресеты/аддоны, спуфинг (DMI/SMBIOS, CPU, RAM, диски, PCI/GPU/USB, ОС, TCP, Wayland-монитор), microVM (ядро/диск/anti-VM), TLS/UA/Client Hints и TLS fingerprint/JS. В текущем окружении: **68 isolated, 0 Not isolated, 4 skipped** (native btrfs/zfs, CPUID на AMD, setuid privhelper/nethelper).

Коды выхода: `0` — нет `Not isolated`; `1` — есть; `2` — ошибка запуска.

---

## Ограничения

- **Namespace** использует общее ядро хоста; kernel-level граница — только MicroVM.
- **MicroVM** headless: нет Wayland/X11/GPU/D-Bus/audio; `rootProtection` не поддерживается; `staticIp` только `10.0.2.15/24`; порты `<1024` требуют privhelper. RAM ≥ 2048 MB — автоматом `-M pc` вместо `-M microvm` (обход микровм-бага), лимита памяти нет. LUKS/changes/commit/снапшоты требуют opt-in layered-режима образа; file-level `changes` недоступны для LUKS-образов.
- **Спуфинг:** статические бинарники обходят LD_PRELOAD shim (fake-монтирования работают); точный TCP-стек за пределами релеев, X RandR и нативные GPU/WebGL-строки не реализованы; Windows-пресет — косметика OS-слоя, не Windows. RDTSC/RDTSCP-эмуляция включает vDSO (браузеры с `rdtsc` не падают). CPUID-спуфинг в namespace работает на любом x86_64: на Intel через CPUID faulting, на AMD/остальных — через int3-патчинг инструкций CPUID с эмуляцией в SIGTRAP (динамические бинарники). Managed-релеи подменяют TCP-фингерпринт (TTL/MSS/окно) по профилю; UPower/UDisks2 отвечают fake-сервисами из D-Bus-прокси; имена аудиоклиентов маскируются.
- **TLS/UA/JS:** реальный ECH/pinning/mTLS — через `bypass`/`fail-open`; ECH GREASE Chromium игнорируется; JS-патч только для Chromium/Helium/Firefox (Firefox XPI/policy генерируются, runtime не проверялся на машине с Firefox).
- **slirp4netns:** IPv4-only, фиксированный IP `10.0.2.100/24`, без `staticIp`/IPv6. **Transparent proxy + TCP hostfwd:** ответы host→box могут перехватываться; используйте `proxyMode=env`/`off`.
- **X11** небезопасен (скриншоты/кейлоггинг/общий clipboard); используйте nested Wayland + `--protect`. **Landlock denylist** перечисляет соседей вдоль deny-пути; listing каталога может оставаться видимым.
- **Confidential Box:** `PR_SET_DUMPABLE=0` только для динамических бинарников; host-процесс того же UID видит `/proc` и может слать сигналы; в microVM не защищает от host-процессов.
- **Шифрование:** пароль контейнера не хранится; после рестарта демона ключ нужно ввести снова. **Root protection** требует fuse3/libcrypto/gcc; при аварийном завершении незафиксированные изменения теряются.
- **Пользователь:** отдельный host UID требует `/etc/subuid`/`/etc/subgid` + `newuidmap/newgidmap` + `setfacl`; иначе fallback на host UID; в microVM пользователь создаётся внутри гостя.
- **Package install (namespace):** только `filesystem.mode=overlay` и namespace backend; работает как root-консоль, так и с `User isolation` (консоль от uid 1000, `sudo`/`su` переключают root ↔ user внутри userns без пароля; нужны `/etc/subuid`/`/etc/subgid`, `newuidmap`/`newgidmap`, `setfacl`); изменения пакетов лежат в upper-overlay и видны в `changes`/`commit` (commit в системные пути меняет host); `sudo`/`su` в этом режиме — шимы, host root не выдаётся; `/etc/pacman.conf` патчится bind-монтированием.
- **Strict seccomp / `--disable-userns`:** блокирует `mount`/`umount2`/`pivot_root` и вложенные userns; приложения с вложенным bwrap (GTK/glycin SVG, Firefox/Tor Browser) в этом режиме не запустятся — используйте compat seccomp (`deny`) с userns.
- **Secure erase** — best effort (CoW/SSD); **native snapshots** требуют btrfs/zfs и прав; **порты `<1024` / privileged mode** требуют setuid `sandbox-privhelper`, veth — `sandbox-nethelper`.

---

## Документация

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — архитектура, RPC, runtime, сеть, desktop, TUI.
- [`docs/PLAN.md`](docs/PLAN.md) — план и журнал изменений.
- `./sandbox-audit --help`, `bun run cli -- --help` — справка по аудиту и CLI.
