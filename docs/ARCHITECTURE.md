# Архитектура Sandbox

Linux-нативный менеджер изолированных песочниц: демон `sandboxd` управляет боксами через JSON-RPC, клиенты (TUI, CLI) — тонкие. Только mainline-примитивы ядра (namespaces, overlayfs, seccomp-bpf, Landlock, cgroup v2) — без kernel-модулей.

---

## Обзор

```
┌──────────────────────────────────────────────────────────┐
│               TUI (OpenTUI+Solid) · CLI · скрипты        │
└─────────────────────────┬────────────────────────────────┘
                          │ NDJSON JSON-RPC (Unix-сокет 0700/0600)
          $XDG_RUNTIME_DIR/sandbox/sandboxd.sock
                          ▼
┌──────────────────────────────────────────────────────────┐
│                      sandboxd (daemon)                   │
│                                                          │
│  store ── конфиги/рантайм     runtime ── bwrap/nsenter   │
│  netns/dns ── сеть            desktop ── GUI-прокси      │
│  spoofing/tls ── маскировка   microvm ── QEMU/KVM        │
│  container/snapshots/crypto ── данные     wine ── WinVM  │
│  events/pty ── живой поток    triggers/programs/addons   │
└───────────────┬──────────────┬───────────┬───────────────┘
                ▼              ▼           ▼
   Namespace (bubblewrap)  MicroVM (QEMU)  Wine (WinVM)
   общее ядро хоста        своё ядро       Windows-слой
                                           поверх namespace
```

Выбор бэкенда — `isolation.backend`: `"namespace"` (по умолчанию), `"microvm"` или `"wine"`; один конфиг работает во всех режимах.

Вход RPC считается недоверенным: имена валидируются, пути принимаются только из доверенного конфига, сокет лежит в `0700`-каталоге с правами `0600`.

---

## Запуск бокса

```
startBox
 ├─ desktop     D-Bus proxy / nested Wayland / xproxy / pwproxy   (по gui.*)
 ├─ spoofing    fake-дерево /sys, /proc, DMI/SMBIOS + env шима
 ├─ seccomp     BPF-фильтр → fd 3
 ├─ [managed]   netns-agent: netns + nftables + DNS relay + transproxy
 └─ bwrap --unshare-all --overlay ... --seccomp 3
       └─ sandbox-launcher (Landlock + RLIMIT_AS) → команда
```

```
что видит процесс внутри:
/             ro host root
<overlay>     copy-on-write (upper/work) → changes / commit
/tmp          tmpfs
/home/<user>  чистый per-box home (user-режим)
~/.ssh и др.  маскируются tmpfs / пустыми файлами
```

Логи (`log.txt`, `audit.log`, `trace.log`) ротируются по размеру: `SANDBOX_LOG_MAX_MB` (10), `SANDBOX_LOG_KEEP` (3).

---

## Изоляция — слои

| Слой | Механизм |
|---|---|
| Namespaces | bwrap `--unshare-all` — user, pid, ipc, uts, net, mount, cgroup |
| Файловая система | ro `/` + overlay / tmpfs / readonly; ro/rw-пути |
| Seccomp | deny-list (compat/strict) или allowlist; BPF через `--seccomp 3` |
| Landlock | allowlist/denylist путей + TCP connect/bind (sandbox-launcher) |
| Привилегии | no_new_privs, cap-drop ALL, RLIMIT_AS на процесс |
| Cgroup v2 | memory/high/swap, pids, cpu, io, cpuset; остановка через `cgroup.kill` |
| User-режим | отдельный пользователь: subordinate UID из subuid + POSIX ACL (namespace) или пользователь в госте |
| Confidential | `PR_SET_DUMPABLE=0` через шим + supervisor `sandbox-init` для nsenter/exec/PTY |
| Root protection | `sandbox-fuse`: plaintext upper/work только в private tmpfs, PID-фильтр, чужие host-процессы получают EACCES |
| Package install | root в userns: overlay `/usr /etc /var…`, шимы `sudo`/`su`, host не меняется |

Seccomp: `strict` дополнительно блокирует ptrace/chroot/unshare и userns; при разрешённых userns `mount`/`pivot_root` оставлены для вложенного bwrap (GTK/glycin, Firefox).

---

## Сеть

```
box ──► netns (isolated / host / managed)
         ├─ backend: pasta / slirp4netns / veth / tap
         ├─ nftables: default-deny in/out + правила + counters
         ├─ DNS relay :15353 → allow/deny политика + TTL-кэш
         ├─ transproxy: HTTP CONNECT / SOCKS5 (TCP redirect + UDP NFQUEUE)
         └─ порты: hostfwd / user-space relays / privhelper (<1024)
```

| Режим | Поведение |
|---|---|
| `isolated` | netns без внешних интерфейсов, только `lo` |
| `host` | общий netns хоста, без политик |
| `managed` | netns + backend + nftables + DNS + proxy + порты |

| Backend | Особенности |
|---|---|
| `pasta` | rootless, IPv4+IPv6, по умолчанию (`auto`) |
| `slirp4netns` | fallback, IPv4-only, фиксированный `10.0.2.100/24` |
| `veth` | setuid nethelper: мост `sandbox0`, veth `sbx<hash>`, per-box nft-таблица, user-space relays портов |
| `tap` | setuid nethelper: подключение бокса к существующему мосту хоста (`--tap-bridge`) |

Детали: DNS-кэш 512 записей (min TTL ≤ 1h, negative 30s), статистика в `dns-stats.json`; UDP через HTTP-прокси не поддерживается (fail-closed), SOCKS5 — UDP ASSOCIATE через NFQUEUE; таблицы `inet sandbox`, `ip/ip6 sandbox_nat*`, `ip/ip6 sandbox_udp*`.

---

## Desktop

```
box client ──► <box>/desktop/*.sock
  ├─ wayland.sock ─► wlproxy ─► wayland-comp (nested) ─► host compositor
  ├─ X0 ─► xproxy ─► /tmp/.X11-unix
  ├─ pipewire ─► pwproxy ─► host pipewire-0
  └─ bus ─► dbusproxy ─► session bus
```

| Компонент | Роль |
|---|---|
| dbusproxy | SASL EXTERNAL, allow-list bus names, deny secrets/keyring/portal; `protect` дополнительно режет ScreenCast/Screenshot/RemoteDesktop/InputCapture/Camera/Location; при спуфинге — fake UPower/UDisks2 |
| wayland-comp | nested композитор (wlroots 0.20): только безопасные глобалы; clipboard private/none без host-моста |
| wlproxy | переписывает `wl_output` (make/model/serial/geometry/scale/refresh) — спуфинг монитора |
| xproxy | X11 wire-прокси: RandR-моды → спуф-разрешение, EDID → сгенерированный 128-байтный, `XWAYLAND*`-свойства зачищаются |
| pwproxy | PipeWire wire-прокси: SPA-POD словари переписываются in-place (application.name/binary/host/user) — клиенты не видны серверу |

Тумблеры `gui.*` независимы: wayland, x11, audio (`full`\|`pulse`), gpu, dbus, dbusFilter, clipboard (`host`\|`private`\|`none`), nestedWayland, protect.

---

## Спуфинг

Seed (128-бит, опционально `random` на каждый старт) → детерминированная модель железа → fake-монты + env шима + QEMU-аргументы.

```
spoofing
 ├─ hardware: DMI/SMBIOS · CPU · RAM · диски · GPU/PCI/USB · ввод · аудио · сенсоры
 ├─ OS:       uname · /proc/version · os-release · package DB · swap · NTFS · locale
 ├─ network:  MAC/IP · iface/MTU · TCP sysctl + MSS clamp
 ├─ timing:   CPUID · RDTSC/RDTSCP
 ├─ monitor:  RandR/EDID (xproxy) · wl_output (wlproxy)
 ├─ audio:    имена клиентов · fake UPower/UDisks2 (dbusproxy)
 ├─ browser:  TLS/HTTP2 · UA/Client Hints · JS
 └─ antiVm:   hideHypervisor · SMBIOS · diskSerial (microVM)
```

| Механизм | Namespace | MicroVM |
|---|---|---|
| Fake /proc, /sys, DMI | bind-mounts + LD_PRELOAD шим | 9p `spoofroot` + шим в госте |
| CPUID | Intel — faulting (`ARCH_SET_CPUID`); AMD/др. — int3-патч + SIGTRAP | QEMU `-cpu max` + vendor/brand |
| Статические бинарники | seccomp user-notif (`sandbox-seccomp-run`): open-редиректы через ADDFD, uname/sysinfo/statfs через `process_vm_writev`, CPUID через ptrace | гость получает CPUID от QEMU |
| RDTSC | `PR_SET_TSC` + SIGSEGV (vDSO-совместимо) | + `clocksource=tsc` |
| Сеть / TCP | sysctl + nft MSS clamp в managed netns; релеи подменяют TTL/MSS/окно | гостевые nftables + sysctl |
| Anti-VM | CPUID hideHypervisor (если CPU умеет) | `hypervisor=off,kvm=off`, fake SMBIOS, serial диска |

Пресеты: OS — `ubuntu/debian/fedora/arch/android/windows/linuxmint/kali/opensuse/alpine`; hardware — `office/gaming/workstation/laptop/ultrabook/minimal`.

### Browser/TLS

```
браузер ──env proxy / redirect 443──► sandbox-tlsproxy (Go, uTLS)
                                         ├─ клиенту: per-box CA, HTTP/2
                                         └─ сайту: профильный ClientHello (JA3/JA4)
```

- Профили: `chrome-131`, `edge-131`, `firefox-133`, `chrome-android-131` (`auto` по OS-пресету).
- Per-box ECDSA CA; `ca.key` никогда не попадает в бокс/гость.
- Заголовки UA/Sec-CH-UA*/Accept-Language; JS-патч: Chromium MV3 extension / Firefox XPI (navigator, screen, WebGL, userAgentData).
- Режимы: host-хелпер (env proxy), managed (nft redirect 80/443), microVM (хелпер на `10.0.2.2` + guest relay).
- ECH/pinning/mTLS — через `bypass`/`fail-open`; QUIC блокируется.

---

## MicroVM

```
QEMU (-M microvm < 2 GB RAM; ≥ 2 GB автоматически -M pc) + KVM
 ├─ virtio-9p    hostroot   / (ro) → overlayfs в госте
 ├─ virtio-9p    spoofroot / tlsroot / guestio
 ├─ virtio-blk   root.img   ext4 upper (layered: base.img + CoW session.img)
 ├─ virtio-net   user-net   10.0.2.15/24 или staticIp из 10.0.2.0/24 (gw 10.0.2.2)
 ├─ virtio-serial sandbox.ctrl  контроль: RUN/INPUT/RESIZE/PROCS/POWEROFF
 ├─ audio (opt-in) pipewire-pulse (host TCP) ◄─ 10.0.2.2 ◄─ гость (PULSE_SERVER)
 └─ vhost-vsock  (opt-in)   CID per-VM; sandbox-vsockrelay → unix на хосте
```

- **Initramfs**: модули хоста (9p, overlay, virtio, nftables, vsock) + статические `sandbox-vm-init` (PID 1), launcher, DNS-прокси, TLS-relay, шим.
- **В госте работают**: user, privacy, seccomp, Landlock, confidential, спуфинг, cmdline rules, RLIMIT, triggers/programs.
- **`isolation.microvm.userns`** (opt-in): QEMU под subordinate UID (unshare+setpriv+ACL) — без root.
- **`imageMode=layered`** (opt-in): неизменяемый base + reflink-CoW сессия; `changes` через debugfs, `commit`, LUKS-шифрование, CoW-снапшоты образов.
- **Сеть**: `staticIp` — любой адрес `10.0.2.0/24` (кроме `.2`/`.3`), vm-init применяет его в госте, hostfwd таргетится туда; порты `<1024`/privileged — setuid `sandbox-privhelper` relay (PID'ы в runtime-состоянии для зачистки).
- **Аудио (opt-in, `gui.audio`)**: per-box `pipewire-pulse` на хосте (TCP `127.0.0.1:<port>`); гость получает `PULSE_SERVER=tcp:10.0.2.2:<port>`, гостевой nftables — allow-правило; порт в `runtime.audioPort`, env — `microVmEnv`.
- **Ограничения**: headless (Wayland/X11/GPU/D-Bus не пробрасываются; аудио — PulseAudio-over-TCP), контейнерное шифрование недоступно (эквивалент — layered+LUKS), file-level `changes` не работают на LUKS-образах; без layered `changes`/`commit` не покрывают `root.img`.

---

## Wine (WinVM)

```
namespace-стек (bwrap + seccomp + Landlock + userns + сеть + спуфинг)
└─ Wine (WinVM): isolation.backend = "wine"
   ├─ WINEPREFIX   $HOME/.wine — per-box, живёт в overlay/контейнере
   ├─ wineserver   свой экземпляр в боксе (PID-namespace)
   ├─ drives       read-only binds + dosdevices-симлинки; hideHostFs → без Z:
   ├─ реестр       HKCU\Software\Wine → Version; Explorer\Desktops → virtual desktop
   └─ env          WINEPREFIX, WINEESYNC/WINEFSYNC, WINEDLLOVERRIDES
```

- **Не граница изоляции**: граница — namespace-стек (bwrap/seccomp/Landlock/cgroup); wine.ts только добавляет слой запуска Windows-приложений (`wineWrapCommand` оборачивает команду: prefix init → registry → drives → `wine <cmd>`/`msiexec`).
- **Prefix на overlay** (`$HOME/.wine`): снапшоты/erase/changes/контейнерное шифрование покрывают его автоматически; bwrap-созданный home (uid 0) чинится `mkdir -p` от box-пользователя (wine проверяет owner).
- **RPC**: `wine.status` (wine/версия); CLI `--wine*` флаги, TUI-группа `Wine (WinVM)`; пресет `windows` (алиасы `wine`/`winvm`).
- **Ограничения**: LD_PRELOAD-шим не загружается в PE-процессы (спуфинг Windows-версии — реестром); NT-ядро/kernel-mode проверки не эмулируются.

---

## Хранилище и шифрование

```
<box>/
 ├─ upper/ work/           overlay (copy-on-write)
 ├─ container/data.enc     шифрованный upper
 ├─ snapshots/             tar.gz · SBXENC1 · btrfs · zfs · reflink
 ├─ microvm/root.img       образ гостя
 └─ tls/  spoof/  vmio/  logs
```

| Возможность | Механизм |
|---|---|
| Контейнер | пароль → scrypt → AES-256-GCM; lock/unlock, autoLock, backup-key; ключ только в памяти демона |
| Формат SBXENC1 | magic \| header len \| JSON \| iv \| ciphertext \| tag; header = AAD; scrypt N=32768 |
| Root protection | FUSE-верх (sandbox-fuse): расшифровка в private tmpfs, PID-фильтр, plaintext не на диске |
| Снапшоты | full / incremental (`--listed-incremental`) / native btrfs+zfs / reflink (CoW) / шифрованные; выборочный restore по путям |
| Образы `.box` | `SBXBOX0` (tar.gz) или `SBXENC1`; импорт с валидацией путей; также tar/tar.gz/tar.xz/7z |
| Secure erase | перезапись upper/work/container (+snapshots/logs) случайными байтами |
| Расположение | `ramDisk` → `/dev/shm`; перенос данных при смене `storagePath` |

---

## Наблюдаемость

| Инструмент | Что видит |
|---|---|
| `audit.log` | LD_PRELOAD-шим: файловые операции по процессам → filegraph |
| `trace.log` | open/socket/DNS/exec (JSONL, opt-in) |
| `boxes.connections` | live TCP/UDP через /proc + cgroup |
| `boxes.processes` | дерево процессов без обёрток bwrap/nsenter |
| `dns-stats.json` | queries/allowed/denied/cacheHits — персистентно |
| `events.subscribe` | push-tick'и (boxes/processes/preview, таймер 700 мс) — TUI без polling |
| `pty.*` | встроенный терминал (Bun.Terminal) через nsenter |
| triggers | init/start/stop/exit/recovery — host shell, вывод в log.txt |

---

## RPC API

Unix-сокет, NDJSON JSON-RPC. Сигнатуры — `packages/shared/src/index.ts` и `packages/daemon/src/server.ts`.

| Группа | Методы |
|---|---|
| Жизненный цикл | `ping` · `boxes.list/get/create/update/delete/start/stop/logs/clearLogs` |
| Выполнение | `boxes.exec/run/spawn` · `pty.open/write/resize/close` |
| Наблюдение | `boxes.connections/network/processes/filegraph/trace/clearTrace` · `boxes.resetDnsStats` |
| Изменения | `boxes.changes/commit` · `boxes.secureErase` |
| Контейнер | `boxes.container/containerInit/containerUnlock/containerLock/containerBackup` |
| Снапшоты | `snapshots.list/create/restore/listFiles/delete` |
| Образы | `boxes.export/import` |
| Спуфинг | `boxes.spoofing` |
| Шаблоны | `presets.list` · `boxes.applyPreset` · `addons.list/apply` |
| Потоки | `events.subscribe/setFilter` |
| Служебные | `privileged.status` · `microvm.status` |

---

## Native-хелперы (`packages/daemon/native/`)

| Файл | Роль |
|---|---|
| `sandbox-audit.c` | LD_PRELOAD шим: audit/trace, spoof (uname/sysinfo/statfs/mounts/CPUID/RDTSC/net/DRM), confidential, cmdline rules |
| `sandbox-launcher.c` | Landlock + RLIMIT_AS + drop uid/gid/caps |
| `sandbox-init.c` | dumpable supervisor (Confidential, цель nsenter) |
| `sandbox-seccomp-run.c` | seccomp user-notif для статических бинарников: ADDFD, process_vm_writev, ptrace-CPUID |
| `sandbox-dbusproxy.c` | фильтрующий D-Bus прокси + fake UPower/UDisks2 |
| `sandbox-wayland-comp.c` | nested Wayland композитор (wlroots 0.20) |
| `sandbox-wlproxy.c` | Wayland wire-прокси (wl_output rewrite) |
| `sandbox-xproxy.c` | X11 wire-прокси (RandR/EDID) |
| `sandbox-pwproxy.c` | PipeWire wire-прокси (SPA-POD rewrite) |
| `sandbox-transproxy.c` | TCP redirect (HTTP CONNECT/SOCKS5) + UDP NFQUEUE |
| `sandbox-nethelper.c` | setuid: veth/bridge и tap-setup/teardown |
| `sandbox-privhelper.c` | setuid/polkit: relay портов <1024 |
| `sandbox-vsockrelay.c` | бридж AF_VSOCK ↔ unix (туннели гость→хост) |
| `sandbox-fuse.c` | FUSE для rootProtection (private tmpfs, PID-фильтр) |
| `sandbox-vm-init.c` | статический PID 1 + control-агент гостя |
| `sandbox-vm-dns.c` | гостевой DNS-прокси |
| `sandbox-vm-tlsrelay.c` | гостевой TLS/proxy relay |
| `sandbox-tscfreq.c` | измерение частоты TSC для гостя |
| `tlsproxy/` (Go) | TLS MITM: uTLS, HTTP/2 framing, UA/Client Hints rewrite |

---

## Клиенты

| Пакет | Что делает |
|---|---|
| `packages/client` | RPC-клиент, ensureDaemon, event/PTY-стримы |
| `packages/cli` | все команды (`create/start/exec/snapshots/export/…`), `--portable` |
| `packages/tui` | OpenTUI+SolidJS: сайдбар, карточки, preview (log/files/net), формы, PTY-терминал, модалка пресетов |
| `scripts/sandbox-audit.ts` | self-audit: временный портативный инстанс, 72 реальных проверки |
| `scripts/install.sh` / `scripts/portable.sh` | установка одной строкой (`linbox` в `~/.local/bin`) / портативная развёртка в каталог: зависимости (pacman/apt/dnf/zypper/apk) + Bun + репо + launcher |

`./sandbox-audit` поднимает изолированный инстанс (`SANDBOX_HOME=/tmp/…`), прогоняет пробы изнутри и печатает `[isolated] / [Not isolated] / [skipped]`; флаги `--quick`, `--json`, `--box NAME` (read-only аудит существующего конфига + `--menu` с подсказками), `--keep`. Реальные боксы не трогаются; код выхода 1 = есть Not isolated.

---

## Данные на диске

```
~/.config/sandbox/boxes/<name>.json        конфиг
~/.local/share/sandbox/boxes/<name>/       данные (см. «Хранилище»)
~/.local/share/sandbox/daemon.log
$XDG_RUNTIME_DIR/sandbox/sandboxd.sock     RPC
```

`SANDBOX_HOME=<dir>` или `--portable <dir>` → `<dir>/{config,data,run}` — полностью изолированный инстанс.

---

## Принципы

1. **Только mainline ядра** — namespaces, overlayfs, seccomp, Landlock, cgroup v2; без модулей.
2. **Fail closed** — сеть изолирована по умолчанию; прокси/порты требуют явной политики.
3. **Демон владеет состоянием** — TUI/CLI тонкие, всё через один RPC.
4. **Opt-in** — спуфинг, шифрование, userns, layered/vsock выключены по умолчанию; старое поведение сохраняется.
