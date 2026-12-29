**EN** | [RU](README.md)

# Sandbox

[![Demo](1.webp)](1.mp4)

Linux-native manager of isolated sandboxes: **TUI**, **CLI**, a JSON-RPC daemon and three application run types — **Namespace** (bubblewrap), **MicroVM** (QEMU/KVM) and **Wine/WinVM** (Windows applications in a per-box WINEPREFIX on top of the namespace stack). One config, shared presets, audit and spoofing across all modes. Runs without root: namespaces, overlayfs, seccomp-bpf, Landlock, cgroup v2 — mainline kernel primitives, no kernel modules.

## Backends

```
                  ┌───────────────────────────────┐
   TUI / CLI ───► │ sandboxd (JSON-RPC, Unix sock)│
                  └───────────────┬───────────────┘
                                  │
            ┌─────────────────────┼─────────────────────┐
            ▼                     ▼                     ▼
   Namespace (bubblewrap)    MicroVM (QEMU/KVM)      Wine (WinVM)
   shared host kernel        own kernel + root.img   Windows layer on top of namespace
```

| | Namespace | MicroVM | Wine (WinVM) |
|---|---|---|---|
| Kernel | shared with host | separate, KVM | shared with host (namespace stack) |
| Filesystem | ro `/` + overlay / tmpfs / readonly | host `/` ro + ext4 overlay `root.img` (or layered base+session) | namespace filesystem + per-box `WINEPREFIX` (`$HOME/.wine`) |
| Desktop / GUI | Wayland, X11, audio, GPU, D-Bus | headless; audio — PulseAudio over TCP (opt-in `gui.audio`) | same as namespace (GUI/audio/GPU/D-Bus) |
| Network | isolated / host / managed (`pasta`/`slirp4netns`/`veth`/`tap`) | isolated / host / managed (QEMU user-net + guest nftables/DNS) | same as namespace |
| Windows applications | no | no | `.exe`/`.msi` run via `wine`, the Windows version is set through the registry |
| Encryption & snapshots | container, `rootProtection`, snapshots, changes/commit | layered mode: LUKS base, changes/commit/image snapshots; raw — as before | same as namespace (the prefix lives in the overlay/container) |
| Spoofing | fake fs + LD_PRELOAD shim + seccomp user-notif | fake fs + QEMU CPUID/hypervisor/TSC/SMBIOS + TLS/UA/JS + guest network | namespace spoofing for unix processes; Windows apps do not see it |
| User / security / audit | yes | yes, inside the guest | yes, same as namespace |

Backend selection — `isolation.backend` (`namespace` by default) or the `virtual`/`windows` presets.

## Quick start

### One-line install

```sh
curl -fsSL https://raw.githubusercontent.com/kitsuneProtect/LinBox/main/scripts/install.sh | bash
```

The script detects the package manager (`pacman`/`apt`/`dnf`/`zypper`/`apk`), installs system dependencies and Bun, copies the repository to `~/.local/share/linbox` and creates the **`linbox`** command (`~/.local/bin/linbox`):

```sh
linbox                     # TUI (no arguments)
linbox list                # CLI — any CLI command directly
linbox --portable <dir>    # box data in the given directory
LINBOX_DATA=~/linbox-data linbox start demo   # data via environment variable
```

Options: `--dir <path>` (install location), `--bin-dir` (where to put `linbox`), `--data <path>` (`SANDBOX_HOME`, written into the launcher), `--with-vm` (MicroVM dependencies: QEMU/KVM), `--no-deps`, `--skip-typecheck`, `--repo <url>`. From a clone: `bash scripts/install.sh --dir ~/apps/linbox --with-vm`.

### Portable mode

```sh
# download into the given directory, line-by-line dependencies, setup — all in one folder
curl -fsSL https://raw.githubusercontent.com/kitsuneProtect/LinBox/main/scripts/portable.sh | bash -s -- ~/linbox-portable
```

The script clones the repository into the directory, installs dependencies **line by line** (each package is a separate command, optional failures do not abort), runs `bun install` and creates a `linbox` shim inside with `SANDBOX_HOME=<dir>/data` — the directory is fully self-contained (config/data/run inside):

```sh
cd ~/linbox-portable
./linbox            # TUI
./linbox list       # CLI

# or directly via bun from the downloaded directory
bun run tui
bun run packages/cli/src/index.ts list
```

Options: `--with-vm`, `--no-deps`, `--local` (copy from a local clone instead of git clone), `--repo <url>`. Moving — copy the directory as a whole (bun must be installed).

### Manual install

```sh
# Arch Linux (example)
sudo pacman -S --needed bubblewrap passt gcc util-linux tar wl-clipboard \
  dbus wlroots0.20 wayland-protocols libxkbcommon
curl -fsSL https://bun.sh/install | bash && export PATH="$HOME/.bun/bin:$PATH"

cd Sandbox && bun install && bun run typecheck
bun run tui                 # TUI; sandboxd starts automatically
bun run cli -- list         # CLI
./sandbox-audit             # standalone protection audit (72 checks)
```

TUI/CLI run **as non-root**: the daemon works as the user, sandboxes use unprivileged namespaces.

| Component | Purpose |
|---|---|
| Linux + unprivileged userns + overlayfs in userns | namespaces and copy-on-write |
| Bun 1.3.14+ | daemon, CLI, TUI, audit |
| bubblewrap 0.9+ with `--overlay` | Namespace backend |
| passt (`pasta`) | rootless managed networking, default |
| nftables + NFQUEUE | firewall, DNS redirect, proxy |
| util-linux (`nsenter`, `setpriv`) | commands in a running sandbox |
| GNU tar, `7z`; gcc + libc headers | snapshots/archives; helper compilation |
| libdbus-1; fuse3 + OpenSSL `libcrypto` | D-Bus proxy; `sandbox-fuse` (rootProtection) |
| cgroup v2 (optional) | memory/CPU/PID/IO limits |
| QEMU/KVM, guest kernel, `zstd`, `e2fsprogs` | MicroVM |
| Wine (`wine`, `wineboot`, `wineserver`) | Wine/WinVM backend |
| Go 1.24+ or prebuilt `sandbox-tlsproxy` | TLS/HTTP2 spoofing |

Optional: `slirp4netns` (network fallback), `wlroots 0.20` (nested Wayland), `btrfs-progs`/ZFS (native snapshots), `cryptsetup` (LUKS layered microVM).

```sh
# setuid helpers (optional): veth/tap networking and ports <1024
gcc -O2 -o packages/daemon/bin/sandbox-nethelper packages/daemon/native/sandbox-nethelper.c
sudo install -o root -g root -m 4755 packages/daemon/bin/sandbox-nethelper /usr/local/libexec/sandbox-nethelper
# same for native/sandbox-privhelper.c (sandbox-privhelper)
```

## TUI

| Key | Action |
|---|---|
| `↑/↓`, `Enter`/`→`/`←` | select; expand/collapse setting group |
| `Tab` / `Shift+Tab` | `log / files / net` tabs (`g` — table ↔ graph); field navigation |
| `n` / `e` / `d` | create / edit / delete |
| `r` / `s` / `c` | start / stop / run command |
| `t` | built-in PTY terminal (`F10`/`Ctrl+]` to detach) |
| `S` / `l` / `Shift+C` | snapshots and container / logs / commit changes |
| `p` / `Ctrl+F` / `?` / `q` | presets / search / help / quit |
| `Shift+D` | daemon restart (with confirmation) |

The create/edit form is a hierarchical menu with search; the **`Mode`** switch (`Namespace (seccomp)` / `MicroVM (KVM)` / `Wine (WinVM)`) changes the field set. Compatibility marks: `⚠` warning, `⊘` locked, `↳` value coerced, `✗` error — locked fields are not editable. Updates use an event stream (`events.subscribe`), no polling; preview `log`/`files`/`net` — log tail, file graph, live connections + trace.

## CLI

| Category | Commands |
|---|---|
| Lifecycle | `list`, `create`, `info`, `update`, `start`, `stop`, `logs`, `exec`, `launch`, `rm` |
| Observation | `network`, `connections`, `filegraph`, `trace`, `changes`, `commit` |
| Snapshots & container | `snapshots`, `snapshot create/files/restore/delete`; `container status/init/unlock/lock/backup-key` |
| Images | `export`, `import`, `archive export/import` |
| Configuration | `presets`, `addons`, `addon apply`, `privileged`, `microvm`, `spoofing` |
| Maintenance | `erase`, `tui` |

```sh
CLI="bun run cli --"
$CLI create demo --net --no-gui && $CLI start demo
$CLI exec demo -- 'id; uname -a' && $CLI changes demo && $CLI commit demo

# managed network: rules + DNS policy + port forward
$CLI create web --net --rules "allow 0.0.0.0/0 443 tcp" \
  --dns-mode allow --dns-allow example.com --ports "8080:80"

# hardening + privacy + limits
$CLI create strictbox --no-gui --strict --seccomp-mode deny --landlock \
  --mask-secrets --anti-fingerprint --process-memory 256 --memory 512 --pids 128 --cpu 80

# spoofing: Windows + Browser/TLS + RDTSC in microVM
$CLI create win --microvm --net --no-gui --spoof --spoof-os-preset windows --spoof-browser --spoof-rdtsc

# Wine (WinVM): Windows apps in a per-box WINEPREFIX on top of the namespace stack
$CLI create winapp --wine --wine-version win10 --wine-drive "C=/mnt/games" --command 'C:/setup.exe'

# tap backend: attach to a host bridge (setuid nethelper required)
$CLI create bridged --net --net-backend tap --tap-bridge br0

# root package mode (pacman without host root) and presets
$CLI create pkg --package-install --net-mode host --no-gui --command 'sleep 10000'
$CLI start pkg && $CLI exec pkg -- 'sudo pacman -S --noconfirm tree'
$CLI create vault --preset vault --password 's3cret'
$CLI export demo demo.box --encrypt --password 'img-pw' --snapshots
```

## Isolation

```
namespaces (user, pid, ipc, uts, net, mount, cgroup)
├─ filesystem: ro / + overlay / tmpfs / readonly + privacy masks
├─ seccomp-bpf: deny-list (compat/strict) or allowlist
├─ Landlock: paths + TCP connect/bind ports
├─ privileges: userns, no_new_privs, cap-drop ALL, RLIMIT_AS
├─ cgroup v2: memory / pids / cpu / io / cpuset
├─ network: isolated / host / managed + nftables + DNS + proxy
├─ desktop: Wayland / X11 / audio / GPU / D-Bus proxy
└─ MicroVM (optional): own kernel, QEMU/KVM, root.img
```

| Layer | Behavior |
|---|---|
| **Seccomp** | `deny` (compat) — deny-list of dangerous syscalls; `mount`/`umount2`/`pivot_root` allowed with userns (needed by nested bwrap: GTK/glycin, Firefox/Tor Browser); `strict` — plus `ptrace`/`chroot`/`unshare` and `--disable-userns`; `allowlist` — only the allowed syscall set |
| **Filesystem** | `overlay` — ro `/` + overlay `overlayPaths` (`$HOME` by default), `changes`/`commit`; `ephemeral` — tmpfs; `readonly` — read-only |
| **User** | `user.enabled`: separate profile `/home/<name>`, passwd/group; in namespace — subordinate host UID from `/etc/subuid`/`/etc/subgid` + ACL, in microVM — a user inside the guest |
| **Landlock** | allowlist/denylist paths, read/write/full, optional TCP connect/bind ports (sandbox-launcher) |
| **Limits** | cgroup v2 (`memory`, `memoryHigh`, `swapMax`, `pids`, `cpu`, `cpuWeight`, `ioWeight`, `ioMax`, `cpuset`); `processMemoryMb` — `RLIMIT_AS` via `sandbox-launcher` |
| **Confidential Box** | `PR_SET_DUMPABLE=0` for processes (via the shim), `sandbox-init` supervisor for `nsenter`/exec/PTY |
| **Root protection** | `sandbox-fuse` keeps plaintext `upper/`/`work/` in a private tmpfs; host processes get EACCES |
| **Package install** | `privileged.packageInstall`: uid 0 in userns, overlay `/usr /etc /var…`, `sudo`/`su` shims; host untouched |

## Network

```
box ──► netns (isolated / host / managed)
          ├─ pasta / slirp4netns / veth / tap
          ├─ nftables: default-deny, rules, MSS clamp, redirect
          ├─ DNS relay: allow / deny → upstream (TTL cache, stats)
          └─ proxy: env / transparent / both → HTTP / SOCKS5
```

| Mode | Description |
|---|---|
| `isolated` | separate netns without external interfaces, `lo` only |
| `host` | shared host netns, no firewall/DNS policy |
| `managed` (`--net`) | separate netns + backend + nftables default-deny + DNS + proxy + ports |

- **Backends:** `pasta` (IPv4/IPv6, rootless), `slirp4netns` (IPv4-only fallback, `10.0.2.100/24`), `veth` (setuid `sandbox-nethelper`: bridge `sandbox0`, veth `sbx<hash>`, per-box nft table), `tap` (setuid `sandbox-nethelper`, attaches to an existing host bridge — `--net-backend tap --tap-bridge <bridge>`).
- **Rules/DNS/ports:** `--rules "allow 0.0.0.0/0 443 tcp; deny 10.0.0.0/8"`; `--dns-mode any|allow|deny` + `--dns-allow/deny`, TTL cache and stats in `dns-stats.json`; ports `8080:80,5353:53/udp` (bind `127.0.0.1` by default).
- **Proxy:** `off|env|transparent|both`; HTTP proxy has no UDP support (fail-closed), SOCKS5 — UDP ASSOCIATE via NFQUEUE.
- **MicroVM:** QEMU user-net `10.0.2.15/24` (`staticIp` — any address within `10.0.2.0/24` except the gateway `10.0.2.2` and DNS `10.0.2.3`); ports `<1024` — setuid `sandbox-privhelper` relay; guest nftables, DNS proxy `sandbox-vm-dns`, guest relay for transparent proxy and TLS; audio — per-box `pipewire-pulse` (TCP), the guest receives `PULSE_SERVER=tcp:10.0.2.2:<port>`.

## Desktop

| Toggle | Effect |
|---|---|
| `gui.wayland` | Wayland socket or nested compositor (`nestedWayland`) |
| `gui.x11` | `/tmp/.X11-unix` (unsafe: shared clipboard/screenshots) |
| `gui.audio` | PipeWire/Pulse; `audioPolicy=pulse` — `pulse/native` only |
| `gui.gpu` | `/dev/dri/renderD*` (unless `spoofing.gpu` is on) |
| `gui.dbus` | session D-Bus; `dbusFilter` — filtering proxy |
| `clipboard` | `host` / `private` / `none` |

- **D-Bus proxy** (`sandbox-dbusproxy`): allow-list of bus names, always-deny secrets/keyring/portal backends; custom allow/deny — `--dbus-allow/deny`; with spoofing — fake UPower/UDisks2.
- **Nested Wayland** (`sandbox-wayland-comp`, wlroots 0.20): only safe globals (no screencopy/data-control/virtual-keyboard); `sandbox-wlproxy` rewrites `wl_output` (make/model/serial/geometry/refresh) — monitor spoofing.
- **Wire proxies** (`sandbox-xproxy`, `sandbox-pwproxy`): X11 RandR modes → spoofed resolution, EDID → generated 128-byte EDID, `XWAYLAND*` properties emptied; PipeWire SPA-POD dicts rewritten in place — the server never sees real client names.
- **Protect** (`--protect`): deny ScreenCast/Screenshot/RemoteDesktop/InputCapture/GlobalShortcuts/Camera/Location; enables nested Wayland, private clipboard, pulse-only, D-Bus filter, disables X11.

## Spoofing

Opt-in (`spoofing.enabled=false`), presets do not enable it. Values are deterministic from `spoofing.seed`; `random` rotates the seed on every start; `hardwarePreset` (`office`, `gaming`, `workstation`, `laptop`, `ultrabook`, `minimal`) picks the hardware class; `--spoof-json` — overrides.

```
spoofing
├─ hardware: DMI/SMBIOS · CPU · RAM · Disks · GPU/PCI/USB · Input · Audio · Sensors
├─ OS: uname · /proc/version · os-release · package DB · swap · NTFS · locale/cursor
├─ network: MAC/IP · iface/MTU · TCP sysctl + MSS clamp
├─ timing: CPUID · RDTSC/RDTSCP
├─ monitor: RandR/EDID (xproxy) · wl_output (wlproxy)
├─ audio: client names · fake UPower/UDisks2
├─ browser: TLS/HTTP2 · User-Agent/Client Hints · JS
└─ antiVm: diskSerial · MAC · hideHypervisor · SMBIOS (microVM)
```

| Layer | Namespace | MicroVM |
|---|---|---|
| Fake fs/proc/sys | bind-mount + shim | 9p `spoofroot` + shim in the guest |
| CPUID | Intel — faulting; AMD — int3 patch with x86-64 decoder + SIGTRAP | QEMU `-cpu max` + vendor/brand |
| Static binaries | seccomp user-notif (`sandbox-seccomp-run`): ADDFD redirects, uname/sysinfo/statfs via `process_vm_writev`, CPUID (int3+decoder) and RDTSC/RDTSCP (`PR_SET_TSC`+SIGSEGV) via ptrace; direct static ELF invocation only | guest CPUID comes from QEMU |
| RDTSC/RDTSCP | shim `PR_SET_TSC` (dynamic, vDSO-compatible); static — `sandbox-seccomp-run` (ptrace) | shim + `clocksource=tsc` |
| Anti-VM | CPUID hideHypervisor (if the CPU supports it) | `diskSerial`, MAC, `hideHypervisor` (QEMU + TSC clocksource), fake SMBIOS/DMI |
| Browser/TLS | host helper + env/transparent proxy | host helper via `10.0.2.2` + `tlsroot` + guest relay |
| Network/TCP | fake sysfs + managed netns + nft; relays reshape TTL/MSS/window | fake sysfs + guest nftables/DNS + TCP sysctl |

OS presets (`--spoof-os-preset`): `ubuntu`, `debian`, `fedora`, `arch`, `android`, `windows`, `linuxmint`, `kali`, `opensuse`, `alpine`.

### Browser/TLS/UA/JS

Profiles: `chrome-131`, `edge-131`, `firefox-133`, `chrome-android-131`; `auto` picks one compatible with the OS preset.

```
browser/curl ──env proxy / redirect 443──► sandbox-tlsproxy ──uTLS ClientHello──► site
       ▲                                          │
       └──────── per-box CA + JS extension ◄──────┘
```

- **TLS:** per-box ECDSA CA (`ca.key` never enters the sandbox/guest), uTLS ClientHello (JA3/JA4, ALPN, ciphers, extensions, GREASE), HTTP/2 SETTINGS/WINDOW_UPDATE/PRIORITY and header order.
- **HTTP/JS:** rewrite of `User-Agent`, `Sec-CH-UA*`, `Accept-Language`; Chromium/Helium MV3 extension, Firefox XPI/policy — patches `navigator.*`, `screen`, WebGL, `userAgentData`.
- **Policies:** `bypass` (raw relay), `failMode fail-closed|fail-open`, `blockQuic`, `jsPatch`; real ECH/pinning/mTLS — via `bypass`/`fail-open`.

## MicroVM

```
QEMU -M microvm (< 2 GB RAM; ≥ 2 GB → -M pc) + KVM
├─ virtio-9p hostroot    / (ro)
├─ virtio-9p spoofroot   fake /proc, /sys, /etc, DMI/SMBIOS
├─ virtio-9p tlsroot     CA, extension, XPI, policies (no ca.key)
├─ virtio-9p guestio     cmdline rules, logs, nft/dns/relay config
├─ virtio-blk root.img   ext4 overlay (or tmpfs / ro)
├─ virtio-net user-net   10.0.2.15/24 (or staticIp from 10.0.2.0/24), gw 10.0.2.2
├─ virtio-serial ctrl    sandbox-vm-init (PID 1) ─► process
├─ audio (opt-in)        pipewire-pulse (host TCP) ◄─ 10.0.2.2 ◄─ guest (PULSE_SERVER)
└─ vhost-vsock (opt-in)  per-VM CID ─► sandbox-vsockrelay ─► unix on host
```

- Enabled by `isolation.backend = "microvm"` or the `virtual` preset; headless.
- **Initramfs:** kernel + host modules (`9p`, `overlay`, `virtio_*`, nftables, vsock), static `sandbox-vm-init` (PID 1, control agent), `sandbox-launcher`, `sandbox-vm-dns`, `sandbox-vm-tlsrelay`, `libsandbox-audit.so`.
- **Applied in the guest:** `user` (passwd/group/home, UID/GID), `privacy.fingerprint`, seccomp, Landlock, dropCaps, confidential, audit, trace, cmdline rules, `processMemoryMb`.
- **Spoofing:** CPUID via QEMU, `hideHypervisor` (`hypervisor=off,kvm=off` + `clocksource=tsc tsc_early_khz`), `smbios`, `diskSerial`, MAC, RDTSC/RDTSCP, OS/hardware/browser/TLS — inside the guest.
- **`isolation.microvm.userns`** (opt-in): QEMU under a subordinate UID (unshare + setpriv + ACL) — without root.
- **Audio (opt-in, `gui.audio`):** a per-box `pipewire-pulse` instance on the host listens on `127.0.0.1:<port>` (TCP) and forwards to the host pipewire; the guest connects through the user-net gateway (`PULSE_SERVER=tcp:10.0.2.2:<port>`), and the guest nftables get an allow rule. PulseAudio-over-TCP needs no fd passing (unlike the PipeWire native unix protocol). Requires network mode ≠ isolated.
- **Ports and staticIp:** `staticIp` — any address within `10.0.2.0/24` (except `.2` gateway and `.3` DNS); vm-init applies it in the guest and hostfwd targets that address; ports `<1024` and privileged mode go through setuid `sandbox-privhelper` (relay on the host port → unprivileged hostfwd); relay PIDs are recorded in runtime state for cleanup.
- **Layered persistence (opt-in, `--vm-image-mode layered`):** immutable `base.img` + CoW `session.img` (reflink on btrfs/xfs — instant). `changes` — file-level diff (debugfs), `commit` — session becomes the new base, snapshots — CoW image copies, encryption — LUKS (password on every start). Raw mode and old configs work as before.
- **Limitations:** headless (Wayland/X11/GPU/D-Bus are not passed through); encrypted container/rootProtection replaced by layered+LUKS; file-level `changes` unavailable for LUKS images; `RAM ≥ 2048 MB` — automatic `-M pc`.

## Wine (WinVM)

A third run type: Windows applications on top of the namespace stack. Wine is **not** an isolation boundary (like namespace, the boundary is bwrap/seccomp/Landlock/cgroup); it only adds a Windows application layer with per-box state.

```
namespace stack (bwrap + seccomp + Landlock + userns + network + spoofing)
└─ Wine (WinVM)
   ├─ WINEPREFIX      $HOME/.wine (per-box, lives in the overlay/container → snapshots/erase/changes cover it)
   ├─ wineserver      its own instance inside the box (PID namespace, host processes invisible)
   ├─ drive view      prefix + explicit drives; hideHostFs removes Z: (host fs invisible to Windows apps)
   ├─ registry        Version (win11/win10/win8/win7/winxp), virtual desktop WxH
   └─ env             WINEPREFIX, WINEESYNC/WINEFSYNC, WINEDLLOVERRIDES (winemenubuilder=d)
```

- Enabled by `isolation.backend = "wine"`, the `--wine` flag or the `windows` preset (aliases `wine`/`winvm`); requires the `wine` package (`sandbox wine` — status/version).
- **Prefix:** created on the first start (`WINEARCH=win64|win32`); unix commands work as usual in a wine box; `.exe`/`.msi` automatically run through `wine`/`wine msiexec /i`.
- **Drives:** `--wine-drive "C=/mnt/games"` — a read-only host path bind into the box plus a `dosdevices/C:` symlink; `--wine-drive-clear` resets; `hideHostFs` (on by default) — no Z:.
- **Windows version:** `--wine-version win11|win10|win8|win7|winxp` — via `HKCU\Software\Wine` → `Version` (applications see the Wine implementation of the selected Windows API version).
- **Virtual desktop:** `--wine-vd 1280x800` — application windows in a virtual desktop (the `Explorer\Desktops` registry).
- **esync/fsync:** `--wine-esync`/`--wine-fsync` (opt-in; the `windows` preset defaults to both on).
- **Spoofing/audit:** the LD_PRELOAD shim affects unix processes of the box; Windows (PE) applications do not load it — the Windows version is spoofed via the registry, the rest is Wine specifics. GUI/audio/D-Bus/GPU — as in namespace.
- **Limitations:** the NT kernel and kernel-mode checks are not emulated (fundamental); protectors that verify drivers will not work.

## Encryption, snapshots, images

| Feature | Behavior |
|---|---|
| **Encrypted container** | `encryption.enabled`; password → scrypt → AES-256-GCM key; on lock `upper/` → `container/data.enc`; `autoLock`; `backup-key` (0600). The password is never stored |
| **Root protection** | `sandbox-fuse` (fuse3) keeps plaintext in a private tmpfs; host processes get EACCES; fixed at container creation |
| **Confidential Box** | `PR_SET_DUMPABLE=0` via the shim; `sandbox-init` for `nsenter`/exec/PTY; in microVM — inside the guest |
| **Snapshots** | stopped sandbox only: `full`, `incremental`, `native` (btrfs/zfs), **`reflink`** (CoW directory, instant on btrfs/xfs), `encrypted`; selective recovery `--path` |
| **`.box`** | plain `SBXBOX0` or encrypted `SBXENC1` (AES-256-GCM, scrypt); manifest + config + upper/container + snapshots; import with `--name` |
| **Archives** | `tar`, `tar.gz`, `tar.xz`, `7z`; encryption only for `.box` |
| **Secure erase** | `erase --snapshots --logs --passes N`; random-byte overwrite, best effort |

```sh
$CLI create secret --encrypt --password 's3cret' --no-gui
$CLI start secret && $CLI stop secret       # auto-lock → data.enc
$CLI container secret backup-key --password 's3cret' --out secret-recovery.json
$CLI snapshot create demo --incremental
$CLI snapshot restore demo <id> --path 0/home/user/file
$CLI import demo.box --name demo-copy --password 'img-pw'
```

## Presets

| Preset | Profile | Security | Data | Compat | Virtual | Encrypted | Confidential |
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

- **Security:** strict userns, seccomp allowlist, Landlock. **Data:** `maskSecrets` + `antiFingerprint`; `private`/`hardened` add nested Wayland, `protect`, private clipboard, pulse-only.
- **Compatibility:** compat seccomp + full GUI. **Virtual:** microVM (QEMU/KVM, own kernel, `root.img`, headless). **Windows (Wine):** the Wine/WinVM backend (per-box prefix, hideHostFs, esync/fsync, compat seccomp + full GUI). **Encrypted:** encrypted container. **Confidential:** container + autoLock + encrypted snapshots + `rootProtection` + `confidential`.
- Aliases: `security → hardened`, `privacy → private`, `compat-chromium → compat`, `compat-headless → headless`, `privacy-compat → private-compat`, `wine`/`winvm → windows`.

## Configuration and storage

```
~/.config/sandbox/
├─ boxes/<name>.json            # BoxConfig
└─ addons/<name>.json           # user addons

~/.local/share/sandbox/
├─ daemon.log
├─ microvm/initramfs-*.cpio.gz
└─ boxes/<name>/
   ├─ upper/0/...  work/0/...   # overlayfs
   ├─ overlay/                  # FUSE mount with rootProtection
   ├─ log.txt  audit.log  trace.log  cmdline.rules
   ├─ runtime.json  seccomp.bpf  landlock.conf
   ├─ spoof/                    # fake sysfs/procfs/DMI
   ├─ tls/                      # CA, extension, XPI
   ├─ snapshots/  container/    # snapshots, data.enc
   └─ microvm/root.img          # ext4 upper for microVM

$XDG_RUNTIME_DIR/sandbox/sandboxd.sock   # JSON-RPC (0600)
```

```
BoxConfig (abridged; full types — packages/shared/src/index.ts)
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

- **Portable:** `--portable <dir>` / `SANDBOX_HOME=<dir>` → `<dir>/{config,data,run}` (an isolated instance).
- **RAM disk:** `ramDisk: true` → `/dev/shm/sandbox-<uid>/boxes/<name>/`; **data path:** `storagePath` / `--data-dir`, migration while stopped.

## Audit

```sh
./sandbox-audit                     # full report (72 checks)
./sandbox-audit --quick             # skip microVM/archives/IPv6/UDP
./sandbox-audit --json              # JSON report
./sandbox-audit --box mybox         # audit an existing sandbox config (read-only)
./sandbox-audit --box mybox --menu  # interactive remediation hints
./sandbox-audit --keep              # keep the temporary directory
```

Spins up a temporary portable instance (`SANDBOX_HOME=/tmp/…`, its own daemon and boxes) and runs real probes from inside: namespaces/seccomp (syscall matrix with a host baseline)/Landlock/cgroup, filesystem and encryption, snapshots/images, network/DNS/proxy/UDP, desktop/D-Bus/Wayland, spoofing (DMI/CPU/RAM/disks/OS/TCP/monitor), microVM, TLS/UA/JS. Report `[isolated] / [Not isolated] / [skipped]`; exit codes: `0` — clean, `1` — Not isolated found, `2` — startup failure. Real sandboxes are untouched.

## Limitations

**Fundamental** — a property of the protocol/hardware/POSIX; not solvable in any backend, only a different architecture works around them:

| Limitation | Why it cannot be solved | Workaround |
|---|---|---|
| **X11**: screenshots/keylogging/shared clipboard; RandR shows the real current resolution | X11 has no isolation between clients of one session (protocol design); apps draw on the real output | Nested Wayland + `--protect`; RandR/EDID are spoofed by `sandbox-xproxy`, but the screen stays real |
| **TLS**: pinning/mTLS/real ECH vs a MITM proxy | Pinning exists to detect MITM; a terminating proxy breaks ECH (ECH is encrypted in the handshake to the origin) | `bypass`/`fail-open`; ECH GREASE is ignored by upstream Chromium |
| **Secure erase** on CoW/SSD | SSD FTL/wear leveling/filesystem journals keep data beyond OS control | LUKS: destroying the key = destroying the data |
| **Landlock denylist**: sibling names remain visible in listings | Path-based MAC: names live in the parent directory | Deny the parent (breaks the listing entirely) |
| **Confidential**: a host process with the same UID sees `/proc` and can send signals | POSIX DAC within one UID | `user.enabled` — a separate UID via subuid |
| **Windows preset** is OS-layer cosmetics | Userspace cannot emulate the NT kernel and kernel-mode checks | Wine (the `wine`/WinVM backend) / a Windows VM |
| **Side channels** (cache/timing on shared hardware) | Physics of shared hardware; RDTSC is spoofable, cache is not | None (MicroVM separates the kernel, not the die) |

**Fundamental for Namespace** (shared kernel; the boundary is MicroVM only): kernel-level attacks and kernel fingerprints, RDPID/unpatchable instructions, the host's native GPU/WebGL stack, the host kernel's TCP stack beyond the relays; static binaries are spoofed only when launched directly as the box command / one-shot exec (`sandbox-seccomp-run`: seccomp user-notif + ptrace CPUID/RDTSC/RDTSCP), while static binaries launched from a shell command or inside an already running box are not wrapped; the vDSO uses the real TSC.

**Fundamental for MicroVM** (the boundary is the QEMU code): VM detection (virtio/SMBIOS/TSC artifacts are partially spoofable; fully hiding the hypervisor is an arms race), VM escape via QEMU/virtio 0-days, `RAM ≥ 2048 MB → -M pc` (a workaround for an upstream `-M microvm` bug), virtio-sound requires QEMU built with audio backends (`qemu-base` ships only `none`/`wav` — hence audio goes over PulseAudio-over-TCP).

**Implementation limits / deliberate trade-offs:**

- Ports `<1024`/privileged mode — setuid `sandbox-privhelper` (namespace and microVM); non-root is loopback-only for `<1024`. veth/tap — setuid `sandbox-nethelper`.
- File-level `changes` are unavailable for LUKS images (block encryption gives no userspace file access) — use the layered mode without LUKS for file-level changes.
- `slirp4netns` — IPv4-only fallback (`10.0.2.100/24`, no `staticIp`/IPv6); `pasta` is the default.
- The JS patch covers Chromium/Helium/Firefox only (extension/XPI).
- Transparent proxy + TCP hostfwd: host→box replies may be intercepted — a property of the transparent mode; `proxyMode=env`/`off`.
- The container password is never stored (by design): after a daemon restart the key must be re-entered. On a crash, uncommitted changes are lost (rootProtection keeps plaintext in a private tmpfs).
- Strict seccomp / `--disable-userns` blocks `mount`/`pivot_root`/nested userns (by design); Firefox/GTK with nested bwrap — use compat (`deny`) with userns.
- `user.enabled` requires `/etc/subuid`/`/etc/subgid` + `newuidmap/newgidmap` + `setfacl` — otherwise falls back to the host UID. Native snapshots require btrfs/zfs and privileges.

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — architecture: components, RPC, network, desktop, spoofing, native helpers.
- [`docs/PLAN.md`](docs/PLAN.md) — plan and changelog.
- `./sandbox-audit --help`, `bun run cli -- --help` — audit and CLI help.
