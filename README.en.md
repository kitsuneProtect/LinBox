[RU](README.md) | **EN**

# Sandbox

[![Demo](1.webp)](1.mp4)

Linux-native sandbox manager: **TUI**, **CLI**, JSON-RPC daemon and two backends — **Namespace** (bubblewrap) and **MicroVM** (QEMU/KVM). One config, shared presets, audit and spoofing for both modes.

## Contents

- [Quick start](#quick-start)
- [Two backends](#two-backends)
- [TUI](#tui)
- [CLI](#cli)
- [Isolation](#isolation)
- [Network](#network)
- [Desktop](#desktop)
- [Spoofing](#spoofing)
- [MicroVM](#microvm)
- [Encryption, snapshots, images](#encryption-snapshots-images)
- [Presets](#presets)
- [Configuration and storage](#configuration-and-storage)
- [Audit](#audit)
- [Limitations](#limitations)
- [Documentation](#documentation)

---

## Quick start

```sh
# Arch Linux (example)
sudo pacman -S --needed bubblewrap passt gcc util-linux tar wl-clipboard \
  dbus wlroots0.20 wayland-protocols libxkbcommon

# Bun
curl -fsSL https://bun.sh/install | bash
export PATH="$HOME/.bun/bin:$PATH"

cd Sandbox
bun install
bun run typecheck

bun run tui                 # TUI; starts sandboxd automatically
bun run cli -- list         # CLI
./sandbox-audit             # standalone security audit
```

Run TUI/CLI **not as root**: the daemon runs as your user and sandboxes use unprivileged namespaces.

| Component | Purpose |
|---|---|
| Linux + unprivileged userns + overlayfs in userns | namespaces and copy-on-write |
| Bun 1.3.14+ | daemon, CLI, TUI, audit |
| bubblewrap 0.9+ with `--overlay` | Namespace backend |
| passt (`pasta`) | default rootless managed network |
| nftables + NFQUEUE | firewall, DNS redirect, proxy |
| util-linux (`nsenter`, `setpriv`) | commands inside a running sandbox |
| GNU tar, `7z` | snapshots, `.box`, archives |
| gcc + libc headers | building helpers on first use |
| libdbus-1 | filtering D-Bus proxy |
| fuse3 + OpenSSL `libcrypto` | `sandbox-fuse` for `rootProtection` |
| cgroup v2 (optional) | memory/CPU/PID/IO limits |
| QEMU/KVM, guest kernel, `zstd`, `e2fsprogs` | MicroVM |
| Go 1.24+ or prebuilt `sandbox-tlsproxy` | TLS/HTTP2 spoofing |

Optional: `slirp4netns` (network fallback), `wlroots 0.20` + Wayland (nested Wayland), `btrfs-progs`/ZFS (native snapshots), setuid `sandbox-privhelper` (ports `<1024`), `sandbox-nethelper` (veth), `cryptsetup` (LUKS layered microVM).

```sh
# setuid helpers (optional)
gcc -O2 -o packages/daemon/bin/sandbox-nethelper packages/daemon/native/sandbox-nethelper.c
sudo install -o root -g root -m 4755 packages/daemon/bin/sandbox-nethelper /usr/local/libexec/sandbox-nethelper

gcc -O2 -o packages/daemon/bin/sandbox-privhelper packages/daemon/native/sandbox-privhelper.c
sudo install -o root -g root -m 4755 packages/daemon/bin/sandbox-privhelper /usr/local/libexec/sandbox-privhelper
```

---

## Two backends

```
                  ┌───────────────────────────────┐
   TUI / CLI ───► │ sandboxd (JSON-RPC, Unix sock)│
                  └───────────────┬───────────────┘
                                  │
               ┌──────────────────┴──────────────────┐
               ▼                                     ▼
   Namespace (bubblewrap)                    MicroVM (QEMU/KVM)
   shared host kernel                        own kernel + root.img
```

| | Namespace | MicroVM |
|---|---|---|
| Kernel | shared with host | separate, KVM |
| Filesystem | ro `/` + overlay / tmpfs / readonly | host `/` ro + ext4 overlay `root.img` (or layered base+session) |
| Desktop / GUI | Wayland, X11, audio, GPU, D-Bus | headless |
| Network | isolated / host / managed (`pasta`/`slirp4netns`/`veth`) | isolated / host / managed (QEMU user-net + guest nftables/DNS) |
| Encryption & snapshots | container, `rootProtection`, snapshots, changes/commit | layered mode: LUKS base, image changes/commit/snapshots; raw — as before |
| Spoofing | fake fs + LD_PRELOAD shim, Intel CPUID, Wayland monitors | fake fs + QEMU CPUID/hypervisor/TSC/SMBIOS + TLS/UA/JS + guest network |
| User / security / audit | yes | yes, inside the guest |

---

## TUI

```
┌───────────────────────┬──────────────────────────────────────────────┐
│ Sandboxes             │ Selected sandbox card                        │
│ ▸ demo                │  Isolation · Runtime · Network               │
│ ▸ win                 │                                              │
├───────────────────────┴──────────────────────────────────────────────┤
│ Preview: [ log ] [ files ] [ net ]                                   │
└──────────────────────────────────────────────────────────────────────┘
```

| Key | Action |
|---|---|
| `↑/↓`, `Enter`/`→`/`←` | select; expand/collapse settings group |
| `Tab` / `Shift+Tab` | `log / files / net` tabs; move between fields |
| `n` / `e` / `d` | create / edit / delete |
| `r` / `s` | start / stop |
| `c` | run a command in the sandbox: history, hints, output to `log.txt` |
| `t` | built-in PTY terminal (`F10`/`Ctrl+]` to detach) |
| `S` | snapshots and container |
| `l` / `g` / `Shift+C` | logs / graphs / commit changes |
| `p` / `Ctrl+F` / `?` / `q` | presets / search / help / quit |
| `Shift+D` | restart daemon (with confirmation) |

The create/edit form is a hierarchical menu with search. The top **`Mode`** switch changes the field set:

```
Namespace (seccomp) ── full set: GUI, Protect, Encryption, Hardening, ...
MicroVM (KVM)       ── MicroVM · Network · Hardening · Privacy · Spoofing
                       Triggers · Programs · User · Privileged · Limits · Audit
                       (GUI/Encryption hidden; monitors forced off)
```

- **`Spoofing`** in both modes: `enabled`, `profile`, `Hardware preset`, `Random per start`, `seed`, `JSON overrides`, groups `CPU (+ RDTSC spoof)`, `Memory`, `DMI`, `Disks`, `GPU`, `Network`, `Input`, `Audio`, `USB`, `PCI`, `OS`, `Browser/TLS`, `Sensors`, `TCP`, `AntiVM`.
- **`Spoofing → OS`**: `OS preset` field (`auto`/Ubuntu/Debian/Fedora/Arch/Android/Windows/…); selecting a preset fills OS fields.
- **`Spoofing → Browser/TLS`**: `enabled`, `profile`, `bypass hosts`, `fail mode`, `Block QUIC`, `JS patch`.
- **`Spoofing → CPU`**: `RDTSC spoof` — RDTSC/RDTSCP emulation.
- **`Privileged → Package install`** (namespace): root in userns, overlay `/usr /etc /var/lib /var/cache /var/log /opt`, `sudo pacman -S ...` without host root; `User isolation` on → console/apps run as the user (`uid 1000`, `/home/<name>`), `sudo`/`su` switch root ↔ user (`sudo -u <user>`, `sudo -g <group>` supported); off → root console, `su <user>` switches to the user.
- **Compatibility**: `⚠` warning, `⊘` locked, `↳` value forced to a compatible one, `✗` error. The reason is shown inline; locked fields cannot be edited.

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

| Category | Commands |
|---|---|
| Lifecycle | `list`, `create`, `info`, `update`, `start`, `stop`, `logs`, `exec`, `launch`, `rm` |
| Observability | `network`, `connections`, `filegraph`, `trace`, `changes`, `commit` |
| Snapshots | `snapshots`, `snapshot create/files/restore/delete` |
| Container | `container <name> status/init/unlock/lock/backup-key` |
| Images | `export`, `import`, `archive export/import` |
| Configuration | `presets`, `addons`, `addon apply`, `privileged`, `microvm`, `spoofing <name>` |
| Maintenance | `erase`, `tui` |

```sh
# network + DNS + port
$CLI create web --net --rules "allow 0.0.0.0/0 443 tcp" \
  --dns-mode allow --dns-allow example.com --ports "8080:80"

# hardening + privacy + limits
$CLI create strictbox --no-gui --strict --seccomp-mode deny \
  --landlock --mask-secrets --anti-fingerprint \
  --process-memory 256 --memory 512 --pids 128 --cpu 80

# spoofing: Windows + Browser/TLS + RDTSC in MicroVM
$CLI create win --microvm --net --no-gui --spoof \
  --spoof-os-preset windows --spoof-browser --spoof-rdtsc

# user, triggers, programs
$CLI create work --user-name sandbox --trigger-start "notify-send 'box started'"
$CLI update work --user-name alice --user-home /home/alice
$CLI create apps --force-programs "firefox,code" --start-programs "xterm"
$CLI launch -- firefox --new-window

# root package-install mode in namespace (pacman without host root)
$CLI create pkg --package-install --net-mode host --no-gui \
  --command 'sleep 10000'
$CLI start pkg && $CLI exec pkg -- 'sudo pacman -S --noconfirm tree'

# microVM and presets
$CLI microvm && $CLI create vmbox --preset virtual
$CLI start vmbox && $CLI exec vmbox -- 'uname -r; cat /proc/cmdline'
```

---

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
| **Seccomp** | `deny` (compat) — deny-list of dangerous syscalls; `mount`/`umount2`/`pivot_root` are allowed with userns (needed by nested bwrap: GTK/glycin, Firefox/Tor Browser); `strict` — plus `ptrace`/`chroot`/`unshare`/`mount`/`umount2`/`pivot_root` and `--disable-userns`; `allowlist` — only an allowed syscall set (plus `mount`/`umount2`/`pivot_root` with userns) |
| **Filesystem** | `overlay` — ro `/` + overlay on `overlayPaths` (default `$HOME`), `changes`/`commit`; `ephemeral` — tmpfs; `readonly` — read-only |
| **User** | `user.enabled`: separate profile `/home/<name>`, passwd/group, `USER/HOME`; in Namespace — subordinate host UID from `/etc/subuid`/`/etc/subgid` + ACL; in MicroVM — user inside the guest |
| **Landlock** | path allowlist/denylist, read/write/full, optional TCP connect/bind ports |
| **Limits** | cgroup v2 (`memory`, `memoryHigh`, `swapMax`, `pids`, `cpu`, `cpuWeight`, `ioWeight`, `ioMax`, `cpuset`); `processMemoryMb` — `RLIMIT_AS` via `sandbox-launcher` |
| **Confidential Box** | `PR_SET_DUMPABLE=0` for processes (via shim), `sandbox-init` for `nsenter`/exec/PTY |
| **Root protection** | `sandbox-fuse` keeps plaintext `upper/`/`work/` in a private tmpfs; host processes get EACCES |
| **Package install** | `privileged.packageInstall` / `--package-install`: uid 0 in userns, overlay `/usr /etc /var/lib /var/cache /var/log /opt` with a writable skeleton, patched `/etc/pacman.conf` (no `DownloadUser`/sandbox), `sudo` and `su` shims; with `user.enabled` the console runs as the user while `sudo`/`su` switch root ↔ user inside the userns; ambient `CAP_NET_RAW` for `ping` in the box netns; nested bwrap gets a `sandbox-pkg-bwrap` shim that drops ambient caps for bwrap only; the host stays unchanged |

```
box
├─ /              ro host root
├─ overlay        upper/work → changes / commit
├─ /home/<name>   clean per-box home (user.enabled)
├─ /tmp           tmpfs
└─ privacy masks  tmpfs / empty files
```

---

## Network

```
box ──► netns (isolated / host / managed)
          ├─ pasta / slirp4netns / veth
          ├─ nftables: default-deny, rules, MSS clamp, redirect
          ├─ DNS relay: allow / deny → upstream
          └─ proxy: env / transparent / both → HTTP / SOCKS5
```

| Mode | Description |
|---|---|
| `isolated` | separate netns with no external interfaces, only `lo` |
| `host` | shared host netns, no firewall/DNS policy |
| `managed` (`--net`) | separate netns + backend + nftables default-deny + DNS + proxy + ports |

- **Backends:** `pasta` (IPv4/IPv6, rootless), `slirp4netns` (IPv4-only fallback), `veth` (setuid `sandbox-nethelper`).
- **Rules:** `--rules "allow 0.0.0.0/0 443 tcp; deny 10.0.0.0/8"`; **DNS:** `any|allow|deny` + `--dns-allow/deny`; **ports:** `8080:80,5353:53/udp` (bind `127.0.0.1` by default).
- **Proxy:** `off|env|transparent|both`; HTTP proxy does not support UDP (fail-closed), SOCKS5 supports UDP ASSOCIATE.
- **MicroVM:** QEMU user-net `10.0.2.15/24`, gateway `10.0.2.2`; guest nftables, DNS proxy `sandbox-vm-dns`, guest relay for transparent proxy and TLS; `staticIp` is fixed to `10.0.2.15/24`, ports `<1024` require privhelper.

---

## Desktop

| Toggle | What it provides |
|---|---|
| `gui.wayland` | Wayland socket or nested compositor (`nestedWayland`) |
| `gui.x11` | `/tmp/.X11-unix` (unsafe: shared clipboard/screenshots) |
| `gui.audio` | PulseAudio; `audioPolicy=pulse` — only `pulse/native` |
| `gui.gpu` | `/dev/dri/renderD*` (unless `spoofing.gpu` is enabled) |
| `gui.dbus` | session D-Bus; `dbusFilter` — filtering proxy |

- **D-Bus proxy** blocks `secrets`/keyring/portal backends; custom allow/deny — `--dbus-allow/deny`.
- **Nested Wayland** (`sandbox-wayland-comp`): safe globals only; `sandbox-wlproxy` rewrites `wl_output`.
- **Protect** (`--protect`): denies ScreenCast/Screenshot/RemoteDesktop/InputCapture/GlobalShortcuts/Camera/Location; enables nested Wayland, private clipboard, pulse-only, D-Bus filter and disables X11.
- **Clipboard:** `host` / `private` / `none`.

---

## Spoofing

Opt-in (`spoofing.enabled=false`), presets do not enable it. Values are deterministic from `spoofing.seed`; `random` rotates the seed on every start; `hardwarePreset` (`office`, `gaming`, `workstation`, `laptop`, `ultrabook`, `minimal`) picks a hardware class; `--spoof-json` — overrides.

```
spoofing
├─ hardware: DMI/SMBIOS · CPU · RAM · Disks · GPU/PCI/USB · Input · Audio · Sensors
├─ OS: uname · /proc/version · os-release · package DB · swap · NTFS · locale/cursor
├─ network: MAC/IP · iface/MTU · TCP sysctl + MSS clamp
├─ timing: CPUID · RDTSC/RDTSCP
├─ browser: TLS/HTTP2 · User-Agent/Client Hints · JS
└─ antiVm: diskSerial · MAC · hideHypervisor · SMBIOS (microVM)
```

| Layer | Namespace | MicroVM |
|---|---|---|
| Fake fs/proc/sys | bind-mount + shim | 9p `spoofroot` + shim |
| CPUID | shim, Intel only (AMD — skipped) | QEMU `-cpu max` + vendor/brand/family/model/stepping |
| RDTSC/RDTSCP | shim `PR_SET_TSC` (dynamic binaries) | shim `PR_SET_TSC` |
| Anti-VM | CPUID hideHypervisor (if CPU group) | `diskSerial`, MAC, `hideHypervisor` (QEMU + TSC clocksource), fake SMBIOS/DMI |
| Browser/TLS | host helper + env/transparent proxy | host helper via `10.0.2.2` + `tlsroot` + guest relay |
| Network/TCP | fake sysfs + managed netns + nft | fake sysfs + guest nftables/DNS + TCP sysctl |

### Browser/TLS/UA/JS

Profiles: `chrome-131`, `edge-131`, `firefox-133`, `chrome-android-131`; `auto` picks one compatible with the OS preset.

```
browser/curl ──env proxy / redirect 443──► sandbox-tlsproxy ──uTLS ClientHello──► site
       ▲                                          │
       └──────── per-box CA + JS extension ◄──────┘
```

- **TLS:** per-box ECDSA CA (`ca.key` never enters the sandbox/guest), uTLS ClientHello (JA3/JA4, ALPN, ciphers, extensions, GREASE), HTTP/2 SETTINGS/WINDOW_UPDATE/PRIORITY and header order.
- **HTTP:** rewrite `User-Agent`, `Sec-CH-UA*`, `Accept-Language`, strip `Alt-Svc`.
- **JS:** Chromium/Helium MV3 extension (`patch.js` in MAIN world + `background.js` proxy-auth), Firefox XPI/policy; patches `navigator.*`, `screen`, WebGL, `userAgentData`.
- **Policies:** `bypass` (raw relay), `failMode fail-closed|fail-open`, `blockQuic`, `jsPatch`.
- **Limitations:** real ECH/pinning/mTLS require `bypass`/`fail-open`; Chromium ECH GREASE is ignored; JS applies to browsers only; static binaries bypass the shim.

### What works where

- **Namespace:** fake `/proc`/`/sys`/DMI/SMBIOS, hardware/OS presets, Windows cleanup (package DB, NTFS, swap, `LANG`, `XCURSOR_THEME`), network/TCP in managed netns, nested Wayland monitor, RDTSC, Browser/TLS/UA/JS, GPU `DRM_IOCTL_VERSION` via a hidden render node.
- **MicroVM:** the same inside the guest + CPUID via QEMU, `hideHypervisor`, `smbios`, TSC-compatible clocksource, Browser/TLS/UA/JS via host helper and guest relay, guest nftables/DNS.
- **Not fully implemented yet:** X RandR/EDID, native GPU/WebGL strings, the server side of the PipeWire protocol, CPUID/spoofing in static binaries (fake mounts cover /proc probes). Implemented: CPUID spoofing in Namespace on any x86_64 (Intel via CPUID faulting, AMD and others via int3-patching CPUID instructions with SIGTRAP emulation), TCP fingerprint of managed relays (TTL/MSS/window setsockopts per profile), UPower/UDisks2 fake services in the D-Bus proxy, audio client name masking (PIPEWIRE_PROPS/PULSE_PROP).

```sh
--spoof / --no-spoof · --spoof-os-preset <id|auto> · --spoof-hardware-preset <id|auto>
--spoof-random · --spoof-seed HEX · --spoof-reseed · --spoof-json JSON
--spoof-rdtsc / --no-spoof-rdtsc · --spoof-tcp-profile linux|windows|macos
--spoof-browser / --no-spoof-browser · --spoof-browser-profile auto|chrome-131|edge-131|firefox-133|chrome-android-131
--spoof-browser-bypass HOSTS · --spoof-browser-fail-mode fail-closed|fail-open
--spoof-browser-block-quic · --spoof-browser-js · targeted --spoof-cpu/memory/dmi/disk/gpu/os/...
```

---

## MicroVM

```
QEMU -M microvm + KVM
├─ virtio-9p hostroot    / (ro)
├─ virtio-9p spoofroot   fake /proc, /sys, /etc, DMI/SMBIOS
├─ virtio-9p tlsroot     CA, extension, XPI, policies (no ca.key)
├─ virtio-9p guestio     cmdline rules, logs, nft/dns/relay config
├─ virtio-blk root.img   ext4 overlay (or tmpfs / ro)
├─ virtio-net user-net   10.0.2.15/24, gateway 10.0.2.2
└─ virtio-serial ctrl    sandbox-vm-init (PID 1) ─► process
```

- Enabled by `isolation.backend = "microvm"` or the `virtual` preset; headless.
- **Initramfs:** kernel + modules (`9p`, `overlay`, `virtio_*`, nftables), static `sandbox-vm-init`, `sandbox-launcher`, `sandbox-vm-dns`, `sandbox-vm-tlsrelay` and `libsandbox-audit.so`.
- **Applied inside the guest:** `user` (passwd/group/home, UID/GID), `privacy.fingerprint` (machine-id, passwd, MAC, IP), seccomp, Landlock, dropCaps, confidential, audit, trace, cmdline rules, `processMemoryMb`.
- **Network:** `isolated|host|managed`; QEMU user-net; nftables/rules, DNS policy (`sandbox-vm-dns`), ports `>=1024`, static MAC, `incoming=allow`, proxy `env|transparent|both` (guest relay); `staticIp` — `10.0.2.15/24` only.
- **Spoofing:** CPUID, `hideHypervisor` (`hypervisor=off,kvm=off` + `clocksource=tsc tsc_early_khz`), `smbios`, `diskSerial`, MAC, RDTSC/RDTSCP, OS/hardware/browser/TLS — inside the guest.
- **Browser/TLS:** host helper on loopback (`10.0.2.2:<port>`), env proxy + Chromium flags via cmdline rules, transparent TLS 443 via guest relay, CA/trust/NSS/JS in the guest.
- **Layered persistence (opt-in, `--vm-image-mode layered` / TUI `Image mode`):** immutable `base.img` + CoW session `session.img` (reflink on btrfs/xfs — instant; sparse-copy fallback). `changes` — file-level diff of the upper (debugfs; unavailable for LUKS), `commit` — the session becomes the new base, snapshots are CoW copies of the image (kind `image`), encryption — LUKS2 (password on every start). raw mode and old configs work as before.
- **Limitations:** no Wayland/X11/GPU/D-Bus/audio, `monitors` forced off; `rootProtection` not supported; `overlayPaths` ignored; `staticIp` fixed; ports `<1024` require privhelper. RAM ≥ 2048 MB switches QEMU to `-M pc` automatically (bypasses the microvm bug) — no memory limit.

---

## Encryption, snapshots, images

| Feature | Behavior |
|---|---|
| **Encrypted container** | `encryption.enabled`; password → scrypt → key for AES-256-GCM; on lock `upper/` → `container/data.enc`; `autoLock`; `backup-key` (0600). Password is not stored |
| **Root protection** | `sandbox-fuse` (fuse3) keeps plaintext in a private tmpfs; host processes get EACCES; fixed at container creation |
| **Confidential Box** | `PR_SET_DUMPABLE=0` via shim; `sandbox-init` for `nsenter`/exec/PTY; in MicroVM — inside the guest |
| **Snapshots** | stopped sandbox only: `full`, `incremental`, `native` (btrfs/zfs), **`reflink`** (CoW directory snapshot, instant on btrfs/xfs), `encrypted`; selective recovery with `--path` |
| **`.box`** | plain `SBXBOX0` or encrypted `SBXENC1`; manifest + config + upper/container + snapshots; import with `--name` |
| **Archives** | `tar`, `tar.gz`, `tar.xz`, `7z`; encryption only for `.box` |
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
| `vault` | Confidential Vault | — | — | ✅ | — | ✅ | ✅ |

- **Security:** strict userns, seccomp allowlist, Landlock. **Data:** `maskSecrets` + `antiFingerprint`; `private`/`hardened` also enable nested Wayland, `protect`, private clipboard, pulse-only.
- **Compatibility:** compat seccomp + full GUI. **Virtual:** MicroVM (QEMU/KVM, own kernel, `root.img`, headless).
- **Encrypted:** encrypted container. **Confidential:** container + autoLock + encrypted snapshots + `rootProtection` + `confidential`.

```sh
$CLI presets && $CLI create hardened --preset hardened
$CLI create virtual --preset virtual
$CLI create vault --preset vault --password 's3cret'
$CLI update compat --preset hardened --no-gpu
```

Aliases: `security → hardened`, `privacy → private`, `compat-chromium → compat`, `compat-headless → headless`, `privacy-compat → private-compat`. There is no Firefox preset.

---

## Configuration and storage

```
~/.config/sandbox/
├─ boxes/<name>.json
└─ addons/<name>.json

~/.local/share/sandbox/
├─ daemon.log
├─ microvm/initramfs-*.cpio.gz
└─ boxes/<name>/
   ├─ upper/0/...  work/0/...     # overlayfs
   ├─ overlay/                    # FUSE mount with rootProtection
   ├─ log.txt  audit.log  trace.log  cmdline.rules
   ├─ runtime.json  seccomp.bpf  landlock.conf
   ├─ spoof/                      # fake sysfs/procfs/DMI
   ├─ tls/                        # CA, extension, XPI, runtime-profile
   ├─ vmio/                       # cmdline rules, logs, nft/dns/relay config
   ├─ snapshots/                  # *.tar.gz, *.tar.gz.enc, *.json
   ├─ container/                  # header.json, state.json, data.enc
   └─ microvm/root.img            # ext4 upper for MicroVM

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
- **Data path:** `storagePath` / `--data-dir`; moving works on a stopped sandbox.

---

## Audit

```
./sandbox-audit
  ├─ temporary SANDBOX_HOME=/tmp/sandbox-audit-XXXXXX
  ├─ separate sandboxd + temporary boxes
  ├─ real probes inside + test servers on the host
  └─ report isolated / Not isolated / skipped → cleanup
```

```sh
./sandbox-audit                     # full report
./sandbox-audit --quick             # skip microVM/archives/IPv6/UDP
./sandbox-audit --json              # JSON report
./sandbox-audit --box mybox         # clone of an existing sandbox (read-only config)
./sandbox-audit --box mybox --menu  # what to enable/disable
./sandbox-audit --keep              # keep the temporary directory
```

72 checks: namespaces/seccomp/Landlock/cgroup/privacy, filesystem and encryption, snapshots/images/archives, network/DNS/proxy/UDP, desktop/D-Bus/Wayland, triggers/programs/presets/addons, spoofing (DMI/SMBIOS, CPU, RAM, disks, PCI/GPU/USB, OS, TCP, Wayland monitor), MicroVM (kernel/disk/anti-VM), TLS/UA/Client Hints and TLS fingerprint/JS. In the current environment: **68 isolated, 0 Not isolated, 4 skipped** (native btrfs/zfs, CPUID on AMD, setuid privhelper/nethelper).

Exit codes: `0` — no `Not isolated`; `1` — some found; `2` — startup/argument error.

---

## Limitations

- **Namespace** shares the host kernel; kernel-level isolation is provided only by MicroVM.
- **MicroVM** is headless: no Wayland/X11/GPU/D-Bus/audio; `rootProtection` is not supported; `staticIp` is only `10.0.2.15/24`; ports `<1024` require privhelper. RAM ≥ 2048 MB switches QEMU to `-M pc` automatically (bypasses the microvm bug), no memory limit. LUKS/changes/commit/snapshots require the opt-in layered image mode; file-level `changes` are unavailable for LUKS images.
- **Spoofing:** static binaries bypass the LD_PRELOAD shim (fake mounts still work); exact TCP stack beyond relays, X RandR and native GPU/WebGL strings are not implemented; the Windows preset is an OS-layer cosmetic, not Windows. RDTSC/RDTSCP emulation covers the vDSO (browsers with `rdtsc` no longer crash). CPUID spoofing in the Namespace works on any x86_64: Intel uses CPUID faulting, AMD and others use int3-patching of CPUID instructions with SIGTRAP emulation (dynamic binaries). Managed relays reshape the TCP fingerprint (TTL/MSS/window) per profile; UPower/UDisks2 are answered by fake services from the D-Bus proxy; audio client names are masked.
- **TLS/UA/JS:** real ECH/pinning/mTLS require `bypass`/`fail-open`; Chromium ECH GREASE is ignored; JS patch only applies to Chromium/Helium/Firefox (Firefox XPI/policy are generated, runtime was not tested on a machine with Firefox).
- **slirp4netns:** IPv4-only, fixed IP `10.0.2.100/24`, no `staticIp`/IPv6. **Transparent proxy + TCP hostfwd:** host→box port-forward replies may be intercepted; use `proxyMode=env`/`off`.
- **X11** is unsafe (screenshots/keylogging/shared clipboard); use nested Wayland + `--protect`. **Landlock denylist** enumerates siblings along the deny path; directory listing may remain visible.
- **Confidential Box:** `PR_SET_DUMPABLE=0` applies to dynamic binaries only; a host process with the same UID can still see `/proc` and send signals; in MicroVM it does not protect from host processes.
- **Encryption:** container password is not stored; after a daemon restart the key must be entered again. **Root protection** requires fuse3/libcrypto/gcc; on a daemon crash uncommitted changes are lost.
- **User:** a separate host UID requires `/etc/subuid`/`/etc/subgid` + `newuidmap/newgidmap` + `setfacl`; otherwise it falls back to the host UID; in MicroVM the user is created inside the guest.
- **Package install (namespace):** requires `filesystem.mode=overlay` and the namespace backend; works both as a root console and with `User isolation` (console as uid 1000, `sudo`/`su` switch root ↔ user inside the userns without a password; requires `/etc/subuid`/`/etc/subgid`, `newuidmap`/`newgidmap`, `setfacl`); package changes live in the upper overlay and appear in `changes`/`commit` (committing system paths modifies the host); `sudo`/`su` in this mode are shims, host root is never granted; `/etc/pacman.conf` is patched via bind mount.
- **Strict seccomp / `--disable-userns`:** blocks `mount`/`umount2`/`pivot_root` and nested userns; apps with nested bwrap (GTK/glycin SVG, Firefox/Tor Browser) do not start in this mode — use compat seccomp (`deny`) with userns.
- **Secure erase** is best effort (CoW/SSD); **native snapshots** require btrfs/zfs and permissions; **ports `<1024` / privileged mode** require setuid `sandbox-privhelper`, veth requires `sandbox-nethelper`.

---

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — architecture, RPC, runtime, network, desktop, TUI.
- [`docs/PLAN.md`](docs/PLAN.md) — roadmap and changelog.
- `./sandbox-audit --help`, `bun run cli -- --help` — audit and CLI help.
