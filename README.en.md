**EN** | [RU](README.md)

# Sandbox

[![Demo](1.webp)](1.mp4)

**Isolated sandboxes for Linux.** An app inside a box sees a separate "machine": spoofed hardware, a controlled network, a clean filesystem. All without root, on top of standard kernel mechanisms.

## Features

| | |
|---|---|
| 🧱 **Isolation** | namespaces + seccomp + Landlock + cgroup limits; copy-on-write: changes stay in the box and can be committed to the host |
| 🌐 **Network** | isolated / host / managed — default-deny firewall, DNS policy, HTTP/SOCKS5 proxy, port forwarding |
| 🖥 **Desktop** | Wayland (incl. nested), X11, audio, GPU — only selected sockets; D-Bus filtering, clipboard isolation, screenshot protection |
| 🎭 **Spoofing** | CPU, RAM, DMI/SMBIOS, disks, GPU, monitor, OS (Ubuntu/Windows/Android/…), CPUID, RDTSC, TCP fingerprint |
| 🌍 **Browser** | TLS/HTTP2 fingerprint (JA3/JA4), User-Agent/Client Hints, JS (navigator/WebGL) — Chrome/Edge/Firefox/Android profiles |
| 🔐 **Data** | encrypted container (AES-256-GCM), snapshots (CoW/incremental/encrypted), `.box` images, secure erase |
| 🚀 **MicroVM** | separate guest kernel on QEMU/KVM — a kernel-level boundary |
| ⌨️ **Control** | TUI with a built-in terminal, CLI, JSON-RPC daemon, presets, addons, triggers |

## Two backends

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
| Kernel | shared with host | separate (KVM) |
| Boundary | syscall level | kernel level |
| GUI | Wayland/X11/GPU/audio | headless |
| Spoofing | fake fs + LD_PRELOAD | same + CPUID/SMBIOS/TSC via QEMU |
| Start time | instant | seconds |

Presets: `hardened`, `security-only`, `private`, `compat`, `virtual` (=MicroVM), `vault` (encryption) — `$CLI presets` prints the comparison matrix.

## Quick start

```sh
# Arch Linux (example)
sudo pacman -S --needed bubblewrap passt nftables util-linux tar gcc dbus fuse3
curl -fsSL https://bun.sh/install | bash     # Bun 1.3.14+

cd Sandbox && bun install && bun run typecheck
bun run tui                # TUI — starts the daemon automatically
bun run cli -- list        # CLI
./sandbox-audit            # audit your protection: 72 checks
```

| Dependencies | |
|---|---|
| Required | bubblewrap 0.9+, passt, nftables, util-linux, tar, gcc, libdbus, fuse3 |
| MicroVM | QEMU/KVM, guest kernel, zstd, e2fsprogs |
| Optional | slirp4netns, btrfs/zfs (native snapshots), wlroots 0.20 (nested Wayland), Go 1.24 (TLS helper rebuild) |

```sh
# optional setuid helpers: veth/tap networking and ports <1024
gcc -O2 -o packages/daemon/bin/sandbox-nethelper packages/daemon/native/sandbox-nethelper.c
sudo install -o root -g root -m 4755 packages/daemon/bin/sandbox-nethelper /usr/local/libexec/sandbox-nethelper
# same for packages/daemon/native/sandbox-privhelper.c
```

## TUI

```
┌──────────────┬────────────────────────────────────────────┐
│ Sandboxes    │ Card: Isolation · Runtime · Network        │
│ ▸ demo       ├────────────────────────────────────────────┤
│ ▸ win        │ Preview: [ log ] [ files ] [ net ]         │
└──────────────┴────────────────────────────────────────────┘
```

| Key | Action |
|---|---|
| `↑/↓` `Enter` | select, expand setting groups |
| `Tab` | log / files / net tabs (table ↔ graph — `g`) |
| `r` / `s` / `c` | start / stop / run command |
| `t` | built-in PTY terminal (`F10` to detach) |
| `S` / `e` / `n` / `d` | snapshots / edit / new / delete |
| `p` / `Ctrl+F` / `?` / `q` | presets / search / help / quit |

## CLI

```sh
CLI="bun run cli --"

$CLI create demo --net --no-gui          # box with managed networking
$CLI start demo
$CLI exec demo -- 'id; uname -a'
$CLI changes demo && $CLI commit demo    # diff vs host → commit

# profile examples
$CLI create web --net --rules "allow 0.0.0.0/0 443 tcp" --dns-mode allow --dns-allow example.com
$CLI create win --microvm --net --spoof --spoof-os-preset windows --spoof-browser
$CLI create secret --preset vault --password 's3cret'
$CLI snapshot create demo --incremental
$CLI export demo demo.box --encrypt --password 'img-pw'
```

## How it works

**Isolation** — ro `/` + overlay (writes stay in the box), seccomp deny/allowlist, Landlock paths and ports, cgroup limits, privacy masks (`~/.ssh`, machine-id, MAC/IP), confidential mode.

**Network** — `isolated` (no network) / `host` / `managed` (nftables default-deny + rules + DNS allow/deny + proxy + ports); backends `pasta` (default), `slirp4netns`, `veth`, `tap`.

**Desktop** — toggles `wayland / x11 / audio / gpu / dbus`; the D-Bus proxy blocks secrets/keyring/portals, `protect` denies screenshots and input capture, clipboard `host/private/none`.

**Spoofing** — seed-based hardware model + OS/hardware presets; in the browser — TLS/HTTP2 and JS spoofing via a per-box CA and a uTLS profile; anti-VM in MicroVM.

**Data** — encrypted container with auto-lock, snapshots (incl. CoW reflink and incremental chains) with selective restore, `.box` images, secure erase.

## Limitations

- Namespace shares the host kernel; a full (kernel-level) boundary requires MicroVM.
- MicroVM is headless; RAM ≥ 2 GB automatically switches the QEMU machine type.
- Static binaries: spoofing is limited (uname/sysinfo/statfs/opens via the seccomp user-notif supervisor, CPUID via ptrace) — the LD_PRELOAD shim can't see them.
- Monitor spoofing does not change the current resolution — apps draw on the real screen.
- Exact TCP stack (beyond relays) and native GPU/WebGL strings are not spoofed.
- JS patch — Chromium/Firefox only; ECH/pinning/mTLS sites — via `bypass`/`fail-open`.
- X11 is unsafe (clipboard/screenshots) — use nested Wayland + `protect`.

## Documentation

- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — architecture: components, network, spoofing, RPC, native helpers.
- [`docs/PLAN.md`](docs/PLAN.md) — plan and changelog.
- `./sandbox-audit --help`, `bun run cli -- --help` — help.
