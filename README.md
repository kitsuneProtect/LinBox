# Sandbox

Linux-native process isolation manager with an OpenCode-style TUI.

**Status:** MVP+ — namespaces, overlayfs copy-on-write, GUI sockets (Wayland/X11/audio), seccomp + Landlock + no nested userns + cap drop, privacy masking + anti-fingerprinting (machine-id/passwd/MAC/IP), cgroup v2 limits, managed networking (pasta / slirp4netns / veth), nftables policy, DNS filter/cache, fail-closed HTTP/SOCKS5 proxy with IPv6 and UDP, recovery/commit, encrypted containers (password, lock/unlock, master-key backup, auto-lock), full/incremental/native btrfs+zfs and encrypted snapshots, `.box` images, RAM-disk data paths, secure erase, filtering D-Bus proxy, desktop protection with nested Wayland compositor, clipboard isolation, RPC event stream, built-in PTY terminal, triggers, force/start rules, compatibility templates and presets, Ctrl+F search, tar/tar.gz/tar.xz/7z archives, portable mode, addons, privileged port/UID helper, optional KVM microVM backend (QEMU microvm machine with its own guest kernel), CLI and TUI.

## Architecture

```
TUI (OpenTUI + SolidJS)   CLI (sandbox)
            \               /
         Unix socket · JSON-RPC (NDJSON)
                     |
                 sandboxd
                     |
   bwrap + overlayfs + namespaces  |  QEMU/KVM microVM (isolation.backend="microvm")
                     |                              |
             [ sandboxed process ]       [ guest kernel + process ]
```

- `packages/daemon` — `sandboxd`: box registry, state, bwrap runtime, logs.
- `packages/client` — JSON-RPC client and daemon autostart.
- `packages/cli` — `sandbox` command line.
- `packages/tui` — OpenCode-style TUI built with `@opentui/solid`.
- `packages/shared` — shared types and defaults.
- `scripts/sandbox-audit.ts` + `./sandbox-audit` — standalone console security audit (PEAS-style).
- `docs/ARCHITECTURE.md` — architecture and RPC reference.

## Dependencies

### Required

- **Linux** with unprivileged user namespaces and overlayfs in user namespaces (kernel 5.11+);
  Landlock support is used when enabled (ABI >= 4 for TCP port rules; built into modern kernels).
- **Bun** 1.4.x (OpenTUI requires Bun >= 1.3.14).
- **bubblewrap** (`bwrap`) 0.9+ with `--overlay` support (tested with 0.13).
- **passt** (`pasta`) — preferred rootless user-mode networking backend for managed per-box netns
  (`network.mode = "managed"`, the default for `--net`); not needed for `host`/`isolated` modes.
  The daemon can fall back to `slirp4netns` if `pasta` is missing.
- **util-linux**: `nsenter` and `setpriv` (commands in an already running box).
- **nftables** (`nft`) and kernel NFQUEUE (`nfnetlink_queue`, usually available) — managed firewall,
  DNS redirect, transparent TCP redirect and UDP proxy queue.
- **tar** (GNU tar, incremental `--listed-incremental` support) — full/incremental snapshots, `.box` images.
- **Bun crypto** — encrypted containers and encrypted snapshots use built-in AES-256-GCM + scrypt
  (`node:crypto`); no `gocryptfs`/`openssl` binary is required.
- **gcc** and libc headers — build the native helpers automatically on first use:
  LD_PRELOAD audit/trace shim (`sandbox-audit.c`), `sandbox-launcher` (Landlock + RLIMIT),
  `sandbox-transproxy` (transparent TCP/UDP proxy), `sandbox-nethelper` (optional veth backend),
  `sandbox-dbusproxy` (filtering D-Bus proxy) and `sandbox-wayland-comp` (nested Wayland compositor).
- **libdbus-1 headers/libs** (`dbus` / `libdbus-1-dev`) — build `sandbox-dbusproxy`, used by default
  when `gui.dbus = true` (`gui.dbusFilter = true`). Without it, use `--no-dbus-filter` or disable D-Bus.
- **cgroup v2** mounted at `/sys/fs/cgroup` with delegated controllers — optional, used for
  memory / PID / CPU limits. On systemd systems the user session normally provides `app.slice`;
  without cgroup v2 boxes still run, limits are skipped.

### Optional

- **slirp4netns** — fallback managed-network backend (`network.backend = "slirp4netns"` or when
  `pasta` is not installed). Guest IP is fixed at `10.0.2.100/24`, gateway `10.0.2.2`; IPv6 and
  `staticIp` are not supported by this backend. TCP/UDP port forwarding uses its API socket.
- **veth/bridge helper** — optional privileged backend (`network.backend = "veth"`) for real
  veth pairs attached to a host bridge (`sandbox0`), with IPv4/IPv6 gateway, masquerade and
  host port forwarding. Build `packages/daemon/native/sandbox-nethelper.c` and install it
  root-owned setuid (or set `SANDBOX_NETHELPER` to a privileged wrapper):
  ```sh
  gcc -O2 -o packages/daemon/bin/sandbox-nethelper packages/daemon/native/sandbox-nethelper.c
  sudo install -o root -g root -m 4755 packages/daemon/bin/sandbox-nethelper /usr/local/libexec/sandbox-nethelper
  ```
  The helper validates all arguments, only accepts `sandboxN` bridges and `sbx<hash>`/`sbxp<hash>`/
  `sbxv<hash>` names derived from the box name, and refuses to touch namespaces of other users.
  `SANDBOX_VETH_BRIDGE` overrides the bridge name (must match `sandbox[0-9]{0,2}`).
- **wlroots 0.20 + wayland-server/client + xkbcommon headers** (`wlroots0.20 wayland wayland-protocols
  libxkbcommon` on Arch, `libwlroots-0.20-dev libwayland-dev libxkbcommon-dev` on Debian/Ubuntu where
  available) — build `sandbox-wayland-comp` for the nested Wayland compositor. Required when
  `gui.nestedWayland`, `gui.protect` or `gui.clipboard != "host"` with Wayland enabled; host
  compositor must be Wayland (Hyprland/Sway/etc.).
- **btrfs-progs** (`btrfs`) or **ZFS** (`zfs`) — optional native snapshots
  (`snapshot create --native`). btrfs requires the box `upper` directory to be a btrfs subvolume
  and `CAP_SYS_ADMIN` (root/privileged helper); zfs requires snapshot permission on the dataset.
  Without privileges use incremental tar snapshots (`--incremental`).
- **bsdtar** (libarchive, usually in `libarchive` / `bsdtar`) or **7z/7zz/7za** — optional, needed for
  `.7z` archive export/import (`tar`, `tar.gz`, `tar.xz` use GNU tar). `bsdtar` also works for 7z.
- **sandbox-privhelper** — optional setuid-root helper for privileged host ports (<1024) and
  privileged mode. Build `packages/daemon/native/sandbox-privhelper.c` and install it setuid root
  (a polkit policy example is in `packaging/polkit/org.sandbox.privhelper.policy`):
  ```sh
  gcc -O2 -o packages/daemon/bin/sandbox-privhelper packages/daemon/native/sandbox-privhelper.c
  sudo install -o root -g root -m 4755 packages/daemon/bin/sandbox-privhelper /usr/local/libexec/sandbox-privhelper
  # optional polkit action:
  sudo install -Dm644 packaging/polkit/org.sandbox.privhelper.policy /usr/share/polkit-1/actions/org.sandbox.privhelper.policy
  ```
  `SANDBOX_PRIVHELPER` overrides the helper path. `sandbox-nethelper` (above) is still used for
  `network.backend=veth`; `sandbox privileged` reports both helpers.
- **KVM microVM backend** (optional, per-box `isolation.backend = "microvm"`): a separate guest
  kernel isolated by hardware virtualization (QEMU `microvm` machine + KVM), independent of the
  host kernel. Requirements:
  - **QEMU** (`qemu-system-x86_64`, QEMU >= 5.1 for `-M microvm`; Arch `qemu-system-x86`,
    Debian/Ubuntu `qemu-system-x86`) and `/dev/kvm` accessible to the user;
  - a Linux guest kernel image: auto-detected from `/usr/lib/modules/$(uname -r)/vmlinuz`
    (fallback: newest `/usr/lib/modules/*/vmlinuz`), or set `SANDBOX_VM_KERNEL` /
    `isolation.microvm.kernel`. Matching modules are taken from the same modules directory
    (override with `SANDBOX_VM_MODULES`); the initramfs builder needs **zstd** to decompress
    `.ko.zst` modules and `gcc` with static libc to build `sandbox-vm-init`;
  - **e2fsprogs** (`mkfs.ext4`) for the persistent ext4 upper disk image in overlay mode;
  - `SANDBOX_QEMU` overrides the QEMU binary path (also useful for wrappers). `sandbox microvm`
    / RPC `microvm.status` reports whether QEMU, KVM, kernel and agent are available.
  The guest kernel, static initramfs and modules are prepared automatically and cached in
  `<dataDir>/microvm/initramfs-*.cpio.gz`; the first start compiles the static init agent into
  `packages/daemon/bin/sandbox-vm-init`.
- **Clipboard**: `wl-clipboard` (`wl-copy`) for Wayland or `xclip` for X11; without them the TUI
  falls back to OSC 52 or a clipboard file.
- **Desktop integration** for GUI boxes: Wayland or X11 socket, PipeWire/PulseAudio,
  `/dev/dri/renderD*`, session D-Bus — only bound when enabled in the box config.

## Installation

1. Install system packages.

   Arch Linux:
   ```sh
   sudo pacman -S --needed bubblewrap passt gcc util-linux tar wl-clipboard dbus wlroots0.20 wayland-protocols libxkbcommon
   # optional microVM backend:
   sudo pacman -S --needed qemu-system-x86 zstd e2fsprogs
   ```

   Debian / Ubuntu:
   ```sh
   sudo apt update
   sudo apt install -y bubblewrap passt gcc libc6-dev util-linux tar wl-clipboard libdbus-1-dev libwayland-dev libxkbcommon-dev
   # optional microVM backend:
   sudo apt install -y qemu-system-x86 zstd e2fsprogs
   ```

   Fedora:
   ```sh
   sudo dnf install -y bubblewrap passt gcc glibc-devel util-linux tar wl-clipboard dbus-devel wayland-devel libxkbcommon-devel
   ```

   `wl-clipboard` is optional; install `xclip` instead if you use X11. Install `slirp4netns`
   as well if you want a fallback backend (`sudo pacman -S slirp4netns` / `sudo apt install slirp4netns`).

2. Install Bun (if it is not installed yet):
   ```sh
   curl -fsSL https://bun.sh/install | bash
   export PATH="$HOME/.bun/bin:$PATH"
   bun --version
   ```
   On Arch Linux you can also use `sudo pacman -S bun`.

3. Clone the repository and install JavaScript dependencies:
   ```sh
   git clone <repository-url> sandbox
   cd sandbox
   bun install
   ```

4. Verify the environment:
   ```sh
   bwrap --version
   pasta --version
   slirp4netns --version   # optional fallback
   nft --version
   nsenter --version
   setpriv --version
   gcc --version
   tar --version
   bun run typecheck
   ```
   Check that user namespaces and bubblewrap work:
   ```sh
   bwrap --unshare-all --unshare-user --ro-bind / / --proc /proc --dev /dev true
   ```
   If this fails with `EPERM`, enable unprivileged user namespaces in the kernel or distro
   settings. Check cgroup v2 (optional):
   ```sh
   stat -fc %T /sys/fs/cgroup   # should print cgroup2fs
   ```

5. Prebuild the audit/trace shim (optional — the daemon builds it automatically on first use):
   ```sh
   mkdir -p packages/daemon/bin
   gcc -shared -fPIC -O2 -o packages/daemon/bin/libsandbox-audit.so \
     packages/daemon/native/sandbox-audit.c -ldl
   ```

6. Start the TUI or CLI (do not run as root; the daemon starts automatically):
   ```sh
   bun run tui
   # or
   bun run cli -- list
   ```

## Run

```sh
bun run tui        # OpenCode-style TUI (starts sandboxd automatically)
bun run cli -- list
```

Or use the CLI directly:

```sh
bun run packages/cli/src/index.ts create demo --net
bun run packages/cli/src/index.ts start demo
bun run packages/cli/src/index.ts logs demo --lines 50
bun run packages/cli/src/index.ts stop demo
bun run packages/cli/src/index.ts exec demo -- 'cat /etc/os-release'
bun run packages/cli/src/index.ts changes demo
bun run packages/cli/src/index.ts commit demo
bun run packages/cli/src/index.ts snapshot create demo
bun run packages/cli/src/index.ts snapshots demo
```

Encrypted containers, snapshots, `.box` images and cleanup:

```sh
# encrypted container (ImBox analog): password, auto-lock on stop/exit, master-key backup
bun run packages/cli/src/index.ts create vault --encrypt --password 's3cret' --no-gui
bun run packages/cli/src/index.ts start vault                 # key is loaded after create/unlock
bun run packages/cli/src/index.ts stop vault                  # auto-locks: upper -> container/data.enc
SANDBOX_CONTAINER_PASSWORD='s3cret' bun run packages/cli/src/index.ts start vault
bun run packages/cli/src/index.ts container vault status
bun run packages/cli/src/index.ts container vault unlock --password 's3cret'
bun run packages/cli/src/index.ts container vault lock
bun run packages/cli/src/index.ts container vault backup-key --password 's3cret' --out vault-recovery.json

# snapshots: full / incremental / native (btrfs/zfs) / encrypted, selective recovery
bun run packages/cli/src/index.ts snapshot create demo
bun run packages/cli/src/index.ts snapshot create demo --incremental
bun run packages/cli/src/index.ts snapshot create demo --native
bun run packages/cli/src/index.ts snapshot create demo --encrypt --password 'snap-pw'
bun run packages/cli/src/index.ts snapshot files demo <id> [--password 'snap-pw']
bun run packages/cli/src/index.ts snapshot restore demo <id> [--path 0/home/user/file] [--password 'snap-pw']
bun run packages/cli/src/index.ts snapshot delete demo <id>

# triggers, programs, presets, archives, portable mode, addons, privileged helper
bun run packages/cli/src/index.ts create hooked --no-gui \
  --trigger-init "echo init >> ~/trig.log" --trigger-start "notify-send 'box started'" \
  --trigger-stop "echo stopped >> ~/trig.log" --trigger-exit "echo exited >> ~/trig.log" \
  --trigger-recovery "git -C ~/backup commit -am recovery"
bun run packages/cli/src/index.ts create work --force-programs "firefox,code" --start-programs "xterm"
bun run packages/cli/src/index.ts launch -- firefox --new-window   # matches force rule, runs in its box
bun run packages/cli/src/index.ts presets
bun run packages/cli/src/index.ts create private --preset privacy
bun run packages/cli/src/index.ts update private --preset security --x11
bun run packages/cli/src/index.ts addons
bun run packages/cli/src/index.ts addon apply demo privacy-hardened
bun run packages/cli/src/index.ts archive export demo demo.tar.gz --snapshots
bun run packages/cli/src/index.ts archive import demo.tar.gz --name demo-copy
bun run packages/cli/src/index.ts --portable /media/usb/sandbox list   # SANDBOX_HOME also works
bun run packages/cli/src/index.ts privileged
bun run packages/cli/src/index.ts create webpriv --net --ports 80:8080 --privileged

# optional KVM microVM backend: separate guest kernel per box
bun run packages/cli/src/index.ts microvm                      # QEMU/KVM/kernel/agent diagnostics
bun run packages/cli/src/index.ts create vmbox --microvm --no-gui --no-audit --vm-cpus 2 --vm-memory 1024 --vm-disk 2048
bun run packages/cli/src/index.ts create vmweb --microvm --no-gui --net --ports 8080:80 --no-audit   # user-mode NAT + hostfwd
bun run packages/cli/src/index.ts start vmbox
bun run packages/cli/src/index.ts exec vmbox -- 'uname -r; id; cat /proc/cmdline'   # runs inside guest kernel
bun run packages/cli/src/index.ts update vmbox --isolation namespace                  # back to bwrap namespaces
bun run packages/cli/src/index.ts update vmbox --isolation microvm --vm-memory 2048 --vm-kernel /path/to/vmlinuz
bun run packages/cli/src/index.ts stop vmbox

# secure erase, RAM disk, portable .box images
bun run packages/cli/src/index.ts erase demo --snapshots --logs
bun run packages/cli/src/index.ts create scratch --ram-disk --no-gui
bun run packages/cli/src/index.ts update scratch --no-ram-disk   # migrates data to disk while stopped
bun run packages/cli/src/index.ts export demo demo.box [--snapshots] [--encrypt --password 'img-pw']
bun run packages/cli/src/index.ts import demo.box --name demo-copy [--password 'img-pw']
```

## Security audit (`sandbox-audit`)

A standalone PEAS-style console audit tool verifies the protection features end-to-end
and prints a compact `isolated` / `Not isolated` report with `where` and `how` details for
each check:

```sh
./sandbox-audit                  # full colored report (temporary portable instance)
bun run audit --no-color         # same via package.json script
./sandbox-audit --quick          # skip slow checks (microVM, archives, UDP proxy)
./sandbox-audit --json           # machine-readable JSON (good for CI)
./sandbox-audit --keep           # keep temporary portable home for inspection
./sandbox-audit --workdir DIR    # use a specific portable SANDBOX_HOME
./sandbox-audit --box mybox      # audit protections of an existing configured box
./sandbox-audit --box mybox --menu   # interactive "what to enable/disable" menu
SANDBOX_HOME=/media/usb/sbx ./sandbox-audit --box mybox   # box from a portable instance
```

`--menu` opens an interactive terminal menu **«Регулировка защит: что включить / выключить»**
(↑/↓ or j/k — выбор, PgUp/PgDn — страница, `f`/Tab — фильтр `Not isolated → isolated →
skipped → all`, `q`/Esc — выход). For every check it shows the current status, config
setting, exact `sandbox update <box> ...` command to enable and disable it, and the TUI
path (e.g. `e → Hardening → Landlock`). In `--box` mode the normal report also prints a
compact «Регулировка» section listing what to enable (currently `Not isolated`) and what
to disable (currently `isolated`); without `--box` the menu prints the same list
statically when stdout/stdin is not a TTY. The menu only explains/shows commands and
never edits the box config itself.

`--box NAME` reads `<configDir>/boxes/NAME.json` **read-only**, builds a temporary
safe clone with the same protection settings (`overlayPaths` redirected to a temp dir;
`storagePath`, `ramDisk`, `command`, host `triggers` and `programs` isolated for safety)
and runs the checks against the actual configuration of that box. Enabled protections
are verified dynamically; protections disabled in the box config are reported as
`Not isolated` with the reason (e.g. `security.landlock.enabled=false`), and the original
box config/data and daemon are never modified. The full capability matrix without
`--box` still tests every feature using purpose-built temporary boxes.

It creates its own temporary portable Sandbox home/daemon and temporary boxes, so the
real boxes and running daemon are never touched; everything is removed on exit. The
audit covers namespaces, `no_new_privs`/cap drop, seccomp deny/allowlist (including concrete
syscall probes: `ptrace(PTRACE_TRACEME)` allowed in compat and blocked in strict/allowlist,
plus a dangerous-syscall matrix `mount`, `keyctl`, `bpf`, `userfaultfd`, `io_uring_setup`,
`perf_event_open` returning `EPERM` vs the host baseline `EFAULT/EINVAL/ENOTSUP`),
strict userns (`unshare` blocked), root/capability safety, setuid/`sudo` non-elevation,
file capabilities (a `getcap`-capped binary runs with `CapEff=0`), root-pretense package
manager probes (`pacman -Sw iana-etc` / `apt-get -s install` as uid 0 inside userns: host
package DB/cache and `/usr/local/bin` marker never change), Landlock paths and TCP ports,
RLIMIT_AS, cgroup v2 limits, audit/trace shim, privacy masks/anti-fingerprinting,
overlay/ephemeral/readonly, changes/commit, custom data path,
RAM disk, encrypted container, full/incremental/selective/encrypted snapshots, `.box`
and tar/7z archives, secure erase, isolated/managed network, nftables allow/deny, DNS
policy (including actual allow/deny DNS lookups for `--box` configs), TCP and UDP port
forwarding, incoming default-deny, static IP/MAC, proxy env/transparent fail-closed,
real IPv6 transparent proxy (`[::1]` proxy endpoint → gateway6, IPv6 `CONNECT` via
`IP6T_SO_ORIGINAL_DST`), SOCKS5 UDP, nested Wayland, filtered D-Bus/secrets deny,
`protect` (screenshots/keylogging), audio policy, triggers, programs/force rules, presets,
addons, microVM (QEMU/KVM) and the privileged helpers. Missing optional dependencies
(QEMU, setuid helpers, btrfs/zfs) are shown as `skipped` with the reason; the exit code
is `1` if any check is `Not isolated`, `0` otherwise.

TUI keys: `Ctrl+F` opens search — box search in the main view (name/description/config) and
settings search in the new/edit forms (matches labels/groups/values, expands the containing groups
and jumps to the field); `n` new (filesystem/network/GUI/hardening/proxy, RAM disk, encrypted container, desktop protection), `e` edit selected sandbox settings,
`r` start (prompts for the container password when the encrypted container is locked/keyless), `s` stop, `c` run command (joins a running box via nsenter), `t` opens the built-in PTY terminal in a running sandbox (`F10` or `Ctrl+]` detaches; ANSI colors, alt-screen, cursor keys, paste and `Ctrl+C` are forwarded; terminal emulator in `packages/tui/src/terminal.ts`), `S` opens Snapshots & Container (create full/incremental/native/encrypted snapshots, restore, file list with Space-selection for selective recovery, delete, unlock/lock container, backup master key), `Tab`/`Shift+Tab` switches
the bottom preview panel between clickable `log` / `files` / `net` tabs. Sidebar shows a live
process tree under each running sandbox (box → child processes with name and UID, nested
recursively via `boxes.processes`). In all tabs:
`Shift+↑`/`Shift+↓` scroll one line, `PgUp`/`PgDn` scroll by page, `Home`/`End` jump to
top/bottom, mouse wheel scrolls the panel; `y` copies the active tab. In `files` / `net`:
`g` toggles table ↔ graph, `Shift+C` commits changed files to host (`files` tab). `l` opens full logs.
Edit/new forms are compact hierarchical menus with automatic row scrolling for long groups:
basic fields stay at the top (Name, Description, Command, Hostname, Work dir, Data dir, RAM disk,
Encrypt, Auto-lock, Encrypt snapshots, Filesystem, `Preset` row), and related options are
collapsed into expandable groups (`Network`, `Desktop`, `Protect`, `Hardening`, `Privacy`,
`Triggers`, `Programs`, `Privileged`, `Isolation`, `Audit`, `Limits` in both new and edit) with
live summaries; `Tab/↑↓` moves, `Enter`/`→` expands a group, `←` collapses it.
- `Network`: enabled, mode (`isolated`/`host`/`managed`), backend, proxy + proxy mode, DNS
  enabled/mode (`any`/`allow`/`deny`)/allow/deny/servers, firewall rules
  (`allow 0.0.0.0/0 443 tcp; deny ...`), port forwards (`8080:80, 5353:53/udp`), static IP/MAC,
  incoming (`deny`/`allow`).
- `Desktop`: Wayland/X11/audio/GPU/D-Bus; `Protect`: Portal deny preset, D-Bus filter,
  D-Bus allow/deny lists, Nested WL, Clipboard (`host`/`private`/`none`), Pulse only.
- `Hardening`: Strict, Seccomp, Seccomp mode, Drop caps, Landlock + mode
  (`denylist`/`allowlist`), allow/deny paths, access (`read`/`write`/`full`), Landlock net,
  connect ports, bind ports.
- `Privacy`: Mask secrets, Mask paths, Anti-fingerprint master and per-part FP toggles
  (`machine-id`, `passwd`, `MAC`, `IP`).
- `Triggers`: Init/Start/Stop/Exit/Recovery commands (` ;; ` separated) and timeout ms.
- `Programs`: Force/Start rules; `Privileged`: enabled/UID/GID; `Isolation`: backend
  (`namespace`/`microvm`), vCPUs, memory, disk, kernel; `Audit`: audit/trace.
- `Limits`: memory MB, PIDs max, CPU %, process memory MB, memory high MB, swap max MB,
  CPU weight, IO weight, IO max, cpuset CPUs, cpuset memory nodes.
- Edit form also allows enabling/disabling the encrypted container (password prompt when
  enabling), auto-lock, and encrypt-snapshots. All of these settings are also available via
  CLI flags/JSON/RPC. The Isolation card in the main view shows the active backend; with
  `microvm` network is shown as `user-net (NAT)` or `isolated (no NIC)`.
The TUI receives live data from the daemon **event stream** (`events.subscribe`/`events.setFilter`
pushing `tick` notifications with boxes, process trees and the active preview) — there is no
polling timer in the TUI; on disconnect it reconnects automatically.
`net` table shows live connections + trace events; graph is app → endpoint boxes with labelled
edges and shared endpoints. `files` table shows changes or trace activities; graph is provenance
`process chain → file` (create/modify/delete/rename/read/exec, shared files, parent→child chain).
`trace: true` (separate per-box toggle, default off) enables extended tracing via the same
  LD_PRELOAD shim into `trace.log`; its data is shown inside the existing **files** and **net** tabs
  (no separate trace viewer): files table/graph gets `read`/`exec` and traced write events, net
  table/graph gets historical `dns`/`connect`/`listen`/`accept`/`sendto`/`recvfrom` events (marked `~`/`+N trace`).
  Collected: all file opens (read + write, flags), `fopen`, rename/unlink/mkdir/rmdir/symlink/link,
  `socket`/`bind`/`connect`/`listen`/`accept`/`sendto`/`recvfrom` (IPv4/IPv6/Unix), DNS `getaddrinfo`,
  `execve` (path + argv). Enable in TUI form (`Trace` toggle) or CLI `--trace`; takes effect on next start.
  When `trace=false` there is no trace logging/hook work; set `Audit=false` / `--no-audit` as well to drop
  the LD_PRELOAD shim completely (useful if a process complains about hooks). CLI: `sandbox trace <name> [--lines N] [--clear]`
  still available for raw JSONL. Limitation: only libc-mediated calls of dynamically linked programs are traced.
- Attribution uses the LD_PRELOAD audit shim (`audit: true` by default; static binaries fall back to
  `overlay (no audit)` entries from upperdir). CLI: `sandbox filegraph <name>`.
Also: `d` delete, `y` copy active tab / last error (or selection), `?` help, `q` quit. Mouse drag selects text (highlighted)
and copies it on release; `Ctrl+Shift+C`, `Ctrl+C`, `Super+C`, `Ctrl+Insert` or `y` also copy the
selection (wl-copy → xclip → OSC 52 → file fallback). `Esc` clears the selection.

## What is isolated now

- user, pid, ipc, uts, mount namespaces via `bwrap --unshare-all`; host `/run/user/<uid>` hidden
- filesystem: host root read-only + overlayfs (`$HOME` by default) with persistent upperdir per box
- **kernel boundary (optional)**: `isolation.backend = "microvm"` (`--microvm` / `--isolation microvm`)
  launches the box command in a KVM microVM (QEMU `microvm` machine) with its own guest Linux
  kernel instead of the host kernel. Host root is shared read-only via virtio-9p and overlaid
  inside the guest with a persistent ext4 disk image (`<box>/microvm/root.img`; `ephemeral` uses a
  tmpfs upper, `readonly` bind-mounts the host root read-only). The box is still managed by the
  same daemon: start/stop, `exec`/`spawn`/PTY, `programs.start`, triggers, logs, and export/import
  work through a virtio-serial control channel (`sandbox-vm-init` guest agent). Sandbox's own
  data/config/box directories are hidden with tmpfs mounts; `privacy.maskSecrets`/`maskPaths` and
  `fingerprint.machineId` are applied inside the guest.
  Current microVM limitations: **headless** (host Wayland/X11/GPU/D-Bus/audio sockets are not passed
  through); guest networking is `isolated` (no NIC) or QEMU user-mode NAT (`host`/`managed`,
  guest `10.0.2.15/24`, gateway `10.0.2.2`, DNS `10.0.2.3`, host port forwards via `hostfwd`,
  env proxy only; nftables rules, custom DNS policy, transparent proxy, static IP other than
  `10.0.2.15`, `incoming=allow` and host ports `<1024` are rejected; QEMU user-net can reach host
  services via `10.0.2.2`); encryption/container is rejected; host-side `changes`/`commit` and tar
  snapshots do not cover the microVM disk image; `seccomp`/Landlock/audit/trace/`overlayPaths`/
  `rwPaths`/`roPaths` are namespace-backend features (the microVM itself is the kernel boundary).
  Requires QEMU/KVM as described in Dependencies.
- network: `network.mode` = `isolated` (private netns, default when network is off),
  `host` (shared host netns, legacy `--share-net`), or `managed` (per-box netns, default
  for `--net`). Managed backend is selected by `network.backend` / `--net-backend`:
  - `auto` (default) — `pasta` if installed, otherwise `slirp4netns`;
  - `pasta` — rootless pasta netns with IPv4 + IPv6 addresses/gateways (e.g. `10.0.2.x/24`,
    `fd00:2::x/64`), static IP/MAC and port forwards;
  - `slirp4netns` — rootless fallback via `unshare` + `slirp4netns` API socket (IPv4 only,
    fixed guest IP `10.0.2.100/24`, TCP/UDP port forwards via `add_hostfwd`);
  - `veth` — optional privileged `sandbox-nethelper` creates a veth pair into the box netns
    attached to bridge `sandbox0`, configures IPv4/IPv6 gateways, masquerade and a per-box nft
    table; host port forwards are served by user-space TCP/UDP relays.
  Managed mode adds an nftables filter with default-deny egress, ordered allow/deny
  IP/CIDR/port/protocol rules with counters, incoming deny except published ports, DNS
  allow/deny policy via a per-box resolver (IPv4 and IPv6 loopback), static IP/MAC
  (`--static-ip`, `--static-mac`), host→box port forwarding (`--ports 8080:80[/tcp|udp]`),
  and fail-closed proxy modes: `env`, `transparent` or `both`.
  - `transparent`/`both`: TCP is redirected (IPv4 and IPv6) to `sandbox-transproxy`, which speaks
    HTTP CONNECT or SOCKS5 and enforces ordered rules; IPv6 NDP is allowed so IPv6 proxy
    endpoints and direct IPv6 rules work.
  - UDP: with a `socks5://` proxy, outbound UDP (IPv4/IPv6) is queued via NFQUEUE and relayed
    through SOCKS5 UDP ASSOCIATE, with replies injected from transparent source sockets.
    HTTP proxies have no UDP support, so UDP stays blocked (fail-closed) with `http://` proxies.
  - Proxy hostnames/loopback are rewritten to the netns gateway (IPv4 and IPv6 gateways);
    proxy URLs in env mode use the rewritten address.
  CLI examples:
  ```sh
  bun run packages/cli/src/index.ts create web --net \
    --rules "allow 0.0.0.0/0 443 tcp" --dns-mode allow --dns-allow example.com \
    --ports 8080:80 --proxy socks5://127.0.0.1:9050 --proxy-mode transparent
  bun run packages/cli/src/index.ts create legacy --net --net-backend slirp4netns
  bun run packages/cli/src/index.ts create routed --net --net-backend veth
  bun run packages/cli/src/index.ts create secured --protect   # nested Wayland, no X11, filtered D-Bus, pulse audio, private clipboard
  bun run packages/cli/src/index.ts update secured --clipboard private --audio-policy pulse
  bun run packages/cli/src/index.ts update secured --dbus-allow org.example.App --dbus-deny org.example.Bad
  bun run packages/cli/src/index.ts network web          # mode/backend, identity, proxy, DNS stats, nft
  bun run packages/cli/src/index.ts network web --reset  # reset cached DNS statistics
  ```
  DNS statistics are cached in memory, persisted to `<box>/dns-stats.json` (survive daemon
  restarts), include `cacheHits`/`cacheMisses` from the TTL-aware DNS response cache (512 entries,
  TTL capped at 1h, negative cache 30s), and can be reset via `sandbox network <name> --reset`
  (RPC `boxes.resetDnsStats`).
- RPC event stream (`events.subscribe` + `events.setFilter`, notifications `{event:"tick", data:{boxes, processes, preview, ts}}`):
  the TUI receives boxes, process trees and active preview (log/files/net) pushed by the daemon;
  no client-side polling interval. `openEventStream()` in `packages/client`.
- Commands started in an already running box (`exec`/`spawn`/PTY via `nsenter`) also enter the box
  cgroup namespace and, with `dropCaps`, drop capabilities via `sandbox-launcher --drop-caps`
  (important inside nested pasta/slirp user namespaces).
- Built-in PTY terminal: `pty.open` (running box, nsenter into its namespaces + `Bun.Terminal` PTY),
  `pty.write`, `pty.resize`, `pty.close`; notifications `{event:"pty", type:"snapshot"|"data"|"exit"}`.
  TUI key `t`; the emulator supports SGR colors (16/256/truecolor), cursor movement, erase/insert/
  delete, scroll regions, alternate screen, DSR replies and UTF-8 output. Shell = `$SHELL` from
  `config.env` or `/bin/bash`/`/bin/sh`; the box must be running (press `r` first).
- triggers (`triggers.{init,start,stop,exit,recovery}`, `timeoutMs` default 10000): host shell
  commands (`/bin/sh -c`) run for box lifecycle events with env `SANDBOX_BOX`, `SANDBOX_EVENT`,
  `SANDBOX_BOX_ROOT`, `SANDBOX_TRIGGER_TIMEOUT_MS`. `init` runs after box creation/import, `start`
  after the box starts, `stop` after an explicit stop, `exit` when the box process terminates
  (natural exit or stop), `recovery` after `commit` or snapshot restore. Trigger stdout/stderr and
  exit code are appended to `log.txt`; errors/timeouts never block the operation. Multiple commands
  per event via repeated `--trigger-*` CLI flags, JSON/RPC, or ` ;; `-separated text in TUI.
- programs/rules: `programs.force` patterns (exact command, executable basename or glob with `*`/`?`)
  are checked by `sandbox launch -- <command...>` across boxes in name order; the first match
  starts the box if needed and spawns the command inside it via `boxes.spawn`. `programs.start`
  commands are spawned inside the box right after a successful start (nsenter, logged to `log.txt`).
- compatibility templates & presets (`presets.list`, `boxes.applyPreset`, CLI `presets`/`--preset`,
  TUI `Preset` row): `compat-chromium`, `compat-firefox`, `compat-headless`, `privacy`, `security`.
  Presets apply full config patches (GUI/security/privacy/network/audit/trace) and set
  `config.preset`; CLI `update --preset X` applies the preset first, then explicit flags override it.
- archive export/import (`boxes.export`/`boxes.import` + `archive export|import`, `export --format`):
  formats `box` (existing `SBXBOX0`/`SBXENC1`), `tar`, `tar.gz`, `tar.xz` and `7z` (bsdtar or
  7z/7zz/7za). Archives contain `manifest.json`, `box.json`, `data/upper`, `data/container` and
  optional `data/snapshots`; import auto-detects the format, validates archive paths and accepts
  `--name`/`--password` (encryption is only supported for `.box` images). Format is inferred from
  the file extension when `--format` is omitted.
- portable mode: `SANDBOX_HOME=<dir>` or global CLI flag `--portable <dir>` puts config, data, run
  socket and daemon log under `<dir>/{config,data,run}` (independent daemon socket, addons in
  `<dir>/config/addons`); useful on removable media. Keep the path short enough for the Unix socket
  (~108 bytes) and remember boxes still need user namespaces/overlayfs on the host.
- addons (`addons.list`, `addons.apply`, CLI `addons`/`addon apply <box> <addon>`): built-in overlays
  (`gpu-dev`, `browser-compat`, `privacy-hardened`, `tracing`) plus user JSON addons in
  `<configDir>/addons/<name>.json` with `{ "name", "description", "patch": { gui, security,
  privacy, network, programs, triggers, env, audit, trace } }`. Applying merges the patch into the
  box config (programs/triggers arrays are unioned).
- privileged helper (`sandbox-privhelper`, setuid root or root; `SANDBOX_PRIVHELPER` override,
  polkit policy in `packaging/polkit/`): `status` reports capabilities; `relay --proto tcp|udp
  --listen ADDR --port PORT --target-host ADDR --target-port PORT` binds the socket, drops
  privileges to the invoking uid/gid, prints `READY` and relays traffic. Non-root callers may only
  bind privileged ports `<1024` on loopback addresses. `privileged.enabled` (`--privileged`) routes
  all managed host port forwards through the helper (ports `<1024` always require it); for
  pasta/slirp an unprivileged loopback port is allocated for the backend hostfwd and the helper
  listens on the privileged port; veth relays use the helper directly. `privileged.uid/gid`
  (`--priv-uid/--priv-gid`) run the box process under a custom UID/GID inside its user namespace
  (`bwrap --uid/--gid`); host files remain owned by the invoking user. Bridge/veth setup still uses
  the optional setuid `sandbox-nethelper`. `sandbox privileged` / `privileged.status` shows helper,
  nethelper, polkit policy and capabilities.
- logs: `log.txt`, `audit.log` and `trace.log` are rotated by size on box start/stop/exit
  (`log.txt.1`, `audit.log.1`, ...); `daemon.log` is rotated when the daemon is (re)started.
  Configure with `SANDBOX_LOG_MAX_MB` (default `10`) and `SANDBOX_LOG_KEEP` (default `3`;
  `0` deletes instead of keeping generations).
- GUI: per-box `gui` config (enabled by default) with independent `wayland`, `x11`, `audio`, `gpu`
  and `dbus` toggles (`true`/`false` in TUI create/edit forms and CLI `--wayland/--no-wayland`,
  `--x11/--no-x11`, `--audio/--no-audio`, `--gpu/--no-gpu`, `--dbus/--no-dbus`). Only selected
  sockets are bound: Wayland socket, `/tmp/.X11-unix`, PipeWire/Pulse, `/dev/dri/renderD*`,
  session D-Bus socket.
  - **Filtering D-Bus proxy** (`gui.dbusFilter`, default `true`; `--dbus-filter/--no-dbus-filter`):
    `sandbox-dbusproxy` listens on a per-box socket (`<box>/desktop/dbus.sock`, bound inside as
    `$XDG_RUNTIME_DIR/sandbox-dbus`) and relays each client over its own upstream connection to
    the real session bus, so unique names and normal D-Bus semantics work. Default allow-list:
    `org.freedesktop.DBus`, `org.freedesktop.portal.*`, `org.freedesktop.Notifications`,
    `org.freedesktop.FileManager1`, `org.freedesktop.ScreenSaver`,
    `org.kde.StatusNotifierWatcher`/`StatusNotifierItem-*`; extra names via `--dbus-allow` /
    `gui.dbusAllow`, explicit denies via `--dbus-deny` / `gui.dbusDeny`. Always denied in filtered
    mode: `org.freedesktop.secrets*`, `org.gnome.keyring*`, `org.kde.kwalletd*`,
    `org.freedesktop.impl.portal.*` and secret interfaces (`org.freedesktop.portal.Secret`,
    `org.freedesktop.Secret`, `org.kde.KWallet`, `org.gnome.keyring`); denied calls get
    `org.freedesktop.DBus.Error.AccessDenied`. Denials are logged to `<box>/desktop/dbus-proxy.log`.
    `--no-dbus-filter` binds the full session bus directly (old behavior).
  - **Audio policy** (`gui.audioPolicy` = `full|pulse`, `--audio-policy`): `full` binds PipeWire +
    Pulse sockets (existing behavior); `pulse` binds only `$XDG_RUNTIME_DIR/pulse/native` and sets
    `PULSE_SERVER`, so PipeWire screen-capture/device access is unavailable while audio still works.
  - **Nested Wayland compositor & screenshot/keylogging protection** (`gui.nestedWayland`,
    `--nested-wayland`; `gui.protect`, `--protect`): `sandbox-wayland-comp` (wlroots 0.20) is a
    private nested compositor exposing only safe globals (`wl_compositor`, `wl_subcompositor`,
    `xdg_wm_base`, `wl_seat`, `wl_output`, `wl_shm`, optional `wl_data_device_manager`); there is
    no `wlr-screencopy`, `ext-image-copy-capture`, `wlr-data-control`, `zwp-virtual-keyboard`,
    input-capture or foreign-toplevel protocol. Clients connect to
    `WAYLAND_DISPLAY=sandbox-wayland-<name>` under the private `$XDG_RUNTIME_DIR`.
  - **Desktop protection toggle** (`gui.protect`, TUI `Protect`, CLI `--protect`): enables extra
    screenshot/keylogging portal denies in the filtered D-Bus proxy (`ScreenCast`, `Screenshot`,
    `RemoteDesktop`, `InputCapture`, `GlobalShortcuts`, `Camera`, `Location`). In the TUI toggling
    `Protect` on applies a preset to the individual rows (`Nested WL` on, `Clipboard` private,
    `Pulse only` on, `D-Bus filter` on, `X11` off), but every row can then be changed independently
    before saving. CLI `--protect` applies the same preset unless explicitly overridden
    (`--x11`, `--clipboard host`, `--audio-policy full`, `--no-dbus-filter`,
    `--no-nested-wayland`). At runtime `protect` only adds the portal denies; all other features
    follow their own fields. GPU render nodes remain available for rendering (`--no-gpu` disables
    them). Limitations: the nested window is still visible to the host compositor; X11 is
    inherently keylogging/screenshot-capable — turn it off for protection.
  - **Clipboard isolation** (`gui.clipboard` = `host|private|none`, `--clipboard`): `host` keeps
    the direct host Wayland socket (shared host clipboard, default compatibility mode); `private`
    and `none` use the nested compositor — `private` provides an in-sandbox clipboard shared only
    between sandbox clients (`wl-copy`/`wl-paste` work inside the box, host clipboard is untouched),
    `none` does not advertise `wl_data_device_manager` at all. With the nested compositor,
    clipboard is never bridged to the host (even if `nestedWayland` is on while `clipboard=host`,
    the effective Wayland clipboard is private). X11 is an independent toggle: if X11 is enabled it
    still shares the host X11 clipboard/selection, so disable X11 for complete clipboard isolation.
- hardening: seccomp-bpf filter with two modes — `seccompMode: "deny"` (default deny-list:
  bpf, perf_event_open, mount, setns, io_uring, keyctl, ...) and `seccompMode: "allowlist"`
  (only explicitly allowed syscalls, everything else returns EPERM; for untrusted code);
  `--cap-drop ALL`, `no_new_privs`. Default is **compat** (`disableUserns: false`): `unshare`,
  `chroot` and `ptrace` stay allowed in deny-list mode because Chromium/Electron's own namespace
  sandbox needs them. `--strict` / `disableUserns: true` adds `--disable-userns` and blocks
  `unshare`/`chroot`/`ptrace` (stronger isolation, but Chromium-based browsers will refuse to start).
- Landlock (`security.landlock`, `--landlock`): per-path allow-list (`mode: "allowlist"`,
  `allow` paths, `access: read|write|full`) or deny-list (`mode: "denylist"`, `deny` paths;
  default denies `~/.ssh`, `~/.gnupg`, `~/.local/share/keyrings`), plus TCP network restriction
  (`network.enabled`, `connectPorts`, `bindPorts`; port `0` allows ephemeral binds) via ABI >= 4.
  Applied by `sandbox-launcher` inside the box and for `nsenter` commands.
- privacy masking (`privacy.maskSecrets`, `privacy.maskPaths`, CLI `--mask-secrets`,
  `--mask-paths ~/.aws,~/.kube`): default secret directories `~/.ssh`, `~/.gnupg`,
  `~/.local/share/keyrings` and any extra paths are replaced inside the box with an empty
  `tmpfs` (directories, mode 0700) or an empty read-only file (files; symlinks resolve to their
  target). Host files are untouched; writes inside masked paths vanish. Host-mode D-Bus secret
  service access is still possible (the filtering D-Bus proxy is a separate roadmap item).
- anti-fingerprinting (`privacy.antiFingerprint`, `privacy.fingerprint.{machineId,passwd,mac,ip}`,
  CLI `--anti-fingerprint`, `--fp-machine-id/--fp-passwd/--fp-mac/--fp-ip` and `--no-*`):
  - `machineId`: `/etc/machine-id` (and regular `/var/lib/dbus/machine-id`) replaced with a
    deterministic 32-hex id derived from the box name (`sha256("sandbox-machine-id:" + name)`);
  - `passwd`: minimal `/etc/passwd` (root, current user, nobody), `/etc/group` (root, current
    primary/supplementary groups, nogroup), empty `/etc/shadow` + `/etc/gshadow`;
  - `hostname`: `/etc/hostname` matches the box hostname whenever any fingerprint part is on
    (in addition to the UTS hostname set by bwrap);
  - `mac` / `ip`: managed network identity is already per-box derived or static (`staticMac`/
    `staticIp`), and host `/sys/class/net` is hidden with an empty tmpfs so host interface
    names/MACs are not enumerable via sysfs (netlink/`ip` still shows the sandbox interfaces).
    In `network.mode = "host"` the kernel exposes the host netns, so MAC/IP cannot be changed;
    use `managed` mode for real MAC/IP spoofing.
- limits: cgroup v2 leaf per box under `app.slice` with `memory.max`, `memory.high`,
  `memory.swap.max`, `pids.max`, `cpu.max`, `cpu.weight`, `io.weight`, `io.max` (raw lines like
  `8:0 rbps=1048576 wbps=524288`), `cpuset.cpus` / `cpuset.mems`, plus per-process
  `RLIMIT_AS` (`--process-memory MB`) applied by `sandbox-launcher`; whole process tree moved
  into the cgroup and killed via `cgroup.kill`.
- hostname per box, clean environment, proxy env vars, `/tmp` tmpfs, Sandbox state hidden from the box
- per-box command, logs, start/stop, exit status, delete/purge
- recovery: `changes` lists added/modified/deleted files from upperdir; `commit` copies them to host
- snapshots (box must be stopped): full tar.gz, incremental (GNU tar `--listed-incremental` chain),
  native btrfs/zfs, and encrypted snapshots (password or unlocked container key). Selective recovery
  restores only chosen upper-relative paths (`paths` / `--path`, e.g. `0/home/user/file`); absent
  paths are removed from upper, restoring their absence. `snapshot files` lists contents.
  Deleting a parent of incremental children is refused; any restore/delete resets the incremental
  chain state so the next incremental snapshot starts a new chain root.
- encrypted container (`encryption.enabled`, `--encrypt --password`, `autoLock` default true,
  `encryptSnapshots`): password-derived scrypt key wraps a random 256-bit master key
  (AES-256-GCM); while locked the upper is stored as `container/data.enc` and plaintext `upper/`/`work/`
  are removed. Stop/exit auto-locks (`autoLock`); `container lock|unlock|backup-key` manage it,
  `backup-key` writes `container/master-key.backup` or `--out` (0600 recovery file — keep it offline).
  The password is never stored by the daemon; after a daemon restart the key must be re-entered
  (`--password` / `SANDBOX_CONTAINER_PASSWORD` / TUI prompt) for start/lock, and a box stopped
  after a daemon restart stays unlocked until locked/unlocked with the password (auto-lock cannot
  encrypt without the cached master key). This is a built-in gocryptfs-like at-rest container
  (no FUSE mount, no `gocryptfs` dependency).
- RAM-disk data path (`ramDisk: true`, `--ram-disk`): box data lives under
  `/dev/shm/sandbox-<uid>/boxes/<name>` (tmpfs); changing `--ram-disk/--no-ram-disk` or `--data-dir`
  while stopped migrates the data. Data disappears on reboot and counts against `/dev/shm`.
- `.box` image: single-file box export/import (`boxes.export`/`boxes.import`, `sandbox export|import`)
  with manifest + config + upper/container (+ optional snapshots). Plain images start with
  `SBXBOX0\n` + tar.gz; encrypted images use `SBXENC1` (scrypt + AES-256-GCM, `--password` /
  `SANDBOX_BOX_PASSWORD`). Import validates archive paths, allows renaming with `--name`, and
  preserves locked container state. `storagePath` is not exported (portable).
- secure erase (`boxes.secureErase`, `sandbox erase <name> [--snapshots] [--logs] [--passes N]`):
  overwrites regular files in `upper/`, `work/` and `container/data.enc` with random bytes before
  unlinking, recreates empty upper/work (or keeps a locked container empty), and optionally wipes
  snapshots and logs. Best effort: CoW filesystems (btrfs), SSD wear-leveling and snapshots may
  retain old blocks; full-disk encryption is recommended for strong guarantees.

## Storage

- configs: `~/.config/sandbox/boxes/<name>.json` (or `<SANDBOX_HOME>/config/...` in portable mode;
  user addons in `<configDir>/addons/`)
- state: `~/.local/share/sandbox/boxes/<name>/{upper,work,log.txt,audit.log,trace.log,dns-stats.json,netns.json,runtime.json,snapshots,container,desktop,seccomp.bpf,landlock.conf,machine-id,passwd,group,hostname,mask-empty}`
  - `snapshots/` holds `*.tar.gz`, `*.tar.gz.enc`, `*.json` metadata, `.incremental.snar` chain state
    and native `*.btrfs` snapshot directories;
  - `container/` holds `header.json` (KDF params + wrapped master key), `state.json`,
    `data.enc` (locked upper) and optional `master-key.backup`;
  - `desktop/` holds per-run `wayland.sock` (nested compositor), `dbus.sock` (filtering proxy),
    `wayland-comp.log` and `dbus-proxy.log` (sockets removed on stop);
  - `microvm/root.img` is the persistent ext4 upper disk for `isolation.backend="microvm"`
    (created on first start with `isolation.microvm.diskMb`; included in box archives); the
    compiled agent/initramfs cache lives under `<dataDir>/microvm/`;
  - with `ramDisk: true` the same layout lives under `/dev/shm/sandbox-<uid>/boxes/<name>/`;
  (rotated logs keep `.1`..`.N`; `slirp4netns` API sockets live under `/tmp/sandbox-net-<uid>/`)
  (shown as `data path` in TUI; override per box with `--data-dir <path>` / `Data dir` field; changing it
  or toggling RAM disk while stopped moves the whole box directory to the new location; overlay
  `work/` is skipped during cross-filesystem copy and recreated)
- socket: `$XDG_RUNTIME_DIR/sandbox/sandboxd.sock` (portable: `<SANDBOX_HOME>/run/sandboxd.sock`)
- deferred by user decision: sandbox groups/colors/icons, theme/font customization, notifications
  and a dedicated trigger/recovery log UI (trigger output still goes to `log.txt`).
