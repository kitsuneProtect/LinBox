# Sandbox

Linux-native process isolation manager with an OpenCode-style TUI.

**Status:** MVP+ — namespaces, overlayfs copy-on-write, GUI sockets (Wayland/X11/audio), seccomp + no nested userns + cap drop, cgroup v2 limits, recovery/commit, snapshots, CLI and TUI.

## Architecture

```
TUI (OpenTUI + SolidJS)   CLI (sandbox)
            \               /
         Unix socket · JSON-RPC (NDJSON)
                     |
                 sandboxd
                     |
        bwrap + overlayfs + namespaces
                     |
             [ sandboxed process ]
```

- `packages/daemon` — `sandboxd`: box registry, state, bwrap runtime, logs.
- `packages/client` — JSON-RPC client and daemon autostart.
- `packages/cli` — `sandbox` command line.
- `packages/tui` — OpenCode-style TUI built with `@opentui/solid`.
- `packages/shared` — shared types and defaults.
- `docs/ARCHITECTURE.md` — architecture and RPC reference.

## Dependencies

### Required

- **Linux** with unprivileged user namespaces and overlayfs in user namespaces (kernel 5.11+).
- **Bun** 1.4.x (OpenTUI requires Bun >= 1.3.14).
- **bubblewrap** (`bwrap`) 0.9+ with `--overlay` support (tested with 0.13).
- **util-linux**: `nsenter` and `setpriv` (commands in an already running box).
- **tar** (GNU tar) — snapshots create/restore.
- **gcc** and libc headers — build the LD_PRELOAD audit/trace shim from
  `packages/daemon/native/sandbox-audit.c`; it is compiled automatically on first use.
- **cgroup v2** mounted at `/sys/fs/cgroup` with delegated controllers — optional, used for
  memory / PID / CPU limits. On systemd systems the user session normally provides `app.slice`;
  without cgroup v2 boxes still run, limits are skipped.

### Optional

- **Clipboard**: `wl-clipboard` (`wl-copy`) for Wayland or `xclip` for X11; without them the TUI
  falls back to OSC 52 or a clipboard file.
- **Desktop integration** for GUI boxes: Wayland or X11 socket, PipeWire/PulseAudio,
  `/dev/dri/renderD*`, session D-Bus — only bound when enabled in the box config.

## Installation

1. Install system packages.

   Arch Linux:
   ```sh
   sudo pacman -S --needed bubblewrap gcc util-linux tar wl-clipboard
   ```

   Debian / Ubuntu:
   ```sh
   sudo apt update
   sudo apt install -y bubblewrap gcc libc6-dev util-linux tar wl-clipboard
   ```

   Fedora:
   ```sh
   sudo dnf install -y bubblewrap gcc glibc-devel util-linux tar wl-clipboard
   ```

   `wl-clipboard` is optional; install `xclip` instead if you use X11.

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
```

TUI keys: `n` new (filesystem/network/GUI/hardening/proxy), `e` edit selected sandbox settings,
`r` start, `s` stop, `c` run command (joins a running box via nsenter), `Tab`/`Shift+Tab` switches
the bottom preview panel between clickable `log` / `files` / `net` tabs. Sidebar shows a live
process tree under each running sandbox (box → child processes with name and UID, nested
recursively via `boxes.processes`). In all tabs:
`Shift+↑`/`Shift+↓` scroll one line, `PgUp`/`PgDn` scroll by page, `Home`/`End` jump to
top/bottom, mouse wheel scrolls the panel; `y` copies the active tab. In `files` / `net`:
`g` toggles table ↔ graph, `Shift+C` commits changed files to host (`files` tab). `l` opens full logs.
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
- network: isolated netns by default; opt-in `--share-net`
- GUI: per-box `gui` config (enabled by default) with independent `wayland`, `x11`, `audio`, `gpu`
  and `dbus` toggles (`true`/`false` in TUI create/edit forms and CLI `--wayland/--no-wayland`,
  `--x11/--no-x11`, `--audio/--no-audio`, `--gpu/--no-gpu`, `--dbus/--no-dbus`). Only selected
  sockets are bound: Wayland socket, `/tmp/.X11-unix`, PipeWire/Pulse, `/dev/dri/renderD*`,
  session D-Bus socket. X11 breaks isolation between X clients and the session bus is shared with
  the host — disable them for untrusted apps.
- hardening: seccomp-bpf deny-list (bpf, perf_event_open, mount, setns, io_uring, keyctl, ...),
  `--cap-drop ALL`, `no_new_privs`. Default is **compat** (`disableUserns: false`): `unshare`,
  `chroot` and `ptrace` stay allowed because Chromium/Electron's own namespace sandbox needs them.
  `--strict` / `disableUserns: true` adds `--disable-userns` and blocks `unshare`/`chroot`/`ptrace`
  (stronger isolation, but Chromium-based browsers will refuse to start).
- limits: cgroup v2 leaf per box under `app.slice` with `memory.max`, `pids.max`, `cpu.max`
  (`--memory MB --pids N --cpu PERCENT`), whole process tree moved into the cgroup
- hostname per box, clean environment, proxy env vars, `/tmp` tmpfs, Sandbox state hidden from the box
- per-box command, logs, start/stop, exit status, delete/purge
- recovery: `changes` lists added/modified/deleted files from upperdir; `commit` copies them to host
- snapshots: tar.gz snapshots of upperdir (`snapshot create|restore|delete`, box must be stopped)

## Storage

- configs: `~/.config/sandbox/boxes/<name>.json`
- state: `~/.local/share/sandbox/boxes/<name>/{upper,work,log.txt,runtime.json,snapshots,seccomp.bpf}`
  (shown as `data path` in TUI; override per box with `--data-dir <path>` / `Data dir` field; changing it
  while stopped moves the whole box directory to the new location)
- socket: `$XDG_RUNTIME_DIR/sandbox/sandboxd.sock`
