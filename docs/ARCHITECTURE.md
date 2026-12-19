# Sandbox architecture

Sandbox is a Linux-native reimplementation of the Sandboxie idea: a manager of isolated
boxes for running processes with virtualized disk writes, identity isolation, networking
policy and a keyboard-driven TUI in the style of OpenCode.

## Components

### `sandboxd` (packages/daemon)

Long-running per-user daemon listening on a Unix socket
(`$XDG_RUNTIME_DIR/sandbox/sandboxd.sock`). Protocol is newline-delimited JSON-RPC:

| Method | Params | Result |
|---|---|---|
| `ping` | — | `{pong,pid,version}` |
| `boxes.list` | — | `BoxInfo[]` |
| `boxes.get` | `{name}` | `BoxInfo` |
| `boxes.create` | `{input}` | `BoxConfig` |
| `boxes.update` | `{name, patch}` | `BoxConfig` |
| `boxes.delete` | `{name, purge?}` | `{deleted}` |
| `boxes.start` | `{name, command?}` | `{pid, startedAt, command}` |
| `boxes.stop` | `{name}` | `{stopped}` |
| `boxes.logs` | `{name, lines?}` | `{content, path}` |
| `boxes.clearLogs` | `{name}` | `{cleared}` |
| `boxes.exec` | `{name, command, timeoutMs?}` | `{exitCode, stdout, stderr, timedOut}` (joins a running box via `nsenter`, otherwise runs a one-shot bwrap) |
| `boxes.run` | `{name, command, timeoutMs?}` | `{mode: "executed" \| "started", exitCode, stdout, stderr, timedOut, pid?}` — synchronous run inside a running box or start with the command |
| `boxes.spawn` | `{name, command}` | `{mode: "spawned" \| "started", pid, startedAt}` — detached background command in a running box (or start the box) |
| `boxes.connections` | `{name}` | `{connections: ConnectionEntry[], running}` — активные TCP/UDP-соединения и слушающие сокеты процессов песочницы (PID, процесс, локальный адрес/порт, протокол, удалённый IP/порт, reverse-DNS имя, состояние) |
| `boxes.processes` | `{name}` | `{processes: ProcessNode[], running}` — дерево активных процессов песочницы (pid, ppid, name, uid, children; bwrap/nsenter-обёртки скрыты) |
| `boxes.filegraph` | `{name}` | `{activities: FileActivity[], running, auditAvailable, auditLogPath}` — атрибуция файловых операций процессам (цепочка родитель→ребёнок, действие, путь) из audit.log + fallback из overlay-изменений |
| `boxes.trace` | `{name, lines?}` | `{content, path, enabled, running}` — хвост trace.log (JSONL: proc/exec/open/fopen/rename/delete/mkdir/socket/connect/bind/listen/accept/sendto/recvfrom/dns) |
| `boxes.clearTrace` | `{name}` | `{cleared}` — очистить trace.log |
| `boxes.changes` | `{name}` | `{changes: ChangeEntry[], totalSize}` — diff of upperdir against host overlay roots |
| `boxes.commit` | `{name, paths?, deleteOnHost?}` | `{committed, deleted, skipped, errors}` — copy selected/all changes to host |
| `snapshots.list` | `{name}` | `SnapshotInfo[]` |
| `snapshots.create` | `{name}` | `SnapshotInfo` (box must be stopped) |
| `snapshots.restore` | `{name, id}` | `{restored, id}` |
| `snapshots.delete` | `{name, id}` | `{deleted}` |

The daemon treats all RPC input as untrusted: box names are validated, paths are only
accepted from the trusted user-owned config, and the socket lives in a `0700` runtime dir
with `0600` permissions.

### Runtime (packages/daemon/src/runtime.ts)

Current MVP uses bubblewrap (`bwrap`):

```
bwrap --unshare-all --unshare-user --hostname <name> --clearenv
      --ro-bind / / --proc /proc --dev /dev --tmpfs /tmp
      --overlay-src $HOME --overlay <upper>/0 <work>/0 $HOME
      --tmpfs ~/.local/share/sandbox
      --chdir $HOME -- /bin/sh -c <command>
```

- `--unshare-all --unshare-user` gives user, pid, ipc, uts, net, cgroup and mount namespaces.
- `--share-net` is added only when `network.enabled` is true (isolated netns otherwise).
- Overlayfs provides persistent copy-on-write for the selected paths. Writes land in
  `<data>/boxes/<name>/upper/<index>` and can be inspected and committed.
- `--tmpfs` hides the Sandbox state directory and the host `$XDG_RUNTIME_DIR` from inside the box.
- GUI sockets are bound selectively when `config.gui.enabled`: Wayland socket, `/tmp/.X11-unix`
  (if `gui.x11`), PipeWire/Pulse sockets (if `gui.audio`), `/dev/dri/renderD*` (if `gui.gpu`, default on;
  fixes Mesa/amdgpu `KMS: DRM_IOCTL_MODE_CREATE_DUMB failed`), session D-Bus socket (if `gui.dbus`,
  default on; fixes `Failed to connect to the bus` and enables portals).
  `XDG_RUNTIME_DIR`, `WAYLAND_DISPLAY`, `DISPLAY`, `XAUTHORITY`, `PIPEWIRE_RUNTIME_DIR`,
  `DBUS_SESSION_BUS_ADDRESS` are set accordingly.
- Security: `--cap-drop ALL`, `--disable-userns` (only when `security.disableUserns` / strict mode),
  seccomp-bpf filter generated in `packages/daemon/src/seccomp.ts` and passed via `--seccomp 3`
  (the same filter file is bound at `/tmp/.sandbox-seccomp.bpf` and applied with `setpriv`
  for `nsenter` commands). Always blocked: bpf, perf_event_open, userfaultfd, mount/umount/pivot_root,
  setns, keyctl/add_key, io_uring, modules/kexec, clock/time/reboot/syslog, open_by_handle_at,
  memfd_secret, etc. Strict mode additionally blocks `ptrace`, `chroot`, `unshare`; compat mode
  (default) allows them so Chromium/Electron's namespace sandbox works.
- Background commands: `boxes.spawn` runs a command in a running box detached via `nsenter`
  (output appended to the log with `[exit N]`); used by TUI `[c]` so GUI apps are not killed
  by the 30s synchronous exec timeout.
- Limits: cgroup v2 leaf `app.slice/sandbox-<name>-<pid>` with `memory.max`, `pids.max`,
  `cpu.max`; the process tree is moved into it and killed via `cgroup.kill` on stop/exit.
- Proxy env variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, lowercase variants)
  are injected when `network.proxy` is set.
- Recovery: `changes.ts` walks `upper/<index>` against `overlayPaths[index]`, detects
  whiteouts as deletions, `commit` copies files to the host with path containment checks.
  Snapshots are tar.gz archives of `upper/` stored in `<box>/snapshots/`.

### Client (packages/client)

NDJSON JSON-RPC over Unix socket with timeouts, plus `ensureDaemon()` which spawns
`sandboxd` detached and waits for `ping`.

### CLI (packages/cli)

`sandbox list|create|info|start|stop|logs|exec|rm|tui`.

### TUI (packages/tui)

OpenTUI + SolidJS, styled after OpenCode: dark palette (`#0d0d0d` background,
`#fab283` peach accent), top bar, sidebar with sandboxes, detail cards, tabbed preview panel
(`log` / `files` / `net`), modal forms and footer key hints.

Screens:
- main: sidebar with sandboxes and a live process tree under each running box (name + uid,
  nested children), selected box details + preview panel tabs; `Tab` switches tabs, `g` toggles
  table/graph in files/net, `Shift+↑`/`Shift+↓`/`PgUp`/`PgDn`/`Home`/`End` and mouse wheel scroll
  the active tab, `Shift+C` commits files, `y` copies active tab
- `n`: new sandbox form (name, description, command, filesystem mode, network, proxy)
- `c`: run custom command in the selected box
- `l`: full-screen log viewer
- `d`: delete confirmation
- `?`: help

## Design principles

1. **No custom kernel module.** Compose mainline primitives: namespaces, overlayfs,
   seccomp, cgroup v2.
2. **Fail closed.** Network is isolated by default; proxy/ports require explicit policy.
3. **Daemon owns state; clients are thin.** TUI, CLI and other clients use the same RPC.

