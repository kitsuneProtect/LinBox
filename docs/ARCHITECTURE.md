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
| `boxes.create` | `{input}` (optional `input.containerPassword` initializes an encrypted container) | `BoxConfig` |
| `boxes.update` | `{name, patch}` | `BoxConfig` (disabling encryption requires unlocked container; removes container metadata) |
| `boxes.delete` | `{name, purge?}` | `{deleted}` |
| `boxes.start` | `{name, command?, password?}` | `{pid, startedAt, command}` — unlocks/loads the container key when encrypted |
| `boxes.stop` | `{name}` | `{stopped}` |
| `boxes.logs` | `{name, lines?}` | `{content, path}` |
| `boxes.clearLogs` | `{name}` | `{cleared}` |
| `boxes.exec` | `{name, command, timeoutMs?}` | `{exitCode, stdout, stderr, timedOut}` (joins a running box via `nsenter`, otherwise runs a one-shot bwrap) |
| `boxes.run` | `{name, command, timeoutMs?}` | `{mode: "executed" \| "started", exitCode, stdout, stderr, timedOut, pid?}` — synchronous run inside a running box or start with the command |
| `boxes.spawn` | `{name, command}` | `{mode: "spawned" \| "started", pid, startedAt}` — detached background command in a running box (or start the box) |
| `boxes.connections` | `{name}` | `{connections: ConnectionEntry[], running}` — активные TCP/UDP-соединения и слушающие сокеты процессов песочницы (PID, процесс, локальный адрес/порт, протокол, удалённый IP/порт, reverse-DNS имя, состояние) |
| `boxes.network` | `{name}` | `NetworkStatus` — режим сети, фактический/запрошенный backend (`pasta`/`slirp4netns`/`veth`), IPv4/IPv6 identity, статические IP/MAC, proxy/proxyMode, UDP proxy capability, DNS-политика и персистентная статистика (cacheHits/cacheMisses), правила, порты, nftables с counters (если запущена managed-песочница) |
| `boxes.resetDnsStats` | `{name}` | `DnsStats` — сбросить накопленную DNS-статистику и `dns-stats.json` |
| `boxes.processes` | `{name}` | `{processes: ProcessNode[], running}` — дерево активных процессов песочницы (pid, ppid, name, uid, children; bwrap/nsenter-обёртки скрыты) |
| `boxes.filegraph` | `{name}` | `{activities: FileActivity[], running, auditAvailable, auditLogPath}` — атрибуция файловых операций процессам (цепочка родитель→ребёнок, действие, путь) из audit.log + fallback из overlay-изменений |
| `boxes.trace` | `{name, lines?}` | `{content, path, enabled, running}` — хвост trace.log (JSONL: proc/exec/open/fopen/rename/delete/mkdir/socket/connect/bind/listen/accept/sendto/recvfrom/dns) |
| `boxes.clearTrace` | `{name}` | `{cleared}` — очистить trace.log |
| `boxes.changes` | `{name}` | `{changes: ChangeEntry[], totalSize}` — diff of upperdir against host overlay roots |
| `boxes.commit` | `{name, paths?, deleteOnHost?}` | `{committed, deleted, skipped, errors}` — copy selected/all changes to host |
| `boxes.container` | `{name}` | `ContainerStatus` — enabled/initialized/locked/keyLoaded/autoLock/encryptSnapshots/size/backup |
| `boxes.containerInit` | `{name, password}` | `ContainerStatus` — generate master key, wrap with scrypt+AES-GCM, cache key |
| `boxes.containerUnlock` | `{name, password}` | `ContainerStatus` — decrypt `data.enc`, restore `upper/`, cache key |
| `boxes.containerLock` | `{name, password?}` | `ContainerStatus` — encrypt `upper/` to `data.enc`, remove plaintext (password only if key not cached) |
| `boxes.containerBackup` | `{name, password?, out?}` | `{path, masterKey, createdAt}` — write 0600 recovery file |
| `boxes.secureErase` | `{name, snapshots?, logs?, passes?}` | `{wiped, bytes, snapshots, logs}` — overwrite upper/work/container data, optional snapshots/logs |
| `boxes.export` | `{name, path?, encrypt?, password?, snapshots?}` | `{path, size, encrypted}` — `.box` image (box stopped) |
| `boxes.import` | `{path, name?, password?}` | `{name, config}` — validate/extract `.box` image |
| `snapshots.list` | `{name}` | `SnapshotInfo[]` (kind/parent/encrypted/keyMode) |
| `snapshots.create` | `{name, incremental?, native?, encrypt?, password?, note?}` | `SnapshotInfo` (box stopped; container unlocked if encryption enabled) |
| `snapshots.restore` | `{name, id, paths?, password?}` | `{restored, id, paths?}` — full or selective (upper-relative paths) |
| `snapshots.listFiles` | `{name, id, password?}` | `SnapshotFileEntry[]` — materialized file tree for selective recovery |
| `snapshots.delete` | `{name, id}` | `{deleted}` — refuses to delete a parent with incremental children |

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
- `--share-net` is added for `network.mode = "host"` and `"managed"`. In `managed` mode
  the daemon selects `network.backend` (`auto` → `pasta`, then `slirp4netns`; explicit
  `pasta`, `slirp4netns` or privileged `veth`) and runs `netns-agent.ts` inside the box netns:
  - `pasta` creates the user+net namespace itself and configures IPv4 + IPv6 addresses/gateways
    (`10.0.2.x/24`, `fd00:2::x/64`), MAC and host port forwards (`--tcp-ports`/`--udp-ports`);
  - `slirp4netns` is started under `unshare --user --map-root-user --net`; the daemon runs
    `slirp4netns --configure --api-socket ...` against the agent PID, adds `add_hostfwd` entries
    (TCP/UDP) via its API socket and tracks the extra PID (`netAuxPid`). Guest IP is fixed
    `10.0.2.100/24`, gateway `10.0.2.2`; IPv6/staticIp are rejected;
  - `veth` uses the optional setuid/root helper `sandbox-nethelper` (`packages/daemon/native/
    sandbox-nethelper.c`): it creates bridge `sandbox0` (validated `sandboxN`), veth pair
    `sbx<hash>`/`sbxp<hash>` derived from the box name, moves the peer (renamed `eth0`) into the
    agent netns, assigns IPv4/IPv6 gateway addresses to the bridge, enables forwarding and installs
    per-box `table ip sbxv<hash>` (masquerade + forward accept). The agent configures `eth0`
    (static/derived IP, MAC, IPv6 `nodad`, default routes); host port forwards are user-space
    TCP/UDP relays in `veth.ts`. Teardown removes veth, table and empty bridge.
  The agent waits for `tap0` (slirp) or `eth0` (veth), brings `lo` up, applies the generated
  nftables policy, starts the DNS relay on `127.0.0.1:15353` and `[::1]:15353` (queries go over a
  Unix socket to the daemon for allow/deny policy, TTL-aware cache and upstream resolution),
  optionally starts `sandbox-transproxy`, and spawns `bwrap` with `--share-net` so the sandbox
  stays in the managed netns. `pidFile` passes the bwrap PID back to the daemon; stop/exit kills
  the supervisor, auxiliary backend, cgroup and tears down veth/relays/DNS/files.
- Managed network nftables:
  - `table inet sandbox`: input default-deny (loopback, established, published guest ports),
    output default-deny with ordered allow/deny rules and counters, forward drop. IPv6 NDP
    (ICMPv6 types 133–136) is accepted in input/output; output accepts proxy endpoint TCP,
    marks `0x1` (transparent TCP), `0x2` (DNS relay) and `0x3` (proxy helper upstream).
  - `table ip sandbox_nat` and `table ip6 sandbox_nat6`: redirect DNS (53 → 15353, mark `0x2`)
    and, in transparent proxy modes, TCP to `127.0.0.1:9040` / `[::1]:9040` (mark `0x1`), with
    returns for loopback, proxy endpoint, helper mark `0x3` and explicit allow rules.
  - `table ip sandbox_udp` / `table ip6 sandbox_udp6` (SOCKS5 transparent UDP only): raw-priority
    output chain that returns helper traffic (`0x3`), DNS queries/replies (dport 53 / sport 15353),
    loopback and allow rules, then queues all other UDP to NFQUEUE 0. The helper consumes the
    original packet (before NAT), checks rules, relays via SOCKS5 UDP ASSOCIATE and injects replies
    from `IP_TRANSPARENT` sockets bound to the original destination (mark `0x3`). HTTP proxies get
    no UDP queue (UDP stays dropped).
  - Proxy env URLs are rewritten to the gateway/resolved proxy address (IPv4 or IPv6).
    `boxes.network` reads live counters via `nsenter ... nft list table` for all tables.
- `sandbox-transproxy.c`: TCP listeners on IPv4/IPv6 (`--listen`), `SO_ORIGINAL_DST` /
  `IP6T_SO_ORIGINAL_DST`, HTTP CONNECT and SOCKS5 CONNECT (auth optional), ordered rules with
  IPv4/IPv6 CIDRs and protocol matching, fail-closed. UDP mode (`--udp-queue 0`) binds NFQUEUE,
  parses original IPv4/IPv6 UDP packets, creates per-client SOCKS5 UDP ASSOCIATE sessions,
  rewrites loopback/unspecified relay addresses to the netns gateways (`--host-v4/--host-v6`),
  and caches transparent reply sockets. All upstream sockets are marked `0x3`.
- DNS (`packages/daemon/src/dns.ts`): policy + upstream forwarding, per-box TTL-aware response
  cache (512 entries, min answer TTL capped at 1h, 30s negative cache, EDNS presence in key),
  statistics (`queries/allowed/denied/failed/cacheHits/cacheMisses/since/updatedAt`) persisted
  atomically to `<box>/dns-stats.json` (debounced 500ms + flush on stop) and reset via RPC/CLI.
- Logs (`packages/daemon/src/logs.ts`): size-based rotation of `log.txt`, `audit.log`, `trace.log`
  on start/stop/exit (`SANDBOX_LOG_MAX_MB` default 10, `SANDBOX_LOG_KEEP` default 3); client
  rotates `daemon.log` before spawning the daemon.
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
  for `nsenter` commands). `seccompMode = "deny"` uses a deny-list (always blocked: bpf,
  perf_event_open, userfaultfd, mount/umount/pivot_root, setns, keyctl/add_key, io_uring,
  modules/kexec, clock/time/reboot/syslog, open_by_handle_at, memfd_secret, etc.; strict mode
  adds ptrace/chroot/unshare; compat allows them for Chromium). `seccompMode = "allowlist"`
  allows only the generated safe syscall set and returns EPERM for everything else.
- Launcher (`packages/daemon/native/sandbox-launcher.c`): bound into the box as
  `/tmp/.sandbox-launcher` when Landlock or per-process memory limit is enabled. Applies
  `RLIMIT_AS` (`limits.processMemoryMb`), then Landlock rules from `landlock.conf`
  (`allowlist`/`denylist`, FS rights, optional TCP connect/bind port rules), then execs the
  command. The same prefix is used for `nsenter` commands (`execInRunningBox`/`spawnInBox`).
  Denylist mode allows all paths except denied subtrees by enumerating siblings along the denied
  path (Landlock has no direct deny rules; directory entries inside denied dirs may remain
  listable, but file access/read/write/exec is denied).
- Privacy (`packages/shared/src/index.ts` `PrivacyConfig`, runtime `applyPrivacyMounts`):
  - masking: `privacy.maskSecrets` adds default paths `~/.ssh`, `~/.gnupg`,
    `~/.local/share/keyrings`; `privacy.maskPaths` adds custom paths. Existing directories are
    overmounted with `--tmpfs <path> --chmod 0700 <path>`, existing files (or symlink targets) are
    replaced with `--ro-bind <box>/mask-empty <path>` after overlay/ro/rw mounts, so host data is
    never modified and masked writes vanish.
  - anti-fingerprinting: deterministic per-box `/etc/machine-id` (`sha256("sandbox-machine-id:" +
    name)` truncated to 32 hex, also bound over a regular `/var/lib/dbus/machine-id`), minimal
    `/etc/passwd` + `/etc/group` and empty `/etc/shadow`/`/etc/gshadow` (generated in the box
    root), `/etc/hostname` matching the box hostname, and `--tmpfs /sys/class/net` when MAC/IP
    fingerprinting is enabled (netlink still exposes the managed netns identity). MAC/IP values
    come from `deriveNetworkIdentity` (derived or static) in managed mode; in host mode the
    kernel shares the host netns, so MAC/IP spoofing is not possible (documented limitation).
- Storage & encryption:
  - `crypto.ts`: SBXENC1 streaming file format (`magic | 4-byte header length | JSON header | iv(12) |
    ciphertext | tag(16)`, AES-256-GCM with header as AAD); scrypt KDF (N=32768, r=8, p=1,
    maxmem 128 MiB); random-overwrite `wipeFile`.
  - `container.ts`: encrypted upper container (gocryptfs-like, no FUSE). `header.json` stores
    scrypt KDF params + AES-GCM-wrapped random master key (`CONTAINER_AAD`); `state.json` tracks
    `locked`/`size`; locked upper is a gzip tar encrypted to `container/data.enc` (raw master key).
    `prepareContainerForStart` requires initialized container, unlocks with password when locked,
    or re-loads the key when the daemon restarted (key cache is in-memory only). `stopBox`,
    managed `finalize` and non-managed child exit call `autoLockContainer` when
    `encryption.autoLock` is true. `containerBackupKey` exports a 0600 recovery JSON.
  - `snapshots.ts`: `SnapshotMeta` sidecar JSON per snapshot (`kind: full|incremental|btrfs|zfs`,
    `parent`, `file`, `encrypted`, `keyMode`, native paths). Full snapshots tar `upper/` with
    `--listed-incremental` into a temp snar that replaces `.incremental.snar` on success, so the
    next incremental snapshot is a delta from the latest full/incremental snapshot. Incremental
    snapshots copy `.incremental.snar` to a temp file before tar, rename on success, and record
    `parent`. Restore materializes the chain (full extract, incremental with
    `--listed-incremental=/dev/null` to apply deletions) into a temp dir; selective restore copies
    or removes chosen paths; restore/delete reset `.incremental.snar`. Encrypted snapshots are
    SBXENC1 files with `kdf: "scrypt"` (password) or `kdf: "container"` (master key; embeds the
    container header in `meta` so password decryption works even if the box container changed).
    Native btrfs snapshots run `btrfs subvolume snapshot -r <upper> snapshots/<id>.btrfs`
    (requires upper to be a subvolume + CAP_SYS_ADMIN); ZFS snapshots run
    `zfs snapshot <dataset>@sandbox-<name>-<id>` and read `upper/` from `.zfs/snapshot/...`.
    Native snapshots cannot be encrypted.
  - `maintenance.ts`: secure erase wipes regular files in `upper/`, `work/`, `container/data.enc`
    (and `.tmp`) with random bytes, removes trees, recreates empty dirs (or keeps locked container
    empty), optionally wipes snapshot files/logs.
  - `image.ts`: `.box` export/import. Staging tar contains `manifest.json`, `box.json`,
    `data/upper`, `data/container` (excluding `master-key.backup`) and optional `data/snapshots`.
    Plain images: `SBXBOX0\n` + tar.gz; encrypted images: SBXENC1 with `kdf: "scrypt"` and
    `meta.type = "box-image"`. Import lists tar entries before extraction, rejects absolute/`..`
    paths, ignores `storagePath`, recomputes container state, and rewrites btrfs native paths.
  - RAM disk: `BoxConfig.ramDisk` makes `boxPaths()` use `/dev/shm/sandbox-<uid>/boxes/<name>`;
    `updateBox` migrates the root when `storagePath`/`ramDisk` changes while stopped (cross-fs copy
    skips `work/` because overlayfs workdirs can be mode 000).
- Limits: cgroup v2 leaf `app.slice/sandbox-<name>-<pid>` with controllers `cpuset`, `cpu`,
  `memory`, `pids`, `io` enabled per-controller; writes `memory.max`, `memory.high`,
  `memory.swap.max`, `pids.max`, `cpu.max`, `cpu.weight`, `io.weight`, `io.max`,
  `cpuset.cpus`, `cpuset.mems`; the process tree is moved into it and killed via `cgroup.kill`
  on stop/exit. Per-process memory limit is applied via `sandbox-launcher` (`RLIMIT_AS`).
- Proxy env variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, lowercase variants)
  are injected when `network.proxy` is set (`env`/`both` modes), rewritten for the managed netns.
- Recovery: `changes.ts` walks `upper/<index>` against `overlayPaths[index]`, detects
  whiteouts as deletions, `commit` copies files to the host with path containment checks.
  Snapshots are stored in `<box>/snapshots/` with sidecar metadata (`snapshots.ts`); see Storage &
  encryption above.

### Client (packages/client)

NDJSON JSON-RPC over Unix socket with timeouts, plus `ensureDaemon()` which spawns
`sandboxd` detached and waits for `ping`.

### CLI (packages/cli)

`sandbox list|create|info|update|start|stop|logs|exec|network|changes|commit|connections|filegraph|trace|snapshots|snapshot|container|erase|export|import|rm|tui`.
`create`/`update` accept `--net-backend auto|pasta|slirp4netns|veth`, `--mask-secrets`,
`--mask-paths`, `--anti-fingerprint`, `--fp-machine-id/--fp-passwd/--fp-mac/--fp-ip` (and `--no-*`),
`--encrypt/--no-encrypt`, `--password`, `--encrypt-snapshots/--no-encrypt-snapshots`,
`--auto-lock/--no-auto-lock`, `--ram-disk/--no-ram-disk`;
`start` accepts `--password` (or `SANDBOX_CONTAINER_PASSWORD`); `snapshot create` accepts
`--incremental|--native|--encrypt|--no-encrypt|--password|--note`; `snapshot restore` accepts
`--path a,b` and `--password`; `container <name> status|init|unlock|lock|backup-key`; `erase`
accepts `--snapshots --logs --passes N`; `export` accepts `--snapshots --encrypt --password`;
`import` accepts `--name --password`. Snapshot passwords fall back to `SANDBOX_SNAPSHOT_PASSWORD`
(or container password env), `.box` images to `SANDBOX_BOX_PASSWORD`.
`network <name> [--reset]`
prints backend, IPv4/IPv6 identity, proxy/UDP capability, DNS stats (with cache hits/misses) and nft counters.

### TUI (packages/tui)

OpenTUI + SolidJS, styled after OpenCode: dark palette (`#0d0d0d` background,
`#fab283` peach accent), top bar, sidebar with sandboxes, detail cards, tabbed preview panel
(`log` / `files` / `net`), modal forms and footer key hints.

Screens:
- main: sidebar with sandboxes and a live process tree under each running box (name + uid,
  nested children), selected box details + preview panel tabs; `Tab` switches tabs, `g` toggles
  table/graph in files/net, `Shift+↑`/`Shift+↓`/`PgUp`/`PgDn`/`Home`/`End` and mouse wheel scroll
  the active tab, `Shift+C` commits files, `y` copies active tab
- `n`: new sandbox form (name, description, command, data dir, RAM disk, encrypted container, filesystem mode, network mode, net backend, proxy mode, hardening, mask secrets, anti-fingerprint)
- `e`: edit sandbox settings (network mode, net backend, proxy mode, GUI toggles, hardening, mask secrets, anti-fingerprint, audit/trace, RAM disk, limits)
- `S`: snapshots & container modal — container status line, snapshot list, create full (`c`) /
  incremental (`i`) / native (`n`) / encrypted (`x`), restore (`r`), file list (`v`/Enter) with
  Space-selection and Enter selective recovery, delete (`d`), unlock (`u`) / lock (`l`) container,
  backup master key (`b`), copy list (`y`); password prompt modal masks input (`•`) for
  unlock/start/snapshot decrypt/backup
- `c`: run custom command in the selected box
- `l`: full-screen log viewer
- `d`: delete confirmation
- `?`: help

## Design principles

1. **No custom kernel module.** Compose mainline primitives: namespaces, overlayfs,
   seccomp, cgroup v2.
2. **Fail closed.** Network is isolated by default; proxy/ports require explicit policy.
3. **Daemon owns state; clients are thin.** TUI, CLI and other clients use the same RPC.

