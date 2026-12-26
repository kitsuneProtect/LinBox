# Sandbox architecture

Sandbox is a Linux-native manager of isolated boxes for running processes with virtualized
disk writes, identity isolation, networking policy and a keyboard-driven TUI.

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
| `boxes.spoofing` | `{name}` | `{enabled, model}` — сгенерированная детерминированная модель спуффинга (CPU/RAM/DMI/диски/GPU/PCI/USB/сеть/монитор/audio/input/ОС/датчики/TCP) |
| `boxes.container` | `{name}` | `ContainerStatus` — enabled/initialized/locked/keyLoaded/autoLock/encryptSnapshots/rootProtection/mounted/size/backup |
| `boxes.containerInit` | `{name, password}` | `ContainerStatus` — generate master key, wrap with scrypt+AES-GCM, cache key; rootProtection mounts FUSE with private tmpfs |
| `boxes.containerUnlock` | `{name, password}` | `ContainerStatus` — decrypt `data.enc` into `upper/` (or into private tmpfs via `sandbox-fuse` for rootProtection), cache key |
| `boxes.containerLock` | `{name, password?}` | `ContainerStatus` — encrypt `upper/` to `data.enc`, remove plaintext (or unmount FUSE for rootProtection; password only if key not cached) |
| `boxes.containerBackup` | `{name, password?, out?}` | `{path, masterKey, createdAt}` — write 0600 recovery file |
| `boxes.secureErase` | `{name, snapshots?, logs?, passes?}` | `{wiped, bytes, snapshots, logs}` — overwrite upper/work/container data, optional snapshots/logs |
| `boxes.export` | `{name, path?, format?, encrypt?, password?, snapshots?}` | `{path, size, encrypted}` — `.box` image or `tar`/`tar.gz`/`tar.xz`/`7z` archive (box stopped) |
| `boxes.import` | `{path, name?, password?}` | `{name, config}` — auto-detect `.box` / tar / tar.gz / tar.xz / 7z, validate paths, extract |
| `snapshots.list` | `{name}` | `SnapshotInfo[]` (kind/parent/encrypted/keyMode) |
| `snapshots.create` | `{name, incremental?, native?, reflink?, encrypt?, password?, note?}` | `SnapshotInfo` (box stopped; container unlocked if encryption enabled) |
| `snapshots.restore` | `{name, id, paths?, password?}` | `{restored, id, paths?}` — full or selective (upper-relative paths); microVM boxes restore the whole image |
| `snapshots.listFiles` | `{name, id, password?}` | `SnapshotFileEntry[]` — materialized file tree for selective recovery (microVM: debugfs walk of the image) |
| `snapshots.delete` | `{name, id}` | `{deleted}` — refuses to delete a parent with incremental children |
| `events.subscribe` | `{name?, tab?, lines?, intervalMs?}` | `{subscribed:true}` then server-pushed notifications `{event:"tick", data:{boxes, processes, preview, ts}}` until socket closes |
| `events.setFilter` | `{name?, tab?, lines?, intervalMs?}` | `{updated:true}` — updates the subscription filter and triggers an immediate tick |
| `pty.open` | `{name, command?, cols?, rows?}` | `{id, pid, cols, rows}` — opens a PTY shell inside a running box; same connection receives `{event:"pty", type:"snapshot"\|"data"\|"exit"}` |
| `pty.write` | `{id, data}` | `{ok:true}` — writes raw input to the PTY |
| `pty.resize` | `{id, cols, rows}` | `{ok:true}` — resizes the PTY (TIOCSWINSZ) |
| `pty.close` | `{id}` | `{ok:true}` — closes the PTY session and terminates the shell |
| `presets.list` | — | `PresetDefinition[]` — 8 профилей с `traits` для сравнения (securityHardened/dataProtection/compatibility/virtualization/encrypted/confidential), `requiresPassword` и `patch` |
| `boxes.applyPreset` | `{name, preset, password?}` | `BoxConfig` — применяет patch (включая filesystem/isolation/encryption), сохраняет `preset`; если пресет включает шифрованный контейнер и он ещё не инициализирован, требует `password` и вызывает `initContainer` |
| `addons.list` | — | `AddonInfo[]` — built-in + user addons from `<configDir>/addons/*.json` |
| `addons.apply` | `{box, addon}` | `BoxConfig` — merges addon patch into box config |
| `privileged.status` | — | `{available, helper, helperStatus, netHelper, polkitPolicy, capabilities, message}` |
| `microvm.status` | — | `{available, qemu, kvm, kernel, modulesDir, agent, message}` — QEMU/KVM microVM backend diagnostics |

The daemon treats all RPC input as untrusted: box names are validated, paths are only
accepted from the trusted user-owned config, and the socket lives in a `0700` runtime dir
with `0600` permissions.

### Runtime (packages/daemon/src/runtime.ts)

There are two per-box launch backends selected by `config.isolation.backend`
(`"namespace"` default, `"microvm"`). The namespace backend uses bubblewrap (`bwrap`):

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
- Dedicated sandbox user/profile (`packages/daemon/src/user.ts`, `config.user`): new CLI/TUI
  boxes default to `user.enabled=true`, `name=sandbox`, `home=/home/<name>`. `effectiveOverlaySpecs()`
  replaces the host-home overlay entry with a clean per-box home (`<box>/home-lower` as empty
  lowerdir, `<box>/upper/<index>` as upper) and `buildBwrapArgs` mounts `--tmpfs /home` plus
  only the sandbox home (the host `/home` tree is hidden). `/etc/passwd`/`/etc/group` always get
  the sandbox user entry. When `/etc/subuid`+`/etc/subgid` and `setfacl` are available (and
  `network.mode != "managed"`), `bwrapCommand()` wraps bwrap with
  `unshare --user --map-users=0:<hostuid>:1 --map-users=<insideUid>:<subuid>:1` (and groups);
  inside the outer userns bwrap uses explicit namespaces (no `--unshare-user`) and
  `sandbox-launcher --uid/--gid --own-runtime` drops to the sandbox user, which maps to a real
  subordinate host UID (e.g. 100000). `sandbox-init` stays as the uid 0/dumpable namespace entry
  point for `nsenter`; `applyUpperAcl()` grants the daemon and subordinate UID rwx on upper dirs
  (POSIX ACL + default ACL) so both can write. `user.enabled=false` (legacy/direct configs and
  existing boxes without `user`) keeps the old bwrap `--unshare-all --unshare-user` + host home.
  Managed-network boxes fall back to the in-userns uid (pasta/slirp create their own userns).
  Desktop sockets are chmod 0666, `XDG_RUNTIME_DIR` is chowned to the sandbox user, the PulseAudio
  cookie and Xauthority are copied into the box, and direct host Wayland is proxied via
  `sandbox-wlproxy`. `changes`/`commit` use `effectiveOverlaySpecs()`; clean home changes are
  not committable to the host.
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
  perf_event_open, userfaultfd, setns, keyctl/add_key, io_uring, modules/kexec,
  clock/time/reboot/syslog, open_by_handle_at, memfd_secret, etc.; strict mode adds
  ptrace/chroot/unshare/mount/umount2/pivot_root; compat allows ptrace/chroot/unshare for
  Chromium). When user namespaces are allowed, `mount`/`umount2`/`pivot_root` are allowed in
  both compat deny-list and allowlist so nested bwrap tools (GTK/glycin SVG loaders,
  Firefox/Tor Browser) can set up their own user namespace; strict mode (`--disable-userns`)
  keeps them blocked. `seccompMode = "allowlist"` allows only the generated safe syscall set
  (plus those three with userns) and returns EPERM for everything else.
- Package-install + user isolation (`privileged.packageInstall` with `user.enabled`):
  `sandbox-launcher --pkg-sudo` keeps ambient `CAP_SETUID|CAP_SETGID|CAP_NET_RAW` (`0x20c0`)
  for the `sudo`/`su`/`ping` shims. Bubblewrap refuses to run as non-root when effective
  capabilities are present, so `/usr/bin/bwrap` is bind-mounted to `sandbox-pkg-bwrap` (real
  binary at `/tmp/.sandbox-bwrap-real`); for non-root invocations it clears ambient/permitted/
  effective caps and execs the real bwrap, letting GTK/glycin and Firefox/Tor Browser start
  nested sandboxes while the shell keeps its capabilities.
- Confidential Box (`security.confidential`): `sandbox-init.c` (bound as `/tmp/.sandbox-init`)
  wraps `/bin/sh -c <command>` as a dumpable supervisor (`PR_SET_DUMPABLE=1`, comm
  `sandbox-init`); the LD_PRELOAD shim (`SANDBOX_CONFIDENTIAL=1`) sets `PR_SET_DUMPABLE=0` in
  dynamic box processes. `findNamespaceEntryPid()` targets the supervisor for nsenter
  (`exec`/spawn/PTY); `boxes.processes` hides it. Static binaries bypass the shim; host
  same-UID processes still see `/proc` entries and can send signals; Yama `ptrace_scope=1`
  strengthens the partial protection.
- CustomProcessCommandLine (`programs.commandLine`): `ensureCmdlineRulesFile()` writes
  `<box>/cmdline.rules` (hex-encoded tab-separated rules), bind-mounted read-only as
  `/tmp/.sandbox-cmdline.rules` and passed via `SANDBOX_CMDLINE_RULES`. The LD_PRELOAD shim
  applies rules to dynamic binaries in `execve/execv/execvp/execvpe/execveat/execl*/execle/
  posix_spawn/posix_spawnp` (exe glob, add/remove/replace/set/clear, placement, argument/parent
  conditions, order); static binaries bypass it. Shim is injected when audit, trace,
  confidential or commandLine rules are enabled.
- Spoofing / anti-fingerprinting (`spoofing.ts`): `spoofing.enabled=false` by default; a
  per-box seed feeds a deterministic `HardwareModel` (profile `generic-desktop`/`generic-laptop`,
  groups `cpu/memory/dmi/disks/gpu/network/monitors/input/audio/usb/pci/os/sensors/tcp/antiVm`).
  `ensureSpoofingTree()` writes fake files under `<box>/spoof/` and returns `--ro-bind` mounts
  applied after privacy masks (privacy cannot hide spoofed `/sys/class/net`). Mounted views:
  `/sys/class/dmi/id` (resolved real path) + `/sys/firmware/dmi` with generated SMBIOS 2.8
  entry point/tables Type 0/1/2/3/4/16/17 (valid for `dmidecode`; UUID encoded per SMBIOS
  little-endian fields; RAM modules include type/speed/vendor/serial/part/form-factor),
  `/proc/cpuinfo|meminfo|version|uptime|partitions|
  modules|bus/input|bus/pci`, `/sys/devices/system/cpu|node`, `/sys/block|class/block|dev/block`,
  `/dev/disk/by-id|by-uuid|by-label|by-partuuid`, `/sys/bus/pci|usb/devices`, `/sys/class/drm|net|
  input|sound|hwmon|thermal|power_supply`, `/proc/asound`, `/etc/os-release`, `/etc/issue`,
  `/etc/hostname`, timezone zoneinfo; `/sys/firmware/acpi` is masked with tmpfs. OS presets
  (`SPOOFING_OS_PRESETS` in shared: Ubuntu, Debian, Fedora, Arch, Android, Windows 11 24H2,
  Linux Mint, Kali, openSUSE, Alpine) provide `os.preset` + consistent `osName/osVersion/osId/release/version/
  codename/versionId/idLike/build/procPrefix/URLs/desktop/locale`; explicit `os.*` fields override preset values,
  `os-release` and `/proc/version` are generated per preset (no Ubuntu URLs on Debian/Fedora,
  Arch has no `VERSION_ID`, Android gets its own kernel/build/desktop, Windows uses
  `uname -s = Windows_NT` and `Windows NT version ...` in `/proc/version`). TUI `Spoofing → OS →
  OS preset` fills the OS fields when cycled; CLI `--spoof-os-preset <id|auto>`; `auto` clears
  the identity fields back to seed-based selection. Hardware presets (`SPOOFING_HARDWARE_PRESETS`:
  office/gaming/workstation/laptop/ultrabook/minimal) pick coherent CPU/RAM/disk/GPU/monitor/DMI
  variants from per-preset pools by seed; `spoofing.hardwarePreset` is selectable in TUI/CLI
  (`--spoof-hardware-preset`). `spoofing.random=true` (`--spoof-random`) rotates the 128-bit seed
  on every `startBox` (persisted via `updateBox`), so hardware/serials/UUIDs/part numbers/BIOS
  change per restart. Windows preset cleanup: `spoofingMaskPaths` masks existing package DBs
  (`/var/lib/pacman|dpkg|rpm|apk|flatpak|snapd`, `/usr/lib/sysimage/rpm`), fake `/proc/swaps` is
  mounted (empty for Windows), `statfs`/`/proc/mounts` report `ntfs` (`SANDBOX_SPOOF_FS_TYPE`),
  and env gets `XCURSOR_THEME=Windows` + `LANG=en-US` (cosmetic OS layer; Wayland/Shell/terminal
  remain Linux). `store.updateBox` treats a complete
  `SpoofingConfig` (TUI/CLI save) as replacement and only deep-merges partial RPC patches, so
  cleared fields/preset actually disappear. `ld.so` shim
  (`sandbox-audit.c`, loaded when `needsShim`) adds: `uname`, `sysinfo`, `get_nprocs(_conf)`,
  `sched_getaffinity`, `statfs(64)`/`statvfs(64)` (fake ext4/ntfs blocks for non-pseudo paths),
  redirect `/proc/mounts`, `/proc/self/mounts`, `/proc/self/mountinfo` to `/tmp/.sandbox-spoof-*`
  in `open/openat/fopen/setmntent`; CPUID spoofing on x86_64 via `ARCH_SET_CPUID=0` + SIGSEGV
  handler (vendor/brand/family/model/stepping, hide hypervisor bit), and on CPUs without CPUID
  faulting (AMD) a fallback patches `0F A2` (CPUID) → `CC 90` in all private executable mappings
  via `/proc/self/mem` (COW, files untouched; own library, vdso/vvar, shared mappings skipped)
  and emulates on SIGTRAP — works for any x86_64 CPU with dynamic binaries (re-patched after
  `dlopen`; `SANDBOX_SPOOF_CPUID_PATCH=0` disables); chains/overrides `sigaction`/`signal` for
  SIGSEGV+SIGTRAP); RDTSC/RDTSCP via
  `PR_SET_TSC(PR_TSC_SIGSEGV)` + SIGSEGV emulation (fake frequency/offset/aux from env, vDSO
  uses real TSC, `execve`/`posix_spawn` clear TSD before the new loader, `pthread_create`
  wrapper and atfork child re-arm it; `spoofing.cpu.rdtsc`, CLI `--spoof-rdtsc`, TUI `RDTSC
  spoof`); `getifaddrs`/`SIOCGIF*` ioctl spoofing (`SANDBOX_SPOOF_NET`/`IP`/`PREFIX`/`MAC`);
  DRM `DRM_IOCTL_VERSION` rewrite and `/dev/dri` path redirect to the hidden render node
  (`SANDBOX_SPOOF_GPU*`). `seccomp.ts` blocks `ioctl(SG_IO=0x2285)` when `spoofing.disks.enabled`.
  `spoofShimEnv()` exports `SANDBOX_SPOOF_*`, `SANDBOX_SPOOF_FS_TYPE`, `SANDBOX_SPOOF_TSC_*`,
  `SANDBOX_SPOOF_NET/GPU*`, `TZ`, `LANG`, `XDG_CURRENT_DESKTOP`, `XCURSOR_THEME`; `boxEnv`
  applies it before `config.env`.
  Managed netns (`netns-agent.ts`): `ifaceRename` for pasta (e.g. `eth0`), `ifaceMtu`, sysctl
  profile (`ip_default_ttl`, `tcp_timestamps`, `tcp_sack`, `tcp_window_scaling`, `tcp_ecn`,
  `tcp_mtu_probing`) and nft MSS clamp (`table ip|ip6 sandbox_spoof*`). Monitors: `desktop.ts`
  forces nested Wayland and passes `--output-make/model/serial/width/height/refresh/scale/
  phys-*` to `sandbox-wayland-comp`; when spoof args are present the compositor listens on an
  internal socket and `sandbox-wlproxy.c` (`ensureWlProxyBin`) listens on the sandbox-facing
  socket, parsing Wayland wire messages and rewriting `wl_output` geometry/mode/scale/description
  (make/model/serial/phys size/refresh) while forwarding fds; `spoofingSuppressesX11` disables X11; `spoofingSuppressesGpu`
  disables `/dev/dri`. D-Bus proxy (`sandbox-dbusproxy.c`): with spoofing, UPower/UDisks2 become
  fake services instead of denies — the proxy requests the well-known names (DO_NOT_QUEUE: a real
  host service keeps the name, fail-open) and synthesizes replies (`--fake-upower`,
  `--fake-udisks`, values from env `SANDBOX_DBUS_UPOWER_*` / `SANDBOX_DBUS_UDISKS_*` from the
  spoof model: battery model/percent/state, disk model/serial/size; covers EnumerateDevices,
  Properties Get/GetAll, GetManagedObjects, UDisks2 Manager.BlockDevices, Block/Drive props).
  Managed relays reshape the outer TCP fingerprint: the tlsproxy helper config carries
  `spoofTcp` {ttl,mss,rcvbuf} (`spoofTcpRelayOptions` from the TCP profile — windows ttl=128,
  window 64 KB) applied with setsockopts (IP_TTL/IPV6_UNICAST_HOPS, TCP_MAXSEG, SO_RCVBUF)
  on upstream dials. Audio client identity is masked in box env (`PIPEWIRE_PROPS`,
  `PULSE_PROP_application.name`) when `spoofing.audio.enabled`. MicroVM (`microvm.ts`): `prepareVmLaunch`
  generates the same fake tree (`ensureSpoofingTree`) and exposes `<box>/spoof` via a second 9p
  share `spoofroot`; initramfs includes `libsandbox-audit.so`, `sandbox-launcher`, `sandbox-vm-dns`
  and `sandbox-vm-tlsrelay` plus nftables kernel modules; `sandbox-vm-init` mounts `spoofroot` at
  `/run/.sandbox-spoof`, copies helpers to `/run/.sandbox-*`, and on `SETUP` bind-mounts fake
  `/proc`/`/sys`/`/etc/os-release`/`/proc/swaps`, applies masks, guest TCP sysctls, passwd/group,
  home, RLIMIT and `disableUserns`; `microVmEnv` injects `LD_PRELOAD=/run/.sandbox-audit.so` +
  `SANDBOX_SPOOF_*` env, so OS/Windows preset, uname, `/etc/os-release`, DMI/CPU/RAM/disks/
  network/sensors, CPUID (QEMU `-cpu max` + vendor/brand/family/model/stepping), `hideHypervisor`
  (QEMU `hypervisor=off,kvm=off` + `clocksource=tsc`/`tsc_early_khz`), `smbios` (fake DMI tables),
  RDTSC and browser/TLS work inside the guest (headless: `monitors`/GUI unavailable).
  `antiVm.diskSerial` adds `virtio-blk` serial, `spoofing.network`/`fp.mac` sets `virtio-net` MAC,
  `fp.passwd`/`user` generate `/etc/passwd`/`/etc/group`, `fp.ip`/`spoofing.network` spoof
  `getifaddrs`/ioctl. `validateSpoofingConfig()` validates ranges/UUID/IDs; `store.ts` generates a
  random seed on create/enable, merges group patches, and `startBox` rotates the seed when
  `spoofing.random` is set.
- Browser/TLS/HTTP2/User-Agent/JS spoofing (`packages/daemon/src/tls.ts`, Go helper
  `packages/daemon/native/tlsproxy`): opt-in `spoofing.browser { enabled=false, profile?, bypass[],
  failMode fail-closed|fail-open, blockQuic=true, jsPatch=true }`. One generic engine, profiles are
  declarative data in shared (`SPOOFING_BROWSER_PROFILES`): `chrome-131` (Windows/Linux),
  `edge-131` (Windows), `firefox-133` (Linux), `chrome-android-131` (Android); auto picks a
  profile compatible with `os.preset`/OS platform, explicit incompatible combos fail validation.
  Each profile carries TLS (utls ClientHello preset, ALPN, ciphers, extensions, groups, key shares,
  sigalgs, GREASE/permutation, target JA3/JA4), HTTP/2 (SETTINGS, connection WINDOW_UPDATE,
  PRIORITY frames, pseudo/header order), headers (UA, Sec-CH-UA*, Accept-Language) and JS
  (navigator/screen/WebGL/UAData). `prepareBrowserTls()` runs `sandbox-tlsproxy --prepare` to
  create a per-box ECDSA CA (`<box>/tls/ca.crt|ca.key`, key 0600 and never mounted), Chromium MV3
  extension (MAIN-world `patch.js` + `background.js` proxy-auth with per-start credentials),
  Firefox XPI/policies, combined CA bundle and NSS setup script; `buildBwrapArgs` binds CA cert,
  bundle over system CA paths, extension/XPI and setup script (runs before the command to add CA
  to `~/.pki/nssdb` and Firefox profiles) and sets `SSL_CERT_FILE`/`CURL_CA_BUNDLE`/
  `NODE_EXTRA_CA_CERTS`/etc. For microVM `stageGuestTlsFiles()` copies only public artifacts
  (CA cert/bundle/setup/extension/XPI/policies, never `ca.key`) to `<box>/tls/guest`, exposed
  read-only as 9p share `tlsroot`; `vm-init` copies/binds them to `/tmp/.sandbox-*` and policy
  paths. The Go helper (`ensureTlsProxyBin()`, Go 1.24+ or prebuilt
  `packages/daemon/bin/sandbox-tlsproxy`) terminates client TLS (dynamic leaf certs signed by the
  box CA), speaks HTTP/2 or HTTP/1.1 to the client, dials upstream with uTLS (`utls.ClientHelloID`)
  and custom HTTP/2 framing (profile SETTINGS/WINDOW_UPDATE/PRIORITY/HEADERS order, batched
  receive WINDOW_UPDATE), rewrites UA/Client Hints/Accept-Language, strips Alt-Svc, supports
  `CONNECT`/plain HTTP proxy, transparent `SO_ORIGINAL_DST` listener (IPv4/IPv6), upstream
  HTTP/SOCKS5 proxy, per-box auth, network-rule enforcement (managed), bypass host patterns (raw
  relay), fail-open raw relay on upstream TLS failure and fail-closed otherwise. Host mode starts a
  loopback helper per box (`startHostTlsHelper`, env proxy + Chromium `--proxy-server`/extension
  auth, ephemeral helper for one-shot exec); managed mode runs the helper inside the netns
  (`netns-agent` waits for `ready.json`) and nft redirects TCP 80/443 to port 19081 (`tlsPort`),
  marks helper upstream sockets 0x3 and optionally drops UDP/443 (`blockQuic`); isolated mode has
  no egress. Chromium/Helium gets `--load-extension=/tmp/.sandbox-browser-ext`,
  `--proxy-bypass-list=<-loopback>` and `--disable-quic` through generated `cmdline.rules`;
  Firefox uses XPI/policy when `/etc/firefox/policies` exists. `sandbox-tlsproxy --selftest
  <runtime-profile.json>` runs an in-process TLS/HTTP2 capture server and prints JA3/JA4, HTTP/2
  frames/headers and request headers (used by audit). MicroVM starts the same host helper
  (`startHostTlsHelper`, reachable from the guest as `10.0.2.2:<port>`), passes `tlsroot` via 9p
  and sets env proxy (`HTTP(S)_PROXY` with guest URL), cmdline rules (`--load-extension`,
  `--proxy-server`, `--proxy-bypass-list=<-loopback>`, `--disable-quic`) and trust env; a guest
  `sandbox-vm-tlsrelay` (nft redirect TCP/443→19081, `SO_MARK=3`, authenticated `CONNECT` to the
  host helper) provides transparent TLS interception, and `proxy-relay.conf` (port 19082) handles
  `network.proxyMode=transparent|both` via HTTP/SOCKS5 upstream. Real ECH/pinning/mTLS require
  `bypass`/`fail-open`; ECH GREASE is ignored. `validateSpoofingConfig()` validates profile
  compatibility/bypass patterns.
  Limitations: static binaries bypass shim-based spoofing (bind mounts still work); CPUID
  namespace spoofing works on any x86_64 for dynamic binaries (Intel faulting, AMD int3-patch
  fallback; microVM uses QEMU CPU model); RDTSC covers
  dynamic binaries (microVM/namespace); exact TCP stack beyond relays, X RandR and native
  GPU/WebGL strings, and the server side of the PipeWire protocol are not spoofed.
  QEMU machine: `-M microvm` for RAM < 2048 MB; ≥ 2048 MB automatically switches to `-M pc -nodefaults` (PCI virtio) because the microvm machine fails to boot this kernel with 2 GB+ RAM. Layered microVM images (`isolation.microvm.imageMode=layered`, opt-in): immutable `base.img` + reflink-CoW `session.img`; `boxes.changes` walks the ext4 upper via debugfs, `boxes.commit` swaps the session into the base, snapshots are CoW image copies (kind `image`), encryption = LUKS1 base/session via cryptsetup + QEMU `format=luks,key-secret` (password file 0600, removed on exit). Namespace `reflink` snapshots copy the upper as a CoW directory (whiteouts recorded in meta, excluded on restore).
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
- Desktop isolation (`packages/daemon/src/desktop.ts`, native `sandbox-dbusproxy.c`,
  `sandbox-wayland-comp.c`): prepared per box start (and per one-shot `execBox`) before
  `buildBwrapArgs`, cleaned on stop/exit/failure; sockets live in `<box>/desktop/` and are bound
  into the box's private `$XDG_RUNTIME_DIR`.
  - Policy resolution (`effectiveGuiPolicy`): each toggle is honored independently — `x11`,
    `dbusFilter`, `audioPolicy`, `nestedWayland`; `clipboard != "host"` (or `nestedWayland`)
    requires the nested compositor, and a nested compositor with `clipboard="host"` effectively
    uses a private clipboard (no host bridge). `protect` only enables the extra D-Bus portal
    denies; the TUI/CLI apply a preset of the individual fields when `protect` is switched on
    (TUI: Nested WL on, Clipboard private, Pulse only on, D-Bus filter on, X11 off; CLI
    `--protect` same unless overridden by explicit flags). `dbusFilter` defaults true.
  - `sandbox-dbusproxy.c` (libdbus-1): Unix socket server implementing D-Bus SASL EXTERNAL auth
    (handles `AUTH` → `REJECTED EXTERNAL`, `AUTH EXTERNAL` → `DATA`/`OK`, `BEGIN`); each client
    connection opens a private upstream connection to the real bus with its own auth, so the
    client's `Hello` is forwarded and the upstream unique name is what the client sees. Frames are
    parsed with `dbus_message_demarshal` (header padded to 8-byte boundary + body) and relayed
    verbatim; method calls are filtered by destination bus name (default allow-list + extra
    `--allow`/`--deny` patterns) and interface deny-list (secrets/keyring/portal backend always;
    with `--protect` also ScreenCast, Screenshot, RemoteDesktop, InputCapture, GlobalShortcuts,
    Camera, Location). Denied calls get a synthesized `AccessDenied` error; denials are appended to
    `desktop/dbus-proxy.log`.
  - `sandbox-wayland-comp.c` (wlroots 0.20, compiled with `-DWLR_USE_UNSTABLE`): nested Wayland
    compositor using the Wayland backend; creates only `wl_compositor`, `wl_subcompositor`,
    `xdg_wm_base`, `wl_seat` (keyboard/pointer forwarding), `wl_output`, `wl_shm`/dmabuf and
    optional `wl_data_device_manager` (private clipboard; `--clipboard none` omits it). Clipboard
    selection requests are accepted via `seat.events.request_set_selection` and stay local to the
    nested compositor; no host clipboard bridge and no screencopy/data-control/virtual-keyboard/
    input-capture/foreign-toplevel globals are created. Socket path is explicit (`--socket`).
  - Audio: `audioPolicy = "full"` binds PipeWire + Pulse sockets; `"pulse"` binds only
    `pulse/native` and sets `PULSE_SERVER`. `boxEnv`/`buildBwrapArgs` consult the active
    `DesktopHost` map (`getActiveDesktop`) so `nsenter` commands use the same WAYLAND_DISPLAY/
    DBUS_SESSION_BUS_ADDRESS/XDG_RUNTIME_DIR.
- Event stream (`packages/daemon/src/events.ts`): `createEventSubscription(send, filter)` runs a
  server-side timer (default 700ms, clamp 250..5000ms; unref'ed) plus immediate ticks on
  subscribe/setFilter, computing `boxes.list`, process trees for running boxes, and preview data
  for the filtered box/tab (`log` → logs tail, `files` → changes + fileGraph, `net` → live
  connections + trace). Server keeps one subscription per client socket; notifications are NDJSON
  lines without `id`. Client `openEventStream` handles subscribe response + tick notifications;
  TUI reconnects after 1s on close/error and sends `events.setFilter` when selection/tab changes.
- `nsenter` commands (`execInRunningBox`, `spawnInBox`, PTY) enter the box cgroup namespace (`nsenter -C`)
  and, when `security.dropCaps` is enabled, run through `sandbox-launcher --drop-caps` which clears
  effective/permitted/inheritable/ambient capabilities (fixes nested pasta/slirp userns where uid maps to 0).
- PTY (`packages/daemon/src/pty.ts`): uses Bun's native `Bun.Terminal` + `Bun.spawn(..., {terminal})`.
  `pty.open` requires a running box, builds the same `nsenter` + sandbox inner command as
  `execInRunningBox` (`buildRunningBoxCommand`), joins the box cgroup, and streams decoded UTF-8
  chunks as `{event:"pty", type:"data"}` (200KB replay buffer for late attach; snapshot on attach;
  exit event from `proc.exited`). Closing the client socket closes all PTY sessions opened on it
  (SIGHUP then SIGKILL fallback); stopping the box kills the nsenter process via cgroup.
- Triggers (`packages/daemon/src/triggers.ts`): host-side `/bin/sh -c` commands per event
  (`init/start/stop/exit/recovery`, `timeoutMs` 100..120000 default 10000). Spawned detached with
  env `SANDBOX_BOX`, `SANDBOX_EVENT`, `SANDBOX_BOX_ROOT`, `SANDBOX_TRIGGER_TIMEOUT_MS`; stdout/stderr
  capped at 64KB and appended to `<box>/log.txt` with exit code/duration; errors/timeouts never fail
  the caller. Hooks: server `boxes.create`/`boxes.import` → `init`; runtime `startBox` after start →
  `start`; `stopBox` → `stop`; non-managed exit handler and managed `finalize` → `exit`; server
  `boxes.commit` and `snapshots.restore` → `recovery`.
- Programs/rules (`programs.force`, `programs.start`): `programs.start` commands are spawned inside
  the running box via `spawnInBox` right after start triggers (guarded by runtime still running to
  avoid recursion); `sandbox launch -- <cmd>` matches `programs.force` patterns (glob on full
  command, executable path or basename) across boxes sorted by name and calls `boxes.spawn` on the
  first match.
- Presets (`PRESETS`, `PRESET_TRAIT_COLUMNS`, `PRESET_ALIASES`, `resolvePresetName`, `applyPreset`
  in `packages/shared`): 8 профилей с матрицей сравнения — `hardened` (Security Hardened + Data
  Protection), `security-only`, `private` (Data Protection), `headless` (baseline), `private-compat`
  (Data + Compatibility), `compat` (Compatibility), `virtual` (Virtualization: `isolation.backend =
  "microvm"`, headless, isolated network), `vault` (Compatibility + Encrypted + Confidential,
  `requiresPassword: true`). `compat-firefox` удалён. Старые имена (`security`,
  `privacy`, `compat-chromium`, `compat-headless`, `privacy-compat`) — deprecated-алиасы,
  `resolvePresetName`/`applyPreset` преобразуют их в канонические имена; CLI печатает warning.
  У каждого пресета есть `traits: {securityHardened, dataProtection, compatibility, virtualization,
  encrypted, confidential}`. `applyPreset` deep-merges gui/security/privacy/network/filesystem/
  isolation/encryption patches and sets canonical `config.preset`; server `boxes.applyPreset` calls
  `updateBox` (and `initContainer` when a password-protected preset enables encryption); CLI
  `update --preset` applies preset first, then explicit flags override fields, while `create --preset`
  applies the preset in the daemon after input fields (preset overrides patched fields); CLI
  `presets [--json]` prints the comparison matrix and alias list; TUI `Preset` row applies the same
  patch to form signals (including isolation/encryption/filesystem) without storing a preset name,
  resolves legacy `config.preset` aliases on edit, and key `p` opens the comparison modal
  (Esc/q close, y copy).
- Addons (`packages/daemon/src/addons.ts`): built-in manifests plus user JSON from
  `<configDir>/addons/*.json` (`name`, `description`, `patch`); `applyAddon` unions
  programs/triggers arrays and merges gui/security/privacy/network/env/audit/trace through
  `updateBox`.
- Archives (`image.ts`): `exportBox` accepts `format: box|tar|tar.gz|tar.xz|7z` (inferred from path
  when omitted). Staging contains `manifest.json`, `box.json`, `data/{upper,container,microvm?,snapshots?}`;
  `.box` is `SBXBOX0
` + tar.gz or encrypted `SBXENC1`, tar variants use GNU tar flags, 7z uses
  `bsdtar -a -cf` (or `7z a -t7z`). `importBox` detects SBXENC1/SBXBOX0/gzip/xz/7z/ustar magic and
  extension, lists entries with tar/bsdtar/7z, rejects absolute/`..` paths, extracts to staging and
  reuses the shared import logic (manifest/config, upper/container/microvm/snapshots, container state, btrfs
  path rewrite). Encryption applies only to `.box`.
- Portable mode (`paths.ts`, `packages/client`): `SANDBOX_HOME` (or CLI `--portable <dir>`, stripped
  before daemon autostart) redirects configDir→`<home>/config`, dataDir→`<home>/data`,
  runtimeDir/socket→`<home>/run` (`sandboxd.sock`), daemon log→`<home>/data/daemon.log`; the daemon
  and client compute the same paths, giving an isolated portable instance.
- Privileged helper (`packages/daemon/native/sandbox-privhelper.c`, `packages/daemon/src/privileged.ts`):
  setuid-root/polkit helper with `status` and `relay --proto tcp|udp --listen ADDR --port PORT
  --target-host ADDR --target-port PORT`. `relay` validates numeric addresses/ports, restricts
  privileged ports `<1024` to loopback for non-root callers, binds, drops to real uid/gid, prints
  `READY` and relays TCP (fork per connection with half-close) or UDP (per-client target sockets).
  `prepareManagedNetwork` uses helper relays for host ports `<1024` (or all ports when
  `privileged.enabled` and helper available): for pasta/slirp it allocates an unprivileged loopback
  port for the backend hostfwd and relays the privileged host port to it; veth relays target the
  guest directly. `buildBwrapArgs` adds `--uid/--gid` for `privileged.uid/gid`. Bridge/veth remains
  `sandbox-nethelper`. Polkit policy example in `packaging/polkit/`.
- MicroVM backend (`packages/daemon/src/microvm.ts`, `packages/daemon/native/sandbox-vm-init.c`):
  `config.isolation = { backend: "namespace" | "microvm", microvm: { vcpus, memoryMb, diskMb, kernel? } }`.
  When `backend = "microvm"`, `startBox`/`execBox`/`execInRunningBox`/`spawnInBox`/`stopBox` route to
  the microVM implementation instead of bwrap/nsenter:
  - **Kernel/initramfs**: `resolveVmKernel` picks `isolation.microvm.kernel` / `SANDBOX_VM_KERNEL`
    or `/usr/lib/modules/<uname -r>/vmlinuz` (fallback newest installed vmlinuz), with the matching
    modules dir (`SANDBOX_VM_MODULES` override). `collectVmModules` resolves `9p`, `9pnet_virtio`,
    `overlay`, `virtio_mmio`, `virtio_net`, optional nftables modules (`nf_tables`, `nf_conntrack`,
    `nf_nat`, `nft_ct/compat/limit/log/reject*/chain_nat/redir/masq/nat`) and their `modules.dep`
    dependencies; `.ko.zst` files are decompressed with `zstd` and packed with the statically
    compiled `sandbox-vm-init` agent, `sandbox-launcher`, `libsandbox-audit.so`, `sandbox-vm-dns`,
    `sandbox-vm-tlsrelay` into a gzip cpio newc initramfs cached at
    `<dataDir>/microvm/initramfs-<hash>.cpio.gz`. The agent is built automatically with `gcc -static`
    into `packages/daemon/bin/sandbox-vm-init`.
  - **QEMU**: `qemu-system-x86_64 -M microvm -enable-kvm -cpu <host|max,...> -smp <vcpus> -m <memoryMb>
    -kernel <vmlinuz> -initrd <initramfs> -append "console=ttyS0 rdinit=/init panic=-1 quiet
    loglevel=3 sandbox.root=<overlay|ephemeral|readonly> sandbox.net=<user|none> sandbox.spoof=<0|1>
    sandbox.tls=<0|1> sandbox.io=<0|1> [clocksource=tsc tsc_early_khz=<khz>]"
    -display none -serial stdio -monitor none -no-reboot`, with `virtio-9p-device` (host `/`
    read-only, tag `hostroot`, `security_model=none`), optional `spoofroot`, `tlsroot`, `guestio`
    shares, `virtio-blk-device` (ext4 disk image `<box>/microvm/root.img` for overlay, created with
    `mkfs.ext4` at `diskMb` size), `virtio-serial-device` + `virtserialport,name=sandbox.ctrl`
    backed by a Unix socket (`runtimeDir/vm-<name>.sock` or short `/tmp` fallback), and optionally
    `virtio-net-device` with QEMU user-mode networking (`hostfwd=tcp|udp:<hostAddr>:<host>-10.0.2.15:<guest>`;
    guest IP 10.0.2.15/24, gateway 10.0.2.2, DNS 10.0.2.3). Spoofing CPU uses `-cpu max` plus
    vendor/model-id/family/model/stepping; `antiVm.hideHypervisor` adds `hypervisor=off,kvm=off` and
    `clocksource=tsc tsc_early_khz=<host TSC kHz>` (measured by `sandbox-tscfreq`). QEMU stdout/stderr
    are appended to `<box>/log.txt`.
  - **Guest init/agent**: mounts proc/sys/devtmpfs, loads `/mods/load.list` via `finit_module`,
    mounts hostroot via 9p, configures eth0 with ioctl when `sandbox.net=user`, builds the root:
    overlayfs (`lowerdir=/mnt/host,upperdir=/mnt/disk/upper,workdir=/mnt/disk/work`), tmpfs upper
    for `ephemeral`, or read-only bind for `readonly`; mounts proc/sys/devtmpfs/tmpfs/devpts/shm
    inside the new root and `chroot`s into it. It finds the virtio-serial port whose sysfs name is
    `sandbox.ctrl`, sends `HELLO` and serves a tab-separated, base64-encoded line protocol:
    `SETUP` (hostname, hide/mask paths, machine-id, resolv.conf), `RUN` (command/cwd/env/uid/gid,
    flags `main|bg|pty`, cols/rows), `INPUT`, `RESIZE`, `CLOSE`, `PROCS`, `POWEROFF`, `PING`;
    replies `OK`, `STARTED`, `OUT <id> <o|e|p> <b64>`, `EXIT <id> <code> <signal>`, `ERROR`,
    `PROCS`, `PONG`. Commands are spawned as `/bin/sh -c` with environment, cwd and optional
    uid/gid; the main command exiting powers the guest off (and therefore QEMU); PTYs use
    `posix_openpt`/devpts; background jobs inherit `/dev/console` (serial log). On host disconnect
    the agent tries to reopen the control port so a restarted daemon can reconnect.
  - **Isolation/setup**: guest runs as root inside its own kernel (optional `privileged.uid/gid` are
    applied per child via `setgid`/`setuid`). `SETUP.hidePaths` (Sandbox `dataDir`, `configDir`, box
    root) are covered with mode-000 tmpfs mounts; `privacy.maskSecrets`/`maskPaths` are covered
    with tmpfs (dirs) or an empty bind-mounted file (files); `fingerprint.machineId` writes a
    deterministic `/etc/machine-id`; hostname/resolv.conf are set (on `readonly` root the agent
    bind-mounts files from `/run` tmpfs). QEMU is placed in the box cgroup
    (limits apply to QEMU memory/cpu; `processMemoryMb` launcher RLIMIT is namespace-only),
    `exec`/`spawn`/PTY/`programs.start` and triggers use the
    normal runtime hooks; `stopBox` sends `POWEROFF` (fallback SIGTERM/SIGKILL) and waits for the
    exit handler (runtime `backend: "microvm"`, `vmSocket`). `listProcesses` exposes the QEMU host
    process because guest processes live in a separate kernel.
  - **Validation/limitations** (`validateMicroVmConfig`): x86_64 only; requires QEMU, `/dev/kvm`,
    kernel and agent; rejects `encryption.enabled`; for non-isolated network rejects rules,
    transparent/both proxy, custom DNS policy, static IP other than 10.0.2.15, `incoming=allow`,
    host ports `<1024`; GUI/GPU/D-Bus/audio sockets are not passed through (headless); host
    `changes`/`commit`/snapshots operate on the namespace upper and do not cover `microvm/root.img`
    (box archives include `data/microvm/root.img`); `seccomp`/Landlock/audit/trace and
    `overlayPaths`/`rwPaths`/`roPaths` are namespace-only. QEMU user-mode NAT can reach host
    services via 10.0.2.2; use `network.mode=isolated` for no NIC.
- Storage & encryption:
  - `crypto.ts`: SBXENC1 streaming file format (`magic | 4-byte header length | JSON header | iv(12) |
    ciphertext | tag(16)`, AES-256-GCM with header as AAD); scrypt KDF (N=32768, r=8, p=1,
    maxmem 128 MiB); random-overwrite `wipeFile`.
  - `container.ts`: encrypted upper container. `header.json` stores scrypt KDF params +
    AES-GCM-wrapped random master key (`CONTAINER_AAD`); `state.json` tracks `locked`/`size`;
    locked upper is a gzip tar encrypted to `container/data.enc` (raw master key).
    `prepareContainerForStart` requires initialized container, unlocks with password when locked,
    or re-loads the key when the daemon restarted (key cache is in-memory only). `stopBox`,
    managed `finalize` and non-managed child exit call `autoLockContainer` when
    `encryption.autoLock` is true. `containerBackupKey` exports a 0600 recovery JSON.
  - Root protection (`encryption.rootProtection`): `protected-mount.ts` starts `sandbox-fuse`
    (`native/sandbox-fuse.c`, libfuse3 + OpenSSL `libcrypto`). It mounts FUSE at `<box>/overlay`
    in the host mount namespace, then forks a child that unshares user+mount namespaces, mounts
    a private tmpfs, decrypts `container/data.enc` (opened before the namespace switch) and
    extracts `upper/` + `work/` there; FUSE serves `overlay/upper` and `overlay/work` only to the
    daemon and its descendants (PID ancestry check) — other same-UID host processes get EACCES.
    `boxPaths(..., protectedOverlay=true)` maps `upper`/`work` to `<box>/overlay/{upper,work}`;
    bwrap uses those as overlay upper/work (same FUSE filesystem), `changes`/`snapshots`/`export`
    go through the mount. `data.enc` stays on disk until `lock` (tar of FUSE upper → encrypt →
    stop helper → unmount). Helper parent is a supervisor with `PR_SET_DUMPABLE=0`; key is passed
    over stdin pipe and zeroed after extraction. `rootProtection` cannot be changed after the
    container is enabled; protected exports require a locked container; native snapshots are
    rejected; crash before lock keeps the previous `data.enc` (changes since last lock lost).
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
    Native snapshots cannot be encrypted and are rejected for root-protected containers
    (FUSE mount is not a btrfs/zfs subvolume).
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

### Security audit (`scripts/sandbox-audit.ts`)

Standalone console application (`./sandbox-audit` wrapper / `bun run audit`) that launches
an isolated temporary portable Sandbox instance (`SANDBOX_HOME=<mktemp>`, own daemon/socket),
creates temporary boxes and runs real protection probes grouped into sections: namespaces/
seccomp (including `ptrace` syscall probe: allowed in compat, blocked in strict/allowlist;
dangerous-syscall matrix `mount`/`keyctl`/`bpf`/`userfaultfd`/`io_uring_setup`/
`perf_event_open` returning `EPERM` vs host baseline)/strict userns (`unshare` blocked)/
root+capability + package-install host-write probe/setuid-`sudo` non-elevation/file-capabilities
(`CapEff=0`)/root-pretense package-manager probes (`pacman -Sw` / `apt-get -s install`, host
package DB/cache/marker unchanged)/Landlock/RLIMIT_AS/cgroup/audit-trace/privacy; filesystem
modes/changes/commit/data paths/RAM disk/encrypted container/snapshots/`.box`/archives/secure
erase; isolated and managed network/nftables/DNS/TCP+UDP port forwarding/static IP-MAC/proxy
env/transparent fail-closed/real IPv6 transparent proxy (IPv6 proxy endpoint + IPv6 CONNECT)/
SOCKS5 UDP; desktop (nested Wayland, filtered D-Bus + secrets deny, protect, pulse-only,
clipboard, X11/GPU off); spoofing (all DMI sys/board/chassis/BIOS/UUID fields via sysfs+`dmidecode`,
CPU vendor/family/model/stepping/MHz/cores/threads/cache/topology/freq/nproc/affinity, RAM total/free +
SMBIOS Type 16/17, disk model/serial/WWN/size/rotational/by-id/by-uuid/by-label/mounts/df/SG_IO,
PCI/GPU/DRM/USB/audio/input/sensors/OS, nested Wayland `wl_output` via proxy, CPUID shim on Intel,
TCP profile in managed netns, microVM disk serial); triggers/programs/force rules/presets (8 профилей, traits для сравнения
профилей включая Virtualization; `virtual` → microVM; `vault` requires password) /addons; microVM (QEMU/KVM
separate kernel + disk) and privileged helpers. Output is PEAS-style colored sections with `[isolated]`,
`[Not isolated]`, `[skipped]` per check plus `где:`/`как:` lines and a summary; `--json`,
`--quick`, `--no-color`, `--keep`, `--workdir` are supported. The temporary daemon and boxes
are always cleaned up; real user boxes are untouched. Exit code 1 if any `Not isolated`.
With `--box NAME` the tool reads `<configDir>/boxes/NAME.json` read-only (normal home or
`SANDBOX_HOME` from the caller's environment), creates a temporary clone with the same
protection settings (storage/overlay/command/triggers/programs isolated for safety) and
audits the actual configuration: enabled protections are verified dynamically, disabled
ones are reported as `Not isolated`; the original config/data/daemon are not modified.
Target checks also include the syscall matrix for the configured seccomp profile, setuid/sudo
and file-capability probes, package-manager probe, UDP/TCP port forwarding, and IPv6
transparent-proxy nftables (`table ip6 sandbox_nat6`) verification.
Each result carries remediation metadata (`setting`, `enable`, `disable`, `tui`): in `--box`
mode the report prints a compact «Регулировка: что включить / выключить» block, and
`--menu` opens an interactive PEAS-style menu (filter by status, navigate checks, view
the exact `sandbox update <box> ...` commands and TUI path; static list when not a TTY).
The menu is read-only and does not edit configs.

### Client (packages/client)

NDJSON JSON-RPC over Unix socket with timeouts, plus `ensureDaemon()` which spawns
`sandboxd` detached and waits for `ping`. `openEventStream(handlers, filter)` opens a persistent
socket for `events.subscribe`/`events.setFilter` and dispatches `tick` events with reconnect handled
by the caller; `openPtyStream(name, opts, onEvent)` opens a dedicated socket for `pty.open` and
returns `write`/`resize`/`close` methods while delivering snapshot/data/exit events.

### CLI (packages/cli)

`sandbox list|create|info|update|start|stop|logs|exec|network|changes|commit|connections|filegraph|trace|snapshots|snapshot|container|erase|export|import|archive|presets|addons|addon|privileged|microvm|launch|rm|tui` (global `--portable <dir>`). `presets` печатает таблицу сравнения профилей (Security Hardened / Data Protection / Compatibility / Virtualization / Encrypted / Confidential) и список deprecated-алиасов, `presets --json` — те же данные с `traits`.
`create`/`update` accept `--net-backend auto|pasta|slirp4netns|veth`, `--mask-secrets`,
`--mask-paths`, `--anti-fingerprint`, `--fp-machine-id/--fp-passwd/--fp-mac/--fp-ip` (and `--no-*`),
`--encrypt/--no-encrypt`, `--password`, `--encrypt-snapshots/--no-encrypt-snapshots`,
`--auto-lock/--no-auto-lock`, `--root-protection/--no-root-protection`,
`--confidential/--no-confidential`, `--spoof/--no-spoof`, `--spoof-profile`, `--spoof-consistency`,
`--spoof-json`, `--spoof-seed`, `--spoof-reseed`, `--spoof-<group>/--no-spoof-<group>`, `--spoof-battery`,
`--spoof-tcp-profile/ttl/mss`, `--spoof-cpu-brand/cores/threads`, `--spoof-memory-mb`, `--spoof-dmi-product/serial`,
`--spoof-disk-model/serial`, `--spoof-gpu-model`, `--spoof-monitor-model`, `--spoof-os-release`,
`--spoof-os-preset`, `--spoof-hardware-preset`, `--spoof-random/--no-spoof-random`,
`--spoof-browser/--no-spoof-browser`, `--spoof-browser-profile`, `--spoof-browser-bypass`,
`--spoof-browser-fail-mode`, `--spoof-browser-block-quic/--no-spoof-browser-block-quic`,
`--spoof-browser-js/--no-spoof-browser-js`,
repeated `--cmdline-rule 'exe=...;action=...'` (or JSON) /
`--no-cmdline-rules`, `--ram-disk/--no-ram-disk`, `--protect/--no-protect`,
`--nested-wayland/--no-nested-wayland`, `--dbus-filter/--no-dbus-filter`,
`--dbus-allow a,b`, `--dbus-deny a,b`, `--audio-policy full|pulse`, `--clipboard host|private|none`;
`start` accepts `--password` (or `SANDBOX_CONTAINER_PASSWORD`); `snapshot create` accepts
`--incremental|--native|--encrypt|--no-encrypt|--password|--note`; `snapshot restore` accepts
`--path a,b` and `--password`; `container <name> status|init|unlock|lock|backup-key`; `erase`
accepts `--snapshots --logs --passes N`; `export` accepts `--snapshots --encrypt --password`;
`import` accepts `--name --password`. `create`/`update` accept `--preset`, repeated `--trigger-{init,start,stop,exit,recovery}`, `--trigger-timeout`, `--force-programs`, `--start-programs`, `--privileged/--no-privileged`, `--priv-uid/--priv-gid`, `--user/--no-user`, `--user-name NAME`, `--user-home PATH`, `--no-user-home`, `--isolation namespace|microvm`, `--microvm/--no-microvm`, `--vm-cpus N`, `--vm-memory MB`, `--vm-disk MB`, `--vm-kernel PATH` (`--no-vm-kernel`); `archive export|import` wraps archive formats; `launch -- <cmd>` uses force rules; `presets`, `addons`, `addon apply <box> <addon>`, `privileged`, `microvm` expose templates/addons/helper/microVM status. `sandbox list` prints an `ISO` column (`namespace`/`microvm`). Snapshot passwords fall back to `SANDBOX_SNAPSHOT_PASSWORD`
(or container password env), `.box` images to `SANDBOX_BOX_PASSWORD`.
`network <name> [--reset]`
prints backend, IPv4/IPv6 identity, proxy/UDP capability, DNS stats (with cache hits/misses) and nft counters.

### TUI (packages/tui)

OpenTUI + SolidJS with a dark terminal palette (`#0d0d0d` background,
`#fab283` peach accent), top bar, sidebar with sandboxes, detail cards, tabbed preview panel
(`log` / `files` / `net`), modal forms and footer key hints.

Screens:
- main: sidebar with sandboxes and a live process tree under each running box (name + uid,
  nested children), selected box details + preview panel tabs; `Tab` switches tabs, `g` toggles
  table/graph in files/net, `Shift+↑`/`Shift+↓`/`PgUp`/`PgDn`/`Home`/`End` and mouse wheel scroll
  the active tab, `Shift+C` commits files, `y` copies active tab
- `p`: preset comparison modal (comparison matrix: Security Hardened / Data Protection /
  Compatibility / Virtualization / Encrypted / Confidential; Esc/q close, `y` copies the table). `?` help also lists it.
- `n`: new sandbox form — top-level `Mode` selector (`Namespace (seccomp)` / `MicroVM (KVM)`); `formTreeFor(mode, backend)` + `childrenFor(gid, backend)` build backend-specific trees: microVM shows `MicroVM` (vCPU/RAM/disk/kernel; disk locked outside `overlay`), Network (isolated/host/managed, proxy env/transparent/both, DNS policy, rules/nftables, ports >=1024, static MAC, incoming=allow; staticIp locked to 10.0.2.15), Hardening (seccomp/Landlock/dropCaps/confidential/strict), Privacy (masking/machine-id/passwd/MAC/IP), Spoofing (full group tree incl. `Hardware preset`, `Random per start`, OS preset, CPU `RDTSC spoof`, `Browser/TLS` profile/bypass/fail mode/QUIC/JS, `AntiVm` hideHypervisor/SMBIOS/diskSerial, JSON overrides; only `monitors` is forced off as headless), Triggers, Programs (force/start/cmdline rules), Privileged (UID/GID), User, Limits (cgroup limits on QEMU + `processMemoryMb`), Audit; namespace shows the full set. `compat.ts` validates host ports `<1024` (`✗`), locks proxy/ports/staticMac when isolated, warns on proxy reachability (host is `10.0.2.2`), `memory.max < vmMemory+64`, Static MAC override of spoof MAC, forces GUI/encryption off and `sp_monitors_enabled=false` in microVM, restricts `Browser/TLS profile` to OS-compatible profiles (`✗` on mismatch), warns host/isolated TLS interception limits, and warns/locks namespace `spoofing.network` outside managed netns and `antiVm.hideHypervisor` without the CPU group. `visibleFormRows`/`allFormFields`/search use the same backend-filtered tree. Compact hierarchical menu with arbitrary-depth nested groups (`GROUP_CHILDREN` is recursive; `visibleFormRows`/`allFormFields` walk children with depth/indent): basic fields (name, description, command, hostname, work dir, data dir, RAM disk, encrypt, auto-lock, encrypt snapshots, root protection, filesystem, `Preset`) plus collapsed groups with summaries: `Network → Mode & proxy / DNS / Rules & ports`, `Desktop`, `Protect`, `Hardening → Strict / conf / Seccomp / caps / Landlock`, `Privacy → Masking / Fingerprint`, `Spoofing → CPU / Memory / DMI / Disks / GPU / Network / Monitors / Input / Audio / USB / PCI / OS / Browser/TLS / Sensors / TCP / AntiVM` (each subgroup has its own toggle/fields and summary), `Triggers`, `Programs`, `Privileged`, `User` (`User isolation`, `Username`, `Home`; namespace view), `Isolation`, `Limits`, `Audit`. `Enter`/`→` expands a group at any level, `←` collapses it; children are indented and navigated with `Tab/↑↓`.
- `e`: edit sandbox settings — same groups plus hostname/work dir and encrypted-container toggles (encrypt enable/disable with password prompt + container init, auto-lock, encrypt snapshots, root protection); all groups start collapsed with live summaries.
- `Ctrl+F` (main/new/edit): search modal. In main it filters boxes by name/description/status/config and Enter selects the box; in new/edit it searches all setting labels/groups/current values across collapsed groups, Enter expands ancestor groups and focuses the matching field.
- `t`: built-in PTY terminal (`terminal` view) for the selected running box. Uses `TerminalScreen`
  (`packages/tui/src/terminal.ts`): VT parser (CSI cursor/erase/insert/delete/scroll region/SGR
  colors 16/256/truecolor, alternate screen `?1049`, DSR replies, OSC title) rendering grouped
  spans per row with theme colors and a highlighted cursor; keys/paste/`Ctrl+C` are forwarded raw
  to the PTY (`terminalKeySequence`), dimensions are forwarded on resize, and `F10`/`Ctrl+]`
  detaches. An exit event leaves the final screen visible with an exited status.
- `S`: snapshots & container modal — container status line, snapshot list, create full (`c`) /
  incremental (`i`) / native (`n`) / encrypted (`x`), restore (`r`), file list (`v`/Enter) with
  Space-selection and Enter selective recovery, delete (`d`), unlock (`u`) / lock (`l`) container,
  backup master key (`b`), copy list (`y`); password prompt modal masks input (`•`) for
  unlock/start/snapshot decrypt/backup
- `c`: run custom command in the selected box
- `l`: full-screen log viewer
- compatibility regulation (`packages/tui/src/compat.ts`): `computeCompat(snapshot)` returns per-field `CompatInfo` (`tone`, `locked`, `force`, `allowedValues`, `reason`); form rows render `⚠` warning / `⊘` locked / `↳` forced / `✗` error with reason, key handler blocks locked fields (toast with reason) and restricts choice cycling to `allowedValues`, `createEffect` applies forced values when a priority setting changes (microVM forces GUI/encryption/network-compatible values; spoofing.monitors forces Wayland+nested Wayland and X11 off; spoofing.gpu forces gui.gpu off; spoofing.tcp disabled outside managed network; rootProtection forced off without Encrypt and locked after container init; proxyMode/staticIp/network fields constrained by mode/backend; Landlock/Seccomp subfields locked when parent off; empty Landlock allowlist is an error and blocks save)
- `d`: delete confirmation
- `Shift+D`: restart daemon confirmation modal (`y` — остановить запущенные боксы, отправить `SIGTERM` старому `sandboxd` по PID из `ping`, дождаться выхода, `ensureDaemon()` + `connectEvents()` + `refresh()`; TUI переподключается к новому демону, тост с old/new PID)
- `?`: help

The TUI no longer polls with `setInterval`: `onMount` opens `openEventStream`, applies `tick`
events (boxes, process trees, active preview) via `applyTick`, updates the filter on selection/tab
changes (`syncEventFilter`), and reconnects on stream errors. One-shot `refresh()` calls from
actions request an immediate tick via `events.setFilter` and wait for it.

## Design principles

1. **No custom kernel module.** Compose mainline primitives: namespaces, overlayfs,
   seccomp, cgroup v2.
2. **Fail closed.** Network is isolated by default; proxy/ports require explicit policy.
3. **Daemon owns state; clients are thin.** TUI, CLI and other clients use the same RPC.

