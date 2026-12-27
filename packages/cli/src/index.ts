#!/usr/bin/env bun
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ensureDaemon, rpcCall } from "@sandbox/client";
import {
  mergeSpoofingConfig,
  normalizeIsolationConfig,
  normalizePrivacyConfig,
  normalizeSpoofingConfig,
  normalizePrivilegedConfig,
  normalizeProgramsConfig,
  normalizeSecurityConfig,
  normalizeTriggersConfig,
  normalizeUserConfig,
  PRESETS,
  PRESET_ALIASES,
  PRESET_TRAIT_COLUMNS,
  resolvePresetName,
  SPOOFING_OS_PRESETS,
  SPOOFING_OS_IDENTITY_FIELDS,
  SPOOFING_HARDWARE_PRESETS,
  resolveSpoofingOsPreset,
  resolveSpoofingHardwarePreset,
  resolveSpoofingBrowserProfile,
  SPOOFING_BROWSER_PROFILES,
  spoofingOsPresetFields,
} from "@sandbox/shared";
import type {
  BoxConfig,
  BoxExportResult,
  BoxImportResult,
  BoxInfo,
  ChangesResult,
  CommandLineRule,
  CommitResult,
  ConnectionsResult,
  ContainerStatus,
  CreateBoxInput,
  EncryptionInput,
  ExecResult,
  GuiConfig,
  IsolationBackend,
  IsolationConfig,
  LogsResult,
  MicroVmStatus,
  NetworkBackend,
  NetworkConfig,
  NetworkMode,
  NetworkRule,
  NetworkStatus,
  PortForward,
  PresetDefinition,
  PrivacyConfig,
  PrivilegedConfig,
  ProgramsConfig,
  ProxyMode,
  SecureEraseResult,
  SecurityConfig,
  UserConfig,
  WineConfig,
  WineDriveConfig,
  WineStatus,
  SnapshotFileEntry,
  SnapshotInfo,
  SpoofingConfig,
  SpoofingInput,
  TriggerEvent,
  TriggersConfig,
} from "@sandbox/shared";

function usage(): never {
  console.log(`Sandbox CLI 0.1.0

Usage:
  sandbox [--portable <dir>] <command> ...
  sandbox list
  sandbox create <name> [--command <cmd>] [--data-dir <path>] [--net] [--net-mode isolated|host|managed]
                 [--net-backend auto|pasta|slirp4netns|veth|tap]
                 [--proxy <url>] [--proxy-mode off|env|transparent|both] [--ephemeral] [--readonly]
                 [--dns-mode any|allow|deny] [--dns-allow a.com,b.com] [--dns-deny c.com] [--dns-servers 1.1.1.1]
                 [--rules "allow 0.0.0.0/0 443 tcp; deny 10.0.0.0/8"] [--ports "8080:80,5353:53/udp"]
                 [--static-ip 10.0.2.15/24] [--static-mac 02:42:0a:00:02:0f] [--incoming deny|allow]
                 [--no-gui] [--wayland|--no-wayland] [--x11|--no-x11] [--audio|--no-audio]
                 [--gpu|--no-gpu] [--dbus|--no-dbus] [--wayland-only] [--strict] [--no-seccomp]
                 [--seccomp-mode deny|allowlist] [--landlock|--no-landlock]
                 [--landlock-mode allowlist|denylist] [--landlock-allow /usr,/etc]
                 [--landlock-deny ~/.ssh,~/.gnupg] [--landlock-access read|write|full]
                 [--landlock-net|--no-landlock-net] [--landlock-connect-ports 443,80] [--landlock-bind-ports 8080]
                 [--mask-secrets|--no-mask-secrets] [--mask-paths ~/.aws,~/.kube]
                 [--anti-fingerprint|--no-anti-fingerprint]
                 [--fp-machine-id|--no-fp-machine-id] [--fp-passwd|--no-fp-passwd]
                 [--fp-mac|--no-fp-mac] [--fp-ip|--no-fp-ip]
                 [--encrypt] [--password <pw>] [--encrypt-snapshots] [--no-auto-lock] [--root-protection] [--no-root-protection] [--ram-disk]
                 [--confidential|--no-confidential] [--cmdline-rule "exe=...;action=add;args=..."]... [--no-cmdline-rules]
                 [--spoof|--no-spoof] [--spoof-profile generic-desktop|generic-laptop] [--spoof-consistency strict|best-effort]
                 [--spoof-json JSON] [--spoof-seed HEX] [--spoof-reseed]
                 [--spoof-cpu|--no-spoof-cpu] [--spoof-memory|--no-spoof-memory] [--spoof-dmi|--no-spoof-dmi]
                 [--spoof-disks|--no-spoof-disks] [--spoof-gpu|--no-spoof-gpu] [--spoof-network|--no-spoof-network]
                 [--spoof-monitors|--no-spoof-monitors] [--spoof-input|--no-spoof-input] [--spoof-audio|--no-spoof-audio]
                 [--spoof-usb|--no-spoof-usb] [--spoof-pci|--no-spoof-pci] [--spoof-os|--no-spoof-os]
                 [--spoof-sensors|--no-spoof-sensors] [--spoof-tcp|--no-spoof-tcp] [--spoof-antivm|--no-spoof-antivm]
                 [--spoof-browser|--no-spoof-browser] [--spoof-browser-profile auto|chrome-131|edge-131|firefox-133|chrome-android-131]
                 [--spoof-browser-bypass HOSTS] [--spoof-browser-fail-mode fail-closed|fail-open]
                 [--spoof-browser-block-quic|--no-spoof-browser-block-quic] [--spoof-browser-js|--no-spoof-browser-js]
                 [--spoof-battery|--no-spoof-battery] [--spoof-tcp-profile linux|windows|macos]
                 [--spoof-cpu-brand STR] [--spoof-cpu-cores N] [--spoof-cpu-threads N] [--spoof-cpu-mhz N] [--spoof-rdtsc|--no-spoof-rdtsc]
                 [--spoof-memory-mb N] [--spoof-memory-type DDR4|DDR5] [--spoof-memory-speed N] [--spoof-memory-modules N]
                 [--spoof-memory-vendor STR] [--spoof-memory-part STR] [--spoof-memory-serial STR] [--spoof-memory-form DIMM|SODIMM]
                 [--spoof-dmi-sys-vendor STR] [--spoof-dmi-product STR] [--spoof-dmi-serial STR] [--spoof-dmi-uuid UUID]
                 [--spoof-dmi-board-vendor STR] [--spoof-dmi-board-name STR] [--spoof-dmi-board-serial STR] [--spoof-dmi-chassis-type N]
                 [--spoof-dmi-bios-vendor STR] [--spoof-dmi-bios-version STR] [--spoof-dmi-bios-date STR]
                 [--spoof-disk-model STR] [--spoof-disk-serial STR]
                 [--spoof-gpu-model STR] [--spoof-monitor-model STR] [--spoof-os-release STR]
                 [--spoof-os-preset auto|ubuntu|debian|fedora|arch|android|windows|linuxmint|kali|opensuse|alpine]
                 [--spoof-hardware-preset auto|office|gaming|workstation|laptop|ultrabook|minimal] [--spoof-random|--no-spoof-random]
                 [--spoof-tcp-ttl N] [--spoof-tcp-mss N]
                 [--protect|--no-protect] [--nested-wayland|--no-nested-wayland]
                 [--dbus-filter|--no-dbus-filter] [--dbus-allow a,b] [--dbus-deny a,b]
                 [--audio-policy full|pulse] [--clipboard host|private|none]
                 [--preset hardened|security-only|private|headless|private-compat|compat|virtual|windows|vault]
                 [--trigger-init CMD]... [--trigger-start CMD]... [--trigger-stop CMD]... [--trigger-exit CMD]...
                 [--trigger-recovery CMD]... [--trigger-timeout MS]
                 [--force-programs a,b] [--start-programs "cmd1,cmd2"] [--privileged|--no-privileged]
                 [--package-install|--no-package-install] [--priv-uid N] [--priv-gid N] [--user|--no-user] [--user-name NAME] [--user-home PATH]
                 [--isolation namespace|microvm|wine] [--microvm|--no-microvm] [--wine|--no-wine] [--vm-image-mode raw|layered]
                 [--vm-cpus N] [--vm-memory MB] [--vm-disk MB] [--vm-kernel PATH]
                 [--wine-version win11|win10|win8|win7|winxp] [--wine-arch win64|win32]
                 [--wine-vd WxH|--no-wine-vd] [--wine-drive "C=/path"] [--wine-drive-clear]
                 [--wine-share-host|--wine-hide-host] [--wine-esync|--no-wine-esync] [--wine-fsync|--no-wine-fsync]
                 [--audit|--no-audit] [--trace|--no-trace] [--memory MB] [--memory-high MB] [--swap-max MB]
                 [--process-memory MB] [--pids N] [--cpu PERCENT] [--cpu-weight N] [--io-weight N]
                 [--io-max "8:0 rbps=1048576 wbps=524288"] [--cpuset-cpus 0-3] [--cpuset-mems 0]
  sandbox info <name>
  sandbox spoofing <name>
  sandbox update <name> [--description <text>] [--command <cmd>] [--hostname <name>] [--data-dir <path>]
                 [--net|--no-net] [--net-mode isolated|host|managed]
                 [--net-backend auto|pasta|slirp4netns|veth|tap] [--tap-bridge br0] [--proxy <url>]
                 [--proxy-mode off|env|transparent|both] [--dns-mode any|allow|deny]
                 [--dns-allow a.com,b.com] [--dns-deny c.com] [--dns-servers 1.1.1.1]
                 [--rules "allow 0.0.0.0/0 443 tcp"] [--ports "8080:80"] [--static-ip ...] [--static-mac ...]
                 [--incoming deny|allow] [--overlay|--ephemeral|--readonly]
                 [--strict|--compat] [--seccomp|--no-seccomp] [--seccomp-mode deny|allowlist]
                 [--landlock|--no-landlock] [--landlock-mode allowlist|denylist] [--landlock-allow ...]
                 [--landlock-deny ...] [--landlock-access read|write|full] [--landlock-net|--no-landlock-net]
                 [--landlock-connect-ports ...] [--landlock-bind-ports ...]
                 [--mask-secrets|--no-mask-secrets] [--mask-paths ...] [--anti-fingerprint|--no-anti-fingerprint]
                 [--fp-machine-id|--no-fp-machine-id] [--fp-passwd|--no-fp-passwd]
                 [--fp-mac|--no-fp-mac] [--fp-ip|--no-fp-ip] [--no-gui] [--wayland-only]
                 [--encrypt|--no-encrypt] [--password <pw>] [--encrypt-snapshots|--no-encrypt-snapshots]
                 [--auto-lock|--no-auto-lock] [--root-protection|--no-root-protection] [--ram-disk|--no-ram-disk]
                 [--confidential|--no-confidential] [--cmdline-rule "..."|--no-cmdline-rules]
                 [--spoof|--no-spoof] [--spoof-profile ...] [--spoof-consistency ...] [--spoof-json JSON] [--spoof-reseed]
                 [--spoof-cpu|--no-spoof-cpu] [--spoof-memory|--no-spoof-memory] [--spoof-dmi|--no-spoof-dmi]
                 [--spoof-disks|--no-spoof-disks] [--spoof-gpu|--no-spoof-gpu] [--spoof-network|--no-spoof-network]
                 [--spoof-monitors|--no-spoof-monitors] [--spoof-input|--no-spoof-input] [--spoof-audio|--no-spoof-audio]
                 [--spoof-usb|--no-spoof-usb] [--spoof-pci|--no-spoof-pci] [--spoof-os|--no-spoof-os]
                 [--spoof-sensors|--no-spoof-sensors] [--spoof-tcp|--no-spoof-tcp] [--spoof-antivm|--no-spoof-antivm]
                 [--spoof-browser|--no-spoof-browser] [--spoof-browser-profile auto|chrome-131|edge-131|firefox-133|chrome-android-131]
                 [--spoof-browser-bypass HOSTS] [--spoof-browser-fail-mode fail-closed|fail-open]
                 [--spoof-browser-block-quic|--no-spoof-browser-block-quic] [--spoof-browser-js|--no-spoof-browser-js]
                 [--spoof-battery|--no-spoof-battery] [--spoof-tcp-profile ...] [--spoof-cpu-brand STR] [--spoof-cpu-cores N]
                 [--spoof-cpu-threads N] [--spoof-cpu-mhz N] [--spoof-rdtsc|--no-spoof-rdtsc] [--spoof-memory-mb N] [--spoof-memory-type ...] [--spoof-memory-speed N]
                 [--spoof-memory-modules N] [--spoof-memory-vendor STR] [--spoof-memory-part STR] [--spoof-memory-serial STR] [--spoof-memory-form DIMM|SODIMM]
                 [--spoof-dmi-sys-vendor STR] [--spoof-dmi-product STR] [--spoof-dmi-serial STR] [--spoof-dmi-uuid UUID]
                 [--spoof-dmi-board-vendor STR] [--spoof-dmi-board-name STR] [--spoof-dmi-board-serial STR] [--spoof-dmi-chassis-type N]
                 [--spoof-dmi-bios-vendor STR] [--spoof-dmi-bios-version STR] [--spoof-dmi-bios-date STR]
                 [--spoof-disk-model STR] [--spoof-disk-serial STR] [--spoof-gpu-model STR] [--spoof-monitor-model STR]
                 [--spoof-os-release STR]
                 [--spoof-os-preset auto|ubuntu|debian|fedora|arch|android|windows|linuxmint|kali|opensuse|alpine]
                 [--spoof-hardware-preset auto|office|gaming|workstation|laptop|ultrabook|minimal] [--spoof-random|--no-spoof-random]
                 [--spoof-tcp-ttl N] [--spoof-tcp-mss N]
                 [--protect|--no-protect] [--nested-wayland|--no-nested-wayland]
                 [--dbus-filter|--no-dbus-filter] [--dbus-allow ...] [--dbus-deny ...]
                 [--audio-policy full|pulse] [--clipboard host|private|none]
                 [--preset ...] [--trigger-init CMD]... [--trigger-start CMD]... [--trigger-stop CMD]...
                 [--trigger-exit CMD]... [--trigger-recovery CMD]... [--trigger-timeout MS] [--no-triggers]
                 [--force-programs a,b] [--start-programs "cmd1,cmd2"] [--no-programs]
                 [--privileged|--no-privileged] [--package-install|--no-package-install] [--priv-uid N] [--priv-gid N]
                 [--user|--no-user] [--user-name NAME] [--user-home PATH] [--no-user-home]
                 [--isolation namespace|microvm|wine] [--microvm|--no-microvm] [--wine|--no-wine] [--vm-image-mode raw|layered]
                 [--vm-cpus N] [--vm-memory MB] [--vm-disk MB] [--vm-kernel PATH|--no-vm-kernel]
                 [--wine-version win11|win10|win8|win7|winxp] [--wine-arch win64|win32]
                 [--wine-vd WxH|--no-wine-vd] [--wine-drive "C=/path"] [--wine-drive-clear]
                 [--wine-share-host|--wine-hide-host] [--wine-esync|--no-wine-esync] [--wine-fsync|--no-wine-fsync]
                 [--wayland|--no-wayland] [--x11|--no-x11] [--audio|--no-audio]
                 [--gpu|--no-gpu] [--dbus|--no-dbus] [--audit|--no-audit] [--trace|--no-trace]
                 [--memory MB] [--memory-high MB] [--swap-max MB] [--process-memory MB] [--pids N]
                 [--cpu PERCENT] [--cpu-weight N] [--io-weight N] [--io-max ...]
                 [--cpuset-cpus ...] [--cpuset-mems ...]
  sandbox start <name> [--command <cmd>] [--password <pw>]
  sandbox stop <name>
  sandbox logs <name> [--lines N] [--clear]
  sandbox exec <name> -- <command...>
  sandbox network <name> [--reset]
  sandbox changes <name>
  sandbox commit <name>
  sandbox connections <name>
  sandbox filegraph <name>
  sandbox trace <name> [--lines N] [--clear]
  sandbox snapshots <name>
  sandbox snapshot create <name> [--incremental] [--native] [--reflink] [--encrypt|--no-encrypt] [--password <pw>] [--note <text>]
  sandbox snapshot restore <name> <id> [--path rel1,rel2] [--password <pw>]
  sandbox snapshot files <name> <id> [--password <pw>]
  sandbox snapshot delete <name> <id>
  sandbox container <name> status|init|unlock|lock|backup-key [--password <pw>] [--out <file>]
  sandbox erase <name> [--snapshots] [--logs] [--passes N]
  sandbox export <name> [file.box] [--format box|tar|tar.gz|tar.xz|7z] [--encrypt] [--password <pw>] [--snapshots]
  sandbox import <file> [--name <new>] [--password <pw>]
  sandbox archive export <name> <file> [--format ...] [--snapshots]
  sandbox archive import <file> [--name <new>] [--password <pw>]
  sandbox presets [--json]
  sandbox addons
  sandbox addon apply <box> <addon>
  sandbox privileged
  sandbox microvm
  sandbox wine
  sandbox launch -- <command...>
  sandbox rm <name> [--keep-data]
  sandbox tui
`);
  process.exit(1);
}

function parseFlags(args: string[]) {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  const repeated: Record<string, string[]> = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") {
      flags["--"] = args.slice(i + 1).join(" ");
      break;
    }
    if (a.startsWith("--")) {
      const next = args[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        flags[a] = next;
        if (/^--(trigger-(init|start|stop|exit|recovery)|cmdline-rule|wine-drive)$/.test(a)) {
          (repeated[a] ??= []).push(next);
        }
        i++;
      } else {
        flags[a] = true;
      }
    } else {
      positional.push(a);
    }
  }
  return { positional, flags, repeated };
}

function applyPortableArgs(args: string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--portable") {
      const dir = args[i + 1];
      if (!dir) {
        console.error("--portable requires a directory");
        process.exit(1);
      }
      const expanded = dir === "~" || dir.startsWith("~/") ? path.join(os.homedir(), dir.slice(1)) : dir;
      process.env.SANDBOX_HOME = path.resolve(expanded);
      i++;
      continue;
    }
    out.push(args[i]);
  }
  return out;
}

function splitList(value: string | boolean | undefined): string[] {
  if (typeof value !== "string") return [];
  return value
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function parseNetworkMode(value: string | boolean | undefined): NetworkMode | undefined {
  if (typeof value !== "string") return undefined;
  if (value === "isolated" || value === "host" || value === "managed") return value;
  throw new Error(`Invalid --net-mode: ${value} (use isolated|host|managed)`);
}

function parseNetworkBackend(value: string | boolean | undefined): NetworkBackend | undefined {
  if (typeof value !== "string") return undefined;
  if (value === "auto" || value === "pasta" || value === "slirp4netns" || value === "veth" || value === "tap") return value;
  throw new Error(`Invalid --net-backend: ${value} (use auto|pasta|slirp4netns|veth|tap)`);
}

function parseProxyMode(value: string | boolean | undefined): ProxyMode | undefined {
  if (typeof value !== "string") return undefined;
  if (value === "off" || value === "env" || value === "transparent" || value === "both") return value;
  throw new Error(`Invalid --proxy-mode: ${value} (use off|env|transparent|both)`);
}

function parseRulesSpec(value: string | boolean | undefined): NetworkRule[] | undefined {
  if (typeof value !== "string") return undefined;
  const rules: NetworkRule[] = [];
  for (const raw of value.split(";")) {
    const spec = raw.trim();
    if (!spec) continue;
    const parts = spec.split(/\s+/);
    const action = parts[0];
    if (action !== "allow" && action !== "deny") throw new Error(`Invalid rule "${spec}": expected allow|deny ...`);
    if (parts.length < 2) throw new Error(`Invalid rule "${spec}": expected action CIDR [PORT] [PROTO]`);
    const cidr = parts[1] === "*" || parts[1] === "any" ? undefined : parts[1];
    const portRaw = parts[2] && parts[2] !== "*" ? parts[2] : undefined;
    const protoRaw = parts[3] ?? "any";
    if (!["tcp", "udp", "icmp", "any"].includes(protoRaw)) {
      throw new Error(`Invalid rule protocol "${protoRaw}" in "${spec}"`);
    }
    rules.push({
      action,
      cidr,
      port: portRaw,
      protocol: protoRaw as NetworkRule["protocol"],
    });
  }
  return rules;
}

function parsePortsSpec(value: string | boolean | undefined): PortForward[] | undefined {
  if (typeof value !== "string") return undefined;
  const ports: PortForward[] = [];
  for (const raw of value.split(",")) {
    let spec = raw.trim();
    if (!spec) continue;
    let protocol: "tcp" | "udp" = "tcp";
    const slash = spec.lastIndexOf("/");
    if (slash >= 0) {
      const p = spec.slice(slash + 1).toLowerCase();
      if (p !== "tcp" && p !== "udp") throw new Error(`Invalid port protocol in "${raw}"`);
      protocol = p;
      spec = spec.slice(0, slash);
    }
    let hostAddress: string | undefined;
    const at = spec.lastIndexOf("@");
    if (at >= 0) {
      hostAddress = spec.slice(0, at);
      spec = spec.slice(at + 1);
    }
    const m = /^(\d+):(\d+)$/.exec(spec);
    if (!m) throw new Error(`Invalid port forward "${raw}" (use host:guest[/tcp|udp], optional addr@host:guest)`);
    ports.push({ host: Number(m[1]), guest: Number(m[2]), protocol, hostAddress });
  }
  return ports;
}

function applyNetworkFlags(net: NetworkConfig, flags: Record<string, string | boolean>): NetworkConfig {
  const next: NetworkConfig = {
    ...net,
    dns: { ...net.dns, allow: [...net.dns.allow], deny: [...net.dns.deny], servers: [...net.dns.servers] },
    rules: net.rules.map((r) => ({ ...r })),
    ports: net.ports.map((p) => ({ ...p })),
  };
  const mode = parseNetworkMode(flags["--net-mode"]);
  if (mode) next.mode = mode;
  const backend = parseNetworkBackend(flags["--net-backend"]);
  if (backend) next.backend = backend;
  if (flags["--net"] && !mode) next.mode = "managed";
  if (flags["--no-net"] && !mode) next.mode = "isolated";
  next.enabled = next.mode !== "isolated";
  if (typeof flags["--proxy"] === "string") next.proxy = flags["--proxy"].trim() || undefined;
  const proxyMode = parseProxyMode(flags["--proxy-mode"]);
  if (proxyMode) next.proxyMode = proxyMode;
  if (typeof flags["--dns-mode"] === "string") {
    const m = flags["--dns-mode"];
    if (m !== "any" && m !== "allow" && m !== "deny") throw new Error(`Invalid --dns-mode: ${m}`);
    next.dns.mode = m;
  }
  if (flags["--dns-allow"] !== undefined) next.dns.allow = splitList(flags["--dns-allow"]);
  if (flags["--dns-deny"] !== undefined) next.dns.deny = splitList(flags["--dns-deny"]);
  if (flags["--dns-servers"] !== undefined) next.dns.servers = splitList(flags["--dns-servers"]);
  if (flags["--no-dns"] === true) next.dns.enabled = false;
  if (flags["--dns"] === true) next.dns.enabled = true;
  const rules = parseRulesSpec(flags["--rules"]);
  if (rules) next.rules = rules;
  const ports = parsePortsSpec(flags["--ports"]);
  if (ports) next.ports = ports;
  if (typeof flags["--static-ip"] === "string") next.staticIp = flags["--static-ip"].trim() || undefined;
  if (typeof flags["--static-mac"] === "string") next.staticMac = flags["--static-mac"].trim() || undefined;
  if (typeof flags["--tap-bridge"] === "string") next.tapBridge = flags["--tap-bridge"].trim() || undefined;
  if (flags["--incoming"] === "allow" || flags["--incoming"] === "deny") next.incoming = flags["--incoming"];
  return next;
}

function parsePortList(value: string | boolean | undefined): number[] | undefined {
  if (typeof value !== "string") return undefined;
  const out: number[] = [];
  for (const raw of value.split(",")) {
    const s = raw.trim();
    if (!s) continue;
    const n = Number(s);
    if (!Number.isInteger(n) || n < 0 || n > 65535) throw new Error(`Invalid port: ${s}`);
    out.push(n);
  }
  return out;
}

function applySecurityFlags(sec: SecurityConfig, flags: Record<string, string | boolean>): SecurityConfig {
  const next: SecurityConfig = {
    ...sec,
    landlock: {
      ...sec.landlock,
      allow: [...sec.landlock.allow],
      deny: [...sec.landlock.deny],
      network: {
        ...sec.landlock.network,
        connectPorts: [...sec.landlock.network.connectPorts],
        bindPorts: [...sec.landlock.network.bindPorts],
      },
    },
  };
  if (flags["--strict"]) next.disableUserns = true;
  if (flags["--compat"]) next.disableUserns = false;
  if (flags["--seccomp"]) next.seccomp = true;
  if (flags["--no-seccomp"]) next.seccomp = false;
  if (typeof flags["--seccomp-mode"] === "string") {
    const m = flags["--seccomp-mode"];
    if (m !== "deny" && m !== "allowlist") throw new Error(`Invalid --seccomp-mode: ${m} (use deny|allowlist)`);
    next.seccompMode = m;
  }
  if (flags["--seccomp-allowlist"] === true) next.seccompMode = "allowlist";
  if (flags["--seccomp-deny"] === true) next.seccompMode = "deny";
  if (flags["--confidential"] === true) next.confidential = true;
  if (flags["--no-confidential"] === true) next.confidential = false;
  if (flags["--landlock"] === true) next.landlock.enabled = true;
  if (flags["--no-landlock"] === true) next.landlock.enabled = false;
  if (typeof flags["--landlock-mode"] === "string") {
    const m = flags["--landlock-mode"];
    if (m !== "allowlist" && m !== "denylist") throw new Error(`Invalid --landlock-mode: ${m}`);
    next.landlock.mode = m;
  }
  if (flags["--landlock-allow"] !== undefined) next.landlock.allow = splitList(flags["--landlock-allow"]);
  if (flags["--landlock-deny"] !== undefined) next.landlock.deny = splitList(flags["--landlock-deny"]);
  if (typeof flags["--landlock-access"] === "string") {
    const a = flags["--landlock-access"];
    if (a !== "read" && a !== "write" && a !== "full") throw new Error(`Invalid --landlock-access: ${a}`);
    next.landlock.access = a;
  }
  if (flags["--landlock-net"] === true) next.landlock.network.enabled = true;
  if (flags["--no-landlock-net"] === true) next.landlock.network.enabled = false;
  const connect = parsePortList(flags["--landlock-connect-ports"]);
  if (connect) next.landlock.network.connectPorts = connect;
  const bind = parsePortList(flags["--landlock-bind-ports"]);
  if (bind) next.landlock.network.bindPorts = bind;
  return next;
}

function applyPrivacyFlags(privacy: PrivacyConfig, flags: Record<string, string | boolean>): PrivacyConfig {
  const next: PrivacyConfig = {
    ...privacy,
    maskPaths: [...privacy.maskPaths],
    fingerprint: { ...privacy.fingerprint },
  };
  if (flags["--mask-secrets"] === true) next.maskSecrets = true;
  if (flags["--no-mask-secrets"] === true) next.maskSecrets = false;
  if (flags["--mask-paths"] !== undefined) next.maskPaths = splitList(flags["--mask-paths"]);
  if (flags["--no-mask-paths"] === true) next.maskPaths = [];
  if (flags["--anti-fingerprint"] === true) {
    next.antiFingerprint = true;
    next.fingerprint = { machineId: true, passwd: true, mac: true, ip: true };
  }
  if (flags["--no-anti-fingerprint"] === true) {
    next.antiFingerprint = false;
    next.fingerprint = { machineId: false, passwd: false, mac: false, ip: false };
  }
  const fpFlags: Array<[string, keyof PrivacyConfig["fingerprint"]]> = [
    ["--fp-machine-id", "machineId"],
    ["--fp-passwd", "passwd"],
    ["--fp-mac", "mac"],
    ["--fp-ip", "ip"],
  ];
  for (const [flag, key] of fpFlags) {
    if (flags[flag] === true) {
      next.fingerprint[key] = true;
      next.antiFingerprint = true;
    }
    if (flags[`--no-${flag.slice(2)}`] === true) next.fingerprint[key] = false;
  }
  return next;
}

function applyLimitFlags(limits: Record<string, unknown>, flags: Record<string, string | boolean>): void {
  const num = (key: string): number | undefined => {
    const v = flags[key];
    if (typeof v !== "string") return undefined;
    const n = Number(v);
    if (!Number.isFinite(n) || n < 0) throw new Error(`Invalid ${key}: ${v}`);
    return n;
  };
  const setPos = (flag: string, key: string) => {
    const n = num(flag);
    if (n === undefined) return;
    if (n === 0) delete limits[key];
    else limits[key] = n;
  };
  setPos("--memory", "memoryMb");
  setPos("--pids", "pidsMax");
  setPos("--cpu", "cpuPercent");
  setPos("--process-memory", "processMemoryMb");
  setPos("--memory-high", "memoryHighMb");
  setPos("--cpu-weight", "cpuWeight");
  setPos("--io-weight", "ioWeight");
  if (typeof flags["--swap-max"] === "string") {
    const n = Number(flags["--swap-max"]);
    if (!Number.isFinite(n) || n < 0) throw new Error(`Invalid --swap-max: ${flags["--swap-max"]}`);
    limits.memorySwapMaxMb = n;
  }
  if (typeof flags["--io-max"] === "string") limits.ioMax = flags["--io-max"].trim() || undefined;
  if (typeof flags["--cpuset-cpus"] === "string") limits.cpusetCpus = flags["--cpuset-cpus"].trim() || undefined;
  if (typeof flags["--cpuset-mems"] === "string") limits.cpusetMems = flags["--cpuset-mems"].trim() || undefined;
}

const TRIGGER_EVENTS: TriggerEvent[] = ["init", "start", "stop", "exit", "recovery"];

function applyTriggerFlags(
  current: TriggersConfig,
  flags: Record<string, string | boolean>,
  repeated: Record<string, string[]>,
): TriggersConfig {
  const next = normalizeTriggersConfig(current);
  let touched = false;
  if (flags["--no-triggers"] === true) {
    for (const event of TRIGGER_EVENTS) next[event] = [];
    touched = true;
  }
  for (const event of TRIGGER_EVENTS) {
    const key = `--trigger-${event}`;
    if (repeated[key] && repeated[key].length > 0) {
      next[event] = repeated[key].map((s) => s.trim()).filter(Boolean);
      touched = true;
    } else if (flags[key] !== undefined) {
      if (typeof flags[key] !== "string") throw new Error(`${key} requires a command argument`);
      next[event] = [String(flags[key]).trim()].filter(Boolean);
      touched = true;
    }
  }
  if (flags["--trigger-timeout"] !== undefined) {
    if (typeof flags["--trigger-timeout"] !== "string") throw new Error("--trigger-timeout requires milliseconds");
    const n = Number(flags["--trigger-timeout"]);
    if (!Number.isFinite(n) || n < 100 || n > 120000) throw new Error("--trigger-timeout must be 100..120000 ms");
    next.timeoutMs = Math.floor(n);
    touched = true;
  }
  return touched ? next : current;
}

function parseCmdlineRuleSpec(spec: string): CommandLineRule[] {
  const t = spec.trim();
  if (!t) throw new Error("Empty --cmdline-rule");
  if (t.startsWith("{") || t.startsWith("[")) {
    try {
      const parsed = JSON.parse(t);
      return (Array.isArray(parsed) ? parsed : [parsed]) as CommandLineRule[];
    } catch (error) {
      throw new Error(`Invalid --cmdline-rule JSON: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  const rule: Record<string, unknown> = { action: "add" };
  for (const part of t.split(";")) {
    if (!part.trim()) continue;
    const eq = part.indexOf("=");
    if (eq < 0) throw new Error(`Invalid --cmdline-rule field (expected key=value): ${part}`);
    const key = part.slice(0, eq).trim();
    const val = part.slice(eq + 1);
    const bool = /^(1|true|yes|y|on)$/i.test(val);
    switch (key) {
      case "exe":
        rule.exe = val;
        break;
      case "action":
        if (!["add", "remove", "replace", "set", "clear"].includes(val)) {
          throw new Error(`Invalid --cmdline-rule action: ${val}`);
        }
        rule.action = val;
        break;
      case "args":
        rule.args = val;
        break;
      case "match":
        rule.match = val;
        break;
      case "at":
        if (val !== "start" && val !== "end") throw new Error(`Invalid --cmdline-rule at: ${val}`);
        rule.at = val;
        break;
      case "ifArg":
        rule.ifArg = val;
        break;
      case "skipArg":
        rule.skipArg = val;
        break;
      case "ifParent":
        rule.ifParent = val;
        break;
      case "skipParent":
        rule.skipParent = val;
        break;
      case "ifEmpty":
        rule.ifEmpty = bool;
        break;
      case "ifNotEmpty":
        rule.ifNotEmpty = bool;
        break;
      case "order":
        rule.order = Number(val);
        break;
      case "id":
        rule.id = val;
        break;
      case "disabled":
        rule.disabled = bool;
        break;
      default:
        throw new Error(`Unknown --cmdline-rule field: ${key}`);
    }
  }
  if (!rule.exe) throw new Error("--cmdline-rule requires exe=...");
  return [rule as unknown as CommandLineRule];
}

function applyProgramFlags(
  current: ProgramsConfig,
  flags: Record<string, string | boolean>,
  repeated?: Record<string, string[]>,
): ProgramsConfig {
  const next = normalizeProgramsConfig(current);
  let touched = false;
  if (flags["--no-programs"] === true) {
    next.force = [];
    next.start = [];
    next.commandLine = [];
    touched = true;
  }
  for (const [flag, key] of [
    ["--force-programs", "force"],
    ["--start-programs", "start"],
  ] as const) {
    if (flags[flag] !== undefined) {
      if (typeof flags[flag] !== "string") throw new Error(`${flag} requires a comma-separated list`);
      next[key] = splitList(flags[flag] as string);
      touched = true;
    }
  }
  if (flags["--no-cmdline-rules"] === true) {
    next.commandLine = [];
    touched = true;
  }
  const specs = repeated?.["--cmdline-rule"] ?? (typeof flags["--cmdline-rule"] === "string" ? [flags["--cmdline-rule"]] : []);
  if (specs.length > 0) {
    next.commandLine = [...next.commandLine, ...specs.flatMap(parseCmdlineRuleSpec)];
    touched = true;
  }
  return touched ? normalizeProgramsConfig(next) : current;
}

function applyUserFlags(current: UserConfig, flags: Record<string, string | boolean>): UserConfig {
  const next = normalizeUserConfig(current);
  let touched = false;
  if (flags["--user"] === true) {
    next.enabled = true;
    touched = true;
  }
  if (flags["--no-user"] === true) {
    next.enabled = false;
    touched = true;
  }
  if (flags["--user-name"] !== undefined) {
    if (typeof flags["--user-name"] !== "string") throw new Error("--user-name requires a value");
    const name = flags["--user-name"].trim();
    if (!/^[a-zA-Z_][a-zA-Z0-9_-]{0,31}$/.test(name) || name === "root" || name === "nobody") {
      throw new Error("--user-name: invalid POSIX username (letters/digits/_/-, not root/nobody)");
    }
    next.name = name;
    next.enabled = true;
    touched = true;
  }
  if (flags["--no-user-home"] === true) {
    next.home = undefined;
    touched = true;
  }
  if (flags["--user-home"] !== undefined) {
    if (typeof flags["--user-home"] !== "string") throw new Error("--user-home requires a path");
    const home = flags["--user-home"].trim();
    if (!home.startsWith("/home/") || home === "/home/" || home.split("/").includes("..")) {
      throw new Error("--user-home: path must be under /home/<dir> without ..");
    }
    next.home = home;
    next.enabled = true;
    touched = true;
  }
  return touched ? normalizeUserConfig(next) : current;
}

function applyPrivilegedFlags(current: PrivilegedConfig, flags: Record<string, string | boolean>): PrivilegedConfig {
  const next = normalizePrivilegedConfig(current);
  let touched = false;
  if (flags["--privileged"] === true) {
    next.enabled = true;
    touched = true;
  }
  if (flags["--no-privileged"] === true) {
    next.enabled = false;
    touched = true;
  }
  for (const [flag, key] of [
    ["--priv-uid", "uid"],
    ["--priv-gid", "gid"],
  ] as const) {
    if (flags[`--no-${flag.slice(2)}`] === true) {
      next[key] = undefined;
      touched = true;
    }
    if (flags[flag] !== undefined) {
      if (typeof flags[flag] !== "string") throw new Error(`${flag} requires a numeric id`);
      const n = Number(flags[flag]);
      if (!Number.isInteger(n) || n < 0 || n > 4294967294) throw new Error(`${flag}: invalid id`);
      next[key] = n;
      touched = true;
    }
  }
  if (flags["--package-install"] === true) {
    if (next.uid !== undefined && next.uid !== 0) throw new Error("--package-install requires --priv-uid 0");
    if (next.gid !== undefined && next.gid !== 0) throw new Error("--package-install requires --priv-gid 0");
    next.packageInstall = true;
    next.uid = 0;
    next.gid = 0;
    touched = true;
  }
  if (flags["--no-package-install"] === true) {
    next.packageInstall = false;
    touched = true;
  }
  return touched ? normalizePrivilegedConfig(next) : current;
}

function parseIsolationBackend(value: string | boolean | undefined): IsolationBackend | undefined {
  if (value === undefined) return undefined;
  if (value === true) return undefined;
  if (value === "namespace" || value === "microvm" || value === "wine") return value;
  throw new Error(`Invalid --isolation: ${value} (use namespace|microvm|wine)`);
}

function parseWineDrives(entries: string[] | undefined): WineDriveConfig[] {
  const out: WineDriveConfig[] = [];
  for (const entry of entries ?? []) {
    const eq = entry.indexOf("=");
    if (eq <= 0) throw new Error(`Invalid --wine-drive: ${entry} (use letter=/host/path, e.g. --wine-drive "C=/mnt/games")`);
    const letter = entry.slice(0, eq).trim().toUpperCase().replace(/:$/, "");
    const dir = entry.slice(eq + 1).trim();
    if (!/^[A-Z]$/.test(letter)) throw new Error(`Invalid --wine-drive letter: ${letter} (use A-Z)`);
    if (!dir.startsWith("/")) throw new Error(`Invalid --wine-drive path: ${dir} (absolute host path required)`);
    out.push({ letter, path: dir });
  }
  return out;
}

function applyWineFlags(next: IsolationConfig, flags: Record<string, string | boolean>, repeated: Record<string, string[]>, touched: { value: boolean }): void {
  const version = flags["--wine-version"];
  if (typeof version === "string") {
    const v = version.trim();
    if (!["win11", "win10", "win8", "win7", "winxp"].includes(v)) {
      throw new Error(`Invalid --wine-version: ${v} (use win11|win10|win8|win7|winxp)`);
    }
    next.wine.windowsVersion = v as WineConfig["windowsVersion"];
    touched.value = true;
  }
  const arch = flags["--wine-arch"];
  if (typeof arch === "string") {
    const a = arch.trim();
    if (a !== "win64" && a !== "win32") throw new Error(`Invalid --wine-arch: ${a} (use win64|win32)`);
    next.wine.arch = a;
    touched.value = true;
  }
  if (typeof flags["--wine-vd"] === "string") {
    const vd = flags["--wine-vd"].trim();
    if (!/^\d{2,5}x\d{2,5}$/.test(vd)) throw new Error(`Invalid --wine-vd: ${vd} (use WxH, e.g. 1280x800)`);
    next.wine.virtualDesktop = vd;
    touched.value = true;
  }
  if (flags["--no-wine-vd"] === true) {
    next.wine.virtualDesktop = "";
    touched.value = true;
  }
  const drives = parseWineDrives(repeated["--wine-drive"]);
  if (drives.length > 0) {
    const merged = new Map(next.wine.drives.map((d) => [d.letter, d]));
    for (const d of drives) merged.set(d.letter, d);
    next.wine.drives = [...merged.values()].sort((a, b) => a.letter.localeCompare(b.letter));
    touched.value = true;
  }
  if (typeof flags["--wine-drive-clear"] === "string" || flags["--wine-drive-clear"] === true) {
    next.wine.drives = [];
    touched.value = true;
  }
  if (flags["--wine-share-host"] === true) {
    next.wine.hideHostFs = false;
    touched.value = true;
  }
  if (flags["--wine-hide-host"] === true) {
    next.wine.hideHostFs = true;
    touched.value = true;
  }
  if (flags["--wine-esync"] === true) {
    next.wine.esync = true;
    touched.value = true;
  }
  if (flags["--no-wine-esync"] === true) {
    next.wine.esync = false;
    touched.value = true;
  }
  if (flags["--wine-fsync"] === true) {
    next.wine.fsync = true;
    touched.value = true;
  }
  if (flags["--no-wine-fsync"] === true) {
    next.wine.fsync = false;
    touched.value = true;
  }
}

function applyIsolationFlags(current: IsolationConfig, flags: Record<string, string | boolean>): IsolationConfig {
  const next = normalizeIsolationConfig(current);
  let touched = false;
  const backend = parseIsolationBackend(flags["--isolation"]);
  if (backend) {
    next.backend = backend;
    touched = true;
  }
  if (flags["--microvm"] === true) {
    next.backend = "microvm";
    touched = true;
  }
  if (flags["--no-microvm"] === true) {
    next.backend = "namespace";
    touched = true;
  }
  if (flags["--wine"] === true) {
    next.backend = "wine";
    touched = true;
  }
  if (flags["--no-wine"] === true) {
    next.backend = "namespace";
    touched = true;
  }
  const vmInt = (flag: string, key: "vcpus" | "memoryMb" | "diskMb", min: number, max: number) => {
    const raw = flags[flag];
    if (raw === undefined) return;
    if (typeof raw !== "string") throw new Error(`${flag} requires a number`);
    const n = Number(raw);
    if (!Number.isFinite(n) || !Number.isInteger(n) || n < min || n > max) {
      throw new Error(`${flag} must be an integer in ${min}..${max}`);
    }
    next.microvm[key] = n;
    touched = true;
  };
  vmInt("--vm-cpus", "vcpus", 1, 64);
  vmInt("--vm-memory", "memoryMb", 128, 262144);
  vmInt("--vm-disk", "diskMb", 256, 1048576);
  if (typeof flags["--vm-kernel"] === "string") {
    next.microvm.kernel = flags["--vm-kernel"].trim() || undefined;
    touched = true;
  }
  if (flags["--no-vm-kernel"] === true) {
    next.microvm.kernel = undefined;
    touched = true;
  }
  if (typeof flags["--vm-image-mode"] === "string") {
    const mode = flags["--vm-image-mode"].trim();
    if (mode !== "raw" && mode !== "layered") {
      throw new Error(`Invalid --vm-image-mode: ${mode} (use raw|layered)`);
    }
    next.microvm.imageMode = mode;
    touched = true;
  }
  return touched ? next : current;
}

function applyIsolationFlagsRepeated(
  current: IsolationConfig,
  flags: Record<string, string | boolean>,
  repeated: Record<string, string[]>,
): IsolationConfig {
  // normalize copies: applyWineFlags may otherwise mutate `current` in place and
  // eat the JSON diff against box.config.isolation (yielding "No changes").
  const next = normalizeIsolationConfig(applyIsolationFlags(current, flags));
  const touched = { value: false };
  applyWineFlags(next, flags, repeated, touched);
  return touched.value ? normalizeIsolationConfig(next) : next;
}

function globRegex(pattern: string): RegExp {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".");
  return new RegExp(`^${escaped}$`);
}

function programMatches(pattern: string, command: string): boolean {
  const pat = pattern.trim();
  const cmd = command.trim();
  if (!pat || !cmd) return false;
  const exe = cmd.split(/\s+/)[0] ?? "";
  const base = exe.split("/").pop() ?? "";
  const re = globRegex(pat);
  return re.test(cmd) || re.test(exe) || re.test(base);
}

function normalizePresetFlag(raw: string): string {
  const canonical = resolvePresetName(raw);
  if (canonical !== raw) {
    console.warn(`Warning: preset "${raw}" is deprecated; use "${canonical}"`);
  }
  return canonical;
}

function passwordFlag(flags: Record<string, string | boolean>, envName: string): string | undefined {
  if (typeof flags["--password"] === "string") return flags["--password"];
  const env = process.env[envName];
  return env && env.length > 0 ? env : undefined;
}

function applyGuiPolicyFlags(gui: GuiConfig, flags: Record<string, string | boolean>): GuiConfig {
  const next: GuiConfig = { ...gui, dbusAllow: [...gui.dbusAllow], dbusDeny: [...gui.dbusDeny] };
  if (flags["--protect"] === true) {
    // --protect is a preset: enable the protection toggles unless explicitly overridden below.
    next.protect = true;
    if (flags["--nested-wayland"] === undefined && flags["--no-nested-wayland"] === undefined) next.nestedWayland = true;
    if (flags["--dbus-filter"] === undefined && flags["--no-dbus-filter"] === undefined) next.dbusFilter = true;
    if (flags["--audio-policy"] === undefined) next.audioPolicy = "pulse";
    if (flags["--clipboard"] === undefined) next.clipboard = "private";
    if (flags["--x11"] === undefined) next.x11 = false;
  }
  if (flags["--no-protect"] === true) next.protect = false;
  if (flags["--nested-wayland"] === true) next.nestedWayland = true;
  if (flags["--no-nested-wayland"] === true) next.nestedWayland = false;
  if (flags["--dbus-filter"] === true) next.dbusFilter = true;
  if (flags["--no-dbus-filter"] === true) next.dbusFilter = false;
  if (flags["--dbus-allow"] !== undefined) next.dbusAllow = splitList(flags["--dbus-allow"]);
  if (flags["--dbus-deny"] !== undefined) next.dbusDeny = splitList(flags["--dbus-deny"]);
  if (typeof flags["--audio-policy"] === "string") {
    const v = flags["--audio-policy"];
    if (v !== "full" && v !== "pulse") throw new Error(`Invalid --audio-policy: ${v} (use full|pulse)`);
    next.audioPolicy = v;
  }
  if (typeof flags["--clipboard"] === "string") {
    const v = flags["--clipboard"];
    if (v !== "host" && v !== "private" && v !== "none") throw new Error(`Invalid --clipboard: ${v} (use host|private|none)`);
    next.clipboard = v;
  }
  return next;
}

function applySpoofingFlags(current: SpoofingConfig, flags: Record<string, string | boolean>): SpoofingConfig {
  const hasAny = Object.keys(flags).some((k) => k.startsWith("--spoof") || k.startsWith("--no-spoof"));
  if (!hasAny) return current;
  let next = current;
  if (typeof flags["--spoof-json"] === "string") {
    let parsed: unknown;
    try {
      parsed = JSON.parse(flags["--spoof-json"]);
    } catch (error) {
      throw new Error(`Invalid --spoof-json: ${error instanceof Error ? error.message : String(error)}`);
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("--spoof-json must be a JSON object");
    next = mergeSpoofingConfig(next, parsed as SpoofingInput);
  }
  const patch: Record<string, unknown> = {};
  if (flags["--spoof"] === true) {
    patch.enabled = true;
    if (flags["--no-spoof-rdtsc"] !== true) {
      const cpuPatch = (patch.cpu as Record<string, unknown> | undefined) ?? {};
      if (cpuPatch.rdtsc === undefined) cpuPatch.rdtsc = true;
      patch.cpu = cpuPatch;
    }
  }
  if (flags["--no-spoof"] === true) patch.enabled = false;
  if (flags["--spoof-random"] === true) patch.random = true;
  if (flags["--no-spoof-random"] === true) patch.random = false;
  if (flags["--spoof-reseed"] === true) patch.seed = "";
  if (typeof flags["--spoof-seed"] === "string") patch.seed = flags["--spoof-seed"].trim();
  if (typeof flags["--spoof-hardware-preset"] === "string") {
    const raw = flags["--spoof-hardware-preset"].trim().toLowerCase();
    if (!raw || raw === "auto" || raw === "none") {
      patch.hardwarePreset = "";
    } else {
      const preset = resolveSpoofingHardwarePreset(raw);
      if (!preset) {
        throw new Error(
          `Invalid --spoof-hardware-preset: ${flags["--spoof-hardware-preset"]} (use auto|${SPOOFING_HARDWARE_PRESETS.map((p) => p.id).join("|")})`,
        );
      }
      patch.hardwarePreset = preset.id;
      patch.profile = preset.profile;
    }
  }
  if (typeof flags["--spoof-profile"] === "string") {
    const v = flags["--spoof-profile"];
    if (v !== "generic-desktop" && v !== "generic-laptop") throw new Error(`Invalid --spoof-profile: ${v} (use generic-desktop|generic-laptop)`);
    patch.profile = v;
  }
  if (typeof flags["--spoof-consistency"] === "string") {
    const v = flags["--spoof-consistency"];
    if (v !== "strict" && v !== "best-effort") throw new Error(`Invalid --spoof-consistency: ${v} (use strict|best-effort)`);
    patch.consistency = v;
  }
  const groupFlags: Array<[string, string]> = [
    ["cpu", "cpu"], ["memory", "memory"], ["dmi", "dmi"], ["disks", "disks"], ["gpu", "gpu"],
    ["network", "network"], ["monitors", "monitors"], ["input", "input"], ["audio", "audio"],
    ["usb", "usb"], ["pci", "pci"], ["os", "os"], ["browser", "browser"], ["sensors", "sensors"], ["tcp", "tcp"], ["antivm", "antiVm"],
  ];
  for (const [flagName, key] of groupFlags) {
    if (flags[`--spoof-${flagName}`] === true || flags[`--no-spoof-${flagName}`] === true) {
      const g = (patch[key] as Record<string, unknown> | undefined) ?? {};
      g.enabled = flags[`--spoof-${flagName}`] === true;
      patch[key] = g;
    }
  }
  if (flags["--spoof-battery"] === true || flags["--no-spoof-battery"] === true) {
    const g = (patch.sensors as Record<string, unknown> | undefined) ?? {};
    g.battery = flags["--spoof-battery"] === true;
    patch.sensors = g;
  }
  if (typeof flags["--spoof-os-preset"] === "string") {
    const raw = flags["--spoof-os-preset"].trim().toLowerCase();
    const g = (patch.os as Record<string, unknown> | undefined) ?? {};
    if (!raw || raw === "auto" || raw === "none") {
      g.preset = "";
      for (const field of SPOOFING_OS_IDENTITY_FIELDS) g[field] = "";
    } else {
      const preset = resolveSpoofingOsPreset(raw);
      if (!preset) {
        throw new Error(
          `Invalid --spoof-os-preset: ${flags["--spoof-os-preset"]} (use auto|${SPOOFING_OS_PRESETS.map((p) => p.id).join("|")})`,
        );
      }
      Object.assign(g, spoofingOsPresetFields(preset.id) ?? {}, { enabled: true });
    }
    patch.os = g;
  }
  if (typeof flags["--spoof-browser-profile"] === "string") {
    const raw = flags["--spoof-browser-profile"].trim().toLowerCase();
    const g = (patch.browser as Record<string, unknown> | undefined) ?? {};
    if (!raw || raw === "auto" || raw === "none") {
      g.profile = "";
    } else {
      const profile = resolveSpoofingBrowserProfile(raw);
      if (!profile) {
        throw new Error(
          `Invalid --spoof-browser-profile: ${flags["--spoof-browser-profile"]} (use auto|${SPOOFING_BROWSER_PROFILES.map((p) => p.id).join("|")})`,
        );
      }
      g.profile = profile.id;
    }
    g.enabled = true;
    patch.browser = g;
  }
  if (typeof flags["--spoof-browser-bypass"] === "string") {
    const g = (patch.browser as Record<string, unknown> | undefined) ?? {};
    g.bypass = flags["--spoof-browser-bypass"]
      .split(/[\s,]+/)
      .map((v) => v.trim())
      .filter(Boolean);
    g.enabled = true;
    patch.browser = g;
  }
  if (typeof flags["--spoof-browser-fail-mode"] === "string") {
    const v = flags["--spoof-browser-fail-mode"].trim().toLowerCase();
    if (v !== "fail-closed" && v !== "fail-open") {
      throw new Error(`Invalid --spoof-browser-fail-mode: ${flags["--spoof-browser-fail-mode"]} (use fail-closed|fail-open)`);
    }
    const g = (patch.browser as Record<string, unknown> | undefined) ?? {};
    g.failMode = v;
    g.enabled = true;
    patch.browser = g;
  }
  if (flags["--spoof-browser-block-quic"] === true || flags["--no-spoof-browser-block-quic"] === true) {
    const g = (patch.browser as Record<string, unknown> | undefined) ?? {};
    g.blockQuic = flags["--spoof-browser-block-quic"] === true;
    g.enabled = true;
    patch.browser = g;
  }
  if (flags["--spoof-browser-js"] === true || flags["--no-spoof-browser-js"] === true) {
    const g = (patch.browser as Record<string, unknown> | undefined) ?? {};
    g.jsPatch = flags["--spoof-browser-js"] === true;
    g.enabled = true;
    patch.browser = g;
  }
  const strOpt = (flag: string, group: string, field: string) => {
    const v = flags[flag];
    if (typeof v !== "string") return;
    const g = (patch[group] as Record<string, unknown> | undefined) ?? {};
    g[field] = v.trim();
    patch[group] = g;
  };
  const numOpt = (flag: string, group: string, field: string) => {
    const v = flags[flag];
    if (typeof v !== "string") return;
    const n = Number(v);
    if (!Number.isFinite(n)) throw new Error(`Invalid ${flag}: ${v}`);
    const g = (patch[group] as Record<string, unknown> | undefined) ?? {};
    g[field] = Math.floor(n);
    patch[group] = g;
  };
  strOpt("--spoof-cpu-brand", "cpu", "brand");
  numOpt("--spoof-cpu-cores", "cpu", "cores");
  numOpt("--spoof-cpu-threads", "cpu", "threads");
  numOpt("--spoof-cpu-mhz", "cpu", "mhz");
  if (flags["--spoof-rdtsc"] === true || flags["--no-spoof-rdtsc"] === true) {
    const g = (patch.cpu as Record<string, unknown> | undefined) ?? {};
    g.rdtsc = flags["--spoof-rdtsc"] === true;
    patch.cpu = g;
  }
  numOpt("--spoof-memory-mb", "memory", "totalMb");
  strOpt("--spoof-memory-type", "memory", "type");
  numOpt("--spoof-memory-speed", "memory", "speedMhz");
  numOpt("--spoof-memory-modules", "memory", "modules");
  strOpt("--spoof-memory-vendor", "memory", "manufacturer");
  strOpt("--spoof-memory-part", "memory", "partNumber");
  strOpt("--spoof-memory-serial", "memory", "serial");
  strOpt("--spoof-memory-form", "memory", "formFactor");
  strOpt("--spoof-dmi-sys-vendor", "dmi", "sysVendor");
  strOpt("--spoof-dmi-product", "dmi", "product");
  strOpt("--spoof-dmi-serial", "dmi", "serial");
  strOpt("--spoof-dmi-uuid", "dmi", "uuid");
  strOpt("--spoof-dmi-board-vendor", "dmi", "boardVendor");
  strOpt("--spoof-dmi-board-name", "dmi", "boardName");
  strOpt("--spoof-dmi-board-serial", "dmi", "boardSerial");
  numOpt("--spoof-dmi-chassis-type", "dmi", "chassisType");
  strOpt("--spoof-dmi-bios-vendor", "dmi", "biosVendor");
  strOpt("--spoof-dmi-bios-version", "dmi", "biosVersion");
  strOpt("--spoof-dmi-bios-date", "dmi", "biosDate");
  strOpt("--spoof-disk-model", "disks", "model");
  strOpt("--spoof-disk-serial", "disks", "serial");
  strOpt("--spoof-gpu-model", "gpu", "model");
  strOpt("--spoof-monitor-model", "monitors", "model");
  strOpt("--spoof-os-release", "os", "release");
  if (typeof flags["--spoof-tcp-profile"] === "string") {
    const v = flags["--spoof-tcp-profile"];
    if (v !== "linux" && v !== "windows" && v !== "macos") throw new Error(`Invalid --spoof-tcp-profile: ${v} (use linux|windows|macos)`);
    const g = (patch.tcp as Record<string, unknown> | undefined) ?? {};
    g.profile = v;
    patch.tcp = g;
  }
  numOpt("--spoof-tcp-ttl", "tcp", "ttl");
  numOpt("--spoof-tcp-mss", "tcp", "mss");
  const explicitEnableFlag = flags["--spoof"] === true || flags["--no-spoof"] === true || flags["--spoof-json"] !== undefined;
  if (patch.enabled === undefined && !flags["--no-spoof"] && !explicitEnableFlag) {
    let enabling = false;
    for (const [flagName] of groupFlags) {
      if (flags[`--spoof-${flagName}`] === true) enabling = true;
    }
    if (flags["--spoof-battery"] === true) enabling = true;
    if (flags["--spoof-random"] === true) enabling = true;
    if (flags["--spoof-browser-block-quic"] === true || flags["--spoof-browser-js"] === true) enabling = true;
    for (const [flag] of [
      ["--spoof-cpu-brand"], ["--spoof-cpu-cores"], ["--spoof-cpu-threads"], ["--spoof-cpu-mhz"],
      ["--spoof-memory-mb"], ["--spoof-memory-type"], ["--spoof-memory-speed"], ["--spoof-memory-modules"],
      ["--spoof-memory-vendor"], ["--spoof-memory-part"], ["--spoof-memory-serial"], ["--spoof-memory-form"],
      ["--spoof-dmi-sys-vendor"], ["--spoof-dmi-product"], ["--spoof-dmi-serial"], ["--spoof-dmi-uuid"],
      ["--spoof-dmi-board-vendor"], ["--spoof-dmi-board-name"], ["--spoof-dmi-board-serial"], ["--spoof-dmi-chassis-type"],
      ["--spoof-dmi-bios-vendor"], ["--spoof-dmi-bios-version"], ["--spoof-dmi-bios-date"],
      ["--spoof-disk-model"], ["--spoof-disk-serial"],
      ["--spoof-gpu-model"], ["--spoof-monitor-model"], ["--spoof-os-release"], ["--spoof-os-preset"],
      ["--spoof-hardware-preset"], ["--spoof-tcp-profile"],
      ["--spoof-browser-profile"], ["--spoof-browser-bypass"], ["--spoof-browser-fail-mode"],
      ["--spoof-tcp-ttl"], ["--spoof-tcp-mss"],
    ]) {
      if (typeof flags[flag] === "string") enabling = true;
    }
    if (enabling) patch.enabled = true;
  }
  next = mergeSpoofingConfig(next, patch as SpoofingInput);
  return next;
}

function applyEncryptionFlags(current: EncryptionInput, flags: Record<string, string | boolean>): EncryptionInput {
  const next: EncryptionInput = { ...current };
  if (flags["--encrypt"] === true) next.enabled = true;
  if (flags["--no-encrypt"] === true) next.enabled = false;
  if (flags["--encrypt-snapshots"] === true) next.encryptSnapshots = true;
  if (flags["--no-encrypt-snapshots"] === true) next.encryptSnapshots = false;
  if (flags["--auto-lock"] === true) next.autoLock = true;
  if (flags["--no-auto-lock"] === true) next.autoLock = false;
  if (flags["--root-protection"] === true) next.rootProtection = true;
  if (flags["--no-root-protection"] === true) next.rootProtection = false;
  return next;
}

async function main() {
  const argv = applyPortableArgs(process.argv.slice(2));
  const cmd = argv[0];
  if (!cmd || cmd === "-h" || cmd === "--help") usage();

  await ensureDaemon();
  const { positional, flags, repeated } = parseFlags(argv.slice(1));

  switch (cmd) {
    case "list": {
      const boxes = await rpcCall<BoxInfo[]>("boxes.list");
      if (boxes.length === 0) {
        console.log("No sandboxes yet. Create one: sandbox create mybox");
        break;
      }
      console.log("NAME".padEnd(20) + "STATUS".padEnd(10) + "PID".padEnd(8) + "ISO".padEnd(10) + "NET".padEnd(9) + "FS".padEnd(10) + "DESCRIPTION");
      for (const b of boxes) {
        const netLabel = b.config.network.mode === "isolated" ? "off" : b.config.network.mode;
        const isoLabel =
          b.config.isolation?.backend === "microvm"
            ? "microvm"
            : b.config.isolation?.backend === "wine"
              ? "wine"
              : "namespace";
        console.log(
          b.config.name.padEnd(20) +
            b.runtime.status.padEnd(10) +
            String(b.runtime.pid ?? "-").padEnd(8) +
            isoLabel.padEnd(10) +
            netLabel.padEnd(9) +
            b.config.filesystem.mode.padEnd(10) +
            b.config.description,
        );
      }
      break;
    }
    case "create": {
      const name = positional[0];
      if (!name) usage();
      let wayland = true;
      let x11 = true;
      let audio = true;
      let gpu = true;
      let dbus = true;
      if (flags["--no-gui"]) {
        wayland = x11 = audio = gpu = dbus = false;
      } else {
        if (flags["--wayland-only"]) x11 = false;
        if (flags["--no-wayland"]) wayland = false;
        if (flags["--wayland"]) wayland = true;
        if (flags["--no-x11"]) x11 = false;
        if (flags["--x11"]) x11 = true;
        if (flags["--no-audio"]) audio = false;
        if (flags["--audio"]) audio = true;
        if (flags["--no-gpu"]) gpu = false;
        if (flags["--gpu"]) gpu = true;
        if (flags["--no-dbus"]) dbus = false;
        if (flags["--dbus"]) dbus = true;
      }
      const gui = applyGuiPolicyFlags(
        {
          enabled: wayland || x11 || audio || gpu || dbus,
          wayland,
          x11,
          audio,
          gpu,
          dbus,
          dbusFilter: true,
          dbusAllow: [],
          dbusDeny: [],
          audioPolicy: "full",
          clipboard: "host",
          nestedWayland: false,
          protect: false,
        },
        flags,
      );
      const security = applySecurityFlags(normalizeSecurityConfig({}), flags);
      const privacy = applyPrivacyFlags(normalizePrivacyConfig({}), flags);
      const encryption = applyEncryptionFlags({}, flags);
      const spoofing = applySpoofingFlags(normalizeSpoofingConfig({}), flags);
      if (encryption.enabled && !passwordFlag(flags, "SANDBOX_CONTAINER_PASSWORD")) {
        throw new Error("--encrypt requires --password or SANDBOX_CONTAINER_PASSWORD");
      }
      const rawPresetName = typeof flags["--preset"] === "string" && flags["--preset"] !== "none" ? flags["--preset"] : undefined;
      const presetName = rawPresetName ? normalizePresetFlag(rawPresetName) : undefined;
      const presetDef = presetName ? PRESETS.find((p) => p.name === presetName) : undefined;
      if (presetName && !presetDef) {
        throw new Error(`Unknown preset "${presetName}" (available: ${PRESETS.map((p) => p.name).join(", ")})`);
      }
      if (presetDef?.requiresPassword && !passwordFlag(flags, "SANDBOX_CONTAINER_PASSWORD")) {
        throw new Error(`--preset ${presetDef.name} requires --password or SANDBOX_CONTAINER_PASSWORD`);
      }
      const triggers = applyTriggerFlags(normalizeTriggersConfig({}), flags, repeated);
      const programs = applyProgramFlags(normalizeProgramsConfig({}), flags, repeated);
      const privileged = applyPrivilegedFlags(normalizePrivilegedConfig({}), flags);
      const user = applyUserFlags({ enabled: true, name: "sandbox" }, flags);
      const isolation = applyIsolationFlagsRepeated(normalizeIsolationConfig({}), flags, repeated);
      const limits: Record<string, unknown> = {};
      applyLimitFlags(limits, flags);
      const netModeFlag = parseNetworkMode(flags["--net-mode"]);
      const networkMode: NetworkMode | undefined = netModeFlag ?? (flags["--net"] ? "managed" : undefined);
      const dnsInput: Record<string, unknown> = {};
      if (typeof flags["--dns-mode"] === "string") {
        if (!["any", "allow", "deny"].includes(flags["--dns-mode"])) throw new Error(`Invalid --dns-mode: ${flags["--dns-mode"]}`);
        dnsInput.mode = flags["--dns-mode"];
      }
      if (flags["--dns-allow"] !== undefined) dnsInput.allow = splitList(flags["--dns-allow"]);
      if (flags["--dns-deny"] !== undefined) dnsInput.deny = splitList(flags["--dns-deny"]);
      if (flags["--dns-servers"] !== undefined) dnsInput.servers = splitList(flags["--dns-servers"]);
      if (flags["--no-dns"] === true) dnsInput.enabled = false;
      if (flags["--dns"] === true) dnsInput.enabled = true;
      const input: CreateBoxInput = {
        name,
        command: typeof flags["--command"] === "string" ? flags["--command"] : undefined,
        storagePath: typeof flags["--data-dir"] === "string" ? flags["--data-dir"] : undefined,
        networkEnabled: networkMode ? networkMode !== "isolated" : false,
        networkMode,
        networkBackend: parseNetworkBackend(flags["--net-backend"]),
        proxy: typeof flags["--proxy"] === "string" ? flags["--proxy"].trim() || undefined : undefined,
        proxyMode: parseProxyMode(flags["--proxy-mode"]),
        dns: Object.keys(dnsInput).length > 0 ? (dnsInput as Partial<NetworkConfig["dns"]>) : undefined,
        rules: parseRulesSpec(flags["--rules"]),
        ports: parsePortsSpec(flags["--ports"]),
        staticIp: typeof flags["--static-ip"] === "string" ? flags["--static-ip"].trim() : undefined,
        staticMac: typeof flags["--static-mac"] === "string" ? flags["--static-mac"].trim() : undefined,
        tapBridge: typeof flags["--tap-bridge"] === "string" ? flags["--tap-bridge"].trim() : undefined,
        incoming: flags["--incoming"] === "allow" || flags["--incoming"] === "deny" ? flags["--incoming"] : undefined,
        filesystemMode: flags["--ephemeral"] ? "ephemeral" : flags["--readonly"] ? "readonly" : "overlay",
        gui,
        security,
        privacy,
        spoofing: spoofing.enabled ? spoofing : undefined,
        encryption,
        ramDisk: flags["--ram-disk"] === true,
        triggers,
        programs,
        privileged,
        user,
        isolation,
        preset: presetName,
        containerPassword: passwordFlag(flags, "SANDBOX_CONTAINER_PASSWORD"),
        audit: flags["--no-audit"] ? false : flags["--audit"] ? true : undefined,
        trace: flags["--no-trace"] ? false : flags["--trace"] ? true : undefined,
        limits: limits as CreateBoxInput["limits"],
      };
      const box = await rpcCall("boxes.create", { input });
      console.log(`Created sandbox "${name}"`);
      console.log(JSON.stringify(box, null, 2));
      break;
    }
    case "info": {
      const box = await rpcCall<BoxInfo>("boxes.get", { name: positional[0] });
      console.log(JSON.stringify(box, null, 2));
      break;
    }
    case "spoofing": {
      const name = positional[0];
      if (!name) usage();
      const res = await rpcCall<{ enabled: boolean; model: unknown }>("boxes.spoofing", { name });
      console.log(JSON.stringify(res, null, 2));
      break;
    }
    case "update": {
      const name = positional[0];
      if (!name) usage();
      let box = await rpcCall<BoxInfo>("boxes.get", { name });
      let presetApplied = false;
      if (typeof flags["--preset"] === "string" && flags["--preset"] !== "none") {
        const presetName = normalizePresetFlag(flags["--preset"]);
        const presetDef = PRESETS.find((p) => p.name === presetName);
        if (!presetDef) {
          throw new Error(`Unknown preset "${presetName}" (available: ${PRESETS.map((p) => p.name).join(", ")})`);
        }
        const pw = passwordFlag(flags, "SANDBOX_CONTAINER_PASSWORD");
        if (presetDef.requiresPassword && !box.config.encryption.enabled && !pw) {
          throw new Error(`--preset ${presetDef.name} requires --password or SANDBOX_CONTAINER_PASSWORD`);
        }
        await rpcCall("boxes.applyPreset", { name, preset: presetName, password: pw });
        box = await rpcCall<BoxInfo>("boxes.get", { name });
        presetApplied = true;
      }
      const patch: Record<string, unknown> = {};
      if (typeof flags["--description"] === "string") patch.description = flags["--description"];
      if (typeof flags["--command"] === "string") patch.command = flags["--command"];
      if (typeof flags["--hostname"] === "string") patch.hostname = flags["--hostname"];
      if (typeof flags["--data-dir"] === "string") patch.storagePath = flags["--data-dir"];
      if (flags["--audit"]) patch.audit = true;
      if (flags["--no-audit"]) patch.audit = false;
      if (flags["--trace"]) patch.trace = true;
      if (flags["--no-trace"]) patch.trace = false;
      const nextNetwork = applyNetworkFlags(box.config.network, flags);
      if (JSON.stringify(nextNetwork) !== JSON.stringify(box.config.network)) patch.network = nextNetwork;
      if (flags["--overlay"]) patch.filesystem = { ...box.config.filesystem, mode: "overlay" };
      if (flags["--ephemeral"]) patch.filesystem = { ...box.config.filesystem, mode: "ephemeral" };
      if (flags["--readonly"]) patch.filesystem = { ...box.config.filesystem, mode: "readonly" };
      if (flags["--no-gui"]) {
        patch.gui = { ...box.config.gui, enabled: false, wayland: false, x11: false, audio: false, gpu: false, dbus: false };
      } else {
        const gui = { ...box.config.gui };
        if (flags["--wayland-only"]) gui.x11 = false;
        if (flags["--wayland"]) gui.wayland = true;
        if (flags["--no-wayland"]) gui.wayland = false;
        if (flags["--x11"]) gui.x11 = true;
        if (flags["--no-x11"]) gui.x11 = false;
        if (flags["--audio"]) gui.audio = true;
        if (flags["--no-audio"]) gui.audio = false;
        if (flags["--gpu"]) gui.gpu = true;
        if (flags["--no-gpu"]) gui.gpu = false;
        if (flags["--dbus"]) gui.dbus = true;
        if (flags["--no-dbus"]) gui.dbus = false;
        gui.enabled = gui.wayland || gui.x11 || gui.audio || gui.gpu || gui.dbus;
        const nextGui = applyGuiPolicyFlags(gui, flags);
        if (JSON.stringify(nextGui) !== JSON.stringify(box.config.gui)) patch.gui = nextGui;
      }
      const security = applySecurityFlags(box.config.security, flags);
      if (JSON.stringify(security) !== JSON.stringify(box.config.security)) patch.security = security;
      const privacy = applyPrivacyFlags(box.config.privacy, flags);
      if (JSON.stringify(privacy) !== JSON.stringify(box.config.privacy)) patch.privacy = privacy;
      const encryption = applyEncryptionFlags(box.config.encryption, flags);
      if (JSON.stringify(encryption) !== JSON.stringify(box.config.encryption)) patch.encryption = encryption;
      const spoofing = applySpoofingFlags(box.config.spoofing, flags);
      if (JSON.stringify(spoofing) !== JSON.stringify(box.config.spoofing)) patch.spoofing = spoofing;
      if (flags["--ram-disk"] === true && !box.config.ramDisk) patch.ramDisk = true;
      if (flags["--no-ram-disk"] === true && box.config.ramDisk) patch.ramDisk = false;
      const limits: Record<string, unknown> = { ...box.config.limits };
      applyLimitFlags(limits, flags);
      if (JSON.stringify(limits) !== JSON.stringify(box.config.limits)) patch.limits = limits;
      const triggers = applyTriggerFlags(box.config.triggers, flags, repeated);
      if (JSON.stringify(triggers) !== JSON.stringify(box.config.triggers)) patch.triggers = triggers;
      const programs = applyProgramFlags(box.config.programs, flags, repeated);
      if (JSON.stringify(programs) !== JSON.stringify(box.config.programs)) patch.programs = programs;
      const privileged = applyPrivilegedFlags(box.config.privileged, flags);
      if (JSON.stringify(privileged) !== JSON.stringify(box.config.privileged)) patch.privileged = privileged;
      const user = applyUserFlags(box.config.user, flags);
      if (JSON.stringify(user) !== JSON.stringify(box.config.user)) patch.user = user;
      const isolation = applyIsolationFlagsRepeated(box.config.isolation, flags, repeated);
      if (JSON.stringify(isolation) !== JSON.stringify(box.config.isolation)) patch.isolation = isolation;
      if (Object.keys(patch).length === 0) {
        if (presetApplied) {
          console.log(`Updated sandbox "${name}" (preset ${flags["--preset"]})`);
          console.log(JSON.stringify(box.config, null, 2));
        } else {
          console.log("No changes");
        }
        break;
      }
      const updated = await rpcCall("boxes.update", { name, patch });
      console.log(`Updated sandbox "${name}"`);
      console.log(JSON.stringify(updated, null, 2));
      const updatedCfg = updated as BoxConfig;
      if (updatedCfg?.encryption?.enabled) {
        const pw = passwordFlag(flags, "SANDBOX_CONTAINER_PASSWORD");
        if (pw) {
          const st = await rpcCall<ContainerStatus>("boxes.container", { name });
          if (!st.initialized) {
            const init = await rpcCall<ContainerStatus>("boxes.containerInit", { name, password: pw });
            console.log(`Initialized encrypted container for "${name}" (${init.algorithm ?? "aes-256-gcm"})`);
          }
        }
      }
      break;
    }
    case "start": {
      const name = positional[0];
      const res = await rpcCall("boxes.start", {
        name,
        command: typeof flags["--command"] === "string" ? flags["--command"] : undefined,
        password: passwordFlag(flags, "SANDBOX_CONTAINER_PASSWORD"),
      });
      console.log(`Started "${name}":`, res);
      break;
    }
    case "stop": {
      const res = await rpcCall("boxes.stop", { name: positional[0] });
      console.log(`Stopped "${positional[0]}":`, res);
      break;
    }
    case "logs": {
      if (flags["--clear"]) {
        await rpcCall("boxes.clearLogs", { name: positional[0] });
        console.log("Logs cleared");
        break;
      }
      const lines = typeof flags["--lines"] === "string" ? Number(flags["--lines"]) : 100;
      const res = await rpcCall<LogsResult>("boxes.logs", { name: positional[0], lines });
      process.stdout.write(res.content);
      break;
    }
    case "exec": {
      const name = positional[0];
      const command = flags["--"];
      if (!name || !command) usage();
      const res = await rpcCall<ExecResult>("boxes.exec", { name, command });
      if (res.stdout) process.stdout.write(res.stdout);
      if (res.stderr) process.stderr.write(res.stderr);
      process.exit(res.exitCode ?? 1);
    }
    case "changes": {
      const name = positional[0];
      if (!name) usage();
      const res = await rpcCall<ChangesResult>("boxes.changes", { name });
      if (res.changes.length === 0) {
        console.log("No changes");
        break;
      }
      for (const c of res.changes) {
        console.log(`${c.action.padEnd(9)} ${String(c.size).padStart(10)}  ${c.path}`);
      }
      console.log(`${res.changes.length} change(s), ${res.totalSize} bytes`);
      break;
    }
    case "connections": {
      const name = positional[0];
      if (!name) usage();
      const res = await rpcCall<ConnectionsResult>("boxes.connections", { name });
      if (!res.running) {
        console.log("Sandbox is not running");
        break;
      }
      if (res.connections.length === 0) {
        console.log("No active connections");
        break;
      }
      for (const c of res.connections) {
        const remote =
          c.state === "LISTEN" || (c.remotePort === 0 && (c.remoteAddress === "0.0.0.0" || c.remoteAddress === "::"))
            ? "-"
            : `${c.remoteHost ? `${c.remoteHost} ` : ""}${c.remoteAddress}:${c.remotePort}`;
        console.log(
          `${c.process}(${c.pid})`.padEnd(22) +
            c.protocol.padEnd(6) +
            `${c.localAddress}:${c.localPort}`.padEnd(26) +
            "-> " +
            remote.padEnd(42) +
            c.state,
        );
      }
      break;
    }
    case "network": {
      const name = positional[0];
      if (!name) usage();
      if (flags["--reset"] === true) {
        await rpcCall("boxes.resetDnsStats", { name });
        console.log("DNS statistics reset");
      }
      const st = await rpcCall<NetworkStatus>("boxes.network", { name });
      const backendText = st.backend ? `${st.backend}${st.backend !== st.backendRequested ? ` (requested ${st.backendRequested ?? "auto"})` : ""}` : "none";
      console.log(`mode: ${st.mode} (${backendText})  running: ${st.running}`);
      if (st.identity) {
        console.log(
          `identity: ip ${st.identity.ipWithPrefix} gw ${st.identity.gateway} mac ${st.identity.mac}` +
            (st.identity.ipv6WithPrefix ? ` ipv6 ${st.identity.ipv6WithPrefix} gw6 ${st.identity.gateway6}` : ""),
        );
      }
      console.log(`proxy: ${st.proxy ?? "none"} (${st.proxyMode})  udp proxy: ${st.udpProxy ?? "none"}`);
      console.log(
        `dns: enabled=${st.dns.enabled} mode=${st.dns.mode} allow=[${st.dns.allow.join(", ")}] deny=[${st.dns.deny.join(", ")}] servers=[${st.dns.servers.join(", ")}]`,
      );
      if (st.dnsStats) {
        console.log(
          `dns stats: queries=${st.dnsStats.queries} allowed=${st.dnsStats.allowed} denied=${st.dnsStats.denied} failed=${st.dnsStats.failed} cacheHits=${st.dnsStats.cacheHits} cacheMisses=${st.dnsStats.cacheMisses} since=${st.dnsStats.since}`,
        );
      }
      console.log(
        `ports: ${st.ports.length ? st.ports.map((p) => `${p.hostAddress ?? "127.0.0.1"}:${p.host}->${p.guest}/${p.protocol ?? "tcp"}`).join(", ") : "none"}`,
      );
      console.log(`rules: ${st.rules.length}`);
      for (const r of st.rules) {
        console.log(`  ${r.action} ${r.cidr ?? "*"} ${r.port ?? "*"} ${r.protocol ?? "any"}`);
      }
      if (st.nft) console.log("nftables:\n" + st.nft);
      break;
    }
    case "filegraph": {
      const name = positional[0];
      if (!name) usage();
      const res = await rpcCall<import("@sandbox/shared").FileGraphResult>("boxes.filegraph", { name });
      if (res.activities.length === 0) {
        console.log("No file activity recorded");
        break;
      }
      for (const a of res.activities) {
        const chain = a.chain.length > 0 ? a.chain.join(" -> ") : a.process;
        console.log(
          `${chain} (${a.pid})`.padEnd(34) +
            a.action.padEnd(12) +
            a.path +
            (a.oldPath ? ` (from ${a.oldPath})` : "") +
            ` [${a.source}]`,
        );
      }
      break;
    }
    case "trace": {
      const name = positional[0];
      if (!name) usage();
      if (flags["--clear"]) {
        await rpcCall("boxes.clearTrace", { name });
        console.log("Trace log cleared");
        break;
      }
      const lines = typeof flags["--lines"] === "string" ? Number(flags["--lines"]) : 200;
      const res = await rpcCall<import("@sandbox/shared").TraceResult>("boxes.trace", { name, lines });
      if (!res.enabled) console.log(`Tracing is disabled for "${name}" (enable with: sandbox update ${name} --trace)`);
      if (!res.content.trim()) {
        console.log("Trace log is empty");
        break;
      }
      process.stdout.write(res.content);
      break;
    }
    case "commit": {
      const name = positional[0];
      if (!name) usage();
      const res = await rpcCall<CommitResult>("boxes.commit", { name, deleteOnHost: Boolean(flags["--delete"]) });
      console.log(JSON.stringify(res, null, 2));
      break;
    }
    case "snapshots": {
      const name = positional[0];
      if (!name) usage();
      const list = await rpcCall<SnapshotInfo[]>("snapshots.list", { name });
      if (list.length === 0) {
        console.log("No snapshots");
        break;
      }
      for (const s of list) {
        const flagsText = [s.kind ?? "full", s.encrypted ? `encrypted:${s.keyMode ?? "password"}` : "plain", s.parent ? `parent=${s.parent}` : null]
          .filter(Boolean)
          .join("  ");
        console.log(`${s.id}  ${flagsText}  ${s.size} bytes  ${s.createdAt}${s.note ? `  ${s.note}` : ""}`);
      }
      break;
    }
    case "snapshot": {
      const action = positional[0];
      const name = positional[1];
      const id = positional[2];
      if (!action || !name) usage();
      const snapPassword = passwordFlag(flags, "SANDBOX_SNAPSHOT_PASSWORD") ?? passwordFlag(flags, "SANDBOX_CONTAINER_PASSWORD");
      if (action === "create") {
        const params: Record<string, unknown> = { name };
        if (flags["--incremental"] === true) params.incremental = true;
        if (flags["--native"] === true) params.native = true;
        if (flags["--reflink"] === true) params.reflink = true;
        if (flags["--encrypt"] === true) params.encrypt = true;
        if (flags["--no-encrypt"] === true) params.encrypt = false;
        if (snapPassword) params.password = snapPassword;
        if (typeof flags["--note"] === "string") params.note = flags["--note"];
        console.log(JSON.stringify(await rpcCall("snapshots.create", params), null, 2));
      } else if (action === "restore") {
        if (!id) usage();
        const params: Record<string, unknown> = { name, id };
        if (typeof flags["--path"] === "string" || typeof flags["--paths"] === "string") {
          const raw = typeof flags["--path"] === "string" ? flags["--path"] : (flags["--paths"] as string);
          params.paths = splitList(raw);
        }
        if (snapPassword) params.password = snapPassword;
        console.log(JSON.stringify(await rpcCall("snapshots.restore", params), null, 2));
      } else if (action === "files") {
        if (!id) usage();
        const params: Record<string, unknown> = { name, id };
        if (snapPassword) params.password = snapPassword;
        const files = await rpcCall<SnapshotFileEntry[]>("snapshots.listFiles", params);
        if (files.length === 0) {
          console.log("Snapshot is empty");
          break;
        }
        for (const f of files) {
          console.log(`${f.type.padEnd(8)} ${String(f.size).padStart(10)}  ${f.path}`);
        }
      } else if (action === "delete") {
        if (!id) usage();
        console.log(JSON.stringify(await rpcCall("snapshots.delete", { name, id }), null, 2));
      } else usage();
      break;
    }
    case "container": {
      const name = positional[0];
      const action = positional[1] ?? "status";
      if (!name) usage();
      const pw = passwordFlag(flags, "SANDBOX_CONTAINER_PASSWORD");
      if (action === "status") {
        console.log(JSON.stringify(await rpcCall<ContainerStatus>("boxes.container", { name }), null, 2));
      } else if (action === "init") {
        console.log(JSON.stringify(await rpcCall<ContainerStatus>("boxes.containerInit", { name, password: pw }), null, 2));
      } else if (action === "unlock") {
        console.log(JSON.stringify(await rpcCall<ContainerStatus>("boxes.containerUnlock", { name, password: pw }), null, 2));
      } else if (action === "lock") {
        console.log(JSON.stringify(await rpcCall<ContainerStatus>("boxes.containerLock", { name, password: pw }), null, 2));
      } else if (action === "backup-key" || action === "backup") {
        const res = await rpcCall<{ path: string; masterKey: string; createdAt: string }>("boxes.containerBackup", {
          name,
          password: pw,
          out: typeof flags["--out"] === "string" ? flags["--out"] : undefined,
        });
        console.log(JSON.stringify(res, null, 2));
      } else usage();
      break;
    }
    case "erase": {
      const name = positional[0];
      if (!name) usage();
      const res = await rpcCall<SecureEraseResult>("boxes.secureErase", {
        name,
        snapshots: flags["--snapshots"] === true,
        logs: flags["--logs"] === true,
        passes: typeof flags["--passes"] === "string" ? Number(flags["--passes"]) : undefined,
      });
      console.log(JSON.stringify(res, null, 2));
      break;
    }
    case "export": {
      const name = positional[0];
      if (!name) usage();
      const res = await rpcCall<BoxExportResult>("boxes.export", {
        name,
        path: positional[1],
        format: typeof flags["--format"] === "string" ? flags["--format"] : undefined,
        encrypt: flags["--encrypt"] === true,
        password: passwordFlag(flags, "SANDBOX_BOX_PASSWORD"),
        snapshots: flags["--snapshots"] === true,
      });
      console.log(JSON.stringify(res, null, 2));
      break;
    }
    case "import": {
      const imagePath = positional[0];
      if (!imagePath) usage();
      const res = await rpcCall<BoxImportResult>("boxes.import", {
        path: imagePath,
        name: typeof flags["--name"] === "string" ? flags["--name"] : undefined,
        password: passwordFlag(flags, "SANDBOX_BOX_PASSWORD"),
      });
      console.log(`Imported sandbox "${res.name}"`);
      console.log(JSON.stringify(res.config, null, 2));
      break;
    }
    case "archive": {
      const action = positional[0];
      if (action === "export") {
        const name = positional[1];
        const file = positional[2];
        if (!name || !file) usage();
        const res = await rpcCall<BoxExportResult>("boxes.export", {
          name,
          path: file,
          format: typeof flags["--format"] === "string" ? flags["--format"] : undefined,
          snapshots: flags["--snapshots"] === true,
        });
        console.log(JSON.stringify(res, null, 2));
      } else if (action === "import") {
        const file = positional[1];
        if (!file) usage();
        const res = await rpcCall<BoxImportResult>("boxes.import", {
          path: file,
          name: typeof flags["--name"] === "string" ? flags["--name"] : undefined,
          password: passwordFlag(flags, "SANDBOX_BOX_PASSWORD"),
        });
        console.log(`Imported sandbox "${res.name}"`);
        console.log(JSON.stringify(res.config, null, 2));
      } else usage();
      break;
    }
    case "presets": {
      const list = await rpcCall<PresetDefinition[]>("presets.list");
      if (flags["--json"] === true) {
        console.log(JSON.stringify(list, null, 2));
        break;
      }
      const yesNo = (v: boolean) => (v ? "YES" : "NO");
      const colWidths = PRESET_TRAIT_COLUMNS.map((c) => Math.max(c.short.length, 5));
      const nameW = Math.max(16, ...list.map((p) => p.name.length));
      const labelW = Math.max(20, ...list.map((p) => p.label.length));
      const header =
        "  " +
        "Preset".padEnd(nameW) +
        "  " +
        "Label".padEnd(labelW) +
        "  " +
        PRESET_TRAIT_COLUMNS.map((c, i) => c.short.padEnd(colWidths[i])).join("  ");
      console.log("Box preset comparison:\n");
      console.log(header);
      console.log("  " + "─".repeat(header.length - 2));
      for (const p of list) {
        const row =
          "  " +
          p.name.padEnd(nameW) +
          "  " +
          p.label.padEnd(labelW) +
          "  " +
          PRESET_TRAIT_COLUMNS.map((c, i) => yesNo(Boolean(p.traits?.[c.key])).padEnd(colWidths[i])).join("  ");
        console.log(row);
      }
      console.log("\nDescriptions:");
      for (const p of list) {
        console.log(`  ${p.name.padEnd(nameW)}  ${p.description}${p.requiresPassword ? " [requires --password / SANDBOX_CONTAINER_PASSWORD]" : ""}`);
      }
      const aliases = Object.entries(PRESET_ALIASES)
        .map(([from, to]) => `${from} → ${to}`)
        .join(", ");
      console.log(`\nAliases (deprecated): ${aliases}`);
      console.log("Применить: sandbox create <name> --preset <preset>  |  sandbox update <name> --preset <preset>");
      console.log("JSON: sandbox presets --json");
      break;
    }
    case "addons": {
      const list = await rpcCall<Array<{ name: string; description?: string; builtin?: boolean }>>("addons.list");
      if (list.length === 0) {
        console.log("No addons");
        break;
      }
      for (const a of list) console.log(`${a.name.padEnd(20)} ${a.builtin ? "[builtin]" : "[user]   "} ${a.description ?? ""}`);
      break;
    }
    case "addon": {
      const action = positional[0];
      if (action === "apply" && positional[1] && positional[2]) {
        const res = await rpcCall("addons.apply", { box: positional[1], addon: positional[2] });
        console.log(`Applied addon "${positional[2]}" to "${positional[1]}"`);
        console.log(JSON.stringify(res, null, 2));
      } else if (action === "list") {
        const list = await rpcCall<Array<{ name: string; description?: string; builtin?: boolean }>>("addons.list");
        for (const a of list) console.log(`${a.name.padEnd(20)} ${a.builtin ? "[builtin]" : "[user]   "} ${a.description ?? ""}`);
      } else usage();
      break;
    }
    case "privileged": {
      const res = await rpcCall("privileged.status");
      console.log(JSON.stringify(res, null, 2));
      break;
    }
    case "microvm": {
      const res = await rpcCall<MicroVmStatus>("microvm.status");
      console.log(JSON.stringify(res, null, 2));
      break;
    }
    case "wine": {
      const res = await rpcCall<WineStatus>("wine.status");
      console.log(JSON.stringify(res, null, 2));
      break;
    }
    case "launch": {
      const command = typeof flags["--"] === "string" ? flags["--"] : positional.join(" ");
      if (!command.trim()) usage();
      const boxes = await rpcCall<BoxInfo[]>("boxes.list");
      let match: { box: BoxInfo; pattern: string } | undefined;
      for (const box of boxes) {
        for (const pattern of box.config.programs?.force ?? []) {
          if (programMatches(pattern, command)) {
            match = { box, pattern };
            break;
          }
        }
        if (match) break;
      }
      if (!match) {
        console.error(`No force rule matches "${command}"`);
        process.exit(1);
      }
      const res = await rpcCall("boxes.spawn", { name: match.box.config.name, command });
      console.log(`Launched in "${match.box.config.name}" (force rule "${match.pattern}"):`, res);
      break;
    }
    case "rm": {
      await rpcCall("boxes.delete", { name: positional[0], purge: !flags["--keep-data"] });
      console.log(`Removed sandbox "${positional[0]}"`);
      break;
    }
    case "tui": {
      const tuiDir = fileURLToPath(new URL("../../tui", import.meta.url));
      await Bun.spawn([process.execPath, "run", "src/index.tsx"], {
        cwd: tuiDir,
        stdio: ["inherit", "inherit", "inherit"],
      }).exited;
      break;
    }
    default:
      usage();
  }
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exit(1);
});
