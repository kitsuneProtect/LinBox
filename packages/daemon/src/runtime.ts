import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { fileURLToPath } from "node:url";
import {
  existsSync,
  mkdirSync,
  openSync,
  closeSync,
  readFileSync,
  writeFileSync,
  appendFileSync,
  statSync,
  readdirSync,
  unlinkSync,
  chmodSync,
} from "node:fs";
import path from "node:path";
import os from "node:os";
import type { BoxConfig, ExecResult, LogsResult, NetworkStatus } from "@sandbox/shared";
import { boxPaths, dataDir } from "./paths";
import { readConfig, readRuntime, writeRuntime, RpcError } from "./store";
import { buildSeccompFilter } from "./seccomp";
import { joinCgroup, joinCgroupTree, killCgroup, removeCgroup, setupCgroup } from "./cgroup";
import { startDnsServer, stopDnsServer, getDnsStats } from "./dns";
import {
  buildNftRuleset,
  buildPastaArgs,
  deriveNetworkIdentity,
  resolvConfContent,
  resolveProxyForNetns,
  validateNetworkConfig,
} from "./netns";

const children = new Map<string, ChildProcess>();

function ensureDir(dir: string) {
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
}

function homePath(): string {
  return process.env.HOME || os.homedir() || "/home";
}

function userName(): string {
  try {
    return os.userInfo().username;
  } catch {
    return process.env.USER || "user";
  }
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

function overlayIndexDirs(name: string, config: BoxConfig, index: number) {
  const p = boxPaths(name, config.storagePath);
  const upper = path.join(p.upper, String(index));
  const work = path.join(p.work, String(index));
  ensureDir(upper);
  ensureDir(work);
  return { upper, work };
}

interface GuiHostInfo {
  runtimeDir: string | null;
  wayland: { name: string; path: string } | null;
  x11Dir: string | null;
  display: string | null;
  xauthority: string | null;
  pipewire: string | null;
  pipewireLock: string | null;
  pulseNative: string | null;
  dbus: { address: string; path: string } | null;
}

function isSocketFile(file: string): boolean {
  try {
    return statSync(file).isSocket();
  } catch {
    return false;
  }
}

function getGuiHostInfo(): GuiHostInfo {
  const runtimeDir = process.env.XDG_RUNTIME_DIR && existsSync(process.env.XDG_RUNTIME_DIR) ? process.env.XDG_RUNTIME_DIR : null;
  let wayland: { name: string; path: string } | null = null;
  if (runtimeDir) {
    const candidates: string[] = [];
    if (process.env.WAYLAND_DISPLAY) candidates.push(process.env.WAYLAND_DISPLAY);
    try {
      for (const f of readdirSync(runtimeDir)) {
        if (/^wayland-[0-9]+$/.test(f)) candidates.push(f);
      }
    } catch {
      /* ignore */
    }
    for (const name of candidates) {
      const full = name.startsWith("/") ? name : path.join(runtimeDir, name);
      if (isSocketFile(full)) {
        wayland = { name, path: full };
        break;
      }
    }
  }
  const display = process.env.DISPLAY || null;
  const x11Dir = display && existsSync("/tmp/.X11-unix") ? "/tmp/.X11-unix" : null;
  let xauthority: string | null = null;
  for (const candidate of [process.env.XAUTHORITY, path.join(homePath(), ".Xauthority")]) {
    if (candidate && existsSync(candidate)) {
      xauthority = candidate;
      break;
    }
  }
  const pipewire = runtimeDir && isSocketFile(path.join(runtimeDir, "pipewire-0")) ? path.join(runtimeDir, "pipewire-0") : null;
  const pipewireLock =
    runtimeDir && existsSync(path.join(runtimeDir, "pipewire-0.lock")) ? path.join(runtimeDir, "pipewire-0.lock") : null;
  const pulseNative =
    runtimeDir && isSocketFile(path.join(runtimeDir, "pulse", "native")) ? path.join(runtimeDir, "pulse", "native") : null;
  let dbus: { address: string; path: string } | null = null;
  const busAddress = process.env.DBUS_SESSION_BUS_ADDRESS || "";
  const busMatch = /^unix:path=([^,;]+)/.exec(busAddress);
  const busPath = busMatch ? busMatch[1] : runtimeDir ? path.join(runtimeDir, "bus") : null;
  if (busPath && isSocketFile(busPath)) {
    dbus = {
      address: busAddress && busMatch ? busAddress : `unix:path=${busPath}`,
      path: busPath,
    };
  }
  return { runtimeDir, wayland, x11Dir, display, xauthority, pipewire, pipewireLock, pulseNative, dbus };
}

export function ensureAuditLib(): string | null {
  const src = fileURLToPath(new URL("../native/sandbox-audit.c", import.meta.url));
  const bin = fileURLToPath(new URL("../bin/libsandbox-audit.so", import.meta.url));
  try {
    if (!existsSync(src)) return null;
    if (!existsSync(bin) || statSync(bin).mtimeMs < statSync(src).mtimeMs) {
      mkdirSync(path.dirname(bin), { recursive: true });
      const res = spawnSync("gcc", ["-shared", "-fPIC", "-O2", "-o", bin, src, "-ldl"], { stdio: "ignore" });
      if (res.status !== 0 || !existsSync(bin)) return null;
    }
    return bin;
  } catch {
    return null;
  }
}

export function ensureTransProxyBin(): string | null {
  const src = fileURLToPath(new URL("../native/sandbox-transproxy.c", import.meta.url));
  const bin = fileURLToPath(new URL("../bin/sandbox-transproxy", import.meta.url));
  try {
    if (!existsSync(src)) return null;
    if (!existsSync(bin) || statSync(bin).mtimeMs < statSync(src).mtimeMs) {
      mkdirSync(path.dirname(bin), { recursive: true });
      const res = spawnSync("gcc", ["-O2", "-o", bin, src], { stdio: "ignore" });
      if (res.status !== 0 || !existsSync(bin)) return null;
      chmodSync(bin, 0o755);
    }
    return bin;
  } catch {
    return null;
  }
}

export function ensureLauncherBin(): string | null {
  const src = fileURLToPath(new URL("../native/sandbox-launcher.c", import.meta.url));
  const bin = fileURLToPath(new URL("../bin/sandbox-launcher", import.meta.url));
  try {
    if (!existsSync(src)) return null;
    if (!existsSync(bin) || statSync(bin).mtimeMs < statSync(src).mtimeMs) {
      mkdirSync(path.dirname(bin), { recursive: true });
      const res = spawnSync("gcc", ["-O2", "-o", bin, src], { stdio: "ignore" });
      if (res.status !== 0 || !existsSync(bin)) return null;
      chmodSync(bin, 0o755);
    }
    return bin;
  } catch {
    return null;
  }
}

function expandLandlockPath(input: string): string {
  const raw = input.trim();
  if (raw === "~") return homePath();
  if (raw.startsWith("~/")) return path.join(homePath(), raw.slice(2));
  if (path.isAbsolute(raw)) return raw;
  return path.join(homePath(), raw);
}

function ensureLandlockConfig(name: string, config: BoxConfig): string {
  const p = boxPaths(name, config.storagePath);
  ensureDir(p.root);
  const file = path.join(p.root, "landlock.conf");
  const ll = config.security.landlock;
  const lines: string[] = [];
  lines.push(`mode ${ll.mode}`);
  lines.push(`access ${ll.access}`);
  for (const item of ll.allow) {
    const expanded = expandLandlockPath(item);
    if (expanded && !expanded.includes("\n")) lines.push(`allow ${expanded}`);
  }
  for (const item of ll.deny) {
    const expanded = expandLandlockPath(item);
    if (expanded && !expanded.includes("\n")) lines.push(`deny ${expanded}`);
  }
  lines.push(`net_restrict ${ll.network.enabled ? 1 : 0}`);
  if (ll.network.enabled) {
    for (const port of ll.network.connectPorts) lines.push(`net_connect ${port}`);
    for (const port of ll.network.bindPorts) lines.push(`net_bind ${port}`);
  }
  writeFileSync(file, lines.join("\n") + "\n", { mode: 0o600 });
  try {
    chmodSync(file, 0o600);
  } catch {
    /* ignore */
  }
  return file;
}

function needsLauncher(config: BoxConfig): boolean {
  return Boolean(config.security.landlock.enabled || (config.limits.processMemoryMb && config.limits.processMemoryMb > 0));
}

function launcherArgs(config: BoxConfig): string[] {
  if (!needsLauncher(config)) return [];
  const out = ["/tmp/.sandbox-launcher"];
  if (config.limits.processMemoryMb && config.limits.processMemoryMb > 0) {
    out.push("--mem-mb", String(Math.floor(config.limits.processMemoryMb)));
  }
  if (config.security.landlock.enabled) out.push("--landlock", "/tmp/.sandbox-landlock.conf");
  out.push("--");
  return out;
}

function findPasta(): string | null {
  const override = process.env.SANDBOX_PASTA;
  if (override && existsSync(override)) return override;
  for (const candidate of ["/usr/bin/pasta", "/usr/local/bin/pasta"]) {
    if (existsSync(candidate)) return candidate;
  }
  try {
    return Bun.which("pasta") || null;
  } catch {
    return null;
  }
}

function managedPaths(name: string, config: BoxConfig) {
  const p = boxPaths(name, config.storagePath);
  return {
    root: p.root,
    netnsJson: path.join(p.root, "netns.json"),
    pidFile: path.join(p.root, "netns.pid"),
    dnsSock: path.join(p.root, "dns.sock"),
    resolv: path.join(p.root, "resolv.conf"),
  };
}

function cleanupManagedFiles(name: string, config?: BoxConfig): void {
  const storagePath = config?.storagePath ?? readConfig(name)?.storagePath;
  const p = boxPaths(name, storagePath);
  for (const file of ["netns.json", "netns.pid", "dns.sock", "resolv.conf"]) {
    try {
      unlinkSync(path.join(p.root, file));
    } catch {
      /* ignore */
    }
  }
}

function auditLogPath(name: string, config: BoxConfig): string {
  const p = boxPaths(name, config.storagePath);
  ensureDir(p.root);
  const file = path.join(p.root, "audit.log");
  if (!existsSync(file)) writeFileSync(file, "", { mode: 0o600 });
  return file;
}

function traceLogPath(name: string, config: BoxConfig): string {
  const p = boxPaths(name, config.storagePath);
  ensureDir(p.root);
  const file = path.join(p.root, "trace.log");
  if (!existsSync(file)) writeFileSync(file, "", { mode: 0o600 });
  return file;
}

function auditPrefix(config: BoxConfig): string[] {
  if ((!config.audit && !config.trace) || !ensureAuditLib()) return [];
  const envCmd = existsSync("/usr/bin/env") ? "/usr/bin/env" : "env";
  const out = [envCmd, "LD_PRELOAD=/tmp/.sandbox-audit.so"];
  if (config.audit) out.push("SANDBOX_AUDIT_LOG=/tmp/.sandbox-audit.log");
  if (config.trace) out.push("SANDBOX_TRACE=1", "SANDBOX_TRACE_LOG=/tmp/.sandbox-trace.log");
  return out;
}

function boxEnv(config: BoxConfig, gui: GuiHostInfo = getGuiHostInfo(), proxyEnvUrl?: string): Record<string, string> {
  const env: Record<string, string> = {
    HOME: homePath(),
    USER: userName(),
    LOGNAME: userName(),
    PATH: process.env.PATH || "/usr/local/bin:/usr/bin:/bin",
    TERM: process.env.TERM || "xterm-256color",
    LANG: process.env.LANG || "C.UTF-8",
  };
  if (config.gui.enabled) {
    if (gui.runtimeDir) env.XDG_RUNTIME_DIR = gui.runtimeDir;
    if (gui.wayland && config.gui.wayland) env.WAYLAND_DISPLAY = gui.wayland.name;
    if (gui.x11Dir && gui.display && config.gui.x11) {
      env.DISPLAY = gui.display;
      if (gui.xauthority) env.XAUTHORITY = gui.xauthority;
    }
    if (config.gui.audio && gui.runtimeDir) env.PIPEWIRE_RUNTIME_DIR = gui.runtimeDir;
    if (config.gui.dbus && gui.dbus) env.DBUS_SESSION_BUS_ADDRESS = gui.dbus.address;
  }
  Object.assign(env, config.env);
  const proxyMode = config.network.proxyMode;
  if (config.network.proxy && (proxyMode === "env" || proxyMode === "both")) {
    const proxy = proxyEnvUrl ?? config.network.proxy;
    for (const key of ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"]) {
      env[key] = proxy;
    }
  }
  return env;
}

function ensureSeccompFile(name: string, config: BoxConfig): string {
  const p = boxPaths(name, config.storagePath);
  ensureDir(p.root);
  const file = path.join(p.root, "seccomp.bpf");
  const bytes = buildSeccompFilter(config.security.disableUserns, config.security.seccompMode === "allowlist");
  let current: Uint8Array | null = null;
  try {
    current = readFileSync(file);
  } catch {
    current = null;
  }
  if (!current || current.length !== bytes.length || !current.every((b, i) => b === bytes[i])) {
    writeFileSync(file, bytes, { mode: 0o600 });
  }
  return file;
}

function buildBwrapArgs(
  config: BoxConfig,
  commandOverride?: string,
  seccompFd?: number,
  opts?: { proxyEnvUrl?: string },
): string[] {
  const name = config.name;
  const p = boxPaths(name, config.storagePath);
  ensureDir(p.root);
  ensureDir(p.upper);
  ensureDir(p.work);
  const gui = getGuiHostInfo();
  const netMode = config.network.mode;

  const args: string[] = ["--unshare-all", "--unshare-user", "--hostname", config.hostname || name, "--clearenv"];

  if (netMode === "host" || netMode === "managed") {
    args.push("--share-net");
  }

  if (config.security.dropCaps) {
    args.push("--cap-drop", "ALL");
  }
  if (config.security.disableUserns) {
    args.push("--disable-userns");
  }

  // Read-only host root first, then selective writable overlays.
  args.push("--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp");

  if (netMode === "managed") {
    const resolv = path.join(p.root, "resolv.conf");
    writeFileSync(resolv, resolvConfContent());
    args.push("--ro-bind", resolv, "/etc/resolv.conf");
    // Prevent glibc's systemd-resolved NSS module from bypassing the box DNS policy.
    if (existsSync("/run/systemd/resolve")) args.push("--tmpfs", "/run/systemd/resolve");
  }

  // Never expose the host runtime directory wholesale; bind only explicitly allowed sockets below.
  if (gui.runtimeDir) {
    args.push("--tmpfs", gui.runtimeDir, "--chmod", "0700", gui.runtimeDir);
  }

  if (config.gui.enabled) {
    if (config.gui.wayland && gui.wayland) {
      args.push("--bind", gui.wayland.path, gui.wayland.path);
    }
    if (config.gui.x11 && gui.x11Dir) {
      args.push("--dir", "/tmp/.X11-unix", "--chmod", "1777", "/tmp/.X11-unix", "--bind", gui.x11Dir, "/tmp/.X11-unix");
    }
    if (config.gui.audio) {
      if (gui.pipewire) args.push("--bind", gui.pipewire, gui.pipewire);
      if (gui.pipewireLock) args.push("--bind", gui.pipewireLock, gui.pipewireLock);
      if (gui.pulseNative) {
        args.push("--dir", path.dirname(gui.pulseNative), "--bind", gui.pulseNative, gui.pulseNative);
      }
    }
    if (config.gui.dbus && gui.dbus) {
      args.push("--bind", gui.dbus.path, gui.dbus.path);
    }
    if (config.gui.gpu && existsSync("/dev/dri")) {
      args.push("--dir", "/dev/dri");
      try {
        for (const f of readdirSync("/dev/dri")) {
          if (/^renderD[0-9]+$/.test(f)) {
            const dev = path.join("/dev/dri", f);
            args.push("--dev-bind", dev, dev);
          }
        }
      } catch {
        /* ignore */
      }
    }
  }

  const fs = config.filesystem;
  const overlayPaths = fs.overlayPaths.length > 0 ? fs.overlayPaths : [homePath()];
  if (fs.mode === "overlay" || fs.mode === "ephemeral") {
    let index = 0;
    for (const overlayPath of overlayPaths) {
      if (!existsSync(overlayPath)) continue;
      if (fs.mode === "ephemeral") {
        args.push("--overlay-src", overlayPath, "--tmp-overlay", overlayPath);
      } else {
        const dirs = overlayIndexDirs(name, config, index);
        args.push("--overlay-src", overlayPath, "--overlay", dirs.upper, dirs.work, overlayPath);
      }
      index++;
    }
  }

  for (const ro of fs.roPaths) {
    if (existsSync(ro)) args.push("--ro-bind", ro, ro);
  }
  for (const rw of fs.rwPaths) {
    if (existsSync(rw)) args.push("--bind", rw, rw);
  }
  for (const tmp of fs.tmpfs) {
    args.push("--tmpfs", tmp);
  }

  // Hide Sandbox's own state from the sandboxed process.
  if (existsSync(dataDir())) {
    args.push("--tmpfs", dataDir());
  }
  if (!p.root.startsWith(dataDir() + path.sep) && existsSync(p.root)) {
    args.push("--tmpfs", p.root);
  }

  const shimLib = config.audit || config.trace ? ensureAuditLib() : null;
  if (shimLib) {
    args.push("--ro-bind", shimLib, "/tmp/.sandbox-audit.so");
    if (config.audit) {
      const logFile = auditLogPath(name, config);
      args.push("--bind", logFile, "/tmp/.sandbox-audit.log");
    }
    if (config.trace) {
      const traceFile = traceLogPath(name, config);
      args.push("--bind", traceFile, "/tmp/.sandbox-trace.log");
    }
  }

  if (config.security.seccomp) {
    const bpf = ensureSeccompFile(name, config);
    args.push("--ro-bind", bpf, "/tmp/.sandbox-seccomp.bpf");
    if (seccompFd !== undefined) {
      args.push("--seccomp", String(seccompFd));
    }
  }

  if (needsLauncher(config)) {
    const launcher = ensureLauncherBin();
    if (!launcher) throw new RpcError("LAUNCHER_FAILED", "Failed to build sandbox-launcher helper (gcc is required)");
    args.push("--ro-bind", launcher, "/tmp/.sandbox-launcher");
    if (config.security.landlock.enabled) {
      const conf = ensureLandlockConfig(name, config);
      args.push("--ro-bind", conf, "/tmp/.sandbox-landlock.conf");
    }
  }

  for (const [key, value] of Object.entries(boxEnv(config, gui, opts?.proxyEnvUrl))) {
    args.push("--setenv", key, value);
  }
  if (shimLib) {
    args.push("--setenv", "LD_PRELOAD", "/tmp/.sandbox-audit.so");
    if (config.audit) args.push("--setenv", "SANDBOX_AUDIT_LOG", "/tmp/.sandbox-audit.log");
    if (config.trace) {
      args.push(
        "--setenv",
        "SANDBOX_TRACE",
        "1",
        "--setenv",
        "SANDBOX_TRACE_LOG",
        "/tmp/.sandbox-trace.log",
      );
    }
  }

  args.push("--chdir", config.workingDir && existsSync(config.workingDir) ? config.workingDir : homePath());

  const command = commandOverride ?? config.command;
  args.push("--", ...launcherArgs(config), "/bin/sh", "-c", command);
  return args;
}

interface PreparedManagedNetwork {
  pasta: string;
  pastaArgs: string[];
  agentConfigPath: string;
  pidFile: string;
  dnsSock: string;
  identity: ReturnType<typeof deriveNetworkIdentity>;
  proxyEnvUrl?: string;
}

async function prepareManagedNetwork(
  name: string,
  config: BoxConfig,
  commandOverride: string | undefined,
  forExec: boolean,
): Promise<PreparedManagedNetwork> {
  try {
    validateNetworkConfig(config.network);
  } catch (error) {
    throw new RpcError("INVALID_NETWORK", error instanceof Error ? error.message : String(error));
  }
  const pasta = findPasta();
  if (!pasta) {
    throw new RpcError("NETWORK_BACKEND_MISSING", "Managed network mode requires pasta (install the passt package)");
  }
  const p = boxPaths(name, config.storagePath);
  ensureDir(p.root);
  const paths = managedPaths(name, config);
  const identity = deriveNetworkIdentity(name, config.network);
  let resolvedProxy;
  try {
    resolvedProxy = await resolveProxyForNetns(config.network, identity);
  } catch (error) {
    throw new RpcError("INVALID_NETWORK", error instanceof Error ? error.message : String(error));
  }
  const transparent = Boolean(
    resolvedProxy && (config.network.proxyMode === "transparent" || config.network.proxyMode === "both"),
  );
  const transPort = transparent ? 9040 : undefined;
  const proxyInfo = resolvedProxy
    ? { connectHost: resolvedProxy.connectHost, port: resolvedProxy.parsed.port, kind: resolvedProxy.parsed.kind }
    : null;
  let nftRuleset: string;
  try {
    nftRuleset = buildNftRuleset(config.network, identity, proxyInfo, transPort);
  } catch (error) {
    throw new RpcError("INVALID_NETWORK", error instanceof Error ? error.message : String(error));
  }
  writeFileSync(paths.resolv, resolvConfContent());
  const bwrapArgs = buildBwrapArgs(config, commandOverride, config.security.seccomp ? 3 : undefined, {
    proxyEnvUrl: resolvedProxy?.envUrl,
  });
  let transProxyBin: string | null = null;
  if (transparent) {
    transProxyBin = ensureTransProxyBin();
    if (!transProxyBin) {
      throw new RpcError("NETWORK_HELPER", "Failed to build sandbox-transproxy helper (gcc is required)");
    }
  }
  try {
    await startDnsServer(name, config.network.dns, paths.dnsSock);
  } catch (error) {
    throw new RpcError("NETWORK_START_FAILED", `Failed to start DNS relay: ${error instanceof Error ? error.message : String(error)}`);
  }
  const agentScript = fileURLToPath(new URL("./netns-agent.ts", import.meta.url));
  const agentCommand = [process.execPath, "run", agentScript, "--config", paths.netnsJson];
  const pastaArgs = buildPastaArgs(config.network, identity, agentCommand);
  const agentConfig = {
    bwrapBin: "bwrap",
    bwrapArgs,
    seccompFile: config.security.seccomp ? ensureSeccompFile(name, config) : undefined,
    pidFile: forExec ? undefined : paths.pidFile,
    nftRuleset,
    dns: { socketPath: paths.dnsSock, enabled: config.network.dns.enabled },
    transProxy:
      transparent && resolvedProxy && transProxyBin && transPort
        ? {
            bin: transProxyBin,
            listenPort: transPort,
            proxyKind: resolvedProxy.parsed.kind,
            proxyHost: resolvedProxy.connectHost,
            proxyPort: resolvedProxy.parsed.port,
            proxyUser: resolvedProxy.parsed.username,
            proxyPass: resolvedProxy.parsed.password,
            rules: config.network.rules.map((r) => ({
              action: r.action,
              cidr: r.cidr,
              port: r.port === undefined ? undefined : String(r.port),
              protocol: r.protocol ?? "any",
            })),
          }
        : undefined,
  };
  writeFileSync(paths.netnsJson, JSON.stringify(agentConfig, null, 2), { mode: 0o600 });
  try {
    chmodSync(paths.netnsJson, 0o600);
  } catch {
    /* ignore */
  }
  try {
    unlinkSync(paths.pidFile);
  } catch {
    /* ignore */
  }
  return {
    pasta,
    pastaArgs,
    agentConfigPath: paths.netnsJson,
    pidFile: paths.pidFile,
    dnsSock: paths.dnsSock,
    identity,
    proxyEnvUrl: resolvedProxy?.envUrl,
  };
}

async function startManagedBox(name: string, config: BoxConfig, commandOverride?: string) {
  const p = boxPaths(name, config.storagePath);
  ensureDir(p.root);
  const startedAt = new Date().toISOString();
  const command = commandOverride ?? config.command;
  appendFileSync(p.log, `\n=== ${startedAt} start: ${command} ===\n`);
  let prep: PreparedManagedNetwork;
  try {
    prep = await prepareManagedNetwork(name, config, commandOverride, false);
  } catch (error) {
    cleanupManagedFiles(name, config);
    throw error;
  }
  const logFd = openSync(p.log, "a");
  let child: ChildProcess;
  try {
    child = spawn(prep.pasta, prep.pastaArgs, {
      detached: true,
      stdio: ["ignore", logFd, logFd],
      env: { ...process.env },
    });
  } finally {
    closeSync(logFd);
  }
  if (!child.pid) {
    await stopDnsServer(name);
    cleanupManagedFiles(name, config);
    throw new RpcError("SPAWN_FAILED", "Failed to spawn pasta");
  }
  let exited = false;
  let exitInfo: { code: number | null; signal: NodeJS.Signals | null } | null = null;
  let ready = false;
  let finalized = false;
  const finalize = (code: number | null, signal: NodeJS.Signals | null) => {
    if (finalized) return;
    finalized = true;
    children.delete(name);
    const prev = readRuntime(name);
    if (prev.netPid === child.pid || prev.pid === bwrapPid) {
      killCgroup(prev.cgroup);
      if (prev.cgroup) {
        const cg = prev.cgroup;
        setTimeout(() => removeCgroup(cg), 200);
      }
      void stopDnsServer(name);
      cleanupManagedFiles(name, config);
      writeRuntime(name, {
        ...prev,
        status: "exited",
        pid: undefined,
        netPid: undefined,
        netBackend: undefined,
        netProxyUrl: undefined,
        exitedAt: prev.exitedAt ?? new Date().toISOString(),
        exitCode: prev.exitCode ?? code ?? (signal ? 128 : null),
        cgroup: undefined,
      });
    }
  };
  child.on("exit", (code, signal) => {
    exited = true;
    exitInfo = { code, signal };
    if (ready) finalize(code, signal);
  });
  let bwrapPid: number | undefined;
  const deadline = Date.now() + 6000;
  while (Date.now() < deadline) {
    if (existsSync(prep.pidFile)) {
      const n = Number(readFileSync(prep.pidFile, "utf8").trim());
      if (Number.isFinite(n) && n > 0) {
        bwrapPid = n;
        break;
      }
    }
    if (exited) break;
    await Bun.sleep(25);
  }
  if (!bwrapPid) {
    try {
      process.kill(-child.pid, "SIGKILL");
    } catch {
      try {
        child.kill("SIGKILL");
      } catch {
        /* ignore */
      }
    }
    await stopDnsServer(name);
    cleanupManagedFiles(name, config);
    let tail = "";
    try {
      tail = readFileSync(p.log, "utf8").split("\n").slice(-10).join("\n");
    } catch {
      /* ignore */
    }
    throw new RpcError("NETWORK_START_FAILED", `Managed network failed to start${tail ? `:\n${tail}` : ""}`);
  }
  const cgroup = setupCgroup(name, bwrapPid, config.limits);
  children.set(name, child);
  writeRuntime(name, {
    status: "running",
    pid: bwrapPid,
    netPid: child.pid,
    netBackend: "pasta",
    netProxyUrl: prep.proxyEnvUrl,
    startedAt,
    command,
    cgroup,
  });
  ready = true;
  const pendingExit = exitInfo as { code: number | null; signal: NodeJS.Signals | null } | null;
  if (pendingExit) finalize(pendingExit.code, pendingExit.signal);
  child.on("error", (err) => {
    appendFileSync(p.log, `network spawn error: ${String(err)}\n`);
  });
  child.unref();
  return { pid: bwrapPid, startedAt, command };
}

export async function startBox(name: string, config: BoxConfig, commandOverride?: string) {
  const current = readRuntime(name);
  if (current.status === "running" && current.pid) {
    throw new RpcError("ALREADY_RUNNING", `Box "${name}" is already running (pid ${current.pid})`);
  }
  if (config.network.mode === "managed") {
    return startManagedBox(name, config, commandOverride);
  }
  const p = boxPaths(name, config.storagePath);
  ensureDir(p.root);
  const logFd = openSync(p.log, "a");
  const startedAt = new Date().toISOString();
  const command = commandOverride ?? config.command;
  appendFileSync(p.log, `\n=== ${startedAt} start: ${command} ===\n`);
  const seccompFd = config.security.seccomp ? openSync(ensureSeccompFile(name, config), "r") : undefined;
  const args = buildBwrapArgs(config, commandOverride, seccompFd !== undefined ? 3 : undefined);
  let child: ChildProcess;
  try {
    child = spawn("bwrap", args, {
      detached: true,
      stdio: ["ignore", logFd, logFd, ...(seccompFd !== undefined ? [seccompFd] : [])],
      env: { ...process.env },
    });
  } finally {
    closeSync(logFd);
    if (seccompFd !== undefined) closeSync(seccompFd);
  }
  if (!child.pid) throw new RpcError("SPAWN_FAILED", "Failed to spawn bwrap");
  const cgroup = setupCgroup(name, child.pid, config.limits);
  children.set(name, child);
  writeRuntime(name, { status: "running", pid: child.pid, startedAt, command, cgroup });
  child.on("exit", (code, signal) => {
    children.delete(name);
    const prev = readRuntime(name);
    if (prev.pid === child.pid) {
      killCgroup(prev.cgroup);
      if (prev.cgroup) {
        const cg = prev.cgroup;
        setTimeout(() => removeCgroup(cg), 200);
      }
      writeRuntime(name, {
        ...prev,
        status: "exited",
        pid: undefined,
        exitedAt: new Date().toISOString(),
        exitCode: code ?? (signal ? 128 : null),
        cgroup: undefined,
      });
    }
  });
  child.on("error", (err) => {
    appendFileSync(p.log, `spawn error: ${String(err)}\n`);
  });
  child.unref();
  return { pid: child.pid, startedAt, command };
}

export async function stopBox(name: string, timeoutMs = 3000) {
  const runtime = readRuntime(name);
  if (runtime.status !== "running" || !runtime.pid) {
    throw new RpcError("NOT_RUNNING", `Box "${name}" is not running`);
  }
  const pid = runtime.pid;
  const netPid = runtime.netPid;
  const groupPid = netPid ?? pid;
  const sendSignal = (sig: NodeJS.Signals) => {
    try {
      process.kill(-groupPid, sig);
    } catch {
      try {
        process.kill(groupPid, sig);
      } catch {
        /* already gone */
      }
    }
    if (pid !== groupPid) {
      try {
        process.kill(pid, sig);
      } catch {
        /* already gone */
      }
    }
  };
  sendSignal("SIGTERM");
  const isAlive = (p?: number) => {
    if (!p) return false;
    try {
      process.kill(p, 0);
      return true;
    } catch {
      return false;
    }
  };
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (!isAlive(pid) && !isAlive(netPid)) break;
    await Bun.sleep(100);
  }
  if (isAlive(pid) || isAlive(netPid)) sendSignal("SIGKILL");
  killCgroup(runtime.cgroup);
  if (runtime.netBackend === "pasta" || netPid) {
    await stopDnsServer(name);
    cleanupManagedFiles(name);
  }
  const next = readRuntime(name);
  if (next.cgroup) {
    await Bun.sleep(150);
    removeCgroup(next.cgroup);
  }
  writeRuntime(name, {
    ...next,
    status: "exited",
    pid: undefined,
    netPid: undefined,
    netBackend: undefined,
    netProxyUrl: undefined,
    exitedAt: new Date().toISOString(),
    exitCode: null,
    cgroup: undefined,
  });
  return { stopped: true };
}

export function readLogs(name: string, lines = 200): LogsResult {
  const p = boxPaths(name, readConfig(name)?.storagePath);
  if (!existsSync(p.log)) return { content: "", path: p.log };
  const text = readFileSync(p.log, "utf8");
  const all = text.split("\n");
  return { content: all.slice(-Math.max(1, lines)).join("\n"), path: p.log };
}

export function clearLogs(name: string): void {
  const p = boxPaths(name, readConfig(name)?.storagePath);
  ensureDir(p.root);
  writeFileSync(p.log, "");
}

function runCollect(
  cmd: string,
  args: string[],
  env: Record<string, string>,
  timeoutMs: number,
  extraFds: number[] = [],
  cgroupDir?: string,
): Promise<ExecResult> {
  return new Promise<ExecResult>((resolve) => {
    const child = spawn(cmd, args, {
      stdio: ["ignore", "pipe", "pipe", ...extraFds],
      env,
    });
    if (cgroupDir && child.pid) {
      joinCgroup(cgroupDir, child.pid);
      joinCgroupTree(cgroupDir, child.pid);
    }
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      try {
        child.kill("SIGKILL");
      } catch {
        /* ignore */
      }
    }, timeoutMs);
    child.stdout?.on("data", (d) => {
      stdout += String(d);
      if (stdout.length > 1024 * 1024) stdout = stdout.slice(-1024 * 1024);
    });
    child.stderr?.on("data", (d) => {
      stderr += String(d);
      if (stderr.length > 1024 * 1024) stderr = stderr.slice(-1024 * 1024);
    });
    child.on("error", (err) => {
      clearTimeout(timer);
      resolve({ exitCode: null, stdout, stderr: stderr + String(err), timedOut });
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ exitCode: code, stdout, stderr, timedOut });
    });
  });
}

async function execManagedBox(
  config: BoxConfig,
  command: string,
  timeoutMs: number,
  env: Record<string, string>,
): Promise<ExecResult> {
  const name = config.name;
  let prep: PreparedManagedNetwork;
  try {
    prep = await prepareManagedNetwork(name, config, command, true);
  } catch (error) {
    cleanupManagedFiles(name, config);
    return {
      exitCode: null,
      stdout: "",
      stderr: error instanceof Error ? error.message : String(error),
      timedOut: false,
    };
  }
  return await new Promise<ExecResult>((resolve) => {
    let child: ChildProcess;
    try {
      child = spawn(prep.pasta, prep.pastaArgs, {
        detached: true,
        stdio: ["ignore", "pipe", "pipe"],
        env: { ...process.env, ...env },
      });
    } catch (error) {
      void stopDnsServer(name).finally(() => {
        cleanupManagedFiles(name, config);
        resolve({ exitCode: null, stdout: "", stderr: String(error), timedOut: false });
      });
      return;
    }
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    let finished = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const cleanup = async () => {
      if (finished) return;
      finished = true;
      if (timer) clearTimeout(timer);
      await stopDnsServer(name);
      cleanupManagedFiles(name, config);
    };
    timer = setTimeout(() => {
      timedOut = true;
      try {
        process.kill(-child.pid!, "SIGKILL");
      } catch {
        try {
          child.kill("SIGKILL");
        } catch {
          /* ignore */
        }
      }
    }, timeoutMs);
    child.stdout?.on("data", (d) => {
      stdout += String(d);
      if (stdout.length > 1024 * 1024) stdout = stdout.slice(-1024 * 1024);
    });
    child.stderr?.on("data", (d) => {
      stderr += String(d);
      if (stderr.length > 1024 * 1024) stderr = stderr.slice(-1024 * 1024);
    });
    child.on("error", (err) => {
      void cleanup().then(() => resolve({ exitCode: null, stdout, stderr: stderr + String(err), timedOut }));
    });
    child.on("close", (code) => {
      void cleanup().then(() => resolve({ exitCode: code, stdout, stderr, timedOut }));
    });
  });
}

export async function execBox(
  config: BoxConfig,
  command: string,
  timeoutMs = 30000,
  env: Record<string, string> = {},
): Promise<ExecResult> {
  if (config.network.mode === "managed") {
    return execManagedBox(config, command, timeoutMs, env);
  }
  const seccompFd = config.security.seccomp ? openSync(ensureSeccompFile(config.name, config), "r") : undefined;
  const args = buildBwrapArgs(config, command, seccompFd !== undefined ? 3 : undefined);
  try {
    return await runCollect(
      "bwrap",
      args,
      { ...process.env, ...env } as Record<string, string>,
      timeoutMs,
      seccompFd !== undefined ? [seccompFd] : [],
    );
  } finally {
    if (seccompFd !== undefined) closeSync(seccompFd);
  }
}

/**
 * Find a live process inside the sandbox's namespaces.
 * bwrap forks a child in the new namespaces, which in turn spawns the boxed command.
 */
export function findDescendantPid(rootPid: number): number | null {
  try {
    process.kill(rootPid, 0);
  } catch {
    return null;
  }
  const queue = [rootPid];
  const seen = new Set<number>();
  let fallback: number | null = null;
  while (queue.length > 0) {
    const pid = queue.shift()!;
    if (seen.has(pid)) continue;
    seen.add(pid);
    let children: number[] = [];
    try {
      const raw = readFileSync(`/proc/${pid}/task/${pid}/children`, "utf8").trim();
      if (raw) {
        children = raw
          .split(/\s+/)
          .map((v) => Number(v))
          .filter((n) => Number.isFinite(n) && n > 0);
      }
    } catch {
      /* process may have exited */
    }
    if (children.length === 0) {
      if (pid !== rootPid) return pid;
    } else {
      fallback = children[children.length - 1];
      for (const child of children) queue.push(child);
    }
  }
  return fallback;
}

function sandboxInnerCommand(config: BoxConfig, command: string): string[] {
  const commandPart = [...launcherArgs(config), ...auditPrefix(config), "/bin/sh", "-c", command];
  if (!config.security.seccomp) return commandPart;
  return [
    existsSync("/usr/bin/setpriv") ? "/usr/bin/setpriv" : "setpriv",
    "--no-new-privs",
    "--seccomp-filter",
    "/tmp/.sandbox-seccomp.bpf",
    "--",
    ...commandPart,
  ];
}

/**
 * Run a command inside an already running sandbox by joining its namespaces
 * (mount, uts, ipc, net, pid, user) via nsenter.
 */
export async function execInRunningBox(
  config: BoxConfig,
  rootPid: number,
  command: string,
  timeoutMs = 30000,
  cgroupDir?: string,
): Promise<ExecResult> {
  const target = findDescendantPid(rootPid);
  if (!target) {
    return {
      exitCode: null,
      stdout: "",
      stderr: `Sandbox process ${rootPid} is not running`,
      timedOut: false,
    };
  }
  const cwd = config.workingDir && existsSync(config.workingDir) ? config.workingDir : homePath();
  const inner = sandboxInnerCommand(config, command);
  const args = [
    "-t",
    String(target),
    "-U",
    "-m",
    "-u",
    "-i",
    ...(config.network.mode === "host" ? [] : ["-n"]),
    "-p",
    "--preserve-credentials",
    `--wd=${cwd}`,
    "--",
    ...inner,
  ];
  return runCollect("nsenter", args, boxEnv(config, undefined, readRuntime(config.name).netProxyUrl), timeoutMs, [], cgroupDir);
}

export interface SpawnInBoxResult {
  mode: "started" | "spawned";
  pid: number;
  startedAt: string;
}

/**
 * Launch a command in the background inside a running box (or start the box
 * with that command when stopped). Output goes to the box log and the call
 * returns immediately, so long-running GUI apps are not killed by a timeout.
 */
export async function spawnInBox(name: string, config: BoxConfig, command: string): Promise<SpawnInBoxResult> {
  const runtime = readRuntime(name);
  if (runtime.status !== "running" || !runtime.pid) {
    const started = await startBox(name, config, command);
    return { mode: "started", pid: started.pid, startedAt: started.startedAt };
  }
  const target = findDescendantPid(runtime.pid);
  if (!target) throw new RpcError("NOT_RUNNING", `Box "${name}" has no live sandbox process`);
  const p = boxPaths(name, config.storagePath);
  ensureDir(p.root);
  const startedAt = new Date().toISOString();
  appendFileSync(p.log, `\n=== ${startedAt} exec: ${command} ===\n`);
  const cwd = config.workingDir && existsSync(config.workingDir) ? config.workingDir : homePath();
  const inner = sandboxInnerCommand(config, command);
  const args = [
    "-t",
    String(target),
    "-U",
    "-m",
    "-u",
    "-i",
    ...(config.network.mode === "host" ? [] : ["-n"]),
    "-p",
    "--preserve-credentials",
    `--wd=${cwd}`,
    "--",
    ...inner,
  ];
  const logFd = openSync(p.log, "a");
  let child: ChildProcess;
  try {
    child = spawn("nsenter", args, {
      detached: true,
      stdio: ["ignore", logFd, logFd],
      env: boxEnv(config, undefined, runtime.netProxyUrl),
    });
  } finally {
    closeSync(logFd);
  }
  if (!child.pid) throw new RpcError("SPAWN_FAILED", "Failed to spawn nsenter");
  joinCgroup(runtime.cgroup, child.pid);
  joinCgroupTree(runtime.cgroup, child.pid);
  child.on("exit", (code, signal) => {
    try {
      appendFileSync(p.log, `[exit ${code ?? (signal ? 128 : "?")}]\n`);
    } catch {
      /* ignore */
    }
  });
  child.on("error", (err) => {
    try {
      appendFileSync(p.log, `spawn error: ${String(err)}\n`);
    } catch {
      /* ignore */
    }
  });
  child.unref();
  return { mode: "spawned", pid: child.pid, startedAt };
}

export interface RunInBoxResult extends ExecResult {
  mode: "started" | "executed";
  pid?: number;
  startedAt?: string;
}

/**
 * Run a command in a box: if the box is already running, join its namespaces;
 * otherwise start a new sandbox process with the given command.
 */
export async function runInBox(
  name: string,
  config: BoxConfig,
  command: string,
  timeoutMs = 30000,
): Promise<RunInBoxResult> {
  const runtime = readRuntime(name);
  if (runtime.status === "running" && runtime.pid) {
    const res = await execInRunningBox(config, runtime.pid, command, timeoutMs, runtime.cgroup);
    const p = boxPaths(name, config.storagePath);
    ensureDir(p.root);
    appendFileSync(
      p.log,
      `\n=== ${new Date().toISOString()} exec: ${command} ===\n${res.stdout}${res.stderr}[exit ${res.exitCode ?? "?"}]\n`,
    );
    return { mode: "executed", ...res };
  }
  const started = await startBox(name, config, command);
  return {
    mode: "started",
    pid: started.pid,
    startedAt: started.startedAt,
    exitCode: null,
    stdout: "",
    stderr: "",
    timedOut: false,
  };
}

export function networkStatus(config: BoxConfig): NetworkStatus {
  const runtime = readRuntime(config.name);
  const status: NetworkStatus = {
    name: config.name,
    mode: config.network.mode,
    running: runtime.status === "running",
    backend: config.network.mode === "managed" ? "pasta" : null,
    proxyMode: config.network.proxyMode,
    proxy: config.network.proxy,
    dns: config.network.dns,
    rules: config.network.rules,
    ports: config.network.ports,
  };
  if (config.network.mode === "managed") {
    try {
      const identity = deriveNetworkIdentity(config.name, config.network);
      status.identity = {
        ipWithPrefix: identity.ipWithPrefix,
        ip: identity.ip,
        gateway: identity.gateway,
        mac: identity.mac,
      };
    } catch {
      /* invalid config is reported on start */
    }
    status.dnsStats = getDnsStats(config.name);
    if (runtime.status === "running" && runtime.pid) {
      const parts: string[] = [];
      for (const table of ["inet sandbox", "ip sandbox_nat"]) {
        const res = spawnSync(
          "nsenter",
          ["-t", String(runtime.pid), "-U", "-n", "--preserve-credentials", "--", "nft", "list", "table", ...table.split(" ")],
          { encoding: "utf8", timeout: 2000 },
        );
        if (res.status === 0 && res.stdout) parts.push(res.stdout.trimEnd());
        else if (res.stderr && parts.length === 0) parts.push(res.stderr.trim());
      }
      if (parts.length > 0) status.nft = parts.join("\n\n") + "\n";
    }
  }
  return status;
}

export function upperSize(name: string): number {
  const upper = boxPaths(name, readConfig(name)?.storagePath).upper;
  if (!existsSync(upper)) return 0;
  let total = 0;
  const walk = (dir: string) => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.isFile()) {
        try {
          total += statSync(full).size;
        } catch {
          /* ignore */
        }
      }
    }
  };
  walk(upper);
  return total;
}
