import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import net, { isIP } from "node:net";
import { fileURLToPath } from "node:url";
import {
  existsSync,
  mkdirSync,
  openSync,
  closeSync,
  copyFileSync,
  readSync,
  readFileSync,
  writeFileSync,
  appendFileSync,
  statSync,
  lstatSync,
  realpathSync,
  readdirSync,
  unlinkSync,
  chmodSync,
  rmSync,
} from "node:fs";
import path from "node:path";
import os from "node:os";
import type {
  ActiveNetworkBackend,
  BoxConfig,
  ExecResult,
  LogsResult,
  NetworkBackend,
  NetworkConfig,
  NetworkStatus,
} from "@sandbox/shared";
import { DEFAULT_SECRET_MASK_PATHS, usesProtectedContainer } from "@sandbox/shared";
import { boxPaths, dataDir } from "./paths";
import { ensureBtrfsUpper } from "./btrfs";
import { readConfig, readRuntime, updateBox, writeRuntime, RpcError } from "./store";
import { ensureAuditLib } from "./auditlib";
import {
  PACKAGE_INSTALL_OVERLAY_PATHS,
  applyUpperAcl,
  effectiveOverlayPaths,
  effectiveOverlaySpecs,
  packageInstallEnabled,
  repairUpperPermissions,
  resolveBoxUser,
  resolvePackageAccount,
} from "./user";
import { buildSeccompFilter } from "./seccomp";
import { joinCgroup, joinCgroupTree, killCgroup, removeCgroup, setupCgroup } from "./cgroup";
import { startDnsServer, stopDnsServer, getDnsStats, resetDnsStats } from "./dns";
import {
  SANDBOX_TRANS_TCP_PORT,
  boxHashHex,
  buildNftRuleset,
  buildPastaArgs,
  buildSlirpArgs,
  deriveNetworkIdentity,
  ipv4PrefixOf,
  parseProxyUrl,
  resolvConfContent,
  resolveProxyForNetns,
  validateNetworkConfig,
} from "./netns";
import { rotateBoxLogs } from "./logs";
import { autoLockContainer, containerStatus, prepareContainerForStart, requireContainerUnlocked } from "./container";
import { closeRelays, startVethPortRelays, vethNames, type RelayHandle } from "./veth";
import { cleanupDesktopHost, effectiveGuiPolicy, getActiveDesktop, prepareDesktopHost } from "./desktop";
import { runExitTriggersOnce, runTriggers } from "./triggers";
import {
  allocateUnprivilegedPort,
  findPrivHelper,
  isLoopbackHost,
  needsPrivilegedRelay,
  startPrivilegedRelays,
  type PrivilegedRelaySpec,
} from "./privileged";
import {
  ensureSpoofingTree,
  spoofNetworkMtu,
  spoofShimEnv,
  spoofTcpMss,
  spoofTcpSysctls,
  spoofTcpRelayOptions,
  spoofingForcesNestedWayland,
  spoofingMaskPaths,
  spoofingSuppressesGpuPassthrough,
  spoofingSuppressesX11,
  validateSpoofingConfig,
} from "./spoofing";
import {
  browserCommandLineArgs,
  browserTlsEnabled,
  browserTlsEnv,
  findFreeLoopbackPort,
  prepareBrowserTls,
  stageGuestTlsFiles,
  tlsProxyCredentials,
  updateChromiumProxyAuth,
  tlsProxyUrl,
  writeTlsHelperConfig,
  type BrowserTlsPlan,
} from "./tls";
import {
  activeIsMicroVm,
  execInMicroVm,
  isMicroVmConfig,
  prepareMicroVmPorts,
  runMicroVmOneShot,
  spawnInMicroVm,
  startMicroVm,
  stopMicroVm,
  vmGuestIp,
  type VmGuestSetup,
} from "./microvm";
import { validateWineRuntime, wineBindDirs, wineEnv, wineWrapCommand } from "./wine";

const children = new Map<string, ChildProcess>();
const vethRelays = new Map<string, RelayHandle[]>();
const tlsHelpers = new Map<string, ChildProcess>();

function ensureDir(dir: string) {
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
}

function homePath(): string {
  return process.env.HOME || os.homedir() || "/home";
}

function sandboxHome(config: BoxConfig): string {
  const user = resolveBoxUser(config);
  return user.enabled ? user.home : homePath();
}

function sandboxUserName(config: BoxConfig): string {
  const user = resolveBoxUser(config);
  return user.enabled ? user.name : userName();
}

function launcherUserActive(config: BoxConfig): boolean {
  const user = resolveBoxUser(config);
  return Boolean(user.enabled && user.subuid);
}

function needsSupervisor(config: BoxConfig): boolean {
  return Boolean(config.security?.confidential || launcherUserActive(config));
}

function userName(): string {
  try {
    return os.userInfo().username;
  } catch {
    return process.env.USER || "user";
  }
}

/** Shell-style exit code for a signal death: 128 + signal number. */
function signalNumber(signal: NodeJS.Signals): number {
  const m = /^SIG([A-Z0-9]+)$/.exec(signal);
  if (m) {
    const names: Record<string, number> = {
      HUP: 1, INT: 2, QUIT: 3, ILL: 4, TRAP: 5, ABRT: 6, BUS: 7, FPE: 8,
      KILL: 9, USR1: 10, SEGV: 11, USR2: 12, PIPE: 13, ALRM: 14, TERM: 15,
      STKFLT: 16, CHLD: 17, CONT: 18, STOP: 19, TSTP: 20, TTIN: 21, TTOU: 22,
      URG: 23, XCPU: 24, XFSZ: 25, VTALRM: 26, PROF: 27, WINCH: 28, IO: 29,
      PWR: 30, SYS: 31,
    };
    const n = names[m[1]];
    if (n) return n;
  }
  return 15;
}

function shellQuote(value: string): string {  return `'${value.replace(/'/g, `'\\''`)}'`;
}

function overlayIndexDirs(name: string, config: BoxConfig, index: number) {
  const p = boxPaths(name, config.storagePath, config.ramDisk, usesProtectedContainer(config.encryption));
  const upper = path.join(p.upper, String(index));
  const work = path.join(p.work, String(index));
  ensureDir(upper);
  ensureDir(work);
  return { upper, work };
}

/**
 * Ephemeral filesystems must discard previous changes on every start.
 * A plain tmpfs `--tmp-overlay` upper is root-owned, so a mapped sandbox
 * user could not create files; user-mode boxes use a real per-start
 * overlay upper wiped here instead.
 */
function resetEphemeralOverlay(dirs: { upper: string; work: string }): void {
  try {
    rmSync(dirs.upper, { recursive: true, force: true });
    rmSync(dirs.work, { recursive: true, force: true });
  } catch {
    /* ignore */
  }
  ensureDir(dirs.upper);
  ensureDir(dirs.work);
}

/**
 * Create a writable directory skeleton in the overlay upper dir. Lower host
 * system dirs are owned by the unmapped host root, so inside the user
 * namespace (uid 0 mapped to the host user) they are not writable without
 * CAP_DAC_OVERRIDE; mirroring directory entries in the upper dir (owned by
 * the mapped root) makes package managers able to write into them.
 */
function ensurePackageOverlaySkeleton(lower: string, upper: string): void {
  ensureDir(upper);
  const walk = (rel: string) => {
    let entries;
    try {
      entries = readdirSync(rel ? path.join(lower, rel) : lower, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      const childRel = rel ? path.join(rel, entry.name) : entry.name;
      const dest = path.join(upper, childRel);
      try {
        if (!existsSync(dest)) mkdirSync(dest, { mode: 0o755 });
      } catch {
        /* ignore permission/race errors */
      }
      walk(childRel);
    }
  };
  walk("");
}

function writePackagePacmanConf(pRoot: string, etcUpper: string): string | null {
  const upperConf = path.join(etcUpper, "pacman.conf");
  let text: string;
  try {
    text = existsSync(upperConf) ? readFileSync(upperConf, "utf8") : readFileSync("/etc/pacman.conf", "utf8");
  } catch {
    return null;
  }
  text = text.replace(/^(\s*)DownloadUser\s*=.*$/gm, "$1#DownloadUser disabled in sandbox package mode");
  const required = ["DisableSandboxFilesystem", "DisableSandboxSyscalls", "DisableSandboxNetwork"];
  const firstOtherSection = text.search(/^\[(?!options\])/m);
  const optionsPart = firstOtherSection >= 0 ? text.slice(0, firstOtherSection) : text;
  const missing = required.filter((opt) => !new RegExp(`^\\s*${opt}\\b`, "m").test(optionsPart));
  if (missing.length > 0) {
    const header = /^\[options\][ \t]*$/m.exec(text);
    const block = missing.join("\n") + "\n";
    if (header && header.index !== undefined) {
      const lineEnd = text.indexOf("\n", header.index);
      const insertAt = lineEnd >= 0 ? lineEnd + 1 : text.length;
      text = text.slice(0, insertAt) + block + text.slice(insertAt);
    } else {
      text = `[options]\n${block}` + text;
    }
  }
  const out = path.join(pRoot, "package-pacman.conf");
  writeFileSync(out, text, { mode: 0o644 });
  return out;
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

export function ensureSeccompRunBin(): string | null {
  const src = fileURLToPath(new URL("../native/sandbox-seccomp-run.c", import.meta.url));
  const hdr = fileURLToPath(new URL("../native/cpuid-decode.h", import.meta.url));
  const bin = fileURLToPath(new URL("../bin/sandbox-seccomp-run", import.meta.url));
  try {
    if (!existsSync(src)) return null;
    const newest = Math.max(statSync(src).mtimeMs, existsSync(hdr) ? statSync(hdr).mtimeMs : 0);
    if (!existsSync(bin) || statSync(bin).mtimeMs < newest) {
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

const SHELL_METACHARS = /[\\'"`$|;&<>(){}[\]*?~^\n\r\t]/;

/** True when the file is an ELF64 executable without PT_INTERP (statically linked). */
export function isStaticElf(filePath: string): boolean {
  try {
    const fd = openSync(filePath, "r");
    try {
      const head = Buffer.alloc(64);
      if (readSync(fd, head, 0, 64, 0) < 64) return false;
      if (head.readUInt32LE(0) !== 0x464c457f || head[4] !== 2 /* ELFCLASS64 */) return false;
      const phoff = Number(head.readBigUInt64LE(0x20));
      const phentsize = head.readUInt16LE(0x36);
      const phnum = head.readUInt16LE(0x38);
      if (!phoff || phnum === 0 || phentsize < 56) return false;
      const phdrs = Buffer.alloc(phentsize * phnum);
      const got = readSync(fd, phdrs, 0, phdrs.length, phoff);
      if (got < phentsize) return false;
      for (let i = 0; i < phnum; i++) {
        const type = phdrs.readUInt32LE(i * phentsize);
        if (type === 3 /* PT_INTERP */) return false;
      }
      /* No interpreter: statically linked (glibc-static, musl, Go). */
      return true;
    } finally {
      closeSync(fd);
    }
  } catch {
    return false;
  }
}

/**
 * Wrap a plain "static binary + args" command with the seccomp user-notif
 * supervisor so spoofing works without the LD_PRELOAD shim. Returns null when
 * the command is a shell string (metacharacters/quotes) or the target is not
 * a static ELF — those keep the classic /bin/sh -c path.
 */
function staticSupervisorWrap(config: BoxConfig, rawCommand: string): string[] | null {
  const dbg = process.env.SANDBOX_SECCOMP_DEBUG === "1";
  if (dbg) console.error(`[seccomp-run] check: ${rawCommand.slice(0, 120)}`);
  const reject = (why: string): null => {
    if (dbg) console.error(`[seccomp-run] skip: ${why}`);
    return null;
  };
  if (process.env.SANDBOX_SECCOMP_NOTIF === "0") return reject("kill-switch");
  const sp = config.spoofing;
  if (!sp?.enabled) return reject("spoofing disabled");
  const trimmed = rawCommand.trim();
  if (!trimmed || SHELL_METACHARS.test(trimmed)) return reject("shell metacharacters");
  const tokens = trimmed.split(/\s+/);
  if (tokens.length === 0) return reject("empty");
  const target = tokens[0];
  if (!target.startsWith("/")) return reject("relative target");
  /* Map the in-box user home to its host storage so the ELF can be checked.
   * User-mode homes are an overlay: files created inside the box live in
   * upper/<home-index>/..., files from the base home live in home-lower/... */
  const user = resolveBoxUser(config);
  let hostPath: string = target;
  if (user.enabled && (target === user.home || target.startsWith(`${user.home}/`))) {
    const rel = target.slice(user.home.length).replace(/^\/+/, "");
    if (!rel || rel.split("/").some((seg) => seg === ".." || seg === "")) return reject(`invalid home path: ${target}`);
    const normRel = path.resolve("/", rel).slice(1);
    if (path.isAbsolute(normRel)) return reject(`invalid home path: ${target}`);
    const root = boxPaths(config.name, config.storagePath, config.ramDisk, usesProtectedContainer(config.encryption)).root;
    const specs = effectiveOverlaySpecs(config);
    const homeIdx = specs.findIndex((s) => s.clean && path.resolve(s.path) === path.resolve(user.home));
    const candidates: string[] = [];
    if (homeIdx >= 0) candidates.push(path.join(root, "upper", String(homeIdx), normRel));
    candidates.push(path.join(root, "home-lower", normRel));
    hostPath = candidates.find((c) => existsSync(c)) ?? candidates[0];
  }
  if (!isStaticElf(hostPath)) return reject(`not a static ELF: ${hostPath}`);
  return ["/tmp/.sandbox-seccomp-run", "--", ...tokens];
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

export function ensureConfidentialInitBin(): string | null {
  const src = fileURLToPath(new URL("../native/sandbox-init.c", import.meta.url));
  const bin = fileURLToPath(new URL("../bin/sandbox-init", import.meta.url));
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

export function ensurePackageSudoBin(): string | null {
  const src = fileURLToPath(new URL("../native/sandbox-pkg-sudo.c", import.meta.url));
  const bin = fileURLToPath(new URL("../bin/sandbox-pkg-sudo", import.meta.url));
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

export function ensurePackageSuBin(): string | null {
  const src = fileURLToPath(new URL("../native/sandbox-pkg-su.c", import.meta.url));
  const bin = fileURLToPath(new URL("../bin/sandbox-pkg-su", import.meta.url));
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

export function ensurePackageBwrapBin(): string | null {
  const src = fileURLToPath(new URL("../native/sandbox-pkg-bwrap.c", import.meta.url));
  const bin = fileURLToPath(new URL("../bin/sandbox-pkg-bwrap", import.meta.url));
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

export function ensureNetHelperBin(): string | null {
  const src = fileURLToPath(new URL("../native/sandbox-nethelper.c", import.meta.url));
  const bin = fileURLToPath(new URL("../bin/sandbox-nethelper", import.meta.url));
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

function isPrivilegedHelper(file: string): boolean {
  if (process.getuid?.() === 0) return true;
  try {
    const st = statSync(file);
    return st.uid === 0 && (st.mode & 0o4000) !== 0;
  } catch {
    return false;
  }
}

function findNetHelper(): string | null {
  const override = process.env.SANDBOX_NETHELPER;
  if (override && existsSync(override)) return override;
  for (const candidate of ["/usr/local/libexec/sandbox-nethelper", "/usr/libexec/sandbox-nethelper"]) {
    if (existsSync(candidate) && isPrivilegedHelper(candidate)) return candidate;
  }
  if (process.getuid?.() === 0) {
    const bin = ensureNetHelperBin();
    if (bin && existsSync(bin)) return bin;
  }
  return null;
}

function findSlirp4netns(): string | null {
  const override = process.env.SANDBOX_SLIRP4NETNS;
  if (override && existsSync(override)) return override;
  for (const candidate of ["/usr/bin/slirp4netns", "/usr/local/bin/slirp4netns"]) {
    if (existsSync(candidate)) return candidate;
  }
  try {
    return Bun.which("slirp4netns") || null;
  } catch {
    return null;
  }
}

function findUnshare(): string {
  for (const candidate of ["/usr/bin/unshare", "/bin/unshare", "/usr/local/bin/unshare"]) {
    if (existsSync(candidate)) return candidate;
  }
  return "unshare";
}

function resolveManagedBackend(network: NetworkConfig): ActiveNetworkBackend {
  const requested: NetworkBackend = network.backend ?? "auto";
  if (requested === "pasta") {
    if (!findPasta()) {
      throw new RpcError("NETWORK_BACKEND_MISSING", 'Network backend "pasta" requires pasta (install the passt package)');
    }
    return "pasta";
  }
  if (requested === "slirp4netns") {
    if (!findSlirp4netns()) {
      throw new RpcError("NETWORK_BACKEND_MISSING", 'Network backend "slirp4netns" requires slirp4netns');
    }
    return "slirp4netns";
  }
  if (requested === "veth" || requested === "tap") {
    if (!findNetHelper()) {
      throw new RpcError(
        "NETWORK_HELPER",
        `${requested} backend requires a privileged sandbox-nethelper (install packages/daemon/bin/sandbox-nethelper setuid root or set SANDBOX_NETHELPER)`,
      );
    }
    return requested;
  }
  if (findPasta()) return "pasta";
  if (findSlirp4netns()) return "slirp4netns";
  throw new RpcError(
    "NETWORK_BACKEND_MISSING",
    "Managed network mode requires pasta or slirp4netns (install passt or slirp4netns)",
  );
}

function detectManagedBackendSafe(network: NetworkConfig): ActiveNetworkBackend | null {
  try {
    return resolveManagedBackend(network);
  } catch {
    return null;
  }
}

function shortNetSocket(name: string, suffix: string): string {
  const dir = path.join(os.tmpdir(), `sandbox-net-${process.getuid?.() ?? "u"}`);
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    chmodSync(dir, 0o700);
  } catch {
    /* ignore */
  }
  return path.join(dir, `${boxHashHex(name)}-${suffix}.sock`);
}

async function waitForPath(file: string, timeoutMs: number, alive?: () => boolean): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (existsSync(file)) return true;
    if (alive && !alive()) return false;
    await Bun.sleep(25);
  }
  return existsSync(file);
}

async function slirpApiCall(socketPath: string, payload: unknown, timeoutMs = 3000): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    const sock = net.createConnection(socketPath);
    let buffer = "";
    let done = false;
    const finish = (err?: Error) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try {
        sock.destroy();
      } catch {
        /* ignore */
      }
      if (err) reject(err);
      else resolve();
    };
    const tryParse = (): boolean => {
      if (!buffer.trim()) return false;
      try {
        const obj = JSON.parse(buffer.trim()) as { error?: { desc?: string } };
        if (obj.error) finish(new Error(obj.error.desc ?? JSON.stringify(obj.error)));
        else finish();
        return true;
      } catch {
        return false;
      }
    };
    const timer = setTimeout(() => finish(new Error("slirp4netns API timeout")), timeoutMs);
    sock.setEncoding("utf8");
    sock.on("connect", () => sock.write(JSON.stringify(payload) + "\n"));
    sock.on("data", (chunk: string) => {
      buffer += chunk;
      tryParse();
    });
    sock.on("error", (err) => finish(err));
    sock.on("close", () => {
      if (!done && !tryParse()) finish(new Error("empty slirp4netns API response"));
    });
  });
}

async function addSlirpPortForwards(apiSock: string, ports: NetworkConfig["ports"], guestIp: string): Promise<void> {
  for (const p of ports) {
    await slirpApiCall(apiSock, {
      execute: "add_hostfwd",
      arguments: {
        proto: p.protocol === "udp" ? "udp" : "tcp",
        host_addr: p.hostAddress ?? "127.0.0.1",
        host_port: p.host,
        guest_addr: guestIp,
        guest_port: p.guest,
      },
    });
  }
}

function teardownVethHelper(name: string): void {
  const helper = findNetHelper();
  if (!helper) return;
  const names = vethNames(name);
  try {
    spawnSync(
      helper,
      ["teardown", "--box", name, "--bridge", names.bridge, "--veth", names.veth, "--table", names.table],
      { encoding: "utf8", timeout: 10000, env: { PATH: process.env.PATH || "/usr/bin:/bin" } },
    );
  } catch {
    /* best effort */
  }
}

function expandLandlockPath(input: string, home = homePath()): string {
  const raw = input.trim();
  if (raw === "~") return home;
  if (raw.startsWith("~/")) return path.join(home, raw.slice(2));
  if (path.isAbsolute(raw)) return raw;
  return path.join(home, raw);
}

function ensureLandlockConfig(name: string, config: BoxConfig): string {
  const p = boxPaths(name, config.storagePath, config.ramDisk);
  ensureDir(p.root);
  const file = path.join(p.root, "landlock.conf");
  const ll = config.security.landlock;
  const home = sandboxHome(config);
  const lines: string[] = [];
  lines.push(`mode ${ll.mode}`);
  lines.push(`access ${ll.access}`);
  for (const item of ll.allow) {
    const expanded = expandLandlockPath(item, home);
    if (expanded && !expanded.includes("\n")) lines.push(`allow ${expanded}`);
  }
  for (const item of ll.deny) {
    const expanded = expandLandlockPath(item, home);
    if (expanded && !expanded.includes("\n")) lines.push(`deny ${expanded}`);
  }
  lines.push(`net_restrict ${ll.network.enabled ? 1 : 0}`);
  if (ll.network.enabled) {
    for (const port of ll.network.connectPorts) lines.push(`net_connect ${port}`);
    for (const port of ll.network.bindPorts) lines.push(`net_bind ${port}`);
  }
  // Readable inside the box: sandbox-launcher opens this file after dropping to the
  // box user (subuid mapping makes 0600 daemon-owned files unreadable there).
  writeFileSync(file, lines.join("\n") + "\n", { mode: 0o644 });
  try {
    chmodSync(file, 0o644);
  } catch {
    /* ignore */
  }
  return file;
}

function needsLauncher(config: BoxConfig): boolean {
  return Boolean(
    config.security.dropCaps ||
      config.security.landlock.enabled ||
      (config.limits.processMemoryMb && config.limits.processMemoryMb > 0) ||
      resolveBoxUser(config).enabled,
  );
}

function launcherArgs(config: BoxConfig): string[] {
  if (!needsLauncher(config)) return [];
  const user = resolveBoxUser(config);
  const out = ["/tmp/.sandbox-launcher"];
  if (config.limits.processMemoryMb && config.limits.processMemoryMb > 0) {
    out.push("--mem-mb", String(Math.floor(config.limits.processMemoryMb)));
  }
  if (config.security.dropCaps) out.push("--drop-caps");
  if (config.security.landlock.enabled) out.push("--landlock", "/tmp/.sandbox-landlock.conf");
  if (packageInstallEnabled(config) && user.subuid) out.push("--pkg-sudo");
  if (user.enabled && user.subuid) {
    out.push("--uid", String(user.insideUid), "--gid", String(user.insideGid));
    const gui = getGuiHostInfo();
    const desktop = getActiveDesktop(config.name);
    const runtimeDir = desktop?.runtimeDir ?? gui.runtimeDir;
    if (runtimeDir) out.push("--own-runtime", runtimeDir);
  }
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
  const p = boxPaths(name, config.storagePath, config.ramDisk);
  return {
    root: p.root,
    netnsJson: path.join(p.root, "netns.json"),
    pidFile: path.join(p.root, "netns.pid"),
    dnsSock: path.join(p.root, "dns.sock"),
    resolv: path.join(p.root, "resolv.conf"),
  };
}

function hostUpstreamProxy(config: BoxConfig) {
  if (!config.network.proxy || config.network.proxyMode === "off") return undefined;
  const parsed = parseProxyUrl(config.network.proxy);
  const host = parsed.host === "localhost" ? "127.0.0.1" : parsed.host;
  return {
    kind: parsed.kind,
    host,
    port: parsed.port,
    username: parsed.username,
    password: parsed.password,
  };
}

function stopHostTlsHelper(name: string, config?: BoxConfig): void {
  const child = tlsHelpers.get(name);
  tlsHelpers.delete(name);
  if (child && child.exitCode === null) {
    try {
      child.kill("SIGTERM");
    } catch {
      /* ignore */
    }
    const pid = child.pid;
    if (pid) {
      setTimeout(() => {
        try {
          process.kill(pid, "SIGKILL");
        } catch {
          /* already gone */
        }
      }, 800).unref();
    }
  }
  if (config) {
    try {
      const p = boxPaths(name, config.storagePath, config.ramDisk);
      unlinkSync(path.join(p.root, "tls", "ready.json"));
    } catch {
      /* ignore */
    }
  }
}

async function startHostTlsHelper(
  name: string,
  config: BoxConfig,
  logFile: string,
): Promise<{ plan: BrowserTlsPlan; url: string; guestUrl: string } | null> {
  const plan = prepareBrowserTls(name, config);
  if (!plan) return null;
  if (config.network.mode === "isolated") {
    return { plan, url: "", guestUrl: "" };
  }
  stopHostTlsHelper(name, config);
  const port = await findFreeLoopbackPort();
  const creds = tlsProxyCredentials();
  updateChromiumProxyAuth(plan, creds);
  const configPath = writeTlsHelperConfig(plan, {
    proxyListen: `127.0.0.1:${port}`,
    authUser: creds.user,
    authPass: creds.pass,
    upstreamProxy: hostUpstreamProxy(config),
    logFile,
    readyFile: plan.readyFile,
    mark: 0,
    enforceRules: false,
    spoofTcp: spoofTcpRelayOptions(config),
  });
  try {
    unlinkSync(plan.readyFile);
  } catch {
    /* ignore */
  }
  ensureDir(path.dirname(logFile));
  const logFd = openSync(logFile, "a");
  let child: ChildProcess;
  try {
    child = spawn(plan.helperBin, ["--run", configPath], {
      detached: true,
      stdio: ["ignore", logFd, logFd],
      env: { ...process.env },
    });
  } finally {
    closeSync(logFd);
  }
  if (!child.pid) {
    throw new RpcError("TLS_HELPER_FAILED", "Failed to spawn sandbox-tlsproxy helper");
  }
  tlsHelpers.set(name, child);
  child.on("exit", () => {
    if (tlsHelpers.get(name) === child) tlsHelpers.delete(name);
  });
  const ready = await waitForPath(plan.readyFile, 8000, () => child.exitCode === null);
  if (!ready) {
    stopHostTlsHelper(name, config);
    let tail = "";
    try {
      tail = readFileSync(logFile, "utf8").split("\n").slice(-8).join("\n");
    } catch {
      /* ignore */
    }
    throw new RpcError("TLS_HELPER_FAILED", `sandbox-tlsproxy did not become ready${tail ? `:\n${tail}` : ""}`);
  }
  child.unref();
  return {
    plan,
    url: tlsProxyUrl("127.0.0.1", port, creds),
    guestUrl: tlsProxyUrl("10.0.2.2", port, creds),
  };
}

function cleanupManagedFiles(name: string, config?: BoxConfig): void {
  const cfg = config ?? readConfig(name);
  const p = boxPaths(name, cfg?.storagePath, cfg?.ramDisk);
  for (const file of ["netns.json", "netns.pid", "dns.sock", "resolv.conf"]) {
    try {
      unlinkSync(path.join(p.root, file));
    } catch {
      /* ignore */
    }
  }
  try {
    unlinkSync(shortNetSocket(name, "slirp"));
  } catch {
    /* ignore */
  }
}

function auditLogPath(name: string, config: BoxConfig): string {
  const p = boxPaths(name, config.storagePath, config.ramDisk);
  const dir = config.isolation?.backend === "microvm" ? path.join(p.root, "vmio") : p.root;
  ensureDir(dir);
  const file = path.join(dir, "audit.log");
  if (!existsSync(file)) writeFileSync(file, "", { mode: 0o600 });
  return file;
}

function traceLogPath(name: string, config: BoxConfig): string {
  const p = boxPaths(name, config.storagePath, config.ramDisk);
  const dir = config.isolation?.backend === "microvm" ? path.join(p.root, "vmio") : p.root;
  ensureDir(dir);
  const file = path.join(dir, "trace.log");
  if (!existsSync(file)) writeFileSync(file, "", { mode: 0o600 });
  return file;
}

function browserNeedsCmdlineRules(config: BoxConfig): boolean {
  return Boolean(browserTlsEnabled(config) && config.spoofing.browser.jsPatch);
}

function hasCmdlineRules(config: BoxConfig): boolean {
  return (config.programs?.commandLine?.length ?? 0) > 0 || browserNeedsCmdlineRules(config);
}

function needsShim(config: BoxConfig): boolean {
  return Boolean(
    config.audit ||
      config.trace ||
      config.security?.confidential ||
      config.spoofing?.enabled ||
      hasCmdlineRules(config),
  );
}

function hexField(value?: string): string {
  return Buffer.from(value ?? "", "utf8").toString("hex");
}

function ensureCmdlineRulesFile(name: string, config: BoxConfig, tlsProxyUrlValue?: string, outFile?: string): string {
  const p = boxPaths(name, config.storagePath, config.ramDisk, usesProtectedContainer(config.encryption));
  ensureDir(p.root);
  const file = outFile ?? path.join(p.root, "cmdline.rules");
  ensureDir(path.dirname(file));
  const rules: Array<{
    exe: string;
    action: string;
    at?: "start" | "end";
    ifEmpty?: boolean;
    ifNotEmpty?: boolean;
    match?: string;
    args?: string;
    ifParent?: string;
    skipParent?: string;
    ifArg?: string;
    skipArg?: string;
    order?: number;
  }> = [...(config.programs?.commandLine ?? [])]
    .filter((r) => !r.disabled && r.exe)
    .sort((a, b) => (a.order ?? 100) - (b.order ?? 100));
  if (browserNeedsCmdlineRules(config)) {
    const plan = prepareBrowserTls(name, config);
    if (plan) {
      let proxyAddr: string | undefined;
      if (tlsProxyUrlValue) {
        try {
          const u = new URL(tlsProxyUrlValue);
          proxyAddr = `${u.hostname}:${u.port}`;
        } catch {
          proxyAddr = undefined;
        }
      }
      let order = 900;
      for (const item of browserCommandLineArgs(plan, proxyAddr)) {
        for (const arg of item.args) {
          rules.push({
            exe: item.exe,
            action: "add",
            at: "end",
            args: arg,
            skipArg: arg.startsWith("--load-extension") ? "--load-extension*" : undefined,
            order: order++,
          });
        }
      }
    }
  }
  const lines = rules.map((r) => {
    const flags = (r.ifEmpty ? 1 : 0) | (r.ifNotEmpty ? 2 : 0);
    return [
      hexField(r.exe),
      r.action,
      r.at === "start" ? "start" : "end",
      String(flags),
      hexField(r.match),
      hexField(r.args),
      hexField(r.ifParent),
      hexField(r.skipParent),
      hexField(r.ifArg),
      hexField(r.skipArg),
      String(r.order ?? 100),
    ].join("\t");
  });
  writeFileSync(file, lines.join("\n") + (lines.length ? "\n" : ""), { mode: 0o600 });
  try {
    chmodSync(file, 0o600);
  } catch {
    /* ignore */
  }
  return file;
}

function auditPrefix(config: BoxConfig): string[] {
  if (!needsShim(config) || !ensureAuditLib()) return [];
  const envCmd = existsSync("/usr/bin/env") ? "/usr/bin/env" : "env";
  const out = [envCmd, "LD_PRELOAD=/tmp/.sandbox-audit.so"];
  if (config.audit) out.push("SANDBOX_AUDIT_LOG=/tmp/.sandbox-audit.log");
  if (config.trace) out.push("SANDBOX_TRACE=1", "SANDBOX_TRACE_LOG=/tmp/.sandbox-trace.log");
  if (config.security?.confidential) out.push("SANDBOX_CONFIDENTIAL=1");
  if (hasCmdlineRules(config)) out.push("SANDBOX_CMDLINE_RULES=/tmp/.sandbox-cmdline.rules");
  return out;
}

function hostPulseCookie(): string | null {
  for (const candidate of [path.join(homePath(), ".config", "pulse", "cookie"), path.join(homePath(), ".pulse-cookie")]) {
    if (existsSync(candidate)) return candidate;
  }
  return null;
}

export function boxEnv(config: BoxConfig, gui: GuiHostInfo = getGuiHostInfo(), proxyEnvUrl?: string): Record<string, string> {
  const user = resolveBoxUser(config);
  const home = user.enabled ? user.home : homePath();
  const name = user.enabled ? user.name : userName();
  const env: Record<string, string> = {
    HOME: home,
    USER: name,
    LOGNAME: name,
    PATH: process.env.PATH || "/usr/local/bin:/usr/bin:/bin",
    TERM: process.env.TERM || "xterm-256color",
    LANG: process.env.LANG || "C.UTF-8",
  };
  if (config.gui.enabled) {
    const desktop = getActiveDesktop(config.name);
    const policy = effectiveGuiPolicy(config.gui);
    const runtimeDir = desktop?.runtimeDir ?? gui.runtimeDir;
    if (runtimeDir) env.XDG_RUNTIME_DIR = runtimeDir;
    const waylandName =
      desktop?.wayland?.displayName ?? (gui.wayland && config.gui.wayland && !policy.nestedWayland ? gui.wayland.name : undefined);
    if (waylandName) env.WAYLAND_DISPLAY = waylandName;
    const x11Allowed =
      config.isolation?.backend === "wine"
        ? false /* wine uses its native wayland driver; XWayland breaks .NET init (no Xauthority) */
        : (desktop?.x11
          ? true /* spoofing X proxy is in front of the socket */
          : (desktop ? desktop.effectiveX11 : policy.x11) && !spoofingSuppressesX11(config));
    if (x11Allowed && gui.x11Dir && gui.display) {
      env.DISPLAY = desktop?.x11 ? ":0" : gui.display;
      if (gui.xauthority) env.XAUTHORITY = user.enabled ? "/tmp/.sandbox-xauthority" : gui.xauthority;
    }
    const audioPolicy = desktop?.audioPolicy ?? policy.audioPolicy;
    if (config.gui.audio && runtimeDir && audioPolicy === "full") env.PIPEWIRE_RUNTIME_DIR = runtimeDir;
    if (config.gui.audio && gui.pulseNative && audioPolicy === "pulse") {
      env.PULSE_SERVER = `unix:${gui.pulseNative}`;
      if (user.enabled && hostPulseCookie()) env.PULSE_COOKIE = "/tmp/.sandbox-pulse-cookie";
    }
    const dbusAddress =
      desktop?.dbus?.address ??
      (config.gui.dbus && gui.dbus && !policy.dbusFilter && !policy.protect ? gui.dbus.address : undefined);
    if (dbusAddress) env.DBUS_SESSION_BUS_ADDRESS = dbusAddress;
    const dbusFiltered = Boolean(desktop?.dbus?.filtered ?? (policy.dbusFilter || policy.protect));
    const a11yAllowed =
      config.gui.dbus &&
      dbusFiltered &&
      config.gui.dbusAllow.some((pat) => pat === "org.a11y.Bus" || (pat.endsWith("*") && "org.a11y.Bus".startsWith(pat.slice(0, -1))));
    if (!config.gui.dbus || (dbusFiltered && !a11yAllowed)) env.GTK_A11Y = "none";
  }
  Object.assign(env, spoofShimEnv(config));
  if (config.privacy?.fingerprint?.ip || config.privacy?.fingerprint?.mac) {
    try {
      const id = deriveNetworkIdentity(config.name, config.network, "pasta");
      env.SANDBOX_SPOOF_NET = "1";
      if (!env.SANDBOX_SPOOF_IFACE) env.SANDBOX_SPOOF_IFACE = "eth0";
      if (config.privacy.fingerprint.ip) {
        env.SANDBOX_SPOOF_IP = id.ip;
        env.SANDBOX_SPOOF_PREFIX = "24";
      }
      if (config.privacy.fingerprint.mac) env.SANDBOX_SPOOF_MAC = id.mac;
    } catch {
      /* ignore */
    }
  }
  Object.assign(env, browserTlsEnv(config));
  if (config.isolation?.backend === "wine") {
    Object.assign(env, wineEnv(config));
  }
  if (packageInstallEnabled(config)) {
    const account = resolvePackageAccount(config);
    env.SANDBOX_PKG_USER = account.name;
    env.SANDBOX_PKG_HOME = account.home;
    env.SANDBOX_PKG_UID = String(account.uid);
    env.SANDBOX_PKG_GID = String(account.gid);
  }
  Object.assign(env, config.env);
  const proxyMode = config.network.proxyMode;
  const proxyUrl =
    proxyEnvUrl ??
    (config.network.proxy && (proxyMode === "env" || proxyMode === "both") ? config.network.proxy : undefined);
  if (proxyUrl) {
    for (const key of ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"]) {
      env[key] = proxyUrl;
    }
  }
  return env;
}

export function microVmEnv(config: BoxConfig, tlsProxyUrlValue?: string, audioPort?: number): Record<string, string> {
  const env = boxEnv(config, getGuiHostInfo(), tlsProxyUrlValue);
  // The microVM backend is headless: do not point guest apps at host sockets that are not passed through.
  for (const key of [
    "XDG_RUNTIME_DIR",
    "WAYLAND_DISPLAY",
    "DISPLAY",
    "XAUTHORITY",
    "PIPEWIRE_RUNTIME_DIR",
    "PULSE_SERVER",
    "DBUS_SESSION_BUS_ADDRESS",
  ]) {
    delete env[key];
  }
  // Opt-in audio bridge (gui.audio): guest PulseAudio clients reach the per-box
  // pipewire-pulse TCP listener through the QEMU user-net gateway.
  if (audioPort && config.network.mode !== "isolated") {
    env.PULSE_SERVER = `tcp:10.0.2.2:${audioPort}`;
  }
  const boxUser = resolveBoxUser(config);
  env.HOME = boxUser.enabled ? boxUser.home : homePath();
  env.USER = boxUser.enabled ? boxUser.name : userName();
  env.LOGNAME = boxUser.enabled ? boxUser.name : userName();
  for (const key of ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"]) {
    const raw = env[key];
    if (!raw) continue;
    try {
      const u = new URL(raw);
      if (u.hostname === "localhost" || u.hostname === "127.0.0.1" || u.hostname === "[::1]" || u.hostname === "::1") {
        u.hostname = "10.0.2.2";
        env[key] = u.toString();
      }
    } catch {
      /* keep raw */
    }
  }
  if (needsShim(config)) {
    const preload = "/run/.sandbox-audit.so";
    const existing = env.LD_PRELOAD?.trim();
    if (!existing || !existing.includes(preload)) {
      env.LD_PRELOAD = existing ? `${preload}:${existing}` : preload;
    }
    if (config.audit) env.SANDBOX_AUDIT_LOG = "/tmp/.sandbox-audit.log";
    if (config.trace) {
      env.SANDBOX_TRACE = "1";
      env.SANDBOX_TRACE_LOG = "/tmp/.sandbox-trace.log";
    }
    if (config.security?.confidential) env.SANDBOX_CONFIDENTIAL = "1";
    if (hasCmdlineRules(config)) env.SANDBOX_CMDLINE_RULES = "/tmp/.sandbox-cmdline.rules";
  }
  if (config.spoofing?.enabled) env.SANDBOX_SPOOF_ROOT = "/run/.sandbox-spoof";
  env.SANDBOX_VM = "1";
  return env;
}

/** Prepare host-side helper, trust files, cmdline rules and logs before launching a microVM. */
async function prepareMicroVmRun(name: string, config: BoxConfig): Promise<{
  env: Record<string, string>;
  tlsGuestDir?: string;
  ioDir?: string;
  proxyUrl?: string;
  tlsStarted: boolean;
  guestSetup: VmGuestSetup;
  audioPort?: number;
  ports: BoxConfig["network"]["ports"];
  privilegedRelays: PrivilegedRelaySpec[];
}> {
  const p = boxPaths(name, config.storagePath, config.ramDisk);
  ensureDir(p.root);
  const vmio = path.join(p.root, "vmio");
  let tlsGuestDir: string | undefined;
  let proxyUrl: string | undefined;
  let tlsStarted = false;
  if (browserTlsEnabled(config)) {
    let plan: BrowserTlsPlan | null = null;
    try {
      plan = prepareBrowserTls(name, config);
    } catch (error) {
      throw new RpcError("TLS_HELPER_FAILED", error instanceof Error ? error.message : String(error));
    }
    if (plan) {
      if (config.network.mode !== "isolated") {
        const tls = await startHostTlsHelper(name, config, p.log);
        proxyUrl = tls?.guestUrl || undefined;
        tlsStarted = Boolean(tls);
      }
      tlsGuestDir = stageGuestTlsFiles(plan);
    }
  }
  const needRules = hasCmdlineRules(config);
  const needSecurityFiles = Boolean(config.security.landlock.enabled || config.security.seccomp);
  const netEnabled = config.network.mode !== "isolated";
  const tlsActive = Boolean(netEnabled && proxyUrl);
  let guestProxy: { kind: "http" | "socks5"; host: string; port: number; username?: string; password?: string } | undefined;
  if (
    netEnabled &&
    config.network.proxy &&
    (config.network.proxyMode === "transparent" || config.network.proxyMode === "both")
  ) {
    try {
      const parsed = parseProxyUrl(config.network.proxy);
      let host = parsed.host;
      if (host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]") host = "10.0.2.2";
      guestProxy = {
        kind: parsed.kind,
        host,
        port: parsed.port,
        username: parsed.username,
        password: parsed.password,
      };
    } catch {
      guestProxy = undefined;
    }
  }
  const proxyRelayActive = Boolean(guestProxy);
  const dnsProxyNeeded = Boolean(
    netEnabled &&
      (config.network.mode === "managed" ||
        config.network.rules.length > 0 ||
        !config.network.dns.enabled ||
        config.network.dns.mode !== "any" ||
        config.network.dns.allow.length > 0 ||
        config.network.dns.deny.length > 0 ||
        config.network.dns.servers.length > 0),
  );
  const nftNeeded = Boolean(
    netEnabled &&
      (config.network.mode === "managed" || config.network.rules.length > 0 || tlsActive || proxyRelayActive),
  );
  // Opt-in microVM audio (gui.audio): allocate the host-side pipewire-pulse
  // TCP port up front so the guest env and the guest nftables allowlist can
  // reference it before QEMU starts.
  const audioEnabled = Boolean(netEnabled && config.gui?.audio);
  const audioPort = audioEnabled ? await allocateUnprivilegedPort("tcp") : undefined;
  const vmPortPlan = await prepareMicroVmPorts(config);
  let guestResolvConf: string | undefined;
  const needIo =
    needRules ||
    config.audit ||
    config.trace ||
    needSecurityFiles ||
    dnsProxyNeeded ||
    nftNeeded ||
    tlsActive ||
    proxyRelayActive;
  let ioDir: string | undefined;
  if (needIo) {
    ensureDir(vmio);
    try {
      chmodSync(vmio, 0o777);
    } catch {
      /* ignore */
    }
    if (needRules) {
      const rulesFile = ensureCmdlineRulesFile(name, config, proxyUrl, path.join(vmio, "cmdline.rules"));
      try {
        chmodSync(rulesFile, 0o644);
      } catch {
        /* ignore */
      }
    }
    if (dnsProxyNeeded) {
      const rawUpstream = config.network.dns.servers[0]?.trim() || "10.0.2.3";
      const upstream = rawUpstream.includes(":") ? rawUpstream : `${rawUpstream}:53`;
      const dnsLines = [
        `upstream ${upstream}`,
        `enabled ${config.network.dns.enabled ? 1 : 0}`,
        `mode ${config.network.dns.mode}`,
        ...config.network.dns.allow.map((p) => `allow ${p}`),
        ...config.network.dns.deny.map((p) => `deny ${p}`),
      ];
      writeFileSync(path.join(vmio, "dns.conf"), dnsLines.join("\n") + "\n", { mode: 0o644 });
      try {
        chmodSync(path.join(vmio, "dns.conf"), 0o644);
      } catch {
        /* ignore */
      }
      guestResolvConf = "nameserver 127.0.0.1\noptions edns0 trust-ad\n";
    }
    if (tlsActive && proxyUrl) {
      try {
        const u = new URL(proxyUrl);
        const auth = Buffer.from(
          `${decodeURIComponent(u.username)}:${decodeURIComponent(u.password)}`,
          "utf8",
        ).toString("base64");
        const relayLines = [
          "listen 127.0.0.1:19081",
          `upstream 10.0.2.2:${u.port}`,
          `auth ${auth}`,
        ];
        writeFileSync(path.join(vmio, "tls-relay.conf"), relayLines.join("\n") + "\n", { mode: 0o644 });
        try {
          chmodSync(path.join(vmio, "tls-relay.conf"), 0o644);
        } catch {
          /* ignore */
        }
      } catch {
        /* invalid proxy URL is reported by helper */
      }
    }
    if (proxyRelayActive && guestProxy) {
      try {
        const creds = `${guestProxy.username ?? ""}:${guestProxy.password ?? ""}`;
        const lines = [
          "listen 127.0.0.1:19082",
          `upstream ${guestProxy.host}:${guestProxy.port}`,
          `kind ${guestProxy.kind}`,
        ];
        if (guestProxy.username || guestProxy.password) {
          lines.push(`auth ${Buffer.from(creds, "utf8").toString("base64")}`);
          lines.push(`user ${guestProxy.username ?? ""}`);
          lines.push(`pass ${guestProxy.password ?? ""}`);
        }
        writeFileSync(path.join(vmio, "proxy-relay.conf"), lines.join("\n") + "\n", { mode: 0o644 });
        try {
          chmodSync(path.join(vmio, "proxy-relay.conf"), 0o644);
        } catch {
          /* ignore */
        }
      } catch {
        /* ignore */
      }
    }
    if (nftNeeded) {
      try {
        const identity = deriveNetworkIdentity(name, config.network, "pasta");
        const proxyInfo = guestProxy
          ? { connectHost: guestProxy.host, port: guestProxy.port, kind: guestProxy.kind }
          : null;
        const nft = buildNftRuleset(config.network, identity, proxyInfo, {
          tlsPort: tlsActive ? 19081 : undefined,
          tlsPorts: "443",
          transparentPort: proxyRelayActive ? 19082 : undefined,
          blockQuic: Boolean(tlsActive && config.spoofing?.browser?.blockQuic !== false),
          tcpMss: spoofTcpMss(config) ?? undefined,
          dnsRedirect: false,
          defaultDeny: config.network.mode === "managed" || config.network.rules.length > 0,
          ipv6: false,
          extraAllow: audioPort ? [{ proto: "tcp", host: "10.0.2.2", port: audioPort, comment: "pulseaudio bridge" }] : undefined,
        });
        writeFileSync(path.join(vmio, "nft.rules"), nft, { mode: 0o644 });
        try {
          chmodSync(path.join(vmio, "nft.rules"), 0o644);
        } catch {
          /* ignore */
        }
      } catch {
        /* invalid network config is reported on start */
      }
    }
    if (config.security.landlock.enabled) {
      const conf = ensureLandlockConfig(name, config);
      const dst = path.join(vmio, "landlock.conf");
      copyFileSync(conf, dst);
      try {
        chmodSync(dst, 0o644);
      } catch {
        /* ignore */
      }
    }
    if (config.security.seccomp) {
      const bpf = ensureSeccompFile(name, config);
      const dst = path.join(vmio, "seccomp.bpf");
      copyFileSync(bpf, dst);
      try {
        chmodSync(dst, 0o644);
      } catch {
        /* ignore */
      }
    }
    if (config.audit) {
      const file = auditLogPath(name, config);
      try {
        chmodSync(file, 0o666);
      } catch {
        /* ignore */
      }
    }
    if (config.trace) {
      const file = traceLogPath(name, config);
      try {
        chmodSync(file, 0o666);
      } catch {
        /* ignore */
      }
    }
    ioDir = vmio;
  }
  const boxUser = resolveBoxUser(config);
  const fp = config.privacy.fingerprint;
  let passwd: string | undefined;
  let group: string | undefined;
  if (fp.passwd || boxUser.enabled) {
    const files = ensurePasswdFiles(name, config);
    passwd = readFileSync(files.passwd, "utf8");
    group = readFileSync(files.group, "utf8");
  }
  const guestSetup: VmGuestSetup = {
    passwd,
    group,
    home: boxUser.enabled ? boxUser.home : undefined,
    homeUid: boxUser.enabled ? boxUser.insideUid : undefined,
    homeGid: boxUser.enabled ? boxUser.insideGid : undefined,
    processMemoryMb: config.limits.processMemoryMb && config.limits.processMemoryMb > 0
      ? Math.floor(config.limits.processMemoryMb)
      : undefined,
    dropCaps: Boolean(config.security.dropCaps),
    disableUserns: Boolean(config.security.disableUserns),
    resolvConf: guestResolvConf,
    ip: netEnabled ? vmGuestIp(config) : undefined,
  };
  const env = microVmEnv(config, proxyUrl, audioPort);
  return { env, tlsGuestDir, ioDir, proxyUrl, tlsStarted, guestSetup, audioPort, ports: vmPortPlan.ports, privilegedRelays: vmPortPlan.relays };
}

function safeUserInfo(): { username: string; uid: number; gid: number; homedir: string } {
  try {
    const info = os.userInfo();
    return {
      username: info.username || userName(),
      uid: typeof info.uid === "number" ? info.uid : process.getuid?.() ?? 1000,
      gid: typeof info.gid === "number" ? info.gid : process.getgid?.() ?? 1000,
      homedir: homePath(),
    };
  } catch {
    return {
      username: userName(),
      uid: process.getuid?.() ?? 1000,
      gid: process.getgid?.() ?? 1000,
      homedir: homePath(),
    };
  }
}

function writePrivateFile(file: string, content: string, mode = 0o444): void {
  ensureDir(path.dirname(file));
  let same = false;
  try {
    same = readFileSync(file, "utf8") === content;
  } catch {
    same = false;
  }
  if (!same) writeFileSync(file, content, { mode });
  try {
    chmodSync(file, mode);
  } catch {
    /* ignore */
  }
}

function boxMachineId(name: string): string {
  return createHash("sha256").update(`sandbox-machine-id:${name}`).digest("hex").slice(0, 32);
}

function privacyPaths(config: BoxConfig): string[] {
  const raw = [...(config.privacy.maskSecrets ? DEFAULT_SECRET_MASK_PATHS : []), ...config.privacy.maskPaths];
  const home = sandboxHome(config);
  const out: string[] = [];
  for (const item of raw) {
    const expanded = expandLandlockPath(item, home);
    if (!expanded || expanded.includes("\n") || expanded.includes("\0")) continue;
    const resolved = path.resolve(expanded);
    if (resolved === "/") continue;
    if (!out.includes(resolved)) out.push(resolved);
  }
  return out;
}

function ensureMaskEmptyFile(name: string, config: BoxConfig): string {
  const p = boxPaths(name, config.storagePath, config.ramDisk);
  ensureDir(p.root);
  const file = path.join(p.root, "mask-empty");
  if (!existsSync(file)) writeFileSync(file, "", { mode: 0o400 });
  try {
    chmodSync(file, 0o400);
  } catch {
    /* ignore */
  }
  return file;
}

function ensureMachineIdFile(name: string, config: BoxConfig): string {
  const p = boxPaths(name, config.storagePath, config.ramDisk);
  ensureDir(p.root);
  const file = path.join(p.root, "machine-id");
  writePrivateFile(file, `${boxMachineId(name)}\n`, 0o444);
  return file;
}

function parseHostGroups(): Map<number, string> {
  const map = new Map<number, string>();
  try {
    for (const line of readFileSync("/etc/group", "utf8").split("\n")) {
      const parts = line.split(":");
      if (parts.length < 3) continue;
      const gid = Number(parts[2]);
      if (Number.isInteger(gid) && parts[0]) map.set(gid, parts[0]);
    }
  } catch {
    /* ignore */
  }
  return map;
}

function ensurePasswdFiles(name: string, config: BoxConfig): { passwd: string; group: string } {
  const p = boxPaths(name, config.storagePath, config.ramDisk);
  ensureDir(p.root);
  const info = safeUserInfo();
  const user = resolveBoxUser(config);
  const pkgAccount = packageInstallEnabled(config) ? resolvePackageAccount(config) : null;
  const passwdFile = path.join(p.root, "passwd");
  const groupFile = path.join(p.root, "group");
  const passwdLines: string[] = [];
  const groupLines: string[] = [];
  if (user.enabled || pkgAccount) {
    const acctName = user.enabled ? user.name : pkgAccount!.name;
    const acctHome = user.enabled ? user.home : pkgAccount!.home;
    const acctUid = user.enabled ? user.insideUid : pkgAccount!.uid;
    const acctGid = user.enabled ? user.insideGid : pkgAccount!.gid;
    if (acctUid === 0) {
      passwdLines.push(`root:x:0:0:root:${acctHome}:/bin/sh`);
    } else {
      passwdLines.push("root:x:0:0:root:/root:/bin/sh");
      passwdLines.push(`${acctName}:x:${acctUid}:${acctGid}:${acctName}:${acctHome}:/bin/sh`);
    }
    passwdLines.push("nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin");
    groupLines.push("root:x:0:");
    if (acctGid !== 0) groupLines.push(`${acctName}:x:${acctGid}:`);
    groupLines.push("nogroup:x:65534:");
  } else {
    if (info.uid === 0) {
      passwdLines.push(`root:x:0:0:root:${info.homedir}:/bin/sh`);
    } else {
      passwdLines.push("root:x:0:0:root:/root:/bin/sh");
      passwdLines.push(`${info.username}:x:${info.uid}:${info.gid}:${info.username}:${info.homedir}:/bin/sh`);
    }
    passwdLines.push("nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin");
    const hostGroups = parseHostGroups();
    const gids = new Set<number>([0, info.gid, 65534]);
    try {
      if (typeof process.getgroups === "function") {
        for (const g of process.getgroups()) if (Number.isInteger(g)) gids.add(g);
      }
    } catch {
      /* ignore */
    }
    const ordered: number[] = [];
    for (const g of [0, info.gid, ...gids]) if (!ordered.includes(g)) ordered.push(g);
    for (const gid of ordered) {
      const gname = gid === 0 ? "root" : gid === 65534 ? "nogroup" : hostGroups.get(gid) || `group${gid}`;
      groupLines.push(`${gname}:x:${gid}:`);
    }
  }
  writePrivateFile(passwdFile, passwdLines.join("\n") + "\n", 0o444);
  writePrivateFile(groupFile, groupLines.join("\n") + "\n", 0o444);
  return { passwd: passwdFile, group: groupFile };
}

function applyPrivacyMounts(args: string[], name: string, config: BoxConfig): void {
  const p = boxPaths(name, config.storagePath, config.ramDisk);
  ensureDir(p.root);
  const user = resolveBoxUser(config);
  const home = user.enabled ? user.home : homePath();
  const defaultMask = new Set(
    config.privacy.maskSecrets ? DEFAULT_SECRET_MASK_PATHS.map((item) => path.resolve(expandLandlockPath(item, home))) : [],
  );
  let emptyFile: string | undefined;
  const getEmpty = () => (emptyFile ??= ensureMaskEmptyFile(name, config));
  for (const masked of privacyPaths(config)) {
    let lst;
    try {
      lst = lstatSync(masked);
    } catch {
      if (user.enabled && defaultMask.has(masked)) {
        args.push("--tmpfs", masked, "--chmod", "0700", masked);
      }
      continue;
    }
    let target = masked;
    if (lst.isSymbolicLink()) {
      try {
        target = realpathSync(masked);
      } catch {
        continue;
      }
    }
    let st;
    try {
      st = statSync(target);
    } catch {
      continue;
    }
    if (st.isDirectory()) {
      args.push("--tmpfs", target, "--chmod", "0700", target);
    } else if (st.isFile()) {
      args.push("--ro-bind", getEmpty(), target);
    }
  }
  const fp = config.privacy.fingerprint;
  const anyFp = config.privacy.antiFingerprint || fp.machineId || fp.passwd || fp.mac || fp.ip;
  if (fp.machineId) {
    const file = ensureMachineIdFile(name, config);
    args.push("--ro-bind", file, "/etc/machine-id");
    try {
      const st = lstatSync("/var/lib/dbus/machine-id");
      if (st.isFile()) args.push("--ro-bind", file, "/var/lib/dbus/machine-id");
    } catch {
      /* ignore */
    }
  }
  if (fp.passwd || user.enabled || packageInstallEnabled(config)) {
    const { passwd, group } = ensurePasswdFiles(name, config);
    args.push("--ro-bind", passwd, "/etc/passwd", "--ro-bind", group, "/etc/group");
    if (existsSync("/etc/shadow")) args.push("--ro-bind", getEmpty(), "/etc/shadow");
    if (existsSync("/etc/gshadow")) args.push("--ro-bind", getEmpty(), "/etc/gshadow");
  }
  if (anyFp) {
    const hostFile = path.join(p.root, "hostname");
    writePrivateFile(hostFile, `${config.hostname || name}\n`, 0o444);
    if (existsSync("/etc/hostname")) args.push("--ro-bind", hostFile, "/etc/hostname");
  }
  if (fp.mac || fp.ip) {
    if (existsSync("/sys/class/net")) {
      args.push("--tmpfs", "/sys/class/net", "--chmod", "0555", "/sys/class/net");
    }
  }
}

function ensureSeccompFile(name: string, config: BoxConfig, allowProcessVm = false): string {
  const p = boxPaths(name, config.storagePath, config.ramDisk);
  ensureDir(p.root);
  const file = path.join(p.root, "seccomp.bpf");
  const bytes = buildSeccompFilter(
    config.security.disableUserns,
    config.security.seccompMode === "allowlist",
    Boolean(config.spoofing?.enabled && config.spoofing.disks.enabled),
    allowProcessVm,
  );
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

function cleanupStaleBrowserLocks(config: BoxConfig): void {
  if (!config.user?.enabled) return;
  const p = boxPaths(config.name, config.storagePath, config.ramDisk, usesProtectedContainer(config.encryption));
  const profiles = [
    ".config/net.imput.helium",
    ".config/helium",
    ".config/chromium",
    ".config/google-chrome",
    ".config/google-chrome-beta",
    ".config/BraveSoftware/Brave-Browser",
    ".config/vivaldi",
    ".config/microsoft-edge",
  ];
  const specs = effectiveOverlaySpecs(config);
  specs.forEach((spec, index) => {
    if (!spec.clean) return;
    const base = path.join(p.upper, String(index));
    for (const rel of profiles) {
      const dir = path.join(base, rel);
      if (!existsSync(dir)) continue;
      for (const name of ["SingletonLock", "SingletonSocket", "SingletonCookie"]) {
        const file = path.join(dir, name);
        try {
          lstatSync(file);
          unlinkSync(file);
        } catch {
          /* absent or not removable */
        }
      }
    }
  });
}

function buildBwrapArgs(
  config: BoxConfig,
  commandOverride?: string,
  seccompFd?: number,
  opts?: { proxyEnvUrl?: string; tlsProxyUrl?: string },
): string[] {
  const name = config.name;
  const rawCommand = commandOverride ?? config.command;
  const wineBackend = config.isolation?.backend === "wine";
  const staticWrap = staticSupervisorWrap(config, rawCommand);
  // Wine backend: prefix init + registry settings + optional `wine` wrapping.
  const effectiveCommand = wineBackend ? wineWrapCommand(config, rawCommand) : rawCommand;
  const p = boxPaths(name, config.storagePath, config.ramDisk, usesProtectedContainer(config.encryption));
  ensureDir(p.root);
  ensureBtrfsUpper(p.upper);
  ensureDir(p.work);
  repairUpperPermissions(config);
  cleanupStaleBrowserLocks(config);
  const tlsPlan = browserTlsEnabled(config) ? prepareBrowserTls(name, config) : null;
  const gui = getGuiHostInfo();
  const desktop = getActiveDesktop(name);
  const guiPolicy = effectiveGuiPolicy(config.gui);
  const desktopRuntimeDir = desktop?.runtimeDir ?? gui.runtimeDir;
  const insideRuntimeDir = desktopRuntimeDir || `/tmp/sandbox-runtime-${process.getuid?.() ?? 0}`;
  const netMode = config.network.mode;
  const user = resolveBoxUser(config);
  const userMode = user.enabled;
  const pkgInstall = packageInstallEnabled(config);
  const outerUserns = user.subuid && (userMode || pkgInstall);
  let managedResolv: string | null = null;
  let pkgEtcUpper: string | null = null;

  const args: string[] = [];
  if (outerUserns) {
    args.push("--unshare-ipc", "--unshare-pid", "--unshare-uts", "--unshare-cgroup");
    if (netMode !== "host" && netMode !== "managed") args.push("--unshare-net");
  } else {
    args.push("--unshare-all", "--unshare-user");
    if (netMode === "host" || netMode === "managed") args.push("--share-net");
  }
  args.push("--hostname", config.hostname || name, "--clearenv");

  if (outerUserns) {
    // bwrap runs as uid 0 in the pre-mapped user namespace; the launcher drops to the sandbox user.
  } else if (userMode) {
    args.push("--uid", String(user.insideUid), "--gid", String(user.insideGid));
  } else if (pkgInstall) {
    args.push("--uid", "0", "--gid", "0");
  } else {
    if (config.privileged?.uid !== undefined) args.push("--uid", String(config.privileged.uid));
    if (config.privileged?.gid !== undefined) args.push("--gid", String(config.privileged.gid));
  }

  if (config.security.dropCaps && !outerUserns) {
    args.push("--cap-drop", "ALL");
  }
  if (config.security.disableUserns && !outerUserns) {
    // In the pre-mapped outer user namespace (user-mode with subuid) bwrap is
    // not allowed to pass --disable-userns (it requires --unshare-user); the
    // outer wrapper disables nested user namespaces via the per-userns sysctl.
    args.push("--disable-userns");
  }

  // Read-only host root first, then selective writable overlays.
  args.push("--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp");
  if (userMode) {
    // bwrap creates /tmp as uid 0 inside the user namespace; the sandbox user needs a writable temp dir.
    args.push("--chmod", "1777", "/tmp");
    // Isolated home: hide the host home tree and create the sandbox home mountpoint.
    args.push("--tmpfs", "/home", "--dir", user.home);
  }

  if (netMode === "managed") {
    const resolv = path.join(p.root, "resolv.conf");
    writeFileSync(resolv, resolvConfContent());
    managedResolv = resolv;
    args.push("--ro-bind", resolv, "/etc/resolv.conf");
    // Prevent glibc's systemd-resolved NSS module from bypassing the box DNS policy.
    if (existsSync("/run/systemd/resolve")) args.push("--tmpfs", "/run/systemd/resolve");
  } else if (netMode === "isolated" && existsSync("/run/systemd/resolve")) {
    // Isolated netns has no upstream resolver: hide the host systemd-resolved
    // varlink socket so glibc nss-resolve cannot leak DNS queries to the host.
    args.push("--tmpfs", "/run/systemd/resolve");
  }

  // Never expose the host runtime directory wholesale; bind only explicitly allowed sockets below.
  if (desktopRuntimeDir) {
    args.push("--tmpfs", desktopRuntimeDir, "--chmod", "0700", desktopRuntimeDir);
  } else if (desktop?.wayland?.nested || desktop?.dbus?.filtered) {
    args.push("--dir", insideRuntimeDir, "--chmod", "0700", insideRuntimeDir);
  }

  if (config.gui.enabled) {
    const audioPolicy = desktop?.audioPolicy ?? guiPolicy.audioPolicy;
    const x11Allowed = desktop?.x11
      ? true /* spoofing X proxy is in front of the socket */
      : (desktop ? desktop.effectiveX11 : guiPolicy.x11) && !spoofingSuppressesX11(config);
    const clipboardHost = (desktop?.clipboard ?? guiPolicy.clipboard) === "host";
    if (config.gui.wayland) {
      if (desktop?.wayland) {
        args.push("--bind", desktop.wayland.sourcePath, desktop.wayland.insidePath);
      } else if (
        gui.wayland &&
        !guiPolicy.nestedWayland &&
        !spoofingForcesNestedWayland(config) &&
        clipboardHost &&
        !guiPolicy.protect
      ) {
        args.push("--bind", gui.wayland.path, gui.wayland.path);
      }
    }
    if (x11Allowed && gui.x11Dir && gui.display) {
      const proxied = desktop?.x11;
      if (proxied) {
        /* Spoofing proxy replaces the host X socket: bind the proxy socket as
         * the box display socket (X0) so RandR/EDID replies are rewritten. */
        args.push("--dir", "/tmp/.X11-unix", "--chmod", "1777", "/tmp/.X11-unix", "--bind", proxied.socketPath, proxied.insidePath);
      } else {
        args.push("--dir", "/tmp/.X11-unix", "--chmod", "1777", "/tmp/.X11-unix", "--bind", gui.x11Dir, "/tmp/.X11-unix");
      }
      if (userMode && gui.xauthority && existsSync(gui.xauthority)) {
        const xauth = path.join(p.root, "xauthority");
        writeFileSync(xauth, readFileSync(gui.xauthority), { mode: 0o444 });
        try {
          chmodSync(xauth, 0o444);
        } catch {
          /* ignore */
        }
        args.push("--ro-bind", xauth, "/tmp/.sandbox-xauthority");
      }
    }
    if (config.gui.audio) {
      if (audioPolicy === "full") {
        if (gui.pipewire) {
          if (desktop?.pipewire) {
            /* Property-spoofing MITM replaces the host PipeWire socket */
            args.push("--bind", desktop.pipewire.socketPath, desktop.pipewire.insidePath);
          } else {
            args.push("--bind", gui.pipewire, gui.pipewire);
          }
        }
        if (gui.pipewireLock) args.push("--bind", gui.pipewireLock, gui.pipewireLock);
      }
      if (gui.pulseNative) {
        args.push("--dir", path.dirname(gui.pulseNative), "--bind", gui.pulseNative, gui.pulseNative);
        if (userMode && audioPolicy === "pulse") {
          const cookie = hostPulseCookie();
          if (cookie) {
            const dst = path.join(p.root, "pulse-cookie");
            writeFileSync(dst, readFileSync(cookie), { mode: 0o444 });
            try {
              chmodSync(dst, 0o444);
            } catch {
              /* ignore */
            }
            args.push("--ro-bind", dst, "/tmp/.sandbox-pulse-cookie");
          }
        }
      }
    }
    if (config.gui.dbus) {
      if (desktop?.dbus) {
        if (desktop.dbus.filtered) {
          args.push("--bind", desktop.dbus.sourcePath, desktop.dbus.insidePath);
        } else if (gui.dbus) {
          args.push("--bind", gui.dbus.path, gui.dbus.path);
        }
      } else if (gui.dbus && !guiPolicy.dbusFilter && !guiPolicy.protect) {
        args.push("--bind", gui.dbus.path, gui.dbus.path);
      }
    }
    if (config.gui.gpu && existsSync("/dev/dri")) {
      try {
        if (!spoofingSuppressesGpuPassthrough(config)) {
          args.push("--dir", "/dev/dri");
          for (const f of readdirSync("/dev/dri")) {
            if (/^renderD[0-9]+$/.test(f)) {
              const dev = path.join("/dev/dri", f);
              args.push("--dev-bind", dev, dev);
            }
          }
        } else if (config.spoofing?.gpu.enabled && config.spoofing.gpu.mode !== "none") {
          // Keep the real render node hidden from /dev/dri but reachable for
          // DRM ioctl spoofing via the shim's path redirect.
          const render = readdirSync("/dev/dri").find((f) => /^renderD[0-9]+$/.test(f));
          if (render) {
            args.push("--dir", "/tmp/.sandbox-gpu");
            args.push("--dev-bind", path.join("/dev/dri", render), "/tmp/.sandbox-gpu/renderD128");
          }
        }
      } catch {
        /* ignore */
      }
    }
  }

  const fs = config.filesystem;
  if (userMode) {
    const homeLower = path.join(p.root, "home-lower");
    ensureDir(homeLower);
    const specs = effectiveOverlaySpecs(config);
    let index = 0;
    for (const spec of specs) {
      if (spec.clean) {
        if (fs.mode === "overlay") {
          const dirs = overlayIndexDirs(name, config, index);
          applyUpperAcl(dirs.upper, config);
          args.push("--overlay-src", homeLower, "--overlay", dirs.upper, dirs.work, spec.path);
        } else if (fs.mode === "ephemeral") {
          const dirs = overlayIndexDirs(name, config, index);
          resetEphemeralOverlay(dirs);
          applyUpperAcl(dirs.upper, config);
          args.push("--overlay-src", homeLower, "--overlay", dirs.upper, dirs.work, spec.path);
        } else {
          args.push("--ro-bind", homeLower, spec.path);
        }
        index++;
        continue;
      }
      if (!existsSync(spec.source)) continue;
      if (fs.mode === "overlay" || fs.mode === "ephemeral") {
        if (fs.mode === "ephemeral") {
          const dirs = overlayIndexDirs(name, config, index);
          resetEphemeralOverlay(dirs);
          applyUpperAcl(dirs.upper, config);
          args.push("--overlay-src", spec.source, "--overlay", dirs.upper, dirs.work, spec.path);
        } else {
          const dirs = overlayIndexDirs(name, config, index);
          const isPkgPath = pkgInstall && (PACKAGE_INSTALL_OVERLAY_PATHS as readonly string[]).includes(spec.path);
          if (isPkgPath) {
            ensurePackageOverlaySkeleton(spec.source, dirs.upper);
            if (spec.path === "/etc") pkgEtcUpper = dirs.upper;
          } else {
            applyUpperAcl(dirs.upper, config);
          }
          args.push("--overlay-src", spec.source, "--overlay", dirs.upper, dirs.work, spec.path);
        }
        index++;
      }
    }
  } else {
    const overlaySpecs = effectiveOverlaySpecs(config);
    const homeLower = path.join(p.root, "home-lower");
    const isHomePath = (p: string) => p === "/home" || p.startsWith("/home/");
    const needsHomeTmpfs = pkgInstall && overlaySpecs.some((spec) => spec.clean && isHomePath(spec.path));
    if (needsHomeTmpfs) {
      ensureDir(homeLower);
      args.push("--tmpfs", "/home");
      overlaySpecs.forEach((spec) => {
        if (spec.clean || isHomePath(spec.path)) args.push("--dir", spec.path);
      });
    }
    if (fs.mode === "overlay" || fs.mode === "ephemeral") {
      let index = 0;
      for (const spec of overlaySpecs) {
        if (spec.clean) {
          if (fs.mode === "overlay") {
            const dirs = overlayIndexDirs(name, config, index);
            applyUpperAcl(dirs.upper, config);
            args.push("--overlay-src", homeLower, "--overlay", dirs.upper, dirs.work, spec.path);
          } else if (fs.mode === "ephemeral") {
            args.push("--overlay-src", homeLower, "--tmp-overlay", spec.path);
          } else {
            args.push("--ro-bind", homeLower, spec.path);
          }
          index++;
          continue;
        }
        const overlayPath = spec.path;
        if (!existsSync(overlayPath)) continue;
        if (fs.mode === "ephemeral") {
          args.push("--overlay-src", spec.source, "--tmp-overlay", overlayPath);
        } else {
          const dirs = overlayIndexDirs(name, config, index);
          if (pkgInstall && (PACKAGE_INSTALL_OVERLAY_PATHS as readonly string[]).includes(overlayPath)) {
            ensurePackageOverlaySkeleton(overlayPath, dirs.upper);
            if (overlayPath === "/etc") pkgEtcUpper = dirs.upper;
          }
          args.push("--overlay-src", spec.source, "--overlay", dirs.upper, dirs.work, overlayPath);
        }
        index++;
      }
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

  applyPrivacyMounts(args, name, config);

  if (config.spoofing?.enabled) {
    const spoof = ensureSpoofingTree(name, config);
    if (spoof) {
      for (const mount of spoof.mounts) {
        args.push("--ro-bind", mount.source, mount.realTarget);
      }
      for (const mask of spoofingMaskPaths(config)) {
        args.push("--tmpfs", mask, "--chmod", "0555", mask);
      }
    }
  }

  if (tlsPlan) {
    args.push("--ro-bind", tlsPlan.caCertPath, tlsPlan.caCertInBox);
    args.push("--ro-bind", tlsPlan.caBundlePath, tlsPlan.caBundleInBox);
    for (const target of tlsPlan.systemBundleTargets) {
      args.push("--ro-bind", tlsPlan.caBundlePath, target);
    }
    args.push("--ro-bind", tlsPlan.setupScriptPath, tlsPlan.setupInBox);
    if (tlsPlan.profile.jsPatch) {
      args.push("--ro-bind", tlsPlan.extDir, tlsPlan.extInBox);
      if (existsSync(tlsPlan.firefoxXpiPath)) {
        args.push("--ro-bind", tlsPlan.firefoxXpiPath, tlsPlan.firefoxXpiInBox);
      }
    }
    for (const target of tlsPlan.policyTargets) {
      const src = target.includes("firefox") ? tlsPlan.firefoxPolicyPath : tlsPlan.chromiumPolicyPath;
      if (existsSync(src) && existsSync(target)) args.push("--ro-bind", src, target);
    }
  }

  if (pkgInstall) {
    if (pkgEtcUpper) {
      const conf = writePackagePacmanConf(p.root, pkgEtcUpper);
      if (conf) args.push("--ro-bind", conf, "/etc/pacman.conf");
    }
    if (existsSync("/usr/bin/sudo")) {
      const shim = ensurePackageSudoBin();
      if (!shim) throw new RpcError("PACKAGE_SUDO_FAILED", "Failed to build sandbox-pkg-sudo helper (gcc is required)");
      args.push("--ro-bind", shim, "/usr/bin/sudo");
    }
    if (existsSync("/usr/bin/su")) {
      const suShim = ensurePackageSuBin();
      if (!suShim) throw new RpcError("PACKAGE_SU_FAILED", "Failed to build sandbox-pkg-su helper (gcc is required)");
      args.push("--ro-bind", suShim, "/usr/bin/su");
    }
    if (user.enabled && user.subuid && existsSync("/usr/bin/bwrap")) {
      const bwrapShim = ensurePackageBwrapBin();
      if (!bwrapShim) {
        throw new RpcError("PACKAGE_BWRAP_FAILED", "Failed to build sandbox-pkg-bwrap helper (gcc is required)");
      }
      args.push("--ro-bind", "/usr/bin/bwrap", "/tmp/.sandbox-bwrap-real");
      args.push("--ro-bind", bwrapShim, "/usr/bin/bwrap");
    }
    // /etc is overlaid in package-install mode; re-apply the managed DNS config on top.
    if (managedResolv) args.push("--ro-bind", managedResolv, "/etc/resolv.conf");
  }

  // Hide Sandbox's own state from the sandboxed process.
  if (!userMode && existsSync(dataDir())) {
    args.push("--tmpfs", dataDir());
  }
  if (!p.root.startsWith(dataDir() + path.sep) && existsSync(p.root) && !(userMode && p.root.startsWith("/home/"))) {
    args.push("--tmpfs", p.root);
  }

  const shimLib = needsShim(config) ? ensureAuditLib() : null;
  if (shimLib) {
    args.push("--ro-bind", shimLib, "/tmp/.sandbox-audit.so");
    if (config.audit) {
      const logFile = auditLogPath(name, config);
      if (user.subuid) {
        try {
          chmodSync(logFile, 0o666);
        } catch {
          /* ignore */
        }
      }
      args.push("--bind", logFile, "/tmp/.sandbox-audit.log");
    }
    if (config.trace) {
      const traceFile = traceLogPath(name, config);
      if (user.subuid) {
        try {
          chmodSync(traceFile, 0o666);
        } catch {
          /* ignore */
        }
      }
      args.push("--bind", traceFile, "/tmp/.sandbox-trace.log");
    }
    if (hasCmdlineRules(config)) {
      const rulesFile = ensureCmdlineRulesFile(name, config, opts?.tlsProxyUrl);
      if (user.subuid) {
        try {
          chmodSync(rulesFile, 0o644);
        } catch {
          /* ignore */
        }
      }
      args.push("--ro-bind", rulesFile, "/tmp/.sandbox-cmdline.rules");
    }
  }
  const supervisor = needsSupervisor(config);
  if (supervisor) {
    const initBin = ensureConfidentialInitBin();
    if (!initBin) {
      throw new RpcError("CONFIDENTIAL_INIT_FAILED", "Failed to build sandbox-init helper (gcc is required)");
    }
    args.push("--ro-bind", initBin, "/tmp/.sandbox-init");
  }

  if (config.security.seccomp) {
    const bpf = ensureSeccompFile(name, config, Boolean(staticWrap));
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

  for (const [key, value] of Object.entries(boxEnv(config, gui, opts?.tlsProxyUrl ?? opts?.proxyEnvUrl))) {
    args.push("--setenv", key, value);
  }
  if (wineBackend) {
    // Read-only binds: DOS drives and (with hideHostFs) the wine support tree
    // (/usr/share/wine — mono/gecko, located by mscoree through the Z: drive).
    // The prefix itself lives on the box overlay ($HOME/.wine) so it is owned by
    // the box user (subuid mapping makes a daemon-side bind fail wine's
    // ownership check).
    for (const bind of wineBindDirs(config)) {
      args.push("--ro-bind", bind.host, bind.inside);
    }
  }
  if (process.env.SANDBOX_SECCOMP_DEBUG) {
    args.push("--setenv", "SANDBOX_SECCOMP_DEBUG", process.env.SANDBOX_SECCOMP_DEBUG);
  }
  if (shimLib) {
    /* The static-binary supervisor must not inherit the LD_PRELOAD shim:
     * its execve() wrapper resets PR_SET_TSC to ENABLE before exec, which
     * would disable RDTSC trapping in the static target. The supervisor
     * implements the same spoofing itself. */
    if (!staticWrap) args.push("--setenv", "LD_PRELOAD", "/tmp/.sandbox-audit.so");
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
    if (config.security?.confidential) args.push("--setenv", "SANDBOX_CONFIDENTIAL", "1");
    if (hasCmdlineRules(config)) {
      args.push("--setenv", "SANDBOX_CMDLINE_RULES", "/tmp/.sandbox-cmdline.rules");
    }
  }

  const workDir = config.workingDir && existsSync(config.workingDir) ? config.workingDir : sandboxHome(config);
  args.push("--chdir", workDir);

  const initWrap = supervisor ? ["/tmp/.sandbox-init", "--"] : [];
  if (staticWrap) {
    const runBin = ensureSeccompRunBin();
    if (!runBin) {
      throw new RpcError("LAUNCHER_FAILED", "Failed to build sandbox-seccomp-run helper (gcc is required)");
    }
    args.push("--ro-bind", runBin, "/tmp/.sandbox-seccomp-run");
    /* bubblewrap drops all capabilities before exec; the supervisor needs
     * PTRACE_MODE_ATTACH on the target (process_vm_*, /proc/pid/mem). */
    args.push("--cap-add", "CAP_SYS_PTRACE");
    const supArgs: string[] = [];
    if (userMode && user.insideUid > 0) {
      /* The supervisor drops privileges for the target itself (it must stay
       * privileged — uid 0 in the box userns or CAP_SYS_PTRACE — for ptrace). */
      supArgs.push("--uid", String(user.insideUid));
      if (user.insideGid > 0) supArgs.push("--gid", String(user.insideGid));
      if (config.limits.processMemoryMb && config.limits.processMemoryMb > 0) {
        supArgs.push("--mem-mb", String(Math.floor(config.limits.processMemoryMb)));
      }
    } else if (config.limits.processMemoryMb && config.limits.processMemoryMb > 0) {
      supArgs.push("--mem-mb", String(Math.floor(config.limits.processMemoryMb)));
    }
    const targetQuoted = staticWrap.slice(2).map(shellQuote).join(" ");
    const command = tlsPlan
      ? `if [ -x ${tlsPlan.setupInBox} ]; then ${tlsPlan.setupInBox}; fi; exec ${targetQuoted}`
      : `exec ${targetQuoted}`;
    if (userMode) {
      /* Skip the launcher: it would drop caps before the supervisor runs.
       * The target gets uid/gid/rlimit from the supervisor's child instead. */
      args.push("--", ...initWrap, "/tmp/.sandbox-seccomp-run", ...supArgs, "/bin/sh", "-c", command);
    } else {
      args.push("--", "/tmp/.sandbox-seccomp-run", ...supArgs, ...launcherArgs(config), ...initWrap, "/bin/sh", "-c", command);
    }
    return args;
  }
  const command = tlsPlan
    ? `if [ -x ${tlsPlan.setupInBox} ]; then ${tlsPlan.setupInBox}; fi; exec /bin/sh -c ${shellQuote(effectiveCommand)}`
    : effectiveCommand;
  if (supervisor && launcherUserActive(config)) {
    // The supervisor must stay at uid 0 in the outer user namespace (host daemon UID) for nsenter;
    // the child launcher drops to the sandbox user.
    args.push("--", ...initWrap, ...launcherArgs(config), "/bin/sh", "-c", command);
  } else {
    args.push("--", ...launcherArgs(config), ...initWrap, "/bin/sh", "-c", command);
  }
  return args;
}

function userMapUnshareArgs(user: ReturnType<typeof resolveBoxUser>): string[] {
  if (!user.subuid || !user.subuidStart || !user.subgidStart || user.insideUid <= 0 || user.insideGid <= 0) return [];
  if (!unshareMapUsersColonForm()) {
    // util-linux < 2.39 expects the deprecated comma form (outer first).
    return [
      "--user",
      `--map-users=${user.daemonUid},0,1`,
      `--map-users=${user.subuidStart},${user.insideUid},1`,
      `--map-groups=${user.daemonGid},0,1`,
      `--map-groups=${user.subgidStart},${user.insideGid},1`,
    ];
  }
  return [
    "--user",
    `--map-users=0:${user.daemonUid}:1`,
    `--map-users=${user.insideUid}:${user.subuidStart}:1`,
    `--map-groups=0:${user.daemonGid}:1`,
    `--map-groups=${user.insideGid}:${user.subgidStart}:1`,
  ];
}

let cachedMapUsersColon: boolean | undefined;

/**
 * The inneruid:outeruid:count colon form of --map-users is only accepted by
 * util-linux >= 2.39; older releases parse the comma form and fail on colons.
 */
function unshareMapUsersColonForm(): boolean {
  if (cachedMapUsersColon !== undefined) return cachedMapUsersColon;
  try {
    const res = spawnSync(findUnshare(), ["--version"], { encoding: "utf8", timeout: 5000 });
    const m = /util-linux\s+(\d+)\.(\d+)/i.exec(`${res.stdout ?? ""} ${res.stderr ?? ""}`);
    if (m) {
      const major = Number(m[1]);
      const minor = Number(m[2]);
      cachedMapUsersColon = major > 2 || (major === 2 && minor >= 39);
      return cachedMapUsersColon;
    }
  } catch {
    /* ignore */
  }
  // Unparseable version: assume a modern release (colon form).
  cachedMapUsersColon = true;
  return cachedMapUsersColon;
}

/** Verify a pid read from the agent pid file is actually this box's bwrap
 * supervisor, not a recycled pid (the agent writes the file before waiting). */
function pidIsBoxSupervisor(pid: number): boolean {
  try {
    const comm = readFileSync(`/proc/${pid}/comm`, "utf8").trim();
    return comm === "bwrap" || comm === "sandbox-init";
  } catch {
    return false;
  }
}

const DISABLE_USERNS_SH =
  'if ! echo 0 > /proc/sys/user/max_user_namespaces 2>/dev/null; then echo "sandbox: failed to disable user namespaces" >&2; exit 1; fi; exec "$@"';

function bwrapCommand(config: BoxConfig, bwrapArgs: string[]): { bin: string; args: string[] } {
  const user = resolveBoxUser(config);
  if (!user.subuid || !user.subuidStart || !user.subgidStart || user.insideUid <= 0) {
    return { bin: "bwrap", args: bwrapArgs };
  }
  // In the pre-mapped outer userns, disable nested user namespaces by zeroing
  // the per-userns sysctl before exec'ing bwrap (bwrap's --disable-userns is
  // only accepted together with --unshare-user, which the outer path skips).
  const inner = config.security.disableUserns
    ? ["/bin/sh", "-c", DISABLE_USERNS_SH, "sh", "bwrap", ...bwrapArgs]
    : ["bwrap", ...bwrapArgs];
  return {
    bin: findUnshare(),
    args: [...userMapUnshareArgs(user), "--", ...inner],
  };
}

interface PreparedManagedNetwork {
  backend: ActiveNetworkBackend;
  identity: ReturnType<typeof deriveNetworkIdentity>;
  pasta?: { bin: string; args: string[] };
  slirp?: { bin: string; apiSock: string };
  veth?: {
    helper: string;
    setupArgs: (agentPid: number) => string[];
    teardownArgs: string[];
  };
  tap?: {
    helper: string;
    setupArgs: (agentPid: number) => string[];
    teardownArgs: string[];
  };
  agentCommand: string[];
  agentConfigPath: string;
  pidFile: string;
  dnsSock: string;
  proxyEnvUrl?: string;
  tlsProxyUrl?: string;
  udpProxy: "socks5" | "none";
  backendPorts: NetworkConfig["ports"];
  privHelper: string | null;
  privUseAll: boolean;
  privilegedRelays: PrivilegedRelaySpec[];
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
  const backend = resolveManagedBackend(config.network);
  const p = boxPaths(name, config.storagePath, config.ramDisk);
  ensureDir(p.root);
  const paths = managedPaths(name, config);
  let identity: ReturnType<typeof deriveNetworkIdentity>;
  try {
    identity = deriveNetworkIdentity(name, config.network, backend);
  } catch (error) {
    throw new RpcError("INVALID_NETWORK", error instanceof Error ? error.message : String(error));
  }
  if (backend === "slirp4netns") {
    for (const port of config.network.ports) {
      if (port.hostAddress && isIP(port.hostAddress) !== 4) {
        throw new RpcError("INVALID_NETWORK", "slirp4netns backend supports only IPv4 port forward bind addresses");
      }
    }
  }
  let resolvedProxy;
  try {
    resolvedProxy = await resolveProxyForNetns(config.network, identity, backend);
  } catch (error) {
    throw new RpcError("INVALID_NETWORK", error instanceof Error ? error.message : String(error));
  }
  const transparent = Boolean(
    resolvedProxy && (config.network.proxyMode === "transparent" || config.network.proxyMode === "both"),
  );
  const transPort = transparent ? SANDBOX_TRANS_TCP_PORT : undefined;
  const udpTransparent = Boolean(transparent && resolvedProxy?.parsed.kind === "socks5");
  const udpProxy: "socks5" | "none" = udpTransparent ? "socks5" : "none";
  const ipv6Enabled = backend !== "slirp4netns";
  let tlsPlan: BrowserTlsPlan | null = null;
  if (browserTlsEnabled(config)) {
    try {
      tlsPlan = prepareBrowserTls(name, config);
    } catch (error) {
      throw new RpcError("TLS_HELPER_FAILED", error instanceof Error ? error.message : String(error));
    }
  }
  let tlsProxyUrlValue: string | undefined;
  let tlsProxyConfigPath: string | undefined;
  let tlsProxyReadyFile: string | undefined;
  if (tlsPlan) {
    const creds = tlsProxyCredentials();
    updateChromiumProxyAuth(tlsPlan, creds);
    tlsProxyConfigPath = writeTlsHelperConfig(tlsPlan, {
      proxyListen: "127.0.0.1:19080",
      transparentListen: "127.0.0.1:19081",
      transparentListen6: ipv6Enabled ? "[::1]:19081" : undefined,
      authUser: creds.user,
      authPass: creds.pass,
      upstreamProxy: resolvedProxy
        ? {
            kind: resolvedProxy.parsed.kind,
            host: resolvedProxy.connectHost,
            port: resolvedProxy.parsed.port,
            username: resolvedProxy.parsed.username,
            password: resolvedProxy.parsed.password,
          }
        : undefined,
      dnsServer: "127.0.0.1:15353",
      logFile: p.log,
      readyFile: tlsPlan.readyFile,
      mark: 3,
      enforceRules: true,
      spoofTcp: spoofTcpRelayOptions(config),
      rules: config.network.rules.map((r) => ({
        action: r.action,
        cidr: r.cidr,
        port: r.port === undefined ? undefined : String(r.port),
        protocol: r.protocol ?? "any",
      })),
    });
    tlsProxyReadyFile = tlsPlan.readyFile;
    tlsProxyUrlValue = tlsProxyUrl("127.0.0.1", 19080, creds);
    try {
      unlinkSync(tlsPlan.readyFile);
    } catch {
      /* ignore */
    }
  }
  const proxyInfo = resolvedProxy
    ? { connectHost: resolvedProxy.connectHost, port: resolvedProxy.parsed.port, kind: resolvedProxy.parsed.kind }
    : null;
  let nftRuleset: string;
  try {
    nftRuleset = buildNftRuleset(config.network, identity, proxyInfo, {
      transparentPort: transPort,
      tlsPort: tlsPlan ? 19081 : undefined,
      blockQuic: tlsPlan?.profile.blockQuic,
      udpQueue: udpTransparent,
      ipv6: ipv6Enabled,
      tcpMss: spoofTcpMss(config) ?? undefined,
    });
  } catch (error) {
    throw new RpcError("INVALID_NETWORK", error instanceof Error ? error.message : String(error));
  }
  writeFileSync(paths.resolv, resolvConfContent());
  const privHelper = findPrivHelper();
  const privUseAll = Boolean(config.privileged?.enabled);
  if (privUseAll && config.network.ports.length > 0 && !privHelper) {
    throw new RpcError(
      "PRIVHELPER_REQUIRED",
      "privileged mode with port forwarding requires sandbox-privhelper (install setuid root helper or set SANDBOX_PRIVHELPER)",
    );
  }
  const backendPorts: NetworkConfig["ports"] = [];
  const privilegedRelays: PrivilegedRelaySpec[] = [];
  const usedLocalPorts = new Set<string>();
  if (backend !== "veth" && backend !== "tap") {
    for (const port of config.network.ports) {
      if (needsPrivilegedRelay(config, port, privHelper)) {
        if (!privHelper) {
          throw new RpcError(
            "PRIVHELPER_REQUIRED",
            `host port ${port.host} (<1024) requires sandbox-privhelper (install setuid root helper or use a port >=1024)`,
          );
        }
        const listenHost = port.hostAddress?.trim() || "127.0.0.1";
        if (port.host < 1024 && !isLoopbackHost(listenHost) && process.getuid?.() !== 0) {
          throw new RpcError(
            "PRIVHELPER_FAILED",
            `privileged host port ${port.host} (<1024) is only allowed on loopback addresses for non-root callers`,
          );
        }
        const proto = port.protocol === "udp" ? "udp" : "tcp";
        let localPort = 0;
        for (let attempt = 0; attempt < 16; attempt++) {
          localPort = await allocateUnprivilegedPort(proto);
          if (localPort > 0 && !usedLocalPorts.has(`${proto}:${localPort}`)) break;
        }
        if (!localPort) throw new RpcError("NETWORK_START_FAILED", "failed to allocate unprivileged relay port");
        usedLocalPorts.add(`${proto}:${localPort}`);
        privilegedRelays.push({
          proto,
          listenHost,
          listenPort: port.host,
          targetHost: "127.0.0.1",
          targetPort: localPort,
        });
        backendPorts.push({ ...port, hostAddress: "127.0.0.1", host: localPort });
      } else {
        backendPorts.push({ ...port });
      }
    }
  } else {
    backendPorts.push(...config.network.ports.map((p) => ({ ...p })));
  }
  const backendNetwork: NetworkConfig = { ...config.network, ports: backendPorts };
  const staticWrap = Boolean(staticSupervisorWrap(config, commandOverride ?? config.command));
  const bwrapArgs = buildBwrapArgs(config, commandOverride, config.security.seccomp ? 3 : undefined, {
    proxyEnvUrl: resolvedProxy?.envUrl,
    tlsProxyUrl: tlsProxyUrlValue,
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
  const managedUser = resolveBoxUser(config);
  const managedOuter = Boolean(managedUser.subuid && (managedUser.enabled || packageInstallEnabled(config)));
  const bwrapSpec = managedOuter
    ? config.security.disableUserns
      ? { bin: "/bin/sh", args: ["-c", DISABLE_USERNS_SH, "sh", "bwrap", ...bwrapArgs] }
      : { bin: "bwrap", args: bwrapArgs }
    : bwrapCommand(config, bwrapArgs);
  const agentConfig = {
    bwrapBin: bwrapSpec.bin,
    bwrapArgs: bwrapSpec.args,
    seccompFile: config.security.seccomp ? ensureSeccompFile(name, config, staticWrap) : undefined,
    pidFile: forExec ? undefined : paths.pidFile,
    nftRuleset,
    sysctls: spoofTcpSysctls(config),
    ifaceRename:
      config.spoofing?.enabled && config.spoofing.network.enabled
        ? { to: config.spoofing.network.iface ?? (backend === "slirp4netns" ? "tap0" : "eth0") }
        : undefined,
    ifaceMtu: spoofNetworkMtu(config) ?? undefined,
    dns: { socketPath: paths.dnsSock, enabled: config.network.dns.enabled },
    networkSetup:
      backend === "slirp4netns"
        ? { backend, iface: "tap0" }
        : backend === "veth" || backend === "tap"
          ? {
              backend,
              iface: "eth0",
              ipWithPrefix: identity.ipWithPrefix,
              gateway: identity.gateway,
              mac: identity.mac,
              ipv6WithPrefix: identity.ipv6WithPrefix,
              gateway6: identity.gateway6,
            }
          : { backend: "pasta" },
    tlsProxy:
      tlsPlan && tlsProxyConfigPath
        ? { bin: tlsPlan.helperBin, configPath: tlsProxyConfigPath, readyFile: tlsProxyReadyFile }
        : undefined,
    transProxy:
      transparent && resolvedProxy && transProxyBin && transPort
        ? {
            bin: transProxyBin,
            listenTcp: [
              `127.0.0.1:${transPort}`,
              ...(ipv6Enabled ? [`[::1]:${transPort}`] : []),
            ],
            udpQueue: udpTransparent ? 0 : undefined,
            proxyKind: resolvedProxy.parsed.kind,
            proxyHost: resolvedProxy.connectHost,
            proxyPort: resolvedProxy.parsed.port,
            hostV4: identity.gateway,
            hostV6: ipv6Enabled ? identity.gateway6 : undefined,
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

  let pasta: PreparedManagedNetwork["pasta"];
  let slirp: PreparedManagedNetwork["slirp"];
  let veth: PreparedManagedNetwork["veth"];
  let tap: PreparedManagedNetwork["tap"];
  let spawnCommand: string[];
  if (backend === "pasta") {
    const bin = findPasta();
    if (!bin) throw new RpcError("NETWORK_BACKEND_MISSING", "Managed network mode requires pasta (install the passt package)");
    const pastaArgs = buildPastaArgs(backendNetwork, identity, agentCommand, { ipv6: ipv6Enabled });
    if (managedOuter) {
      // Pasta normally creates its own nested user namespace with only uid 0
      // mapped; keep the pre-mapped outer namespace (root + sandbox user) so
      // the agent can spawn bwrap with both UIDs mapped.
      const sep = pastaArgs.lastIndexOf("--");
      const pastaWithUserns =
        sep >= 0
          ? [...pastaArgs.slice(0, sep), "--userns", "/proc/self/ns/user", "--netns-only", ...pastaArgs.slice(sep)]
          : [...pastaArgs, "--userns", "/proc/self/ns/user", "--netns-only"];
      pasta = { bin: findUnshare(), args: [...userMapUnshareArgs(managedUser), "--", bin, ...pastaWithUserns] };
    } else {
      pasta = { bin, args: pastaArgs };
    }
    spawnCommand = agentCommand;
  } else if (backend === "slirp4netns") {
    const bin = findSlirp4netns();
    if (!bin) throw new RpcError("NETWORK_BACKEND_MISSING", "Managed network mode requires slirp4netns");
    const apiSock = shortNetSocket(name, "slirp");
    try {
      unlinkSync(apiSock);
    } catch {
      /* ignore */
    }
    slirp = { bin, apiSock };
    spawnCommand = managedOuter
      ? [findUnshare(), ...userMapUnshareArgs(managedUser), "--net", "--", ...agentCommand]
      : [findUnshare(), "--user", "--map-root-user", "--net", "--", ...agentCommand];
  } else if (backend === "tap") {
    const helper = findNetHelper();
    if (!helper) {
      throw new RpcError(
        "NETWORK_HELPER",
        "tap backend requires a privileged sandbox-nethelper (install packages/daemon/bin/sandbox-nethelper setuid root or set SANDBOX_NETHELPER)",
      );
    }
    const h = boxHashHex(name);
    const tapName = `sbx${h}`;
    const table = `sbxt${h}`;
    const bridge = config.network.tapBridge?.trim() || "br0";
    tap = {
      helper,
      setupArgs: (agentPid: number) => [
        "tap-setup",
        "--box",
        name,
        "--pid",
        String(agentPid),
        "--tap",
        tapName,
        "--bridge",
        bridge,
        "--table",
        table,
      ],
      teardownArgs: ["tap-teardown", "--box", name, "--tap", tapName, "--table", table],
    };
    spawnCommand = managedOuter
      ? [findUnshare(), ...userMapUnshareArgs(managedUser), "--net", "--", ...agentCommand]
      : [findUnshare(), "--user", "--map-root-user", "--net", "--", ...agentCommand];
  } else {
    const helper = findNetHelper();
    if (!helper) {
      throw new RpcError(
        "NETWORK_HELPER",
        "veth backend requires a privileged sandbox-nethelper (install packages/daemon/bin/sandbox-nethelper setuid root or set SANDBOX_NETHELPER)",
      );
    }
    const names = vethNames(name);
    const prefix = ipv4PrefixOf(identity.ipWithPrefix);
    veth = {
      helper,
      setupArgs: (agentPid: number) => [
        "setup",
        "--box",
        name,
        "--pid",
        String(agentPid),
        "--bridge",
        names.bridge,
        "--veth",
        names.veth,
        "--peer",
        names.peer,
        "--table",
        names.table,
        "--gateway",
        identity.gateway,
        "--prefix",
        String(prefix),
        ...(identity.gateway6
          ? [
              "--gateway6",
              identity.gateway6,
              "--prefix6",
              String(Number(identity.ipv6WithPrefix?.split("/")[1] ?? 64) || 64),
            ]
          : []),
      ],
      teardownArgs: [
        "teardown",
        "--box",
        name,
        "--bridge",
        names.bridge,
        "--veth",
        names.veth,
        "--table",
        names.table,
      ],
    };
    spawnCommand = managedOuter
      ? [findUnshare(), ...userMapUnshareArgs(managedUser), "--net", "--", ...agentCommand]
      : [findUnshare(), "--user", "--map-root-user", "--net", "--", ...agentCommand];
  }
  return {
    backend,
    identity,
    pasta,
    slirp,
    veth,
    tap,
    agentCommand: spawnCommand,
    agentConfigPath: paths.netnsJson,
    pidFile: paths.pidFile,
    dnsSock: paths.dnsSock,
    proxyEnvUrl: resolvedProxy?.envUrl,
    tlsProxyUrl: tlsProxyUrlValue,
    udpProxy,
    backendPorts,
    privHelper,
    privUseAll,
    privilegedRelays,
  };
}

async function startManagedBox(name: string, config: BoxConfig, commandOverride?: string) {
  const p = boxPaths(name, config.storagePath, config.ramDisk);
  ensureDir(p.root);
  const startedAt = new Date().toISOString();
  const command = commandOverride ?? config.command;
  let prep: PreparedManagedNetwork;
  try {
    prep = await prepareManagedNetwork(name, config, commandOverride, false);
  } catch (error) {
    cleanupManagedFiles(name, config);
    throw error;
  }
  rotateBoxLogs(name, config);
  appendFileSync(p.log, `\n=== ${startedAt} start: ${command} ===\n`);
  const logFd = openSync(p.log, "a");
  let supervisor: ChildProcess | undefined;
  let auxChild: ChildProcess | undefined;
  let relayHandles: RelayHandle[] | undefined;
  let vethSetupDone = false;
  let logFdClosed = false;
  const closeLogFd = () => {
    if (logFdClosed) return;
    logFdClosed = true;
    try {
      closeSync(logFd);
    } catch {
      /* ignore */
    }
  };
  const killSupervisor = (sig: NodeJS.Signals) => {
    if (!supervisor?.pid) return;
    try {
      process.kill(-supervisor.pid, sig);
    } catch {
      try {
        supervisor.kill(sig);
      } catch {
        /* ignore */
      }
    }
  };
  const killAux = (sig: NodeJS.Signals) => {
    if (!auxChild?.pid) return;
    try {
      process.kill(-auxChild.pid, sig);
    } catch {
      try {
        auxChild.kill(sig);
      } catch {
        /* ignore */
      }
    }
  };
  const teardownVeth = () => {
    if (!vethSetupDone || (!prep.veth && !prep.tap)) return;
    vethSetupDone = false;
    const nh = prep.veth ?? prep.tap!;
    try {
      spawnSync(nh.helper, nh.teardownArgs, {
        encoding: "utf8",
        timeout: 10000,
        env: { PATH: process.env.PATH || "/usr/bin:/bin" },
      });
    } catch {
      /* ignore */
    }
  };
  const cleanupFailedStart = async () => {
    closeLogFd();
    killSupervisor("SIGKILL");
    killAux("SIGKILL");
    closeRelays(relayHandles);
    vethRelays.delete(name);
    relayHandles = undefined;
    teardownVeth();
    if (prep.slirp) {
      try {
        unlinkSync(prep.slirp.apiSock);
      } catch {
        /* ignore */
      }
    }
    await stopDnsServer(name);
    cleanupManagedFiles(name, config);
  };

  try {
    if (prep.pasta) {
      supervisor = spawn(prep.pasta.bin, prep.pasta.args, {
        detached: true,
        stdio: ["ignore", logFd, logFd],
        env: { ...process.env },
      });
    } else {
      supervisor = spawn(prep.agentCommand[0], prep.agentCommand.slice(1), {
        detached: true,
        stdio: ["ignore", logFd, logFd],
        env: { ...process.env },
      });
      if (!supervisor.pid) throw new RpcError("SPAWN_FAILED", "Failed to spawn network agent");
      if (prep.slirp) {
        const slirpArgs = buildSlirpArgs(prep.identity, supervisor.pid, prep.slirp.apiSock);
        auxChild = spawn(prep.slirp.bin, slirpArgs, {
          detached: true,
          stdio: ["ignore", logFd, logFd],
          env: { ...process.env },
        });
        if (!auxChild.pid) throw new RpcError("SPAWN_FAILED", "Failed to spawn slirp4netns");
        const apiReady = await waitForPath(prep.slirp.apiSock, 5000, () => supervisor!.exitCode === null);
        if (!apiReady) throw new RpcError("NETWORK_START_FAILED", "slirp4netns API socket did not appear");
        try {
          await addSlirpPortForwards(prep.slirp.apiSock, prep.backendPorts, prep.identity.ip);
        } catch (error) {
          throw new RpcError(
            "NETWORK_START_FAILED",
            `slirp4netns port forward failed: ${error instanceof Error ? error.message : String(error)}`,
          );
        }
      } else if (prep.veth || prep.tap) {
        const nh = prep.veth ?? prep.tap!;
        const res = spawnSync(nh.helper, nh.setupArgs(supervisor.pid), {
          encoding: "utf8",
          timeout: 15000,
          env: { PATH: process.env.PATH || "/usr/bin:/bin" },
        });
        if (res.error || res.status !== 0) {
          throw new RpcError(
            "NETWORK_HELPER",
            `${prep.tap ? "tap" : "veth"} helper setup failed: ${(res.stderr || res.stdout || String(res.error ?? "unknown error")).trim()}`,
          );
        }
        vethSetupDone = true;
      }
    }
  } catch (error) {
    await cleanupFailedStart();
    throw error;
  } finally {
    closeLogFd();
  }
  if (!supervisor?.pid) {
    await cleanupFailedStart();
    throw new RpcError("SPAWN_FAILED", "Failed to spawn network supervisor");
  }
  const sup = supervisor;
  let exited = false;
  let auxExited = false;
  let exitInfo: { code: number | null; signal: NodeJS.Signals | null } | null = null;
  let ready = false;
  let finalized = false;
  let bwrapPid: number | undefined;
  const finalize = (code: number | null, signal: NodeJS.Signals | null) => {    if (finalized) return;
    finalized = true;
    children.delete(name);
    const prev = readRuntime(name);
    if (prev.netPid === sup.pid || prev.pid === bwrapPid) {
      killCgroup(prev.cgroup);
      if (prev.cgroup) {
        const cg = prev.cgroup;
        setTimeout(() => removeCgroup(cg), 200);
      }
      closeRelays(relayHandles);
      vethRelays.delete(name);
      relayHandles = undefined;
      killAux("SIGKILL");
      teardownVeth();
      if (prep.slirp) {
        try {
          unlinkSync(prep.slirp.apiSock);
        } catch {
          /* ignore */
        }
      }
      void stopDnsServer(name);
      cleanupManagedFiles(name, config);
      rotateBoxLogs(name, config);
      cleanupDesktopHost(name);
      writeRuntime(name, {
        ...prev,
        status: "exited",
        pid: undefined,
        netPid: undefined,
        netAuxPid: undefined,
        netBackend: undefined,
        netProxyUrl: undefined,
        exitedAt: prev.exitedAt ?? new Date().toISOString(),
        exitCode: prev.exitCode ?? code ?? (signal ? 128 + signalNumber(signal) : null),
        cgroup: undefined,
      });
      repairUpperPermissions(config);
      autoLockContainer(name, config);
      void runExitTriggersOnce(name, config, bwrapPid ?? sup.pid);
    }
  };
  sup.on("exit", (code, signal) => {
    exited = true;
    exitInfo = { code, signal };
    if (ready) finalize(code, signal);
  });
  if (auxChild) {
    auxChild.on("exit", (code, signal) => {
      auxExited = true;
      if (!finalized && ready) {
        try {
          appendFileSync(p.log, `network backend (slirp4netns) exited: code=${code ?? "?"} signal=${signal ?? "?"}\n`);
        } catch {
          /* ignore */
        }
        killSupervisor("SIGTERM");
      }
    });
  }
  const deadline = Date.now() + 8000;
  while (Date.now() < deadline) {
    if (existsSync(prep.pidFile)) {
      const n = Number(readFileSync(prep.pidFile, "utf8").trim());
      if (Number.isFinite(n) && n > 0 && pidIsBoxSupervisor(n)) {
        bwrapPid = n;
        break;
      }
    }
    if (exited || auxExited) break;
    await Bun.sleep(25);
  }
  if (!bwrapPid) {
    await cleanupFailedStart();
    let tail = "";
    try {
      tail = readFileSync(p.log, "utf8").split("\n").slice(-10).join("\n");
    } catch {
      /* ignore */
    }
    throw new RpcError("NETWORK_START_FAILED", `Managed network failed to start${tail ? `:\n${tail}` : ""}`);
  }
  if (prep.veth || prep.tap || prep.privilegedRelays.length > 0) {
    try {
      if (prep.veth || prep.tap) {
        relayHandles = await startVethPortRelays(config.network.ports, prep.identity.ip, {
          privHelper: prep.privHelper,
          privAll: prep.privUseAll,
        });
      } else if (prep.privilegedRelays.length > 0) {
        if (!prep.privHelper) {
          throw new RpcError("PRIVHELPER_REQUIRED", "privileged relay helper is not available");
        }
        relayHandles = await startPrivilegedRelays(prep.privHelper, prep.privilegedRelays);
      }
      if (relayHandles) vethRelays.set(name, relayHandles);
    } catch (error) {
      await cleanupFailedStart();
      throw new RpcError(
        "NETWORK_START_FAILED",
        `port forwarding failed: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }
  const cgroup = setupCgroup(name, bwrapPid, config.limits);
  children.set(name, sup);
  writeRuntime(name, {
    status: "running",
    backend: config.isolation?.backend === "wine" ? "wine" : "namespace",
    pid: bwrapPid,
    netPid: sup.pid,
    netAuxPid: auxChild?.pid,
    netBackend: prep.backend,
    netProxyUrl: prep.tlsProxyUrl ?? prep.proxyEnvUrl,
    startedAt,
    command,
    cgroup,
  });
  ready = true;
  const pendingExit = exitInfo as { code: number | null; signal: NodeJS.Signals | null } | null;
  if (pendingExit) finalize(pendingExit.code, pendingExit.signal);
  sup.on("error", (err) => {
    appendFileSync(p.log, `network spawn error: ${String(err)}\n`);
  });
  if (auxChild) {
    auxChild.on("error", (err) => {
      appendFileSync(p.log, `network aux spawn error: ${String(err)}\n`);
    });
    auxChild.unref();
  }
  sup.unref();
  return { pid: bwrapPid, startedAt, command };
}

export async function startBox(name: string, config: BoxConfig, commandOverride?: string, password?: string) {
  try {
    validateSpoofingConfig(config.spoofing);
  } catch (error) {
    throw new RpcError("INVALID_ARGUMENT", error instanceof Error ? error.message : String(error));
  }
  if (packageInstallEnabled(config)) {
    if (isMicroVmConfig(config)) {
      throw new RpcError("INVALID_ARGUMENT", "Package install mode is supported only with isolation.backend=namespace");
    }
    if (config.filesystem.mode !== "overlay") {
      throw new RpcError("INVALID_ARGUMENT", "Package install mode requires filesystem.mode=overlay");
    }
    if (config.user?.enabled && !resolveBoxUser(config).subuid) {
      throw new RpcError(
        "INVALID_ARGUMENT",
        "Package install with user isolation requires /etc/subuid, /etc/subgid, newuidmap/newgidmap and setfacl",
      );
    }
  }
  const current = readRuntime(name);
  if (current.status === "running" && current.pid) {
    throw new RpcError("ALREADY_RUNNING", `Box "${name}" is already running (pid ${current.pid})`);
  }
  if (config.spoofing?.enabled && config.spoofing.random) {
    const newSeed = randomBytes(16).toString("hex");
    try {
      config = updateBox(name, { spoofing: { ...config.spoofing, seed: newSeed } });
    } catch {
      config = { ...config, spoofing: { ...config.spoofing, seed: newSeed } };
    }
  }
  if (isMicroVmConfig(config)) {
    const prep = await prepareMicroVmRun(name, config);
    let started;
    try {
      started = await startMicroVm(name, config, {
        command: commandOverride ?? config.command,
        env: prep.env,
        tlsGuestDir: prep.tlsGuestDir,
        ioDir: prep.ioDir,
        guestSetup: prep.guestSetup,
        ports: prep.ports,
        privilegedRelays: prep.privilegedRelays,
        audioPort: prep.audioPort,
        proxyUrl: prep.proxyUrl,
        password,
        onExit: () => stopHostTlsHelper(name, config),
      });
    } catch (error) {
      if (prep.tlsStarted) stopHostTlsHelper(name, config);
      throw error;
    }
    await runTriggers(name, "start", config);
    for (const cmd of config.programs?.start ?? []) {
      const rt = readRuntime(name);
      if (rt.status !== "running" || !rt.pid) break;
      try {
        await spawnInBox(name, config, cmd);
      } catch (error) {
        try {
          const p = boxPaths(name, config.storagePath, config.ramDisk);
          appendFileSync(p.log, `\n[start program failed: ${cmd}: ${error instanceof Error ? error.message : String(error)}]\n`);
        } catch {
          /* ignore */
        }
      }
    }
    return started;
  }
  const encBefore = config.encryption.enabled ? containerStatus(name, config) : null;
  const wasLocked = encBefore ? encBefore.locked || !encBefore.keyLoaded : false;
  await prepareContainerForStart(name, config, password);
  try {
    await prepareDesktopHost(name, config);
    const started = await startBoxInner(name, config, commandOverride);
    await runTriggers(name, "start", config);
    for (const cmd of config.programs?.start ?? []) {
      const rt = readRuntime(name);
      if (rt.status !== "running" || !rt.pid) break;
      try {
        await spawnInBox(name, config, cmd);
      } catch (error) {
        try {
          const p = boxPaths(name, config.storagePath, config.ramDisk);
          appendFileSync(p.log, `\n[start program failed: ${cmd}: ${error instanceof Error ? error.message : String(error)}]\n`);
        } catch {
          /* ignore */
        }
      }
    }
    return started;
  } catch (error) {
    cleanupDesktopHost(name);
    if (wasLocked) {
      repairUpperPermissions(config);
      autoLockContainer(name, config);
    }
    throw error;
  }
}

async function startBoxInner(name: string, config: BoxConfig, commandOverride: string | undefined) {
  if (config.isolation?.backend === "wine") {
    validateWineRuntime(config);
  }
  if (config.network.mode === "managed") {
    return startManagedBox(name, config, commandOverride);
  }
  const p = boxPaths(name, config.storagePath, config.ramDisk);
  ensureDir(p.root);
  rotateBoxLogs(name, config);
  const logFd = openSync(p.log, "a");
  const startedAt = new Date().toISOString();
  const command = commandOverride ?? config.command;
  appendFileSync(p.log, `\n=== ${startedAt} start: ${command} ===\n`);
  const seccompFd = config.security.seccomp
    ? openSync(ensureSeccompFile(name, config, Boolean(staticSupervisorWrap(config, command))), "r")
    : undefined;
  let tlsProxyUrlValue: string | undefined;
  if (browserTlsEnabled(config) && config.network.mode !== "isolated") {
    try {
      const tls = await startHostTlsHelper(name, config, p.log);
      tlsProxyUrlValue = tls?.url || undefined;
    } catch (error) {
      if (seccompFd !== undefined) closeSync(seccompFd);
      closeSync(logFd);
      throw new RpcError("TLS_HELPER_FAILED", error instanceof Error ? error.message : String(error));
    }
  }
  let args: string[];
  try {
    args = buildBwrapArgs(config, commandOverride, seccompFd !== undefined ? 3 : undefined, {
      tlsProxyUrl: tlsProxyUrlValue,
    });
  } catch (error) {
    stopHostTlsHelper(name, config);
    if (seccompFd !== undefined) closeSync(seccompFd);
    closeSync(logFd);
    throw error;
  }
  const bwrapSpec = bwrapCommand(config, args);
  let child: ChildProcess;
  try {
    child = spawn(bwrapSpec.bin, bwrapSpec.args, {
      detached: true,
      stdio: ["ignore", logFd, logFd, ...(seccompFd !== undefined ? [seccompFd] : [])],
      env: { ...process.env },
    });
  } catch (error) {
    stopHostTlsHelper(name, config);
    throw error;
  } finally {
    closeSync(logFd);
    if (seccompFd !== undefined) closeSync(seccompFd);
  }
  if (!child.pid) {
    stopHostTlsHelper(name, config);
    throw new RpcError("SPAWN_FAILED", "Failed to spawn bwrap");
  }
  const cgroup = setupCgroup(name, child.pid, config.limits);
  children.set(name, child);
  writeRuntime(name, {
    status: "running",
    backend: config.isolation?.backend === "wine" ? "wine" : "namespace",
    pid: child.pid,
    netProxyUrl: tlsProxyUrlValue,
    startedAt,
    command,
    cgroup,
  });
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
      stopHostTlsHelper(name, config);
      rotateBoxLogs(name, config);
      repairUpperPermissions(config);
      autoLockContainer(name, config);
      cleanupDesktopHost(name);
      void runExitTriggersOnce(name, config, child.pid);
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
  const config = readConfig(name) ?? undefined;
  if (runtime.backend === "microvm" || (!runtime.backend && isMicroVmConfig(config))) {
    await stopMicroVm(name, config, timeoutMs);
    stopHostTlsHelper(name, config);
    const next = readRuntime(name);
    writeRuntime(name, {
      ...next,
      status: "exited",
      pid: undefined,
      backend: "microvm",
      vmSocket: undefined,
      exitedAt: next.exitedAt ?? new Date().toISOString(),
      exitCode: next.exitCode ?? null,
      cgroup: undefined,
    });
    cleanupDesktopHost(name);
    if (config) {
      rotateBoxLogs(name, config);
      repairUpperPermissions(config);
      autoLockContainer(name, config);
      await runExitTriggersOnce(name, config, runtime.pid);
      await runTriggers(name, "stop", config);
    }
    return { stopped: true };
  }
  const pid = runtime.pid;
  const netPid = runtime.netPid;
  const netAuxPid = runtime.netAuxPid;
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
    if (netAuxPid) {
      try {
        process.kill(-netAuxPid, sig);
      } catch {
        try {
          process.kill(netAuxPid, sig);
        } catch {
          /* already gone */
        }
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
    if (!isAlive(pid) && !isAlive(netPid) && !isAlive(netAuxPid)) break;
    await Bun.sleep(100);
  }
  if (isAlive(pid) || isAlive(netPid) || isAlive(netAuxPid)) sendSignal("SIGKILL");
  killCgroup(runtime.cgroup);
  // Wait briefly for the child/supervisor exit handler to finalize runtime
  // state and fire the exit trigger while the runtime pid is still intact;
  // otherwise the handler would observe pid=undefined and skip it.
  const exitedChild = children.get(name);
  if (exitedChild && exitedChild.exitCode === null && exitedChild.signalCode === null) {
    await new Promise<void>((resolve) => {
      let settled = false;
      const done = () => {
        if (settled) return;
        settled = true;
        resolve();
      };
      exitedChild.once("exit", done);
      const timer = setTimeout(done, Math.min(Math.max(timeoutMs, 500), 1500));
      try {
        (timer as unknown as { unref?: () => void }).unref?.();
      } catch {
        /* ignore */
      }
    });
  }
  if (runtime.netBackend || runtime.netBackend === "veth" || netPid || netAuxPid) {
    closeRelays(vethRelays.get(name));
    vethRelays.delete(name);
    if (runtime.netBackend === "veth") teardownVethHelper(name);
    if (config) {
      try {
        unlinkSync(shortNetSocket(name, "slirp"));
      } catch {
        /* ignore */
      }
    }
    await stopDnsServer(name);
    cleanupManagedFiles(name, config);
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
    netAuxPid: undefined,
    netBackend: undefined,
    netProxyUrl: undefined,
    exitedAt: next.exitedAt ?? new Date().toISOString(),
    // Preserve an exit code already recorded by the finalize path (e.g. the
    // command exited just before stop) instead of blanking it.
    exitCode: next.exitCode ?? null,
    cgroup: undefined,
  });
  stopHostTlsHelper(name, config);
  cleanupDesktopHost(name);
  if (config) {
    rotateBoxLogs(name, config);
    repairUpperPermissions(config);
    autoLockContainer(name, config);
    await runExitTriggersOnce(name, config, pid);
    await runTriggers(name, "stop", config);
  }
  return { stopped: true };
}

export function readLogs(name: string, lines = 200): LogsResult {
  const p = (() => { const c = readConfig(name); return boxPaths(name, c?.storagePath, c?.ramDisk); })();
  if (!existsSync(p.log)) return { content: "", path: p.log };
  const text = readFileSync(p.log, "utf8");
  const all = text.split("\n");
  return { content: all.slice(-Math.max(1, lines)).join("\n"), path: p.log };
}

export function clearLogs(name: string): void {
  const p = (() => { const c = readConfig(name); return boxPaths(name, c?.storagePath, c?.ramDisk); })();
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
  console.error(`[execManagedBox] enter ${name} t=${Date.now()}`);
  let prep: PreparedManagedNetwork;
  try {
    prep = await prepareManagedNetwork(name, config, command, true);
    console.error(`[execManagedBox] prepared t=${Date.now()}`);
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
    let child: ChildProcess | undefined;
    let auxChild: ChildProcess | undefined;
    let vethSetupDone = false;
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    let finished = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const cleanup = async () => {
      if (finished) return;
      finished = true;
      if (timer) clearTimeout(timer);
      if (child?.pid) {
        try {
          process.kill(-child.pid, "SIGKILL");
        } catch {
          try {
            child.kill("SIGKILL");
          } catch {
            /* ignore */
          }
        }
      }
      if (auxChild?.pid) {
        try {
          process.kill(-auxChild.pid, "SIGKILL");
        } catch {
          try {
            auxChild.kill("SIGKILL");
          } catch {
            /* ignore */
          }
        }
      }
      if (vethSetupDone && (prep.veth || prep.tap)) {
        vethSetupDone = false;
        const nh = prep.veth ?? prep.tap!;
        try {
          spawnSync(nh.helper, nh.teardownArgs, {
            encoding: "utf8",
            timeout: 10000,
            env: { PATH: process.env.PATH || "/usr/bin:/bin" },
          });
        } catch {
          /* ignore */
        }
      }
      if (prep.slirp) {
        try {
          unlinkSync(prep.slirp.apiSock);
        } catch {
          /* ignore */
        }
      }
      await stopDnsServer(name);
      cleanupManagedFiles(name, config);
    };
    const fail = (message: string) => {
      if (finished) return;
      stderr += message;
      void cleanup().then(() => resolve({ exitCode: null, stdout, stderr, timedOut }));
    };
    try {
      if (prep.pasta) {
        child = spawn(prep.pasta.bin, prep.pasta.args, {
          detached: true,
          stdio: ["ignore", "pipe", "pipe"],
          env: { ...process.env, ...env },
        });
      } else {
        child = spawn(prep.agentCommand[0], prep.agentCommand.slice(1), {
          detached: true,
          stdio: ["ignore", "pipe", "pipe"],
          env: { ...process.env, ...env },
        });
      }
    } catch (error) {
      fail(String(error));
      return;
    }
    if (!child.pid) {
      fail("Failed to spawn network process");
      return;
    }
    child.stdout?.on("data", (d) => {
      stdout += String(d);
      if (stdout.length > 1024 * 1024) stdout = stdout.slice(-1024 * 1024);
    });
    child.stderr?.on("data", (d) => {
      stderr += String(d);
      if (stderr.length > 1024 * 1024) stderr = stderr.slice(-1024 * 1024);
    });
    timer = setTimeout(() => {
      timedOut = true;
      if (child?.pid) {
        try {
          process.kill(-child.pid, "SIGKILL");
        } catch {
          try {
            child.kill("SIGKILL");
          } catch {
            /* ignore */
          }
        }
      }
      if (auxChild?.pid) {
        try {
          auxChild.kill("SIGKILL");
        } catch {
          /* ignore */
        }
      }
    }, timeoutMs);
    child.on("error", (err) => {
      if (finished) return;
      stderr += String(err);
      void cleanup().then(() => resolve({ exitCode: null, stdout, stderr, timedOut }));
    });
    child.on("close", (code) => {
      void cleanup().then(() => resolve({ exitCode: code, stdout, stderr, timedOut }));
    });
    if (prep.slirp || prep.veth) {
      void (async () => {
        const supPid = child!.pid!;
        if (prep.slirp) {
          const slirpArgs = buildSlirpArgs(prep.identity, supPid, prep.slirp.apiSock);
          auxChild = spawn(prep.slirp.bin, slirpArgs, {
            detached: true,
            stdio: ["ignore", "ignore", "ignore"],
            env: { ...process.env, ...env },
          });
          if (!auxChild.pid) {
            fail("Failed to spawn slirp4netns");
            return;
          }
          const apiReady = await waitForPath(prep.slirp.apiSock, 5000, () => child!.exitCode === null);
          if (finished) return;
          if (!apiReady) {
            fail("slirp4netns API socket did not appear");
            return;
          }
          try {
            await addSlirpPortForwards(prep.slirp.apiSock, prep.backendPorts, prep.identity.ip);
          } catch (error) {
            if (!finished) {
              fail(`slirp4netns port forward failed: ${error instanceof Error ? error.message : String(error)}`);
            }
          }
        } else if (prep.veth) {
          const res = spawnSync(prep.veth.helper, prep.veth.setupArgs(supPid), {
            encoding: "utf8",
            timeout: 15000,
            env: { PATH: process.env.PATH || "/usr/bin:/bin" },
          });
          if (finished) return;
          if (res.error || res.status !== 0) {
            fail(
              `veth helper setup failed: ${(res.stderr || res.stdout || String(res.error ?? "unknown error")).trim()}`,
            );
            return;
          }
          vethSetupDone = true;
        }
      })().catch((error) => {
        if (!finished) fail(String(error));
      });
    }
  });
}

export async function execBox(
  config: BoxConfig,
  command: string,
  timeoutMs = 30000,
  env: Record<string, string> = {},
): Promise<ExecResult> {
  requireContainerUnlocked(config.name, config, "running commands");
  if (isMicroVmConfig(config)) {
    const prep = await prepareMicroVmRun(config.name, config);
    try {
      return await runMicroVmOneShot(
        config.name,
        config,
        command,
        timeoutMs,
        { ...prep.env, ...env },
        {
          tlsGuestDir: prep.tlsGuestDir,
          ioDir: prep.ioDir,
          guestSetup: prep.guestSetup,
          ports: prep.ports,
          privilegedRelays: prep.privilegedRelays,
          audioPort: prep.audioPort,
        },
      );
    } finally {
      if (prep.tlsStarted) stopHostTlsHelper(config.name, config);
    }
  }
  const hadDesktop = Boolean(getActiveDesktop(config.name));
  if (!hadDesktop) await prepareDesktopHost(config.name, config);
  try {
    if (config.network.mode === "managed") {
      return await execManagedBox(config, command, timeoutMs, env);
    }
    const p = boxPaths(config.name, config.storagePath, config.ramDisk);
    let tlsProxyUrlValue: string | undefined;
    let ephemeralTls = false;
    if (browserTlsEnabled(config) && config.network.mode !== "isolated" && !tlsHelpers.has(config.name)) {
      const tls = await startHostTlsHelper(config.name, config, p.log);
      tlsProxyUrlValue = tls?.url || undefined;
      ephemeralTls = true;
    }
    const seccompFd = config.security.seccomp
      ? openSync(ensureSeccompFile(config.name, config, Boolean(staticSupervisorWrap(config, command))), "r")
      : undefined;
    let args: string[];
    try {
      args = buildBwrapArgs(config, command, seccompFd !== undefined ? 3 : undefined, {
        tlsProxyUrl: tlsProxyUrlValue,
      });
    } catch (error) {
      if (ephemeralTls) stopHostTlsHelper(config.name, config);
      if (seccompFd !== undefined) closeSync(seccompFd);
      throw error;
    }
    const bwrapSpec = bwrapCommand(config, args);
    try {
      return await runCollect(
        bwrapSpec.bin,
        bwrapSpec.args,
        { ...process.env, ...env } as Record<string, string>,
        timeoutMs,
        seccompFd !== undefined ? [seccompFd] : [],
      );
    } finally {
      if (seccompFd !== undefined) closeSync(seccompFd);
      if (ephemeralTls) stopHostTlsHelper(config.name, config);
    }
  } finally {
    if (!hadDesktop) cleanupDesktopHost(config.name);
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

/**
 * Confidential boxes run a dumpable sandbox-init supervisor (comm "sandbox-init")
 * as the namespace entry point for nsenter; fall back to the leaf PID otherwise.
 */
export function findNamespaceEntryPid(rootPid: number): number | null {
  try {
    process.kill(rootPid, 0);
  } catch {
    return null;
  }
  const queue = [rootPid];
  const seen = new Set<number>();
  while (queue.length > 0) {
    const pid = queue.shift()!;
    if (seen.has(pid)) continue;
    seen.add(pid);
    if (pid !== rootPid) {
      try {
        const comm = readFileSync(`/proc/${pid}/comm`, "utf8").trim();
        if (comm === "sandbox-init") return pid;
      } catch {
        /* exited */
      }
    }
    try {
      const raw = readFileSync(`/proc/${pid}/task/${pid}/children`, "utf8").trim();
      if (raw) {
        for (const child of raw.split(/\s+/)) {
          const n = Number(child);
          if (Number.isFinite(n) && n > 0) queue.push(n);
        }
      }
    } catch {
      /* exited */
    }
  }
  return findDescendantPid(rootPid);
}

async function waitForNamespaceEntryPid(rootPid: number, timeoutMs = 1500): Promise<number | null> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const target = findNamespaceEntryPid(rootPid);
    if (target) {
      try {
        const comm = readFileSync(`/proc/${target}/comm`, "utf8").trim();
        if (comm !== "bwrap") return target;
      } catch {
        /* exited */
      }
    }
    try {
      process.kill(rootPid, 0);
    } catch {
      return null;
    }
    await Bun.sleep(25);
  }
  return findNamespaceEntryPid(rootPid);
}

function runningBoxWorkingDir(config: BoxConfig): { wd: string; prefix: string } {
  const cwd = config.workingDir && existsSync(config.workingDir) ? config.workingDir : sandboxHome(config);
  const user = resolveBoxUser(config);
  if (user.enabled || !existsSync(cwd)) {
    return { wd: "/", prefix: `cd ${shellQuote(cwd)} || exit 1; ` };
  }
  return { wd: cwd, prefix: "" };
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

export async function buildRunningBoxCommand(
  config: BoxConfig,
  rootPid: number,
  command: string,
): Promise<{ target: number; args: string[]; env: Record<string, string> } | null> {
  const target = await waitForNamespaceEntryPid(rootPid);
  if (!target) return null;
  const workdir = runningBoxWorkingDir(config);
  const inner = sandboxInnerCommand(config, `${workdir.prefix}${command}`);
  const args = [
    "-t",
    String(target),
    "-U",
    "-C",
    "-m",
    "-u",
    "-i",
    ...(config.network.mode === "host" ? [] : ["-n"]),
    "-p",
    "--preserve-credentials",
    `--wd=${workdir.wd}`,
    "--",
    ...inner,
  ];
  return { target, args, env: boxEnv(config, undefined, readRuntime(config.name).netProxyUrl) };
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
  if (activeIsMicroVm(config)) {
    const rt = readRuntime(config.name);
    return execInMicroVm(config.name, config, command, timeoutMs, microVmEnv(config, rt.netProxyUrl, rt.audioPort));
  }
  const target = await waitForNamespaceEntryPid(rootPid);
  if (!target) {
    return {
      exitCode: null,
      stdout: "",
      stderr: `Sandbox process ${rootPid} is not running`,
      timedOut: false,
    };
  }
  const workdir = runningBoxWorkingDir(config);
  const inner = sandboxInnerCommand(config, `${workdir.prefix}${command}`);
  const args = [
    "-t",
    String(target),
    "-U",
    "-C",
    "-m",
    "-u",
    "-i",
    ...(config.network.mode === "host" ? [] : ["-n"]),
    "-p",
    "--preserve-credentials",
    `--wd=${workdir.wd}`,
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
  if (activeIsMicroVm(config)) {
    const res = await spawnInMicroVm(name, config, command, microVmEnv(config, runtime.netProxyUrl, runtime.audioPort));
    return { mode: "spawned", pid: res.pid, startedAt: res.startedAt };
  }
  const target = await waitForNamespaceEntryPid(runtime.pid);
  if (!target) throw new RpcError("NOT_RUNNING", `Box "${name}" has no live sandbox process`);
  const p = boxPaths(name, config.storagePath, config.ramDisk);
  ensureDir(p.root);
  const startedAt = new Date().toISOString();
  appendFileSync(p.log, `\n=== ${startedAt} exec: ${command} ===\n`);
  const workdir = runningBoxWorkingDir(config);
  const inner = sandboxInnerCommand(config, `${workdir.prefix}${command}`);
  const args = [
    "-t",
    String(target),
    "-U",
    "-C",
    "-m",
    "-u",
    "-i",
    ...(config.network.mode === "host" ? [] : ["-n"]),
    "-p",
    "--preserve-credentials",
    `--wd=${workdir.wd}`,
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
    const p = boxPaths(name, config.storagePath, config.ramDisk);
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

export function resetBoxDnsStats(name: string) {
  const config = readConfig(name);
  if (!config) throw new RpcError("NOT_FOUND", `Box "${name}" not found`);
  const p = boxPaths(name, config.storagePath, config.ramDisk);
  return resetDnsStats(name, path.join(p.root, "dns-stats.json"));
}

export function networkStatus(config: BoxConfig): NetworkStatus {
  const runtime = readRuntime(config.name);
  const requested: NetworkBackend = config.network.backend ?? "auto";
  const runningBackend =
    runtime.status === "running" && runtime.netBackend ? (runtime.netBackend as ActiveNetworkBackend) : null;
  const detected = config.network.mode === "managed" ? detectManagedBackendSafe(config.network) : null;
  const backend = config.network.mode === "managed" ? (runningBackend ?? detected) : null;
  const identityBackend: ActiveNetworkBackend = runningBackend ?? detected ?? "pasta";
  let udpProxy: "socks5" | "none" = "none";
  if (
    config.network.proxy &&
    (config.network.proxyMode === "transparent" || config.network.proxyMode === "both")
  ) {
    try {
      if (parseProxyUrl(config.network.proxy).kind === "socks5") udpProxy = "socks5";
    } catch {
      /* invalid proxy is reported on start */
    }
  }
  const status: NetworkStatus = {
    name: config.name,
    mode: config.network.mode,
    running: runtime.status === "running",
    backend,
    backendRequested: requested,
    proxyMode: config.network.proxyMode,
    proxy: config.network.proxy,
    udpProxy,
    dns: config.network.dns,
    rules: config.network.rules,
    ports: config.network.ports,
  };
  if (config.isolation?.backend === "microvm") {
    if (config.network.mode !== "isolated") {
      status.identity = {
        ipWithPrefix: "10.0.2.15/24",
        ip: "10.0.2.15",
        gateway: "10.0.2.2",
        mac: config.network.staticMac?.trim() || "52:54:00:12:34:56",
      };
    }
    return status;
  }
  if (config.network.mode === "managed") {
    try {
      const identity = deriveNetworkIdentity(config.name, config.network, identityBackend);
      status.identity = {
        ipWithPrefix: identity.ipWithPrefix,
        ip: identity.ip,
        gateway: identity.gateway,
        mac: identity.mac,
        ...(identity.ipv6WithPrefix
          ? { ipv6WithPrefix: identity.ipv6WithPrefix, ipv6: identity.ipv6, gateway6: identity.gateway6 }
          : {}),
      };
    } catch {
      /* invalid config is reported on start */
    }
    const p = boxPaths(config.name, config.storagePath, config.ramDisk);
    status.dnsStats = getDnsStats(config.name, path.join(p.root, "dns-stats.json"));
    if (runtime.status === "running" && runtime.pid) {
      const parts: string[] = [];
      for (const table of [
        "inet sandbox",
        "ip sandbox_nat",
        "ip6 sandbox_nat6",
        "ip sandbox_udp",
        "ip6 sandbox_udp6",
      ]) {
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
  const upper = (() => {
    const c = readConfig(name);
    return boxPaths(name, c?.storagePath, c?.ramDisk, usesProtectedContainer(c?.encryption));
  })().upper;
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
