import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  accessSync,
  appendFileSync,
  chmodSync,
  closeSync,
  constants as fsConstants,
  existsSync,
  ftruncateSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  readdirSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import type {
  BoxConfig,
  ChangeEntry,
  ChangesResult,
  CommitResult,
  ExecResult,
  MicroVmStatus,
  PtyEvent,
  SnapshotFileEntry,
  SnapshotInfo,
} from "@sandbox/shared";
import { DEFAULT_SECRET_MASK_PATHS } from "@sandbox/shared";
import { boxPaths, configDir, dataDir, runtimeDir } from "./paths";
import { readRuntime, writeRuntime, RpcError } from "./store";
import { rotateBoxLogs } from "./logs";
import { killCgroup, removeCgroup, setupCgroup } from "./cgroup";
import { runExitTriggersOnce, runTriggers } from "./triggers";
import { autoLockContainer } from "./container";
import { cleanupDesktopHost } from "./desktop";
import { ensureAuditLib } from "./auditlib";
import { buildSpoofModel, ensureSpoofingTree, spoofTcpSysctls, spoofingMaskPaths } from "./spoofing";
import { browserTlsEnabled } from "./tls";
import { resolveBoxUser } from "./user";
import { deriveNetworkIdentity } from "./netns";
import {
  allocateUnprivilegedPort,
  findPrivHelper,
  isLoopbackHost,
  needsPrivilegedRelay,
  startPrivilegedRelays,
  type PrivilegedRelaySpec,
  type RelayHandle,
} from "./privileged";

const VM_AGENT_SRC = fileURLToPath(new URL("../native/sandbox-vm-init.c", import.meta.url));
const VM_AGENT_BIN = fileURLToPath(new URL("../bin/sandbox-vm-init", import.meta.url));
const VM_LAUNCHER_SRC = fileURLToPath(new URL("../native/sandbox-launcher.c", import.meta.url));
const VM_LAUNCHER_BIN = fileURLToPath(new URL("../bin/sandbox-launcher", import.meta.url));
const VM_TSCFREQ_SRC = fileURLToPath(new URL("../native/sandbox-tscfreq.c", import.meta.url));
const VM_TSCFREQ_BIN = fileURLToPath(new URL("../bin/sandbox-tscfreq", import.meta.url));
const VM_DNS_SRC = fileURLToPath(new URL("../native/sandbox-vm-dns.c", import.meta.url));
const VM_DNS_BIN = fileURLToPath(new URL("../bin/sandbox-vm-dns", import.meta.url));
const VM_TLSRELAY_SRC = fileURLToPath(new URL("../native/sandbox-vm-tlsrelay.c", import.meta.url));
const VM_TLSRELAY_BIN = fileURLToPath(new URL("../bin/sandbox-vm-tlsrelay", import.meta.url));

function ensureDir(dir: string): void {
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
}

function expandHome(input: string): string {
  const home = process.env.HOME || os.homedir() || "/home";
  const raw = input.trim();
  if (raw === "~") return home;
  if (raw.startsWith("~/")) return path.join(home, raw.slice(1));
  return raw;
}

function shellPathExists(file: string): boolean {
  try {
    return existsSync(file);
  } catch {
    return false;
  }
}

function b64(value: string): string {
  return Buffer.from(value, "utf8").toString("base64");
}

function b64List(values: string[]): string {
  return b64(values.join("\0"));
}

function b64Env(env: Record<string, string>): string {
  return b64(
    Object.entries(env)
      .map(([k, v]) => `${k}=${v}`)
      .join("\0"),
  );
}

/* ------------------------------------------------------------------ */
/* discovery / status                                                  */
/* ------------------------------------------------------------------ */

export function findQemu(): string | null {
  const override = process.env.SANDBOX_QEMU?.trim();
  if (override) {
    if (override.includes("/")) return existsSync(override) ? override : null;
    try {
      return Bun.which(override) || null;
    } catch {
      return null;
    }
  }
  if (process.arch !== "x64" && process.arch !== "arm64") return null;
  const names = process.arch === "arm64" ? ["qemu-system-aarch64"] : ["qemu-system-x86_64"];
  for (const name of names) {
    try {
      const found = Bun.which(name);
      if (found) return found;
    } catch {
      /* ignore */
    }
  }
  return null;
}

export function kvmAvailable(): boolean {
  if (process.platform !== "linux") return false;
  try {
    accessSync("/dev/kvm", fsConstants.R_OK | fsConstants.W_OK);
    return true;
  } catch {
    return false;
  }
}

function modulesDirForKernel(kernelPath: string): string | null {
  const dir = path.dirname(kernelPath);
  const base = path.basename(dir);
  if (existsSync(path.join(dir, "modules.dep"))) return dir;
  // Common layout: /usr/lib/modules/<release>/vmlinuz or /boot/vmlinuz-<release>
  const candidates = [
    `/usr/lib/modules/${base}`,
    `/lib/modules/${base}`,
  ];
  for (const c of candidates) if (existsSync(path.join(c, "modules.dep"))) return c;
  const m = /^vmlinuz-(.+)$/.exec(path.basename(kernelPath));
  if (m) {
    for (const c of [`/usr/lib/modules/${m[1]}`, `/lib/modules/${m[1]}`]) {
      if (existsSync(path.join(c, "modules.dep"))) return c;
    }
  }
  return null;
}

export function resolveVmKernel(config?: BoxConfig): { kernel: string; modulesDir: string | null } {
  const configured = config?.isolation.microvm.kernel?.trim();
  const override = configured || process.env.SANDBOX_VM_KERNEL?.trim();
  if (override) {
    const kernel = path.resolve(expandHome(override));
    if (!existsSync(kernel)) {
      throw new RpcError("MICROVM_KERNEL", `microVM kernel image not found: ${kernel}`);
    }
    const envModules = process.env.SANDBOX_VM_MODULES?.trim();
    const modulesDir = envModules ? path.resolve(expandHome(envModules)) : modulesDirForKernel(kernel);
    return { kernel, modulesDir };
  }
  const release = os.release();
  const candidates = [
    `/usr/lib/modules/${release}/vmlinuz`,
    `/lib/modules/${release}/vmlinuz`,
  ];
  for (const candidate of candidates) {
    if (existsSync(candidate)) return { kernel: candidate, modulesDir: modulesDirForKernel(candidate) };
  }
  // Fall back to any installed kernel image, newest first.
  const roots = ["/usr/lib/modules", "/lib/modules"];
  const found: Array<{ kernel: string; mtime: number }> = [];
  for (const root of roots) {
    if (!existsSync(root)) continue;
    try {
      for (const entry of readdirSync(root, { withFileTypes: true })) {
        if (!entry.isDirectory()) continue;
        const candidate = path.join(root, entry.name, "vmlinuz");
        if (existsSync(candidate)) {
          try {
            found.push({ kernel: candidate, mtime: statSync(candidate).mtimeMs });
          } catch {
            /* ignore */
          }
        }
      }
    } catch {
      /* ignore */
    }
  }
  found.sort((a, b) => b.mtime - a.mtime);
  if (found.length > 0) {
    return { kernel: found[0].kernel, modulesDir: modulesDirForKernel(found[0].kernel) };
  }
  throw new RpcError(
    "MICROVM_KERNEL",
    "No guest kernel image found (looked for /usr/lib/modules/<release>/vmlinuz; install a Linux kernel package or set SANDBOX_VM_KERNEL / isolation.microvm.kernel)",
  );
}

export function ensureVmAgentBin(): string {
  try {
    if (!existsSync(VM_AGENT_SRC)) throw new RpcError("MICROVM_AGENT", "sandbox-vm-init.c is missing");
    const srcStat = statSync(VM_AGENT_SRC);
    if (existsSync(VM_AGENT_BIN)) {
      const binStat = statSync(VM_AGENT_BIN);
      if (binStat.mtimeMs >= srcStat.mtimeMs && binStat.size > 0) return VM_AGENT_BIN;
    }
    ensureDir(path.dirname(VM_AGENT_BIN));
    const tmp = `${VM_AGENT_BIN}.tmp-${process.pid}`;
    const res = spawnSync("gcc", ["-static", "-O2", "-o", tmp, VM_AGENT_SRC], { encoding: "utf8", timeout: 60000 });
    if (res.error || res.status !== 0 || !existsSync(tmp)) {
      try {
        unlinkSync(tmp);
      } catch {
        /* ignore */
      }
      throw new RpcError(
        "MICROVM_AGENT",
        `Failed to build static microVM init agent (gcc with static libc is required): ${(res.stderr || res.stdout || String(res.error ?? "unknown error")).trim()}`,
      );
    }
    chmodSync(tmp, 0o755);
    renameSync(tmp, VM_AGENT_BIN);
    return VM_AGENT_BIN;
  } catch (error) {
    if (error instanceof RpcError) throw error;
    throw new RpcError("MICROVM_AGENT", error instanceof Error ? error.message : String(error));
  }
}

function ensureVmLauncherBin(): string | null {
  try {
    if (!existsSync(VM_LAUNCHER_SRC)) return existsSync(VM_LAUNCHER_BIN) ? VM_LAUNCHER_BIN : null;
    if (existsSync(VM_LAUNCHER_BIN) && statSync(VM_LAUNCHER_BIN).mtimeMs >= statSync(VM_LAUNCHER_SRC).mtimeMs) {
      return VM_LAUNCHER_BIN;
    }
    ensureDir(path.dirname(VM_LAUNCHER_BIN));
    const tmp = `${VM_LAUNCHER_BIN}.tmp-${process.pid}`;
    const res = spawnSync("gcc", ["-O2", "-o", tmp, VM_LAUNCHER_SRC], { encoding: "utf8", timeout: 60000 });
    if (res.error || res.status !== 0 || !existsSync(tmp)) {
      try {
        unlinkSync(tmp);
      } catch {
        /* ignore */
      }
      return existsSync(VM_LAUNCHER_BIN) ? VM_LAUNCHER_BIN : null;
    }
    chmodSync(tmp, 0o755);
    renameSync(tmp, VM_LAUNCHER_BIN);
    return VM_LAUNCHER_BIN;
  } catch {
    return existsSync(VM_LAUNCHER_BIN) ? VM_LAUNCHER_BIN : null;
  }
}

function ensureTscFreqBin(): string | null {
  try {
    if (!existsSync(VM_TSCFREQ_SRC)) return existsSync(VM_TSCFREQ_BIN) ? VM_TSCFREQ_BIN : null;
    if (existsSync(VM_TSCFREQ_BIN) && statSync(VM_TSCFREQ_BIN).mtimeMs >= statSync(VM_TSCFREQ_SRC).mtimeMs) {
      return VM_TSCFREQ_BIN;
    }
    ensureDir(path.dirname(VM_TSCFREQ_BIN));
    const tmp = `${VM_TSCFREQ_BIN}.tmp-${process.pid}`;
    const res = spawnSync("gcc", ["-O2", "-o", tmp, VM_TSCFREQ_SRC], { encoding: "utf8", timeout: 60000 });
    if (res.error || res.status !== 0 || !existsSync(tmp)) {
      try {
        unlinkSync(tmp);
      } catch {
        /* ignore */
      }
      return existsSync(VM_TSCFREQ_BIN) ? VM_TSCFREQ_BIN : null;
    }
    chmodSync(tmp, 0o755);
    renameSync(tmp, VM_TSCFREQ_BIN);
    return VM_TSCFREQ_BIN;
  } catch {
    return existsSync(VM_TSCFREQ_BIN) ? VM_TSCFREQ_BIN : null;
  }
}

function ensureStaticVmHelper(src: string, bin: string): string | null {
  try {
    if (!existsSync(src)) return existsSync(bin) ? bin : null;
    if (existsSync(bin) && statSync(bin).mtimeMs >= statSync(src).mtimeMs && statSync(bin).size > 0) {
      return bin;
    }
    ensureDir(path.dirname(bin));
    const tmp = `${bin}.tmp-${process.pid}`;
    const res = spawnSync("gcc", ["-static", "-O2", "-o", tmp, src], { encoding: "utf8", timeout: 60000 });
    if (res.error || res.status !== 0 || !existsSync(tmp)) {
      try {
        unlinkSync(tmp);
      } catch {
        /* ignore */
      }
      return existsSync(bin) ? bin : null;
    }
    chmodSync(tmp, 0o755);
    renameSync(tmp, bin);
    return bin;
  } catch {
    return existsSync(bin) ? bin : null;
  }
}

let cachedHostTscKhz: number | null = null;
function hostTscKhz(): number {
  if (cachedHostTscKhz !== null) return cachedHostTscKhz;
  const bin = ensureTscFreqBin();
  if (bin) {
    const res = spawnSync(bin, [], { encoding: "utf8", timeout: 5000 });
    const value = Number((res.stdout || "").trim());
    if (res.status === 0 && Number.isFinite(value) && value > 0) {
      cachedHostTscKhz = Math.round(value);
      return cachedHostTscKhz;
    }
  }
  cachedHostTscKhz = 0;
  return 0;
}

export function microVmStatus(): MicroVmStatus {
  let qemu: string | null = null;
  try {
    qemu = findQemu();
  } catch {
    qemu = null;
  }
  const kvm = kvmAvailable();
  let kernel: string | null = null;
  let modulesDir: string | null = null;
  let kernelError = "";
  try {
    const resolved = resolveVmKernel();
    kernel = resolved.kernel;
    modulesDir = resolved.modulesDir;
  } catch (error) {
    kernelError = error instanceof Error ? error.message : String(error);
  }
  let agent: string | null = null;
  let agentError = "";
  try {
    agent = ensureVmAgentBin();
  } catch (error) {
    agentError = error instanceof Error ? error.message : String(error);
  }
  const available = Boolean(qemu && kvm && kernel && agent);
  const problems: string[] = [];
  if (!qemu) problems.push("qemu-system-x86_64 not found (install QEMU or set SANDBOX_QEMU)");
  if (!kvm) problems.push("/dev/kvm is not available for the current user (KVM/hardware virtualization required)");
  if (!kernel) problems.push(kernelError || "guest kernel image not found");
  if (!agent) problems.push(agentError || "microVM init agent not built");
  const message = available
    ? `microVM backend available (${qemu}, KVM, kernel ${kernel}${modulesDir ? `, modules ${modulesDir}` : ", no modules dir"})`
    : problems.join("; ");
  return { available, qemu, kvm, kernel, modulesDir, agent, message };
}

/* ------------------------------------------------------------------ */
/* initramfs                                                           */
/* ------------------------------------------------------------------ */

interface CpioEntry {
  name: string;
  mode: number;
  data: Buffer;
}

function cpioPad(len: number): Buffer {
  const rem = len % 4;
  return rem === 0 ? Buffer.alloc(0) : Buffer.alloc(4 - rem, 0);
}

function buildCpio(entries: CpioEntry[]): Buffer {
  const chunks: Buffer[] = [];
  let ino = 1;
  for (const entry of entries) {
    const nameBuf = Buffer.from(`${entry.name}\0`, "utf8");
    const fields = [
      ino++,
      entry.mode,
      0,
      0,
      (entry.mode & 0o170000) === 0o040000 ? 2 : 1,
      0,
      entry.data.length,
      0,
      0,
      0,
      0,
      nameBuf.length,
      0,
    ];
    const header = Buffer.from(
      "070701" + fields.map((n) => (n >>> 0).toString(16).padStart(8, "0")).join(""),
      "ascii",
    );
    chunks.push(header, nameBuf, cpioPad(header.length + nameBuf.length));
    if (entry.data.length > 0) {
      chunks.push(entry.data, cpioPad(entry.data.length));
    }
  }
  const trailerName = Buffer.from("TRAILER!!!\0", "utf8");
  const trailerFields = [ino++, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, trailerName.length, 0];
  const trailerHeader = Buffer.from(
    "070701" + trailerFields.map((n) => (n >>> 0).toString(16).padStart(8, "0")).join(""),
    "ascii",
  );
  chunks.push(trailerHeader, trailerName, cpioPad(trailerHeader.length + trailerName.length));
  // Pad archive to 512 bytes.
  const total = chunks.reduce((sum, b) => sum + b.length, 0);
  if (total % 512 !== 0) chunks.push(Buffer.alloc(512 - (total % 512), 0));
  return Buffer.concat(chunks);
}

function parseModulesDep(modulesDir: string): Map<string, string[]> {
  const map = new Map<string, string[]>();
  const depFile = path.join(modulesDir, "modules.dep");
  if (!existsSync(depFile)) return map;
  for (const line of readFileSync(depFile, "utf8").split("\n")) {
    const idx = line.indexOf(":");
    if (idx < 0) continue;
    const mod = line.slice(0, idx).trim();
    const deps = line
      .slice(idx + 1)
      .trim()
      .split(/\s+/)
      .filter(Boolean);
    if (mod) map.set(mod, deps);
  }
  return map;
}

function moduleBuiltin(modulesDir: string, name: string): boolean {
  const builtin = path.join(modulesDir, "modules.builtin");
  if (!existsSync(builtin)) return false;
  try {
    const text = readFileSync(builtin, "utf8");
    return text.split("\n").some((line) => line.endsWith(`/${name}`) || line === name);
  } catch {
    return false;
  }
}

function collectVmModules(modulesDir: string | null): Array<{ name: string; file: string; builtin: boolean }> {
  if (!modulesDir) return [];
  const deps = parseModulesDep(modulesDir);
  const keys = [...deps.keys()];
  const findKey = (basename: string): string | null => {
    const candidates = [`${basename}.zst`, `${basename}`];
    for (const key of keys) {
      const base = path.basename(key);
      if (candidates.includes(base)) return key;
    }
    return null;
  };
  const roots = [
    { base: "9p.ko", required: true },
    { base: "9pnet_virtio.ko", required: true },
    { base: "overlay.ko", required: true },
    { base: "virtio_mmio.ko", required: false },
    { base: "virtio_net.ko", required: false },
    // virtio-vsock transport (GUI/audio tunnels over vsock)
    { base: "vsock.ko", required: false },
    { base: "vmw_vsock_virtio_transport_common.ko", required: false },
    { base: "vmw_vsock_virtio_transport.ko", required: false },
    // Guest nftables (network rules/DNS/transparent TLS relay)
    { base: "nf_tables.ko", required: false },
    { base: "nf_conntrack.ko", required: false },
    { base: "nf_nat.ko", required: false },
    { base: "nft_ct.ko", required: false },
    { base: "nft_compat.ko", required: false },
    { base: "nft_limit.ko", required: false },
    { base: "nft_log.ko", required: false },
    { base: "nft_reject.ko", required: false },
    { base: "nft_reject_inet.ko", required: false },
    { base: "nft_chain_nat.ko", required: false },
    { base: "nft_redir.ko", required: false },
    { base: "nft_masq.ko", required: false },
    { base: "nft_nat.ko", required: false },
  ];
  const ordered: string[] = [];
  const seen = new Set<string>();
  const visit = (key: string) => {
    if (seen.has(key)) return;
    seen.add(key);
    for (const dep of deps.get(key) ?? []) visit(dep);
    ordered.push(key);
  };
  for (const root of roots) {
    const key = findKey(root.base);
    if (key) {
      visit(key);
    } else if (root.required && !moduleBuiltin(modulesDir, root.base)) {
      throw new RpcError(
        "MICROVM_MODULES",
        `Required kernel module ${root.base} not found in ${modulesDir} (need 9p, 9pnet_virtio and overlay support for the guest kernel)`,
      );
    }
  }
  return ordered.map((key) => {
    const file = path.join(modulesDir, key);
    const base = path.basename(key).replace(/\.zst$/, "");
    const zst = key.endsWith(".zst");
    return { name: base, file, builtin: !zst && !existsSync(file) };
  });
}

function ensureInitramfs(
  kernel: string,
  modulesDir: string | null,
  features: { net: boolean; vsock: boolean; tls: boolean },
): string {
  const agent = ensureVmAgentBin();
  const shim = ensureAuditLib();
  const launcher = ensureVmLauncherBin();
  const vmDns = features.net ? ensureStaticVmHelper(VM_DNS_SRC, VM_DNS_BIN) : null;
  const vmTlsRelay = features.tls ? ensureStaticVmHelper(VM_TLSRELAY_SRC, VM_TLSRELAY_BIN) : null;
  const modules = collectVmModules(modulesDir).filter((m) => {
    if (features.net) return true;
    // Without guest networking the nft stack and virtio_net are never used.
    return !/^(virtio_net|nf_tables|nf_conntrack|nf_nat|nft_|nft_nat)/.test(m.name);
  }).filter((m) => {
    if (features.vsock) return true;
    return !/^(vsock|vmw_vsock_)/.test(m.name);
  });
  const hash = createHash("sha256");
  hash.update("sandbox-vm-initramfs-v2\0");
  hash.update(kernel);
  try {
    const st = statSync(kernel);
    hash.update(`\0${st.size}:${st.mtimeMs}`);
  } catch {
    /* ignore */
  }
  try {
    const st = statSync(agent);
    hash.update(`\0agent:${st.size}:${st.mtimeMs}`);
  } catch {
    /* ignore */
  }
  if (shim) {
    try {
      const st = statSync(shim);
      hash.update(`\0shim:${st.size}:${st.mtimeMs}`);
    } catch {
      /* ignore */
    }
  }
  if (launcher) {
    try {
      const st = statSync(launcher);
      hash.update(`\0launcher:${st.size}:${st.mtimeMs}`);
    } catch {
      /* ignore */
    }
  }
  for (const helper of [vmDns, vmTlsRelay]) {
    if (!helper) continue;
    try {
      const st = statSync(helper);
      hash.update(`\0helper:${helper}:${st.size}:${st.mtimeMs}`);
    } catch {
      /* ignore */
    }
  }
  for (const m of modules) {
    hash.update(`\0${m.file}`);
    try {
      const st = statSync(m.file);
      hash.update(`:${st.size}:${st.mtimeMs}`);
    } catch {
      /* ignore */
    }
  }
  const cacheDir = path.join(dataDir(), "microvm");
  ensureDir(cacheDir);
  const outFile = path.join(cacheDir, `initramfs-${hash.digest("hex").slice(0, 20)}.cpio.zst`);
  if (existsSync(outFile) && statSync(outFile).size > 0) return outFile;

  const entries: CpioEntry[] = [
    { name: "dev", mode: 0o040755, data: Buffer.alloc(0) },
    { name: "etc", mode: 0o040755, data: Buffer.alloc(0) },
    { name: "proc", mode: 0o040755, data: Buffer.alloc(0) },
    { name: "sys", mode: 0o040755, data: Buffer.alloc(0) },
    { name: "tmp", mode: 0o041777, data: Buffer.alloc(0) },
    { name: "run", mode: 0o040755, data: Buffer.alloc(0) },
    { name: "mnt", mode: 0o040755, data: Buffer.alloc(0) },
    { name: "mods", mode: 0o040755, data: Buffer.alloc(0) },
    { name: "init", mode: 0o100755, data: readFileSync(agent) },
  ];
  if (shim && existsSync(shim)) {
    entries.push({ name: "libsandbox-audit.so", mode: 0o100755, data: readFileSync(shim) });
  }
  if (launcher && existsSync(launcher)) {
    entries.push({ name: "sandbox-launcher", mode: 0o100755, data: readFileSync(launcher) });
  }
  if (vmDns && existsSync(vmDns)) {
    entries.push({ name: "sandbox-vm-dns", mode: 0o100755, data: readFileSync(vmDns) });
  }
  if (vmTlsRelay && existsSync(vmTlsRelay)) {
    entries.push({ name: "sandbox-vm-tlsrelay", mode: 0o100755, data: readFileSync(vmTlsRelay) });
  }
  try {
    const conf = readFileSync("/etc/mke2fs.conf");
    entries.push({ name: "etc/mke2fs.conf", mode: 0o100644, data: conf });
    hash.update("\0mke2fs.conf");
  } catch {
    /* mke2fs uses built-in defaults */
  }
  const loadList: string[] = [];
  let idx = 0;
  for (const mod of modules) {
    if (!existsSync(mod.file)) continue;
    let data: Buffer;
    if (mod.file.endsWith(".zst")) {
      const res = spawnSync("zstd", ["-qdc", mod.file], { maxBuffer: 128 * 1024 * 1024 });
      if (res.error || res.status !== 0 || !res.stdout) {
        throw new RpcError(
          "MICROVM_MODULES",
          `Failed to decompress kernel module ${mod.file} with zstd: ${(res.stderr ? res.stderr.toString() : String(res.error ?? "unknown error")).trim()}`,
        );
      }
      data = res.stdout;
    } else {
      data = readFileSync(mod.file);
    }
    const fileName = `${String(idx++).padStart(2, "0")}-${mod.name}`;
    entries.push({ name: `mods/${fileName}`, mode: 0o100644, data });
    loadList.push(fileName);
  }
  entries.push({ name: "mods/load.list", mode: 0o100644, data: Buffer.from(loadList.join("\n") + "\n", "utf8") });
  const cpio = buildCpio(entries);
  // zstd decompresses ~3x faster than gzip on boot; the guest kernel has
  // CONFIG_RD_ZSTD=y. Compression runs once and is cached, so favor speed.
  let zst: Buffer | null = null;
  const zstTmp = `${outFile}.zsttmp-${process.pid}`;
  try {
    const res = spawnSync("zstd", ["-q", "-3", "-o", zstTmp, "-"], {
      input: cpio,
      maxBuffer: 64 * 1024 * 1024,
      encoding: "buffer",
    });
    if (res.status === 0 && existsSync(zstTmp)) {
      zst = readFileSync(zstTmp);
      unlinkSync(zstTmp);
    }
  } catch {
    /* fall back to gzip */
  }
  if (zst) {
    const tmp = `${outFile}.tmp-${process.pid}`;
    writeFileSync(tmp, zst, { mode: 0o600 });
    renameSync(tmp, outFile);
    return outFile;
  }
  const gz = gzipSync(cpio, { level: 9 });
  const gzPath = `${outFile.slice(0, -4)}.gz`;
  const tmp = `${gzPath}.tmp-${process.pid}`;
  writeFileSync(tmp, gz, { mode: 0o600 });
  renameSync(tmp, gzPath);
  return gzPath;
}

/* ------------------------------------------------------------------ */
/* paths / validation                                                  */
/* ------------------------------------------------------------------ */

function vmBaseDir(name: string, config: BoxConfig): string {
  const p = boxPaths(name, config.storagePath, config.ramDisk);
  return path.join(p.root, "microvm");
}

function vmSocketPath(name: string, suffix = ""): string {
  const safe = name.replace(/[^a-zA-Z0-9._-]/g, "_");
  const dir = runtimeDir();
  const candidate = path.join(dir, `vm-${safe}${suffix}.sock`);
  if (Buffer.byteLength(candidate, "utf8") < 100) return candidate;
  const fallbackDir = path.join("/tmp", `sandbox-vm-${process.getuid?.() ?? "u"}`);
  const hash = createHash("sha256").update(`${dir}\0${safe}`).digest("hex").slice(0, 8);
  return path.join(fallbackDir, `vm-${safe}-${hash}${suffix}.sock`);
}

function ensureRootDisk(
  name: string,
  config: BoxConfig,
  password?: string,
): { image: string; luks: boolean; secretFile: string | null; mkfsPending: boolean } | null {
  if (config.filesystem.mode !== "overlay") return null;
  const dir = vmBaseDir(name, config);
  ensureDir(dir);
  if (config.isolation.microvm.imageMode === "layered") {
    return ensureLayeredImages(name, config, password);
  }
  const image = path.join(dir, "root.img");
  if (existsSync(image) && statSync(image).size > 0) return { image, luks: false, secretFile: null, mkfsPending: false };
  const bytes = config.isolation.microvm.diskMb * 1024 * 1024;
  const fd = openSync(image, "w", 0o600);
  try {
    ftruncateSync(fd, bytes);
  } finally {
    closeSync(fd);
  }
  const res = spawnSync("mkfs.ext4", ["-q", "-F", image], { encoding: "utf8", timeout: 60000 });
  if (res.error || res.status !== 0) {
    try {
      unlinkSync(image);
    } catch {
      /* ignore */
    }
    throw new RpcError(
      "MICROVM_DISK",
      `Failed to create microVM ext4 disk image (mkfs.ext4/e2fsprogs required): ${(res.stderr || res.stdout || String(res.error ?? "unknown error")).trim()}`,
    );
  }
  return { image, luks: false, secretFile: null, mkfsPending: false };
}

/* ------------------------------------------------------------------ */
/* layered persistence (base + reflink CoW session)                    */
/* ------------------------------------------------------------------ */

const LUKS_MAGIC = Buffer.from([0x4c, 0x55, 0x4b, 0x53, 0xba, 0xbe]);

function isLuksImage(file: string): boolean {
  try {
    const fd = openSync(file, "r");
    try {
      const buf = Buffer.alloc(6);
      const read = readSync(fd, buf, 0, 6, 0);
      return read === 6 && buf.equals(LUKS_MAGIC);
    } finally {
      closeSync(fd);
    }
  } catch {
    return false;
  }
}

/** CoW clone of a disk image (reflink on btrfs/xfs; sparse copy fallback). */
function reflinkImage(src: string, dst: string): void {
  let res = spawnSync("cp", ["--reflink=always", src, dst], { encoding: "utf8" });
  if (res.status === 0 && existsSync(dst)) return;
  res = spawnSync("cp", ["--sparse=always", src, dst], { encoding: "utf8" });
  if (res.status !== 0 || !existsSync(dst)) {
    throw new RpcError(
      "MICROVM_DISK",
      `Failed to clone disk image ${src} -> ${dst}: ${(res.stderr || res.stdout || `cp exited ${res.status}`).trim()}`,
    );
  }
}

function luksFormatImage(image: string, password: string): void {
  const keyFile = `${image}.luks-key`;
  try {
    writeFileSync(keyFile, password, { mode: 0o600 });
    // LUKS1: some QEMU builds (block/luks) do not open LUKS2 headers.
    const res = spawnSync(
      "cryptsetup",
      [
        "luksFormat",
        "--type",
        "luks1",
        "--batch-mode",
        "--iter-time",
        "500",
        "--key-file",
        keyFile,
        image,
      ],
      { encoding: "utf8", timeout: 120000 },
    );
    if (res.status !== 0) {
      throw new RpcError(
        "MICROVM_DISK",
        `cryptsetup luksFormat failed: ${(res.stderr || res.stdout || `exited ${res.status}`).trim()}`,
      );
    }
  } finally {
    try {
      unlinkSync(keyFile);
    } catch {
      /* ignore */
    }
  }
}

function vmLuksSecretPath(name: string, config: BoxConfig): string {
  return path.join(vmBaseDir(name, config), ".luks-secret");
}

function ensureLayeredImages(
  name: string,
  config: BoxConfig,
  password?: string,
): { image: string; luks: boolean; secretFile: string | null; mkfsPending: boolean } {
  const dir = vmBaseDir(name, config);
  ensureDir(dir);
  const base = path.join(dir, "base.img");
  const session = path.join(dir, "session.img");
  const luksWanted = Boolean(config.encryption?.enabled);
  let mkfsPending = false;
  if (!existsSync(base)) {
    const bytes = config.isolation.microvm.diskMb * 1024 * 1024;
    const raw = `${base}.mkfs`;
    const fd = openSync(raw, "w", 0o600);
    try {
      ftruncateSync(fd, bytes);
    } finally {
      closeSync(fd);
    }
    if (luksWanted) {
      if (!password) {
        try {
          unlinkSync(raw);
        } catch {
          /* ignore */
        }
        throw new RpcError("PASSWORD_REQUIRED", "Layered microVM encryption requires the container password on first start");
      }
      // LUKS1: header at offset 0, encrypted payload behind it. The host
      // cannot write plaintext into the payload, so the guest formats the
      // disk on first boot (sandbox.mkfs=1) with the host mke2fs binary
      // exposed via the read-only 9p share.
      luksFormatImage(raw, password);
      renameSync(raw, base);
      mkfsPending = true;
      writeFileSync(path.join(dir, ".mkfs-pending"), "1\n", { mode: 0o600 });
    } else {
      const res = spawnSync("mkfs.ext4", ["-q", "-F", raw], { encoding: "utf8", timeout: 60000 });
      if (res.error || res.status !== 0) {
        try {
          unlinkSync(raw);
        } catch {
          /* ignore */
        }
        throw new RpcError(
          "MICROVM_DISK",
          `Failed to create microVM ext4 base image (mkfs.ext4 required): ${(res.stderr || res.stdout || String(res.error ?? "unknown error")).trim()}`,
        );
      }
      renameSync(raw, base);
    }
  }
  const luks = isLuksImage(base);
  if (luks !== luksWanted) {
    throw new RpcError(
      "MICROVM_DISK",
      luks
        ? `base.img is LUKS-encrypted but box encryption is disabled; enable encryption or remove the image`
        : `box encryption is enabled but base.img is not LUKS; disable encryption or recreate the base image`,
    );
  }
  if (luks && existsSync(path.join(dir, ".mkfs-pending"))) mkfsPending = true;
  if (!existsSync(session)) reflinkImage(base, session);
  let secretFile: string | null = null;
  if (luks) {
    if (!password) {
      throw new RpcError("PASSWORD_REQUIRED", "Layered microVM with encryption requires the container password on every start");
    }
    secretFile = vmLuksSecretPath(name, config);
    writeFileSync(secretFile, password, { mode: 0o600 });
  }
  return { image: session, luks, secretFile, mkfsPending };
}

/**
 * Commit the layered session image into the immutable base: the current
 * session state becomes the new base and a fresh session is started from it.
 * reflink CoW makes this instant (btrfs/xfs); LUKS images stay encrypted.
 */
export function commitMicroVmImage(config: BoxConfig): CommitResult {
  const result: CommitResult = { committed: 0, deleted: 0, skipped: 0, errors: [] };
  if (!isMicroVmConfig(config)) {
    result.errors.push("Only microVM boxes support image commit");
    return result;
  }
  if (config.filesystem.mode !== "overlay") {
    result.errors.push("Only overlay boxes can commit changes");
    return result;
  }
  if (config.isolation.microvm.imageMode !== "layered") {
    result.errors.push("Image commit requires vm image mode = layered");
    return result;
  }
  const dir = vmBaseDir(config.name, config);
  const base = path.join(dir, "base.img");
  const session = path.join(dir, "session.img");
  if (!existsSync(session)) {
    result.skipped++;
    return result;
  }
  // Count the session's file changes before the swap (the fresh session is empty).
  try {
    result.committed = microVmChanges(config).changes.filter((c) => c.action !== "deleted").length;
  } catch {
    /* encrypted image: file count unknown */
  }
  reflinkImage(session, `${base}.commit`);
  try {
    renameSync(session, `${session}.committed`);
  } catch (error) {
    try {
      unlinkSync(`${base}.commit`);
    } catch {
      /* ignore */
    }
    throw new RpcError("COMMIT_FAILED", error instanceof Error ? error.message : String(error));
  }
  renameSync(`${base}.commit`, base);
  try {
    unlinkSync(`${session}.committed`);
  } catch {
    /* ignore */
  }
  return result;
}

interface DebugFsEntry {
  rel: string;
  type: "file" | "dir" | "symlink" | "char";
  size: number;
  mode: number;
}

/** Walk the guest overlay upper inside an ext4 image with debugfs (no root, no mount). */
export function debugfsWalkUpper(image: string): DebugFsEntry[] {
  const out: DebugFsEntry[] = [];
  const seen = new Set<string>();
  let pending = ["/upper"];
  seen.add("/upper");
  for (let pass = 0; pass < 32 && pending.length > 0; pass++) {
    const script = pending.map((d) => `ls -l ${d}`).join("\n");
    const scriptFile = `${image}.debugfs-cmds`;
    try {
      writeFileSync(scriptFile, `${script}\nquit\n`, { mode: 0o600 });
      const res = spawnSync("debugfs", ["-f", scriptFile, image], { encoding: "utf8", timeout: 120000 });
      if (res.status !== 0) {
        throw new RpcError(
          "MICROVM_DISK",
          `debugfs failed (e2fsprogs required): ${(res.stderr || res.stdout || `exited ${res.status}`).trim().slice(0, 400)}`,
        );
      }
      const lines = String(res.stdout ?? "").split("\n");
      const nextDirs: string[] = [];
      let current = "";
      for (const line of lines) {
        const m = /^debugfs:\s*ls -l\s+(\S+)/.exec(line);
        if (m) {
          current = m[1];
          continue;
        }
        // inode  mode (links)  uid  gid  size  date  time  name
        const e = /^\s*(\d+)\s+(\d{4,6})\s+\(\d+\)\s+\d+\s+\d+\s+(\d+)\s+\S+\s+\S+\s+(.+)$/.exec(line);
        if (!e || !current) continue;
        const mode = parseInt(e[2], 8);
        const name = e[4];
        if (!name || name === "." || name === "..") continue;
        const rel = `${current}/${name}`.replace(/^\/upper\/?/, "");
        if (rel === "") continue;
        // debugfs prints the full octal mode: 4xxxx dir, 10xxxx file,
        // 12xxxx symlink, 2xxxx char device (overlayfs whiteout).
        const modeStr = e[2];
        if (modeStr.startsWith("4")) {
          const full = `${current}/${name}`;
          if (!seen.has(full)) {
            seen.add(full);
            nextDirs.push(full);
          }
          out.push({ rel, type: "dir", size: 0, mode: mode & 0o7777 });
        } else if (modeStr.startsWith("12")) {
          out.push({ rel, type: "symlink", size: Number(e[3]), mode: mode & 0o7777 });
        } else if (modeStr.startsWith("10")) {
          out.push({ rel, type: "file", size: Number(e[3]), mode: mode & 0o7777 });
        } else if (modeStr.startsWith("2")) {
          out.push({ rel, type: "char", size: 0, mode: mode & 0o7777 });
        }
      }
      pending = nextDirs;
    } finally {
      try {
        unlinkSync(scriptFile);
      } catch {
        /* ignore */
      }
    }
  }
  return out;
}

/**
 * File-level changes of a microVM session vs the host filesystem.
 * The guest upper lives inside the ext4 session image and is read with
 * debugfs, mirroring the namespace upperdir diff semantics.
 */
export function microVmChanges(config: BoxConfig): ChangesResult {
  const changes: ChangeEntry[] = [];
  let totalSize = 0;
  if (config.filesystem.mode !== "overlay") return { changes, totalSize };
  if (config.isolation.microvm.imageMode === "layered" && config.encryption?.enabled) {
    throw new RpcError(
      "UNSUPPORTED",
      "File-level changes are unavailable for LUKS-encrypted microVM images; use image commit and snapshots instead",
    );
  }
  const dir = vmBaseDir(config.name, config);
  const image =
    config.isolation.microvm.imageMode === "layered" ? path.join(dir, "session.img") : path.join(dir, "root.img");
  if (!existsSync(image)) return { changes, totalSize };
  const entries = debugfsWalkUpper(image);
  for (const entry of entries) {
    if (entry.type === "dir") continue;
    const target = `/${entry.rel}`;
    let action: ChangeEntry["action"];
    let size = entry.size;
    if (entry.type === "char") {
      // overlayfs whiteout inside the image upper
      action = "deleted";
      size = 0;
      if (!existsSync(target)) continue;
    } else {
      action = existsSync(target) ? "modified" : "added";
    }
    changes.push({ path: target, rel: entry.rel, index: 0, action, size, mode: entry.mode });
    totalSize += size;
  }
  changes.sort((a, b) => a.path.localeCompare(b.path));
  return { changes, totalSize };
}

/* microVM image snapshots (kind "image"): reflink CoW copies of the session image.
 * Meta files use the same sidecar JSON shape as namespace snapshots; the helpers
 * here are local to avoid a circular import with snapshots.ts. */

interface MicroVmSnapshotOptions {
  note?: string;
}

interface MicroVmSnapshotMeta {
  id: string;
  kind: "image";
  createdAt: string;
  file: string;
  encrypted: boolean;
  note?: string;
}

function microSnapshotDir(name: string, config: BoxConfig): string {
  const p = boxPaths(name, config.storagePath, config.ramDisk);
  const dir = path.join(p.root, "snapshots");
  ensureDir(dir);
  return dir;
}

function microSessionImage(config: BoxConfig): string {
  const dir2 = vmBaseDir(config.name, config);
  return config.isolation.microvm.imageMode === "layered" ? path.join(dir2, "session.img") : path.join(dir2, "root.img");
}

function metaToInfo(dir: string, meta: MicroVmSnapshotMeta): SnapshotInfo {
  const file = path.join(dir, meta.file);
  let size = 0;
  try {
    const st = statSync(file);
    // Report actual disk usage (reflink CoW: apparent size of a sparse image is misleading).
    size = st.blocks * 512 || st.size;
  } catch {
    /* ignore */
  }
  return {
    id: meta.id,
    path: file,
    size,
    createdAt: meta.createdAt,
    kind: "image",
    encrypted: meta.encrypted,
    note: meta.note,
  };
}

function readImageMeta(dir: string, id: string): MicroVmSnapshotMeta | null {
  const file = path.join(dir, `${id}.json`);
  if (!existsSync(file)) return null;
  try {
    const parsed = JSON.parse(readFileSync(file, "utf8")) as MicroVmSnapshotMeta;
    if (!parsed || parsed.id !== id || parsed.kind !== "image") return null;
    return parsed;
  } catch {
    return null;
  }
}

function writeImageMeta(dir: string, meta: MicroVmSnapshotMeta): void {
  const file = path.join(dir, `${meta.id}.json`);
  writeFileSync(file, JSON.stringify(meta, null, 2) + "\n", { mode: 0o600 });
  try {
    chmodSync(file, 0o600);
  } catch {
    /* ignore */
  }
}

export function listMicroVmSnapshots(name: string, config: BoxConfig): SnapshotInfo[] {
  const dir = microSnapshotDir(name, config);
  const out: SnapshotInfo[] = [];
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const entry of entries) {
    if (!entry.isFile() || !entry.name.endsWith(".img")) continue;
    const id = entry.name.slice(0, -4);
    if (id.startsWith(".")) continue;
    const meta = readImageMeta(dir, id);
    if (meta) out.push(metaToInfo(dir, meta));
    else out.push({ id, path: path.join(dir, entry.name), size: 0, createdAt: "", kind: "image", encrypted: false });
  }
  return out.sort((a, b) => b.createdAt.localeCompare(a.createdAt) || b.id.localeCompare(a.id));
}

export function createMicroVmSnapshot(name: string, config: BoxConfig, opts: MicroVmSnapshotOptions): SnapshotInfo {
  const dir = microSnapshotDir(name, config);
  const dir2 = vmBaseDir(name, config);
  // Prefer the session (current state); after a commit the session does not
  // exist yet and the base carries the committed state.
  const session = microSessionImage(config);
  const source = existsSync(session) ? session : path.join(dir2, "base.img");
  if (!existsSync(source)) throw new RpcError("NOT_FOUND", "microVM disk image not found; start the box once first");
  const now = new Date();
  const baseId = now.toISOString().replace(/[-:]/g, "").replace(/\..*$/, "").replace("T", "-");
  let id = baseId;
  let n = 1;
  const idTaken = (candidate: string) =>
    existsSync(path.join(dir, `${candidate}.img`)) || existsSync(path.join(dir, `${candidate}.json`));
  while (idTaken(id)) id = `${baseId}-${n++}`;
  const file = `${id}.img`;
  reflinkImage(source, path.join(dir, file));
  const meta: MicroVmSnapshotMeta = {
    id,
    kind: "image",
    createdAt: now.toISOString(),
    file,
    encrypted: isLuksImage(source),
    note: opts.note,
  };
  writeImageMeta(dir, meta);
  return metaToInfo(dir, meta);
}

export function restoreMicroVmSnapshot(name: string, config: BoxConfig, id: string): { restored: true; id: string } {
  const dir = microSnapshotDir(name, config);
  const meta = readImageMeta(dir, id) ?? (existsSync(path.join(dir, `${id}.img`)) ? {
    id,
    kind: "image" as const,
    createdAt: "",
    file: `${id}.img`,
    encrypted: false,
  } : null);
  if (!meta) throw new RpcError("NOT_FOUND", `Snapshot "${id}" not found`);
  const snapshotFile = path.join(dir, meta.file);
  if (!existsSync(snapshotFile)) throw new RpcError("NOT_FOUND", `Snapshot image for "${id}" not found: ${snapshotFile}`);
  const session = microSessionImage(config);
  if (existsSync(session)) {
    try {
      unlinkSync(session);
    } catch (error) {
      throw new RpcError("RESTORE_FAILED", error instanceof Error ? error.message : String(error));
    }
  }
  reflinkImage(snapshotFile, session);
  return { restored: true, id };
}

export function deleteMicroVmSnapshot(name: string, config: BoxConfig, id: string): { deleted: true } {
  const dir = microSnapshotDir(name, config);
  const meta = readImageMeta(dir, id);
  const file = path.join(dir, `${id}.img`);
  if (!meta && !existsSync(file)) throw new RpcError("NOT_FOUND", `Snapshot "${id}" not found`);
  try {
    if (existsSync(file)) unlinkSync(file);
  } catch (error) {
    throw new RpcError("DELETE_FAILED", error instanceof Error ? error.message : String(error));
  }
  try {
    const metaFile = path.join(dir, `${id}.json`);
    if (existsSync(metaFile)) unlinkSync(metaFile);
  } catch {
    /* ignore */
  }
  return { deleted: true };
}

/** File listing inside a microVM image snapshot (debugfs, no mount needed). */
export function listMicroVmSnapshotFiles(
  name: string,
  config: BoxConfig,
  id: string,
): SnapshotFileEntry[] {
  const dir = microSnapshotDir(name, config);
  const meta = readImageMeta(dir, id);
  if (!meta) throw new RpcError("NOT_FOUND", `Snapshot "${id}" not found`);
  const file = path.join(dir, meta.file);
  if (!existsSync(file)) throw new RpcError("NOT_FOUND", `Snapshot image not found: ${file}`);
  if (meta.encrypted || isLuksImage(file)) {
    throw new RpcError(
      "UNSUPPORTED",
      "File listing is unavailable for LUKS-encrypted image snapshots; restore the snapshot to browse it",
    );
  }
  return debugfsWalkUpper(file).map((e) => ({
    path: e.rel,
    size: e.size,
    type: e.type === "char" ? ("other" as const) : e.type,
  }));
}

export function validateMicroVmConfig(config: BoxConfig): void {
  if (process.arch !== "x64") {
    throw new RpcError("MICROVM_ARCH", `microVM backend currently supports x86_64 guests only (host arch: ${process.arch})`);
  }
  if (
    config.isolation.microvm.imageMode === "layered" &&
    config.filesystem.mode === "overlay" &&
    config.encryption?.enabled &&
    spawnSync("cryptsetup", ["--version"], { stdio: "ignore" }).status !== 0
  ) {
    throw new RpcError(
      "MICROVM_DISK",
      "Layered microVM encryption requires cryptsetup (cryptsetup package) to create the LUKS base image",
    );
  }
  const qemu = findQemu();
  if (!qemu) {
    throw new RpcError(
      "MICROVM_UNAVAILABLE",
      "QEMU not found (install qemu-system-x86_64 or set SANDBOX_QEMU); microVM backend requires QEMU/KVM",
    );
  }
  if (!kvmAvailable()) {
    throw new RpcError(
      "MICROVM_KVM",
      "/dev/kvm is not accessible; microVM backend requires hardware virtualization (KVM) and permission to use /dev/kvm",
    );
  }
  resolveVmKernel(config);
  ensureVmAgentBin();
  if (config.encryption.enabled && !(config.filesystem.mode === "overlay" && config.isolation.microvm.imageMode === "layered")) {
    throw new RpcError(
      "MICROVM_UNSUPPORTED",
      "Encrypted container (encryption.enabled) with microVM requires filesystem.mode=overlay and vm image mode = layered (LUKS base image); disable encryption or use the namespace backend",
    );
  }
  const net = config.network;
  if (net.mode !== "isolated") {
    if (net.staticMac && !/^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/.test(net.staticMac.trim())) {
      throw new RpcError("MICROVM_UNSUPPORTED", `Invalid static MAC address: ${net.staticMac} (expected xx:xx:xx:xx:xx:xx)`);
    }
    const rawIp = net.staticIp?.trim();
    if (rawIp && !vmGuestIpValid(rawIp)) {
      throw new RpcError(
        "MICROVM_UNSUPPORTED",
        `Static IP ${rawIp} is not supported by QEMU user-mode networking: use an address in 10.0.2.0/24 (10.0.2.2 gateway and 10.0.2.3 DNS are reserved), optionally with a /24 suffix`,
      );
    }
    if (config.privileged?.enabled && net.ports.length > 0 && !findPrivHelper()) {
      throw new RpcError(
        "PRIVHELPER_REQUIRED",
        "privileged mode with port forwarding requires sandbox-privhelper (install setuid root helper or set SANDBOX_PRIVHELPER)",
      );
    }
    for (const port of net.ports) {
      if (port.host < 1024 && !findPrivHelper()) {
        throw new RpcError(
          "PRIVHELPER_REQUIRED",
          `host port ${port.host} (<1024) requires sandbox-privhelper (install the setuid root helper or use a port >=1024)`,
        );
      }
    }
  }
}

/** Guest-facing address inside the QEMU user-net (10.0.2.15 unless a valid staticIp is set). */
export function vmGuestIp(config: BoxConfig): string {
  const raw = config.network.staticIp?.trim() ?? "";
  if (!vmGuestIpValid(raw)) return "10.0.2.15";
  return raw.split("/")[0];
}

function vmGuestIpValid(raw: string): boolean {
  if (!raw) return false;
  const m = /^10\.0\.2\.(\d{1,3})(\/24)?$/.exec(raw);
  if (!m) return false;
  const last = Number(m[1]);
  return Number.isInteger(last) && last >= 1 && last <= 254 && last !== 2 && last !== 3;
}

/**
 * Split box port forwards into QEMU user-net hostfwd entries and privileged
 * relay specs: ports <1024 (or all ports when privileged.enabled) cannot be
 * bound by the unprivileged daemon/QEMU, so the setuid sandbox-privhelper
 * listens on the requested host port and relays to an unprivileged loopback
 * port that QEMU hostfwd binds instead.
 */
export async function prepareMicroVmPorts(
  config: BoxConfig,
): Promise<{ ports: BoxConfig["network"]["ports"]; relays: PrivilegedRelaySpec[] }> {
  const net = config.network;
  if (net.mode === "isolated" || net.ports.length === 0) return { ports: [...net.ports], relays: [] };
  const privHelper = findPrivHelper();
  if (config.privileged?.enabled && !privHelper) {
    throw new RpcError(
      "PRIVHELPER_REQUIRED",
      "privileged mode with port forwarding requires sandbox-privhelper (install setuid root helper or set SANDBOX_PRIVHELPER)",
    );
  }
  const ports: BoxConfig["network"]["ports"] = [];
  const relays: PrivilegedRelaySpec[] = [];
  const usedLocalPorts = new Set<string>();
  for (const port of net.ports) {
    if (!needsPrivilegedRelay(config, port, privHelper)) {
      ports.push({ ...port });
      continue;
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
    relays.push({
      proto,
      listenHost,
      listenPort: port.host,
      targetHost: "127.0.0.1",
      targetPort: localPort,
    });
    ports.push({ ...port, hostAddress: "127.0.0.1", host: localPort });
  }
  return { ports, relays };
}

/* ------------------------------------------------------------------ */
/* QEMU command                                                        */
/* ------------------------------------------------------------------ */

interface VmLaunchPlan {
  qemu: string;
  /** Wrapper argv placed before qemu (user namespace + subuid drop). */
  prefix?: string[];
  kernel: string;
  initrd: string;
  rootImage: string | null;
  socketPath: string;
  args: string[];
  spoofRoot: string | null;
  spoofMounts: Array<{ rel: string; target: string }>;
  tlsGuestDir: string | null;
  ioDir: string | null;
  mkfsPending: boolean;
}

export interface VmGuestSetup {
  passwd?: string;
  group?: string;
  home?: string;
  homeUid?: number;
  homeGid?: number;
  processMemoryMb?: number;
  dropCaps?: boolean;
  disableUserns?: boolean;
  ip?: string;
  resolvConf?: string;
}

export interface VmLaunchOptions {
  tlsGuestDir?: string | null;
  ioDir?: string | null;
  guestSetup?: VmGuestSetup;
  /** Port forwards after privileged-relay substitution (QEMU hostfwd list). */
  ports?: BoxConfig["network"]["ports"];
  /** Privileged relay specs to start alongside QEMU (sandbox-privhelper). */
  privilegedRelays?: PrivilegedRelaySpec[];
  /** Host TCP port of the per-box pipewire-pulse audio bridge (gui.audio). */
  audioPort?: number;
  /** Container password forwarded to layered-mode LUKS image setup/unlock. */
  password?: string;
}

function shellQuote(value: string): string {
  return `'${value.replace(/'/g, "'\\''")}'`;
}

/** Browser TLS trust/extension bootstrap runs before every guest command. */
function guestCommand(config: BoxConfig, command: string): string {
  if (!browserTlsEnabled(config)) return command;
  return `if [ -x /tmp/.sandbox-tls-setup ]; then /tmp/.sandbox-tls-setup; fi; exec /bin/sh -c ${shellQuote(command)}`;
}

function qemuCpuSpec(config: BoxConfig, spoofModel: ReturnType<typeof buildSpoofModel> | null): string {
  const sp = config.spoofing;
  const cpuSpoof = Boolean(spoofModel && sp?.enabled && sp.cpu.enabled);
  const hideHypervisor = Boolean(spoofModel && sp?.enabled && sp.antiVm.enabled && sp.antiVm.hideHypervisor);
  const parts = [cpuSpoof || hideHypervisor ? "max,pmu=off" : "host"];
  if (cpuSpoof && spoofModel) {
    const c = spoofModel.cpu;
    // QEMU's -cpu parser treats commas as separators; keep the brand free of them.
    const brand = c.brand.replace(/,/g, " ").trim();
    // Do NOT override the CPU vendor: with KVM the guest sees a synthesized
    // Intel CPU on AMD hosts (and vice versa) while the rest of the CPU state
    // stays host, and user-space then takes vendor-specific code paths that
    // crash (NSS certutil segfaults on every run). The brand string is still
    // spoofed, which is what tools actually display.
    parts.push(
      `model-id=${brand}`,
      `family=${c.family}`,
      `model=${c.model}`,
      `stepping=${c.stepping}`,
    );
  }
  // QEMU omits several user-space CPU features the real host exposes (rdseed,
  // sha_ni, bmi/adx, ...) both for -cpu host and -cpu max. Their absence
  // narrows guest applications' code paths (NSS libfreeblpriv3 segfaults
  // without rdseed) and makes the VM detectable by /proc/cpuinfo. Re-enable
  // them; the spoofed models advertise them too, and QEMU ignores options the
  // host CPU lacks.
  parts.push(
    "rdseed=on",
    "rdpid=on",
    "sha-ni=on",
    "bmi1=on",
    "bmi2=on",
    "adx=on",
    "fsgsbase=on",
    "clflushopt=on",
    "clwb=on",
    "sse4a=on",
    "umip=on",
    "xsavec=on",
  );
  if (hideHypervisor) {
    parts.push("hypervisor=off", "kvm=off");
  }
  return parts.join(",");
}

function buildQemuArgs(
  config: BoxConfig,
  socketPath: string,
  kernel: string,
  initrd: string,
  rootImage: string | null,
  spoofRoot: string | null,
  opts: VmLaunchOptions & {
    rootLuks?: { secretFile: string } | null;
    mkfsPending?: boolean;
    trace?: boolean;
  } = {},
): string[] {
  const vm = config.isolation.microvm;
  const mode = config.filesystem.mode;
  const netEnabled = config.network.mode !== "isolated";
  const sp = config.spoofing;
  const spoofModel = sp?.enabled ? buildSpoofModel(config) : null;
  const antiVm = Boolean(spoofModel && sp?.antiVm.enabled);
  const hideHypervisor = Boolean(antiVm && sp?.antiVm.hideHypervisor);
  const tscKhz = hideHypervisor ? hostTscKhz() : 0;
  const clocksource = hideHypervisor
    ? ` clocksource=tsc${tscKhz > 0 ? ` tsc_early_khz=${tscKhz}` : ""}`
    : "";
  // -M microvm fails to boot this guest kernel with RAM >= 2048 MB
  // (initramfs never unpacks); the pc machine with PCI virtio devices works
  // for any memory size, so switch automatically.
  const machine = vm.memoryMb >= 2048 ? "pc" : "microvm";
  const vp = machine === "pc" ? "virtio-9p-pci" : "virtio-9p-device";
  const vb = machine === "pc" ? "virtio-blk-pci" : "virtio-blk-device";
  const vs = machine === "pc" ? "virtio-serial-pci" : "virtio-serial-device";
  const vn = machine === "pc" ? "virtio-net-pci" : "virtio-net-device";
  const args: string[] = [
    "-M",
    machine,
    ...(machine === "pc" ? ["-nodefaults"] : []),
    "-enable-kvm",
    "-cpu",
    qemuCpuSpec(config, spoofModel),
    "-smp",
    String(vm.vcpus),
    "-m",
    String(vm.memoryMb),
    "-kernel",
    kernel,
    "-initrd",
    initrd,
    "-append",
    `console=ttyS0 rdinit=/init panic=-1 quiet loglevel=3 sandbox.root=${mode} sandbox.net=${netEnabled ? "user" : "none"} sandbox.spoof=${spoofRoot ? 1 : 0} sandbox.tls=${opts.tlsGuestDir ? 1 : 0} sandbox.io=${opts.ioDir ? 1 : 0}${opts.mkfsPending ? " sandbox.mkfs=1" : ""}${opts.trace ? " sandbox.trace=1" : ""}${clocksource}`,
    "-display",
    "none",
    "-serial",
    "stdio",
    "-monitor",
    "none",
    "-no-reboot",
    "-fsdev",
    "local,id=hostfs,path=/,security_model=none,readonly=on",
    "-device",
    `${vp},fsdev=hostfs,mount_tag=hostroot`,
    ...(spoofRoot
      ? [
          "-fsdev",
          `local,id=spoofroot,path=${spoofRoot.replace(/,/g, ",,")},security_model=none,readonly=on`,
          "-device",
          `${vp},fsdev=spoofroot,mount_tag=spoofroot`,
        ]
      : []),
    ...(opts.tlsGuestDir
      ? [
          "-fsdev",
          `local,id=tlsroot,path=${opts.tlsGuestDir.replace(/,/g, ",,")},security_model=none,readonly=on`,
          "-device",
          `${vp},fsdev=tlsroot,mount_tag=tlsroot`,
        ]
      : []),
    ...(opts.ioDir
      ? [
          "-fsdev",
          `local,id=guestio,path=${opts.ioDir.replace(/,/g, ",,")},security_model=none`,
          "-device",
          `${vp},fsdev=guestio,mount_tag=guestio`,
        ]
      : []),
    "-chardev",
    `socket,id=ctrl,path=${socketPath},server=on,wait=off`,
    "-device",
    vs,
    "-device",
    "virtserialport,chardev=ctrl,name=sandbox.ctrl",
  ];
  if (rootImage) {
    const luks = opts.rootLuks ?? null;
    const diskSerial = spoofModel && antiVm && sp.antiVm.diskSerial
      ? `,serial=${spoofModel.disk.serial.replace(/[^A-Za-z0-9_-]/g, "")}`
      : "";
    // -object must precede -drive that references the secret id.
    if (luks) {
      args.push("-object", `secret,id=sec0,file=${luks.secretFile}`);
    }
    args.push(
      "-drive",
      `id=rootdisk,file=${rootImage},format=${luks ? "luks" : "raw"},if=none,cache=writeback${luks ? ",key-secret=sec0" : ""}`,
    );
    args.push(
      "-device",
      `${vb},drive=rootdisk${diskSerial}`,
    );
  }
  if (netEnabled) {
    const netdevParts = ["user", "id=net0"];
    const guestIp = vmGuestIp(config);
    for (const port of opts.ports ?? config.network.ports) {
      const proto = port.protocol === "udp" ? "udp" : "tcp";
      const rawHostAddr = port.hostAddress?.trim() || "127.0.0.1";
      const hostAddr = rawHostAddr.includes(":") && !rawHostAddr.startsWith("[") ? `[${rawHostAddr}]` : rawHostAddr;
      netdevParts.push(`hostfwd=${proto}:${hostAddr}:${port.host}-${guestIp}:${port.guest}`);
    }
    args.push("-netdev", netdevParts.join(","));
    let fpMac: string | undefined;
    if (config.privacy?.fingerprint?.mac) {
      try {
        fpMac = deriveNetworkIdentity(config.name, config.network, "pasta").mac;
      } catch {
        fpMac = undefined;
      }
    }
    const mac =
      config.network.staticMac?.trim() ||
      (spoofModel && sp?.network.enabled ? spoofModel.network.mac : undefined) ||
      fpMac;
    const macOk = mac && /^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$/.test(mac);
    args.push("-device", `${vn},netdev=net0${macOk ? `,mac=${mac.toLowerCase()}` : ""}`);
  }
  if (vm.vsock) {
    // virtio-vsock device: the guest gets CID <cid> (per-VM, stable per name),
    // host services reach the guest and vice versa through sandbox-vsockrelay
    const cid = vsockCidFor(config.name);
    const vd = machine === "pc" ? "vhost-vsock-pci" : "vhost-vsock-device";
    args.push("-device", `${vd},guest-cid=${cid}`);
  }
  return args;
}

/* Per-VM vsock CID allocation: stable per box name within a daemon run,
 * checked against the CIDs of other running microVMs to avoid collisions. */
const vsockCids = new Map<string, number>();

function vsockCidFor(name: string): number {
  const existing = vsockCids.get(name);
  if (existing) return existing;
  let h = 2166136261;
  for (const ch of name) {
    h ^= ch.charCodeAt(0);
    h = Math.imul(h, 16777619) >>> 0;
  }
  const used = new Set(vsockCids.values());
  // CID 0 = host, 1 = loopback, 2 = reserved; keep a sane guest range
  let cid = 3 + (h % 60000);
  while (used.has(cid)) cid = cid === 60002 ? 3 : cid + 1;
  vsockCids.set(name, cid);
  return cid;
}

function prepareVmLaunch(config: BoxConfig, socketPath: string, opts: VmLaunchOptions = {}): VmLaunchPlan {
  validateMicroVmConfig(config);
  const { kernel, modulesDir } = resolveVmKernel(config);
  const qemu = findQemu();
  if (!qemu) throw new RpcError("MICROVM_UNAVAILABLE", "QEMU not found");
  const features = {
    net: config.network.mode !== "isolated" || Boolean(opts.ports?.length),
    vsock: Boolean(config.isolation?.microvm?.vsock),
    tls: Boolean(opts.tlsGuestDir),
  };
  const initrd = ensureInitramfs(kernel, modulesDir, features);
  const rootDisk = ensureRootDisk(config.name, config, opts.password);
  const rootImage = rootDisk?.image ?? null;
  const rootLuks = rootDisk?.luks ? { secretFile: rootDisk.secretFile as string } : null;
  const mkfsPending = rootDisk?.mkfsPending === true;
  let prefix: string[] | undefined;
  if (config.isolation?.microvm?.userns) {
    prefix = prepareVmUserns(config, qemu, rootDisk?.image ?? null, kernel, initrd);
  }
  const spoof = config.spoofing?.enabled ? ensureSpoofingTree(config.name, config) : null;
  const spoofRoot = spoof?.root ?? null;
  const spoofMounts = spoof
    ? spoof.mounts.map((m) => ({ rel: path.relative(spoof.root, m.source), target: m.realTarget }))
    : [];
  const tlsGuestDir = opts.tlsGuestDir ?? null;
  const ioDir = opts.ioDir ?? null;
  const args = buildQemuArgs(config, socketPath, kernel, initrd, rootImage, spoofRoot, {
    tlsGuestDir,
    ioDir,
    rootLuks,
    mkfsPending,
    ports: opts.ports,
  });
  if (process.env.SANDBOX_VM_ARGS_DEBUG) {
    console.error(`[vm-args] ${qemu} ${args.map((a) => (a.includes(" ") ? `'${a}'` : a)).join(" ")}`);
  }
  return { qemu, prefix, kernel, initrd, rootImage, socketPath, args, spoofRoot, spoofMounts, tlsGuestDir, ioDir, mkfsPending };
}

/**
 * Launch QEMU inside a user namespace where the VM process runs as the box
 * subuid instead of the daemon uid. The box storage and the control-socket
 * directory get ACL entries so the subuid can use exactly those files.
 */
function prepareVmUserns(config: BoxConfig, qemuBin: string, rootImage: string | null, kernel: string, initrd: string): string[] {
  const user = resolveBoxUser(config);
  if (!user.subuid || !user.subuidStart || !user.subgidStart || user.insideUid <= 0) {
    throw new RpcError(
      "MICROVM_USERNS_FAILED",
      "isolation.microvm.userns requires the subuid infrastructure (enable the sandbox user with subuids)",
    );
  }
  const p = boxPaths(config.name, config.storagePath, config.ramDisk);
  const subuid = `${user.subuidStart}`;
  const subgid = `${user.subgidStart}`;
  const targets = new Set<string>([p.root]);
  const socketDir = path.dirname(vmSocketPath(config.name));
  targets.add(socketDir);
  if (rootImage) targets.add(rootImage);
  targets.add(qemuBin);
  targets.add(kernel);
  targets.add(initrd);
  /* microvm data dir (initramfs, kernels, base images) */
  targets.add(path.dirname(initrd));
  /* The daemon-local qemu may be a wrapper script (custom build): expose its
   * install base (BASE=...) and the libraries it points to. */
  try {
    const head = readFileSync(qemuBin, "utf8");
    const base = /^BASE=(\S+)$/m.exec(head)?.[1];
    if (base && existsSync(base)) targets.add(base);
  } catch {
    /* binary or unreadable — nothing to add */
  }
  const ok = (args: string[]) => {
    const res = spawnSync("setfacl", args, { encoding: "utf8" });
    return res.status === 0;
  };
  const mod = (args: string[]) => {
    if (!ok(args)) {
      throw new RpcError("MICROVM_USERNS_FAILED", `setfacl failed for ${args[args.length - 1]} (install the acl package)`);
    }
  };
  const traverse = (file: string) => {
    /* Best-effort: grant x-only on parents so the subuid can reach the file.
     * Some parents (/tmp, /home) may not be modifiable by the daemon — they
     * are usually already traversable. */
    let dir = path.dirname(path.resolve(file));
    while (dir !== "/" && dir !== ".") {
      ok(["-m", `u:${subuid}:x`, dir]);
      dir = path.dirname(dir);
    }
  };
  for (const t of targets) {
    traverse(t);
    /* System files (kernel, modules) are world-readable and root-owned:
     * the subuid can read them without ACL entries. */
    let st: import("node:fs").Stats | null = null;
    try {
      st = statSync(t);
    } catch {
      st = null;
    }

    if (st && st.uid !== user.daemonUid && (st.mode & 0o004)) continue;
    mod(["-R", "-m", `u:${subuid}:rwX`, t]);
  }
  /* New files created by the VM (control socket) stay usable for the daemon.
   * The explicit default mask wins over the creator's umask (socket mode). */
  mod(["-d", "-m", `u:${subuid}:rwX,u:${user.daemonUid}:rwX,mask::rwx`, socketDir]);
  const unshare = "/usr/bin/unshare";
  return [
    unshare,
    "--user",
    `--map-users=0:${user.daemonUid}:1`,
    `--map-users=${user.insideUid}:${subuid}:1`,
    `--map-groups=0:${user.daemonGid}:1`,
    `--map-groups=${user.insideGid}:${subgid}:1`,
    "--",
    "setpriv",
    "--reuid",
    `${user.insideUid}`,
    "--regid",
    `${user.insideGid}`,
    "--clear-groups",
    /* qemu creates the control socket with 0755; the ACL mask follows the
     * group bits, which would cut off write (connect) for the daemon. */
    "sh",
    "-c",
    'umask 000; exec "$@"',
    "sh",
  ];
}

/* ------------------------------------------------------------------ */
/* auxiliary host-side processes (privileged port relays, audio bridge) */
/* ------------------------------------------------------------------ */

const vmRelays = new Map<string, RelayHandle[]>();
const vmAudioProcs = new Map<string, ChildProcess>();

/** Start the privileged port relays and the PulseAudio TCP bridge for a VM. */
async function startVmAux(
  name: string,
  config: BoxConfig,
  opts: VmLaunchOptions,
  logFile: string,
): Promise<{ audioPid?: number; relayPids: number[] }> {
  const relayPids: number[] = [];
  if (opts.privilegedRelays?.length) {
    const helper = findPrivHelper();
    if (!helper) {
      throw new RpcError("PRIVHELPER_REQUIRED", "sandbox-privhelper disappeared before the relays could start");
    }
    const handles = await startPrivilegedRelays(helper, opts.privilegedRelays);
    vmRelays.set(name, handles);
    for (const h of handles) {
      if (h.pid) relayPids.push(h.pid);
    }
  }
  let audioPid: number | undefined;
  if (opts.audioPort) {
    try {
      audioPid = spawnAudioBridge(name, config, opts.audioPort, logFile) ?? undefined;
    } catch (error) {
      appendFileSync(
        logFile,
        `[microVM audio bridge failed to start: ${error instanceof Error ? error.message : String(error)}]\n`,
      );
    }
  }
  return { audioPid, relayPids };
}

/** Best-effort kill of an aux process recorded in runtime state (survives daemon restarts). */
function killPidBestEffort(pid?: number): void {
  if (!pid || pid === process.pid) return;
  try {
    process.kill(pid, "SIGTERM");
  } catch {
    /* already gone */
  }
}

/** Stop aux processes started for a VM (idempotent). */
function closeVmAux(name: string): void {
  const handles = vmRelays.get(name);
  if (handles) {
    vmRelays.delete(name);
    for (const h of handles) {
      try {
        h.close();
      } catch {
        /* ignore */
      }
    }
  }
  const audio = vmAudioProcs.get(name);
  if (audio) {
    vmAudioProcs.delete(name);
    try {
      audio.kill("SIGTERM");
    } catch {
      /* ignore */
    }
    const k = setTimeout(() => {
      try {
        audio.kill("SIGKILL");
      } catch {
        /* ignore */
      }
    }, 300);
    try {
      (k as unknown as { unref?: () => void }).unref?.();
    } catch {
      /* ignore */
    }
  }
}

/**
 * Audio for the headless microVM: a per-box `pipewire-pulse` instance listens
 * on 127.0.0.1:<audioPort> (TCP) and forwards PulseAudio clients to the host
 * pipewire daemon. Guests reach it through the QEMU user-net gateway
 * (PULSE_SERVER=tcp:10.0.2.2:<audioPort>); PulseAudio-over-TCP does not need
 * fd passing, unlike the PipeWire native unix protocol.
 */
function spawnAudioBridge(name: string, config: BoxConfig, port: number, logFile: string): number | null {
  const probe = spawnSync("sh", ["-c", "command -v pipewire-pulse"], { encoding: "utf8" });
  const bin = probe.status === 0 ? probe.stdout?.trim() : null;
  if (!bin) {
    appendFileSync(logFile, "[microVM audio: pipewire-pulse not found on the host, audio disabled]\n");
    return null;
  }
  const dir = path.join(vmBaseDir(name, config), "audio");
  ensureDir(dir);
  const conf = path.join(dir, "pipewire-pulse.conf");
  const tcpListen = `"tcp:127.0.0.1:${port}"`;
  let content: string | null = null;
  try {
    const stock = readFileSync("/usr/share/pipewire/pipewire-pulse.conf", "utf8");
    if (stock.includes('"unix:native"')) {
      content = stock.replace('"unix:native"', tcpListen);
    }
  } catch {
    content = null;
  }
  if (!content || !content.includes(`tcp:127.0.0.1:${port}`)) {
    content = [
      "context.properties = { }",
      "context.modules = [",
      "  { name = libpipewire-module-protocol-pulse,",
      "    args = {",
      `      server.address = [ ${tcpListen} ]`,
      "      pulse.default = { frag = 960, rate = 48000 }",
      "    } }",
      "]",
      "",
    ].join("\n");
  }
  writeFileSync(conf, content, { mode: 0o644 });
  const logFd = openSync(logFile, "a");
  let child: ChildProcess;
  try {
    child = spawn(bin, [], {
      stdio: ["ignore", logFd, logFd],
      env: {
        ...process.env,
        PIPEWIRE_CONFIG_NAME: "pipewire-pulse.conf",
        PIPEWIRE_CONFIG_DIR: dir,
      },
    });
  } finally {
    closeSync(logFd);
  }
  vmAudioProcs.set(name, child);
  return child.pid ?? null;
}

/* ------------------------------------------------------------------ */
/* control protocol                                                    */
/* ------------------------------------------------------------------ */

type VmMessage = string[];

interface PendingRequest {
  kind: "setup" | "exec" | "bg" | "pty" | "procs" | "poweroff" | "ping";
  resolve: (value: any) => void;
  reject: (error: Error) => void;
  onEvent?: (ev: PtyEvent) => void;
  onOutput?: (stream: "o" | "e", data: string) => void;
  onStarted?: (pid: number) => void;
  stdout?: string;
  stderr?: string;
  timer?: ReturnType<typeof setTimeout>;
}

class VmConnection {
  readonly name: string;
  readonly socketPath: string;
  private socket: net.Socket;
  private buffer = "";
  private pending = new Map<string, PendingRequest>();
  /* Live background jobs: still receive OUT/EXIT after the STARTED reply. */
  private bgJobs = new Map<string, PendingRequest>();
  private closed = false;
  private seq = 0;
  kernel = "";
  onClose?: () => void;

  constructor(name: string, socketPath: string, socket: net.Socket) {
    this.name = name;
    this.socketPath = socketPath;
    this.socket = socket;
    this.socket.setEncoding("utf8");
    this.socket.on("data", (chunk: string) => this.onData(chunk));
    this.socket.on("close", () => this.handleClose(new Error("microVM control connection closed")));
    this.socket.on("error", (err) => {
      /* close handler rejects pending */
      this.lastError = err;
    });
  }

  private lastError: Error | null = null;

  private onData(chunk: string): void {
    this.buffer += chunk;
    let idx: number;
    while ((idx = this.buffer.indexOf("\n")) >= 0) {
      const line = this.buffer.slice(0, idx).replace(/\r$/, "");
      this.buffer = this.buffer.slice(idx + 1);
      if (!line) continue;
      this.handleMessage(line.split("\t"));
    }
  }

  private handleMessage(tokens: VmMessage): void {
    const type = tokens[0];
    if (type === "HELLO") {
      this.kernel = tokens[2] ? Buffer.from(tokens[2], "base64").toString("utf8") : "";
      return;
    }
    const id = tokens[1] ?? "";
    if (type === "OK") {
      const req = this.pending.get(id);
      if (req) {
        this.pending.delete(id);
        req.resolve({ ok: true });
      }
      return;
    }
    if (type === "PONG") {
      const req = this.pending.get(id);
      if (req) {
        this.pending.delete(id);
        req.resolve({ pong: true });
      }
      return;
    }
    if (type === "STARTED") {
      const req = this.pending.get(id);
      const pid = Number(tokens[2]);
      if (req) {
        if (req.kind === "bg") {
          this.pending.delete(id);
          this.bgJobs.set(id, req);
          req.resolve({ pid });
        } else if (req.kind === "pty") {
          req.resolve({ pid });
        } else if (req.kind === "exec") {
          req.onStarted?.(pid);
        }
      }
      return;
    }
    if (type === "OUT") {
      const req = this.pending.get(id) ?? this.bgJobs.get(id);
      if (!req) return;
      const stream = tokens[2] as "o" | "e" | "p";
      const data = tokens[3] ? Buffer.from(tokens[3], "base64").toString("utf8") : "";
      if (req.kind === "pty") {
        req.onEvent?.({ type: "data", data });
      } else {
        if (stream === "e") req.stderr = (req.stderr ?? "") + data;
        else req.stdout = (req.stdout ?? "") + data;
        req.onOutput?.(stream === "e" ? "e" : "o", data);
      }
      return;
    }
    if (type === "EXIT") {
      const req = this.pending.get(id) ?? this.bgJobs.get(id);
      if (!req) return;
      const code = Number(tokens[2]);
      const signal = Number(tokens[3]) || 0;
      this.bgJobs.delete(id);
      if (req.kind === "pty") {
        this.pending.delete(id);
        req.resolve({ exitCode: code, signal });
        req.onEvent?.({ type: "exit", exitCode: code, signal: signal ? String(signal) : null });
      } else if (req.kind === "exec") {
        this.pending.delete(id);
        if (req.timer) clearTimeout(req.timer);
        req.resolve({
          exitCode: Number.isFinite(code) ? code : null,
          stdout: req.stdout ?? "",
          stderr: req.stderr ?? "",
          timedOut: false,
        });
      } else if (req.kind === "bg") {
        this.pending.delete(id);
        this.bgJobs.delete(id);
      }
      return;
    }
    if (type === "PROCS") {
      const req = this.pending.get(id);
      if (req) {
        this.pending.delete(id);
        req.resolve({ data: tokens[2] ? Buffer.from(tokens[2], "base64").toString("utf8") : "" });
      }
      return;
    }
    if (type === "ERROR") {
      const req = this.pending.get(id);
      const message = tokens[2] ? Buffer.from(tokens[2], "base64").toString("utf8") : "microVM error";
      if (req) {
        this.pending.delete(id);
        if (req.timer) clearTimeout(req.timer);
        req.reject(new RpcError("MICROVM_ERROR", message));
      }
    }
  }

  private handleClose(error: Error): void {
    if (this.closed) return;
    this.closed = true;
    const err = this.lastError ?? error;
    for (const [id, req] of this.pending) {
      if (req.timer) clearTimeout(req.timer);
      this.pending.delete(id);
      if (req.kind === "exec") {
        req.resolve({
          exitCode: null,
          stdout: req.stdout ?? "",
          stderr: (req.stderr ?? "") + (req.stderr ? "\n" : "") + err.message,
          timedOut: false,
        });
      } else if (req.kind === "pty") {
        req.onEvent?.({ type: "exit", exitCode: null, signal: null });
        req.reject(err);
      } else {
        req.reject(err);
      }
    }
    this.bgJobs.clear();
    this.onClose?.();
  }

  get isClosed(): boolean {
    return this.closed;
  }

  private nextId(prefix: string): string {
    this.seq += 1;
    return `${prefix}-${this.seq}`;
  }

  private sendLine(line: string): void {
    if (this.closed) throw new RpcError("MICROVM_DISCONNECTED", "microVM control connection is closed");
    this.socket.write(line + "\n");
  }

  private waitFor(pending: PendingRequest, id: string, timeoutMs?: number): Promise<any> {
    return new Promise((resolve, reject) => {
      pending.resolve = resolve;
      pending.reject = reject;
      if (timeoutMs && timeoutMs > 0) {
        pending.timer = setTimeout(() => {
          if (this.pending.delete(id)) {
            if (pending.kind === "exec") {
              this.sendInputClose(id);
              resolve({
                exitCode: null,
                stdout: pending.stdout ?? "",
                stderr: pending.stderr ?? "",
                timedOut: true,
              });
            } else {
              reject(new RpcError("MICROVM_TIMEOUT", `microVM request timed out after ${timeoutMs}ms`));
            }
          }
        }, timeoutMs);
        try {
          (pending.timer as unknown as { unref?: () => void }).unref?.();
        } catch {
          /* ignore */
        }
      }
      this.pending.set(id, pending);
    });
  }

  async setup(opts: {
    hostname: string;
    hidePaths: string[];
    maskPaths: string[];
    machineId: string;
    resolvConf: string;
    spoofMounts?: Array<{ rel: string; target: string }>;
    sysctls?: Array<{ path: string; value: string }>;
    guestSetup?: VmGuestSetup;
  }): Promise<void> {
    const id = this.nextId("setup");
    const spoofPairs = (opts.spoofMounts ?? []).flatMap((m) => [m.rel, m.target]);
    const sysctlPairs = (opts.sysctls ?? []).flatMap((s) => [s.path, s.value]);
    const gs = opts.guestSetup ?? {};
    const flags = [
      gs.dropCaps ? "dropcaps" : "",
      gs.disableUserns ? "disableuserns" : "",
    ].filter(Boolean).join(",");
    const line = [
      "SETUP",
      id,
      b64(opts.hostname),
      b64List(opts.hidePaths),
      b64List(opts.maskPaths),
      b64(opts.machineId),
      b64(opts.resolvConf),
      b64List(spoofPairs),
      b64List(sysctlPairs),
      b64(gs.passwd ?? ""),
      b64(gs.group ?? ""),
      b64(gs.home ?? ""),
      String(gs.homeUid ?? -1),
      String(gs.homeGid ?? -1),
      String(gs.processMemoryMb ?? 0),
      b64(flags),
      b64(gs.ip ?? ""),
    ].join("\t");
    const promise = this.waitFor({ kind: "setup", resolve: () => {}, reject: () => {} }, id, 10000);
    this.sendLine(line);
    await promise;
  }

  async startMain(opts: {
    command: string;
    cwd: string;
    env: Record<string, string>;
    uid: number;
    gid: number;
    onOutput?: (stream: "o" | "e", data: string) => void;
  }): Promise<{ pid: number }> {
    const id = this.nextId("main");
    const line = [
      "RUN",
      id,
      b64(opts.command),
      b64(opts.cwd),
      b64Env(opts.env),
      String(opts.uid),
      String(opts.gid),
      "main",
    ].join("\t");
    const pending: PendingRequest = {
      kind: "exec",
      resolve: () => {},
      reject: () => {},
      stdout: "",
      stderr: "",
      onOutput: opts.onOutput,
    };
    const started = new Promise<{ pid: number }>((resolve, reject) => {
      pending.onStarted = (pid) => resolve({ pid });
      pending.reject = reject;
      pending.timer = setTimeout(() => {
        if (this.pending.delete(id)) reject(new RpcError("MICROVM_TIMEOUT", "microVM did not start the main command"));
      }, 15000);
    });
    this.pending.set(id, pending);
    this.sendLine(line);
    try {
      return await started;
    } finally {
      if (pending.timer) clearTimeout(pending.timer);
      pending.timer = undefined;
      pending.onStarted = undefined;
    }
  }

  async runForeground(
    command: string,
    cwd: string,
    env: Record<string, string>,
    uid: number,
    gid: number,
    timeoutMs: number,
    flags = "",
  ): Promise<ExecResult> {
    const id = this.nextId("exec");
    const line = [
      "RUN",
      id,
      b64(command),
      b64(cwd),
      b64Env(env),
      String(uid),
      String(gid),
      flags,
    ].join("\t");
    const pending: PendingRequest = {
      kind: "exec",
      resolve: () => {},
      reject: () => {},
      stdout: "",
      stderr: "",
    };
    const promise = this.waitFor(pending, id, timeoutMs > 0 ? timeoutMs : undefined);
    this.sendLine(line);
    try {
      return (await promise) as ExecResult;
    } catch (error) {
      if (error instanceof RpcError && error.code === "MICROVM_ERROR") {
        return { exitCode: null, stdout: pending.stdout ?? "", stderr: error.message, timedOut: false };
      }
      throw error;
    }
  }

  async runBackground(
    command: string,
    cwd: string,
    env: Record<string, string>,
    uid: number,
    gid: number,
    onOutput?: (stream: "o" | "e", data: string) => void,
  ): Promise<{ pid: number }> {
    const id = this.nextId("bg");
    const line = [
      "RUN",
      id,
      b64(command),
      b64(cwd),
      b64Env(env),
      String(uid),
      String(gid),
      "bg",
    ].join("\t");
    const pending: PendingRequest = { kind: "bg", resolve: () => {}, reject: () => {}, onOutput };
    const promise = this.waitFor(pending, id, 10000);
    this.sendLine(line);
    return (await promise) as { pid: number };
  }

  async openPty(opts: {
    id: string;
    command: string;
    cwd: string;
    env: Record<string, string>;
    uid: number;
    gid: number;
    cols: number;
    rows: number;
    onEvent: (ev: PtyEvent) => void;
  }): Promise<{ pid: number }> {
    const line = [
      "RUN",
      opts.id,
      b64(opts.command),
      b64(opts.cwd),
      b64Env(opts.env),
      String(opts.uid),
      String(opts.gid),
      "pty",
      String(opts.cols),
      String(opts.rows),
    ].join("\t");
    const pending: PendingRequest = {
      kind: "pty",
      resolve: () => {},
      reject: () => {},
      onEvent: opts.onEvent,
    };
    const promise = this.waitFor(pending, opts.id, 10000);
    this.sendLine(line);
    return (await promise) as { pid: number };
  }

  sendPtyInput(id: string, data: string): void {
    if (this.closed) return;
    this.sendLine(["INPUT", id, b64(data)].join("\t"));
  }

  sendPtyResize(id: string, cols: number, rows: number): void {
    if (this.closed) return;
    this.sendLine(["RESIZE", id, String(cols), String(rows)].join("\t"));
  }

  sendPtyClose(id: string): void {
    if (this.closed) return;
    try {
      this.sendLine(["CLOSE", id].join("\t"));
    } catch {
      /* ignore */
    }
    const req = this.pending.get(id);
    if (req?.timer) clearTimeout(req.timer);
    this.pending.delete(id);
  }

  private sendInputClose(id: string): void {
    try {
      this.sendLine(["CLOSE", id].join("\t"));
    } catch {
      /* ignore */
    }
  }

  async procs(): Promise<string> {
    const id = this.nextId("procs");
    const pending: PendingRequest = { kind: "procs", resolve: () => {}, reject: () => {} };
    const promise = this.waitFor(pending, id, 5000);
    this.sendLine(["PROCS", id].join("\t"));
    const res = (await promise) as { data: string };
    return res.data;
  }

  async poweroff(): Promise<void> {
    const id = this.nextId("poweroff");
    const pending: PendingRequest = { kind: "poweroff", resolve: () => {}, reject: () => {} };
    const promise = this.waitFor(pending, id, 1500);
    try {
      this.sendLine(["POWEROFF", id].join("\t"));
      await promise;
    } catch {
      /* QEMU may exit before replying */
    }
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    try {
      this.socket.destroy();
    } catch {
      /* ignore */
    }
    for (const [id, req] of this.pending) {
      if (req.timer) clearTimeout(req.timer);
      this.pending.delete(id);
      if (req.kind === "exec") {
        req.resolve({ exitCode: null, stdout: req.stdout ?? "", stderr: req.stderr ?? "", timedOut: false });
      } else if (req.kind === "pty") {
        req.onEvent?.({ type: "exit", exitCode: null, signal: null });
        req.reject(new Error("microVM control connection closed"));
      } else {
        req.reject(new Error("microVM control connection closed"));
      }
    }
  }
}

const vmConnections = new Map<string, VmConnection>();
const vmChildren = new Map<string, ChildProcess>();

async function connectVmSocket(
  name: string,
  socketPath: string,
  timeoutMs: number,
  alive: () => boolean,
): Promise<VmConnection> {
  const deadline = Date.now() + timeoutMs;
  let lastError: Error | null = null;
  while (Date.now() < deadline) {
    if (!alive()) throw new RpcError("MICROVM_START_FAILED", "QEMU exited before the guest control channel was ready");
    if (!existsSync(socketPath)) {
      await Bun.sleep(40);
      continue;
    }
    const attempt = await new Promise<net.Socket | null>((resolve) => {
      const sock = net.createConnection(socketPath);
      const timer = setTimeout(() => {
        sock.destroy();
        resolve(null);
      }, 500);
      sock.once("connect", () => {
        clearTimeout(timer);
        resolve(sock);
      });
      sock.once("error", (err) => {
        clearTimeout(timer);
        lastError = err;
        sock.destroy();
        resolve(null);
      });
    });
    if (!attempt) {
      await Bun.sleep(50);
      continue;
    }
    const conn = new VmConnection(name, socketPath, attempt);
    // Wait for HELLO from the guest agent.
    const helloDeadline = Math.min(deadline, Date.now() + 15000);
    while (Date.now() < helloDeadline) {
      if (conn.kernel) return conn;
      if (conn.isClosed) break;
      if (!alive()) break;
      await Bun.sleep(25);
    }
    conn.close();
    lastError = new Error("guest agent did not send HELLO over the control channel");
    await Bun.sleep(50);
  }
  throw new RpcError(
    "MICROVM_START_FAILED",
    `microVM control channel did not become ready${lastError ? `: ${lastError.message}` : ""}`,
  );
}

async function getVmConnection(name: string, config: BoxConfig): Promise<VmConnection> {
  const existing = vmConnections.get(name);
  if (existing && !existing.isClosed) return existing;
  const runtime = readRuntime(name);
  if (runtime.status !== "running" || !runtime.pid) {
    throw new RpcError("NOT_RUNNING", `Box "${name}" is not running`);
  }
  const socketPath = runtime.vmSocket || vmSocketPath(name);
  if (!existsSync(socketPath)) {
    throw new RpcError("MICROVM_DISCONNECTED", `microVM control socket for "${name}" is missing`);
  }
  const conn = await connectVmSocket(name, socketPath, 3000, () => {
    try {
      process.kill(runtime.pid!, 0);
      return true;
    } catch {
      return false;
    }
  });
  conn.onClose = () => {
    if (vmConnections.get(name) === conn) vmConnections.delete(name);
  };
  vmConnections.set(name, conn);
  return conn;
}

/* ------------------------------------------------------------------ */
/* guest setup parameters                                              */
/* ------------------------------------------------------------------ */

function vmMaskPaths(config: BoxConfig): string[] {
  const out = new Set<string>();
  if (config.privacy.maskSecrets) {
    for (const p of DEFAULT_SECRET_MASK_PATHS) out.add(path.resolve(expandHome(p)));
  }
  for (const p of config.privacy.maskPaths) {
    const expanded = expandHome(p);
    if (expanded) out.add(path.resolve(expanded));
  }
  for (const p of spoofingMaskPaths(config)) out.add(path.resolve(p));
  return [...out];
}

function vmHidePaths(name: string, config: BoxConfig): string[] {
  const p = boxPaths(name, config.storagePath, config.ramDisk);
  return [...new Set([path.resolve(dataDir()), path.resolve(configDir()), path.resolve(p.root)])];
}

function vmMachineId(config: BoxConfig): string {
  if (!config.privacy.antiFingerprint || !config.privacy.fingerprint.machineId) return "";
  return createHash("sha256").update(`sandbox-microvm:${config.name}`).digest("hex").slice(0, 32);
}

function vmResolvConf(config: BoxConfig): string {
  if (config.network.mode === "isolated") return "# network isolated (microVM)\n";
  return "nameserver 10.0.2.3\n";
}

function vmUidGid(config: BoxConfig): { uid: number; gid: number } {
  const user = resolveBoxUser(config);
  if (user.enabled) {
    return {
      uid: config.privileged?.uid ?? user.insideUid,
      gid: config.privileged?.gid ?? user.insideGid,
    };
  }
  if (config.privileged?.uid !== undefined || config.privileged?.gid !== undefined) {
    return {
      uid: config.privileged?.uid ?? 0,
      gid: config.privileged?.gid ?? 0,
    };
  }
  // Without the dedicated user profile, run as the host user (like namespace
  // boxes): the guest rootfs is the host root, and dropped caps would prevent
  // uid 0 from writing host-owned overlay paths.
  return {
    uid: process.getuid?.() ?? 0,
    gid: process.getgid?.() ?? 0,
  };
}

function vmCwd(config: BoxConfig): string {
  const user = resolveBoxUser(config);
  if (config.workingDir?.trim()) return config.workingDir.trim();
  if (user.enabled) return user.home;
  const home = process.env.HOME || os.homedir() || "/home";
  return home;
}

function readLogTail(logFile: string, lines = 25): string {
  try {
    if (!existsSync(logFile)) return "";
    const text = readFileSync(logFile, "utf8");
    return text.split("\n").slice(-lines).join("\n").trim();
  } catch {
    return "";
  }
}

/* ------------------------------------------------------------------ */
/* start / stop / exec                                                 */
/* ------------------------------------------------------------------ */

export interface StartMicroVmOptions extends VmLaunchOptions {
  command: string;
  env: Record<string, string>;
  logMainOutput?: boolean;
  proxyUrl?: string;
  onExit?: () => void;
}

export async function startMicroVm(
  name: string,
  config: BoxConfig,
  opts: StartMicroVmOptions,
): Promise<{ pid: number; startedAt: string; command: string }> {
  const p = boxPaths(name, config.storagePath, config.ramDisk);
  ensureDir(p.root);
  const socketPath = vmSocketPath(name);
  ensureDir(path.dirname(socketPath));
  try {
    unlinkSync(socketPath);
  } catch {
    /* ignore */
  }
  const plan = prepareVmLaunch(config, socketPath, opts);
  const aux = await startVmAux(name, config, opts, p.log);
  rotateBoxLogs(name, config);
  const startedAt = new Date().toISOString();
  appendFileSync(p.log, `\n=== ${startedAt} microVM start: ${opts.command} ===\n`);
  const logFd = openSync(p.log, "a");
  let child: ChildProcess;
  try {
    child = spawn(plan.prefix?.[0] ?? plan.qemu, [...(plan.prefix ? [...plan.prefix.slice(1), plan.qemu] : []), ...plan.args], {
      detached: true,
      stdio: ["ignore", logFd, logFd],
      env: { ...process.env },
    });
  } finally {
    closeSync(logFd);
  }
  if (!child.pid) {
    try {
      unlinkSync(socketPath);
    } catch {
      /* ignore */
    }
    throw new RpcError("SPAWN_FAILED", "Failed to spawn QEMU");
  }
  const pid = child.pid;
  const cgroup = setupCgroup(name, pid, config.limits);
  let ready = false;
  let finalized = false;
  let exitInfo: { code: number | null; signal: NodeJS.Signals | null } | null = null;
  const cleanupSocket = () => {
    try {
      unlinkSync(socketPath);
    } catch {
      /* ignore */
    }
  };
  const finalize = (code: number | null, signal: NodeJS.Signals | null) => {
    if (finalized) return;
    finalized = true;
    closeVmAux(name);
    vmChildren.delete(name);
    try {
      unlinkSync(vmLuksSecretPath(name, config));
    } catch {
      /* not created / already removed */
    }
    const conn = vmConnections.get(name);
    if (conn) {
      vmConnections.delete(name);
      conn.close();
    }
    cleanupSocket();
    const prev = readRuntime(name);
    if (prev.pid === pid || (prev.backend === "microvm" && prev.vmSocket === socketPath)) {
      killPidBestEffort(prev.audioPid);
      for (const rpid of prev.relayPids ?? []) killPidBestEffort(rpid);
      killCgroup(prev.cgroup);
      if (prev.cgroup) {
        const cg = prev.cgroup;
        setTimeout(() => removeCgroup(cg), 200);
      }
      writeRuntime(name, {
        ...prev,
        status: "exited",
        pid: undefined,
        backend: "microvm",
        vmSocket: undefined,
        exitedAt: new Date().toISOString(),
        exitCode: code ?? (signal ? 128 : null),
        cgroup: undefined,
      });
      rotateBoxLogs(name, config);
      cleanupDesktopHost(name);
      try {
        autoLockContainer(name, config);
      } catch {
        /* ignore */
      }
      try {
        opts.onExit?.();
      } catch {
        /* ignore */
      }
      void runExitTriggersOnce(name, config, pid);
    }
  };
  child.on("exit", (code, signal) => {
    exitInfo = { code, signal };
    if (ready) finalize(code, signal);
  });
  child.on("error", (err) => {
    try {
      appendFileSync(p.log, `microVM spawn error: ${String(err)}\n`);
    } catch {
      /* ignore */
    }
  });
  vmChildren.set(name, child);
  writeRuntime(name, {
    status: "running",
    pid,
    backend: "microvm",
    vmSocket: socketPath,
    netProxyUrl: opts.proxyUrl,
    audioPort: opts.audioPort,
    audioPid: aux.audioPid,
    relayPids: aux.relayPids.length > 0 ? aux.relayPids : undefined,
    startedAt,
    command: opts.command,
    cgroup,
  });
  let conn: VmConnection | undefined;
  try {
    conn = await connectVmSocket(name, socketPath, 15000, () => {
      if (exitInfo) return false;
      try {
        process.kill(pid, 0);
        return true;
      } catch {
        return false;
      }
    });
    conn.onClose = () => {
      if (vmConnections.get(name) === conn) vmConnections.delete(name);
    };
    vmConnections.set(name, conn);
    const uidgid = vmUidGid(config);
    await conn.setup({
      hostname: config.hostname || name,
      hidePaths: vmHidePaths(name, config),
      maskPaths: vmMaskPaths(config),
      machineId: vmMachineId(config),
      resolvConf: opts.guestSetup?.resolvConf ?? vmResolvConf(config),
      spoofMounts: plan.spoofMounts,
      sysctls: spoofTcpSysctls(config),
      guestSetup: opts.guestSetup,
    });
    await conn.startMain({
      command: guestCommand(config, opts.command),
      cwd: vmCwd(config),
      env: opts.env,
      uid: uidgid.uid,
      gid: uidgid.gid,
      onOutput: (stream, data) => {
        if (opts.logMainOutput === false) return;
        try {
          appendFileSync(p.log, data);
        } catch {
          /* ignore */
        }
      },
    });
    ready = true;
    if (plan.mkfsPending) {
      // The guest formatted the upper on first boot; never re-format.
      try {
        unlinkSync(path.join(vmBaseDir(name, config), ".mkfs-pending"));
      } catch {
        /* ignore */
      }
    }
    if (exitInfo) {
      const info = exitInfo as { code: number | null; signal: NodeJS.Signals | null };
      finalize(info.code, info.signal);
    }
    if (config.gui.enabled) {
      try {
        appendFileSync(p.log, "[microVM backend is headless: host GUI/GPU/D-Bus sockets are not passed through]\n");
      } catch {
        /* ignore */
      }
    }
    child.unref();
    return { pid, startedAt, command: opts.command };
  } catch (error) {
    // Startup failed before the box became ready: kill QEMU and remove runtime state.
    ready = false;
    finalized = true;
    closeVmAux(name);
    if (conn) {
      vmConnections.delete(name);
      conn.close();
    }
    vmChildren.delete(name);
    try {
      process.kill(-pid, "SIGKILL");
    } catch {
      try {
        process.kill(pid, "SIGKILL");
      } catch {
        /* ignore */
      }
    }
    killCgroup(cgroup);
    cleanupSocket();
    try {
      unlinkSync(p.runtime);
    } catch {
      /* ignore */
    }
    const tail = readLogTail(p.log);
    const message = error instanceof Error ? error.message : String(error);
    throw new RpcError("MICROVM_START_FAILED", `${message}${tail ? `\n--- log tail ---\n${tail}` : ""}`);
  }
}

export async function stopMicroVm(name: string, config: BoxConfig | undefined, timeoutMs = 3000): Promise<void> {
  const runtime = readRuntime(name);
  if (runtime.status !== "running" || !runtime.pid) return;
  const pid = runtime.pid;
  const socketPath = runtime.vmSocket || vmSocketPath(name);
  const conn = vmConnections.get(name);
  if (conn && !conn.isClosed) {
    try {
      await conn.poweroff();
    } catch {
      /* fall through to signals */
    }
  } else if (existsSync(socketPath)) {
    try {
      const temp = await connectVmSocket(name, socketPath, 1500, () => {
        try {
          process.kill(pid, 0);
          return true;
        } catch {
          return false;
        }
      });
      await temp.poweroff();
      temp.close();
    } catch {
      /* ignore */
    }
  }
  const alive = (): boolean => {
    try {
      process.kill(pid, 0);
      return true;
    } catch {
      return false;
    }
  };
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline && alive()) await Bun.sleep(50);
  if (alive()) {
    try {
      process.kill(-pid, "SIGTERM");
    } catch {
      try {
        process.kill(pid, "SIGTERM");
      } catch {
        /* ignore */
      }
    }
    const killDeadline = Date.now() + 1000;
    while (Date.now() < killDeadline && alive()) await Bun.sleep(30);
  }
  if (alive()) {
    try {
      process.kill(-pid, "SIGKILL");
    } catch {
      try {
        process.kill(pid, "SIGKILL");
      } catch {
        /* ignore */
      }
    }
  }
  killCgroup(runtime.cgroup);
  killPidBestEffort(runtime.audioPid);
  for (const rpid of runtime.relayPids ?? []) killPidBestEffort(rpid);
  const c = vmConnections.get(name);
  if (c) {
    vmConnections.delete(name);
    c.close();
  }
  vmChildren.delete(name);
  closeVmAux(name);
  try {
    unlinkSync(socketPath);
  } catch {
    /* ignore */
  }
  // Give the QEMU exit handler time to finalize runtime state and fire the exit trigger.
  const settleDeadline = Date.now() + 800;
  while (Date.now() < settleDeadline) {
    if (!vmChildren.has(name) && readRuntime(name).status !== "running") break;
    await Bun.sleep(25);
  }
  await Bun.sleep(30);
}

export async function execInMicroVm(
  name: string,
  config: BoxConfig,
  command: string,
  timeoutMs = 30000,
  env?: Record<string, string>,
): Promise<ExecResult> {
  const conn = await getVmConnection(name, config);
  const uidgid = vmUidGid(config);
  const effectiveEnv = env ?? {};
  return conn.runForeground(guestCommand(config, command), vmCwd(config), effectiveEnv, uidgid.uid, uidgid.gid, timeoutMs);
}

export async function spawnInMicroVm(
  name: string,
  config: BoxConfig,
  command: string,
  env: Record<string, string>,
): Promise<{ pid: number; startedAt: string }> {
  const p = boxPaths(name, config.storagePath, config.ramDisk);
  ensureDir(p.root);
  const startedAt = new Date().toISOString();
  appendFileSync(p.log, `\n=== ${startedAt} microVM exec: ${command} ===\n`);
  const conn = await getVmConnection(name, config);
  const uidgid = vmUidGid(config);
  const res = await conn.runBackground(guestCommand(config, command), vmCwd(config), env, uidgid.uid, uidgid.gid, (stream, data) => {
    try {
      appendFileSync(p.log, data);
    } catch {
      /* ignore */
    }
  });
  return { pid: res.pid, startedAt };
}

export async function runMicroVmOneShot(
  name: string,
  config: BoxConfig,
  command: string,
  timeoutMs: number,
  env: Record<string, string>,
  opts: VmLaunchOptions = {},
): Promise<ExecResult> {
  const p = boxPaths(name, config.storagePath, config.ramDisk);
  ensureDir(p.root);
  const suffix = `-once-${randomBytes(4).toString("hex")}`;
  const socketPath = vmSocketPath(name, suffix);
  ensureDir(path.dirname(socketPath));
  try {
    unlinkSync(socketPath);
  } catch {
    /* ignore */
  }
  const logFile = path.join(vmBaseDir(name, config), `oneshot-${randomBytes(4).toString("hex")}.log`);
  let plan: VmLaunchPlan;
  try {
    plan = prepareVmLaunch(config, socketPath, opts);
    await startVmAux(name, config, opts, logFile);
  } catch (error) {
    closeVmAux(name);
    return {
      exitCode: null,
      stdout: "",
      stderr: error instanceof Error ? error.message : String(error),
      timedOut: false,
    };
  }
  ensureDir(path.dirname(logFile));
  writeFileSync(logFile, "", { mode: 0o600 });
  const logFd = openSync(logFile, "a");
  let child: ChildProcess;
  try {
    child = spawn(plan.prefix?.[0] ?? plan.qemu, [...(plan.prefix ? [...plan.prefix.slice(1), plan.qemu] : []), ...plan.args], {
      detached: true,
      stdio: ["ignore", logFd, logFd],
      env: { ...process.env },
    });
  } finally {
    closeSync(logFd);
  }
  if (!child.pid) {
    try {
      unlinkSync(socketPath);
      unlinkSync(logFile);
    } catch {
      /* ignore */
    }
    return { exitCode: null, stdout: "", stderr: "Failed to spawn QEMU", timedOut: false };
  }
  const pid = child.pid;
  let exited = false;
  child.on("exit", () => {
    exited = true;
  });
  let conn: VmConnection | undefined;
  const cleanup = () => {
    closeVmAux(name);
    if (conn) conn.close();
    try {
      unlinkSync(socketPath);
    } catch {
      /* ignore */
    }
  };
  try {
    conn = await connectVmSocket(name, socketPath, 15000, () => !exited);
    const uidgid = vmUidGid(config);
    await conn.setup({
      hostname: config.hostname || name,
      hidePaths: vmHidePaths(name, config),
      maskPaths: vmMaskPaths(config),
      machineId: vmMachineId(config),
      resolvConf: opts.guestSetup?.resolvConf ?? vmResolvConf(config),
      spoofMounts: plan.spoofMounts,
      sysctls: spoofTcpSysctls(config),
      guestSetup: opts.guestSetup,
    });
    const result = await conn.runForeground(
      guestCommand(config, command),
      vmCwd(config),
      env,
      uidgid.uid,
      uidgid.gid,
      timeoutMs,
      "main",
    );
    // Guest powers off after main exits; give it a moment, then force-kill if needed.
    const deadline = Date.now() + 1500;
    while (Date.now() < deadline && !exited) await Bun.sleep(30);
    if (!exited) {
      try {
        process.kill(-pid, "SIGKILL");
      } catch {
        try {
          process.kill(pid, "SIGKILL");
        } catch {
          /* ignore */
        }
      }
    }
    cleanup();
    return result;
  } catch (error) {
    try {
      process.kill(-pid, "SIGKILL");
    } catch {
      try {
        process.kill(pid, "SIGKILL");
      } catch {
        /* ignore */
      }
    }
    cleanup();
    const tail = readLogTail(logFile);
    return {
      exitCode: null,
      stdout: "",
      stderr: `${error instanceof Error ? error.message : String(error)}${tail ? `\n--- log tail ---\n${tail}` : ""}`,
      timedOut: false,
    };
  } finally {
    try {
      unlinkSync(logFile);
    } catch {
      /* ignore */
    }
  }
}

export interface VmPtyHandle {
  id: string;
  pid: number;
  cols: number;
  rows: number;
  write(data: string): void;
  resize(cols: number, rows: number): void;
  close(): void;
}

export async function openMicroVmPty(
  name: string,
  config: BoxConfig,
  opts: {
    id: string;
    command: string;
    cols: number;
    rows: number;
    env: Record<string, string>;
    onEvent: (ev: PtyEvent) => void;
  },
): Promise<VmPtyHandle> {
  const conn = await getVmConnection(name, config);
  const uidgid = vmUidGid(config);
  let cols = opts.cols;
  let rows = opts.rows;
  const started = await conn.openPty({
    id: opts.id,
    command: guestCommand(config, opts.command),
    cwd: vmCwd(config),
    env: opts.env,
    uid: uidgid.uid,
    gid: uidgid.gid,
    cols,
    rows,
    onEvent: opts.onEvent,
  });
  return {
    id: opts.id,
    pid: started.pid,
    get cols() {
      return cols;
    },
    get rows() {
      return rows;
    },
    write(data: string) {
      conn.sendPtyInput(opts.id, data);
    },
    resize(c: number, r: number) {
      cols = c;
      rows = r;
      conn.sendPtyResize(opts.id, c, r);
    },
    close() {
      conn.sendPtyClose(opts.id);
    },
  };
}

export function isMicroVmConfig(config: BoxConfig | undefined): boolean {
  return config?.isolation?.backend === "microvm";
}

/** Whether the box is currently running in the microVM backend (runtime state wins over edited config). */
export function activeIsMicroVm(config: BoxConfig | undefined): boolean {
  if (!config) return false;
  const runtime = readRuntime(config.name);
  if (runtime.backend) return runtime.backend === "microvm";
  return isMicroVmConfig(config);
}

export function cleanupMicroVmRuntime(name: string): void {
  const conn = vmConnections.get(name);
  if (conn) {
    vmConnections.delete(name);
    conn.close();
  }
  closeVmAux(name);
  try {
    const rt = readRuntime(name);
    killPidBestEffort(rt.audioPid);
    for (const rpid of rt.relayPids ?? []) killPidBestEffort(rpid);
  } catch {
    /* ignore */
  }
  const child = vmChildren.get(name);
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
  vmChildren.delete(name);
  try {
    unlinkSync(vmSocketPath(name));
  } catch {
    /* ignore */
  }
}
