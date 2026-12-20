import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import type { BoxConfig, ContainerStatus } from "@sandbox/shared";
import { usesProtectedContainer } from "@sandbox/shared";
import { boxPaths } from "./paths";
import { readConfig, readRuntime, RpcError } from "./store";
import { isProtectedMountActive, startProtectedMount, stopProtectedMountSync } from "./protected-mount";
import {
  decryptBuffer,
  decryptFileTo,
  encryptBuffer,
  keyFromPasswordHeader,
  passwordKdf,
  writeEncryptedFile,
} from "./crypto";

export const CONTAINER_AAD = Buffer.from("sandbox-container-master-key", "utf8");

export interface ContainerHeader {
  version: 1;
  algorithm: "aes-256-gcm";
  kdf: { salt: string; N: number; r: number; p: number };
  wrappedKey: { iv: string; tag: string; data: string };
  createdAt: string;
  updatedAt: string;
}

interface ContainerState {
  locked: boolean;
  updatedAt: string;
  size?: number;
}

const unlockedKeys = new Map<string, { key: Buffer; root: string; at: string }>();

function ensureDir(dir: string): void {
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
}

function forceRemoveTree(root: string): void {
  if (!existsSync(root)) return;
  const fix = (dir: string) => {
    try {
      chmodSync(dir, 0o700);
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        // Never chmod through symlinks: spoof trees contain relative symlinks to
        // directories (e.g. dev/disk/by-id -> ../../sda); following them would
        // strip the execute bit from the target directory and make rmSync fail.
        if (entry.isSymbolicLink()) continue;
        if (entry.isDirectory()) fix(full);
        else {
          try {
            chmodSync(full, 0o600);
          } catch {
            /* ignore */
          }
        }
      }
    } catch {
      /* ignore */
    }
  };
  fix(root);
  rmSync(root, { recursive: true, force: true });
}

function containerPaths(name: string, config?: BoxConfig) {
  const cfg = config ?? readConfig(name);
  if (!cfg) throw new RpcError("NOT_FOUND", `Box "${name}" not found`);
  const root = boxPaths(name, cfg.storagePath, cfg.ramDisk).root;
  const dir = path.join(root, "container");
  return {
    cfg,
    root,
    dir,
    header: path.join(dir, "header.json"),
    state: path.join(dir, "state.json"),
    data: path.join(dir, "data.enc"),
    backup: path.join(dir, "master-key.backup"),
  };
}

export function readContainerHeader(name: string, config?: BoxConfig): ContainerHeader | null {
  const p = containerPaths(name, config);
  if (!existsSync(p.header)) return null;
  try {
    const parsed = JSON.parse(readFileSync(p.header, "utf8")) as ContainerHeader;
    if (!parsed || parsed.version !== 1 || !parsed.kdf || !parsed.wrappedKey) return null;
    return parsed;
  } catch {
    return null;
  }
}

function readContainerState(root: string): ContainerState | null {
  const file = path.join(root, "container", "state.json");
  if (!existsSync(file)) return null;
  try {
    const parsed = JSON.parse(readFileSync(file, "utf8")) as ContainerState;
    return typeof parsed?.locked === "boolean" ? parsed : null;
  } catch {
    return null;
  }
}

function writeContainerState(root: string, state: ContainerState): void {
  const file = path.join(root, "container", "state.json");
  ensureDir(path.dirname(file));
  writeFileSync(file, JSON.stringify(state, null, 2) + "\n", { mode: 0o600 });
  try {
    chmodSync(file, 0o600);
  } catch {
    /* ignore */
  }
}

function effectiveLocked(p: { root: string; data: string; cfg: BoxConfig }): boolean {
  if (usesProtectedContainer(p.cfg.encryption)) {
    return !isProtectedMountActive(p.cfg.name, p.cfg);
  }
  const state = readContainerState(p.root);
  if (state) return state.locked;
  if (existsSync(p.data)) return true;
  return !existsSync(boxPaths(p.cfg.name, p.cfg.storagePath, p.cfg.ramDisk).upper);
}

export function containerStatus(name: string, config?: BoxConfig): ContainerStatus {
  const p = containerPaths(name, config);
  const header = readContainerHeader(name, p.cfg);
  const initialized = Boolean(header);
  const state = readContainerState(p.root);
  const locked = initialized ? effectiveLocked(p) : true;
  let size = state?.size;
  if (size === undefined && existsSync(p.data)) {
    try {
      size = statSync(p.data).size;
    } catch {
      /* ignore */
    }
  }
  const cached = unlockedKeys.get(name);
  return {
    name,
    enabled: p.cfg.encryption.enabled,
    initialized,
    locked,
    keyLoaded: initialized && Boolean(cached) && cached?.root === p.root,
    autoLock: p.cfg.encryption.autoLock,
    encryptSnapshots: p.cfg.encryption.encryptSnapshots,
    rootProtection: p.cfg.encryption.rootProtection,
    mounted: usesProtectedContainer(p.cfg.encryption) ? isProtectedMountActive(p.cfg.name, p.cfg) : undefined,
    algorithm: header?.algorithm,
    createdAt: header?.createdAt,
    updatedAt: state?.updatedAt ?? header?.updatedAt,
    size,
    hasBackup: existsSync(p.backup),
    backupPath: existsSync(p.backup) ? p.backup : undefined,
    dataPath: existsSync(p.data) ? p.data : undefined,
  };
}

function deriveMasterKey(header: ContainerHeader, password: string): Buffer {
  if (!password) throw new RpcError("PASSWORD_REQUIRED", "Container password is required");
  let kdfKey: Buffer;
  try {
    kdfKey = keyFromPasswordHeader(password, {
      v: 1,
      alg: "aes-256-gcm",
      kdf: "scrypt",
      salt: header.kdf.salt,
      N: header.kdf.N,
      r: header.kdf.r,
      p: header.kdf.p,
    });
  } catch (error) {
    throw new RpcError("BAD_PASSWORD", error instanceof Error ? error.message : "Invalid container password");
  }
  try {
    return decryptBuffer(kdfKey, header.wrappedKey, CONTAINER_AAD);
  } catch {
    throw new RpcError("BAD_PASSWORD", "Invalid container password");
  }
}

export function deriveMasterKeyFromContainerHeader(header: ContainerHeader, password: string): Buffer {
  return deriveMasterKey(header, password);
}

export function deriveContainerMasterKey(name: string, password: string, config?: BoxConfig): Buffer {
  const header = readContainerHeader(name, config);
  if (!header) throw new RpcError("CONTAINER_NOT_INITIALIZED", `Container for "${name}" is not initialized`);
  return deriveMasterKey(header, password);
}

export function getContainerMasterKey(name: string, config?: BoxConfig, password?: string): Buffer | undefined {
  const p = containerPaths(name, config);
  const cached = unlockedKeys.get(name);
  if (cached && cached.root === p.root) return cached.key;
  const header = readContainerHeader(name, p.cfg);
  if (!header) return undefined;
  if (password) return deriveMasterKey(header, password);
  return undefined;
}

export async function initContainer(name: string, password: string, config?: BoxConfig): Promise<ContainerStatus> {
  const p = containerPaths(name, config);
  if (!p.cfg.encryption.enabled) {
    throw new RpcError("ENCRYPTION_DISABLED", `Encryption is not enabled for "${name}" (update with --encrypt)`);
  }
  if (!password) throw new RpcError("PASSWORD_REQUIRED", "Container password is required");
  if (existsSync(p.header)) throw new RpcError("ALREADY_EXISTS", `Container for "${name}" is already initialized`);
  ensureDir(p.root);
  ensureDir(p.dir);
  const masterKey = randomBytes(32);
  const kdf = passwordKdf(password);
  const wrapped = encryptBuffer(kdf.key, masterKey, CONTAINER_AAD);
  const now = new Date().toISOString();
  const header: ContainerHeader = {
    version: 1,
    algorithm: "aes-256-gcm",
    kdf: { salt: kdf.header.salt!, N: kdf.header.N!, r: kdf.header.r!, p: kdf.header.p! },
    wrappedKey: wrapped,
    createdAt: now,
    updatedAt: now,
  };
  writeFileSync(p.header, JSON.stringify(header, null, 2) + "\n", { mode: 0o600 });
  try {
    chmodSync(p.header, 0o600);
  } catch {
    /* ignore */
  }
  if (usesProtectedContainer(p.cfg.encryption)) {
    try {
      await startProtectedMount(name, p.cfg, masterKey);
    } catch (error) {
      try {
        unlinkSync(p.header);
      } catch {
        /* ignore */
      }
      stopProtectedMountSync(name, p.cfg);
      throw new RpcError("PROTECTED_MOUNT_FAILED", error instanceof Error ? error.message : String(error));
    }
    writeContainerState(p.root, { locked: false, updatedAt: now });
    unlockedKeys.set(name, { key: masterKey, root: p.root, at: now });
    return containerStatus(name, p.cfg);
  }
  ensureDir(boxPaths(name, p.cfg.storagePath, p.cfg.ramDisk).upper);
  ensureDir(boxPaths(name, p.cfg.storagePath, p.cfg.ramDisk).work);
  writeContainerState(p.root, { locked: false, updatedAt: now });
  unlockedKeys.set(name, { key: masterKey, root: p.root, at: now });
  return containerStatus(name, p.cfg);
}

export async function unlockContainer(name: string, password: string, config?: BoxConfig): Promise<ContainerStatus> {
  const p = containerPaths(name, config);
  const header = readContainerHeader(name, p.cfg);
  if (!header) {
    throw new RpcError("CONTAINER_NOT_INITIALIZED", `Container for "${name}" is not initialized`);
  }
  const masterKey = deriveMasterKey(header, password);
  ensureDir(p.root);
  ensureDir(p.dir);
  const locked = effectiveLocked(p);
  const bp = boxPaths(name, p.cfg.storagePath, p.cfg.ramDisk, usesProtectedContainer(p.cfg.encryption));
  const now = new Date().toISOString();
  if (usesProtectedContainer(p.cfg.encryption)) {
    if (!locked && isProtectedMountActive(name, p.cfg)) {
      unlockedKeys.set(name, { key: masterKey, root: p.root, at: now });
      writeContainerState(p.root, { ...(readContainerState(p.root) ?? {}), locked: false, updatedAt: now });
      return containerStatus(name, p.cfg);
    }
    try {
      await startProtectedMount(name, p.cfg, masterKey);
    } catch (error) {
      throw new RpcError("PROTECTED_MOUNT_FAILED", error instanceof Error ? error.message : String(error));
    }
    unlockedKeys.set(name, { key: masterKey, root: p.root, at: now });
    writeContainerState(p.root, { ...(readContainerState(p.root) ?? {}), locked: false, updatedAt: now });
    return containerStatus(name, p.cfg);
  }
  if (!locked) {
    ensureDir(bp.upper);
    ensureDir(bp.work);
    unlockedKeys.set(name, { key: masterKey, root: p.root, at: now });
    writeContainerState(p.root, { ...(readContainerState(p.root) ?? {}), locked: false, updatedAt: now });
    return containerStatus(name, p.cfg);
  }
  if (existsSync(p.data)) {
    const tempTar = path.join(p.dir, `.unlock-${process.pid}-${randomBytes(4).toString("hex")}.tar.gz`);
    try {
      try {
        decryptFileTo(p.data, tempTar, masterKey);
      } catch (error) {
        throw new RpcError(
          "CONTAINER_CORRUPT",
          `Failed to decrypt container data: ${error instanceof Error ? error.message : String(error)}`,
        );
      }
      forceRemoveTree(bp.upper);
      forceRemoveTree(bp.work);
      ensureDir(bp.root);
      const res = spawnSync("tar", ["-xzf", tempTar, "-C", p.root, "upper"], { encoding: "utf8" });
      if (res.status !== 0) {
        throw new RpcError("UNLOCK_FAILED", (res.stderr || res.stdout || "tar extraction failed").trim());
      }
      ensureDir(bp.upper);
      ensureDir(bp.work);
      unlinkSync(p.data);
      writeContainerState(p.root, { locked: false, updatedAt: now });
    } finally {
      try {
        if (existsSync(tempTar)) unlinkSync(tempTar);
      } catch {
        /* ignore */
      }
    }
  } else {
    ensureDir(bp.upper);
    ensureDir(bp.work);
    writeContainerState(p.root, { locked: false, updatedAt: now });
  }
  unlockedKeys.set(name, { key: masterKey, root: p.root, at: now });
  return containerStatus(name, p.cfg);
}

export function lockContainer(name: string, opts: { password?: string; auto?: boolean; config?: BoxConfig } = {}): ContainerStatus {
  const p = containerPaths(name, opts.config);
  const header = readContainerHeader(name, p.cfg);
  if (!header) {
    throw new RpcError("CONTAINER_NOT_INITIALIZED", `Container for "${name}" is not initialized`);
  }
  if (!opts.auto) {
    const runtime = readRuntime(name);
    if (runtime.status === "running") {
      throw new RpcError("ALREADY_RUNNING", `Stop box "${name}" before locking its container`);
    }
  }
  const cached = unlockedKeys.get(name);
  let key: Buffer | undefined = cached && cached.root === p.root ? cached.key : undefined;
  if (!key && opts.password) key = deriveMasterKey(header, opts.password);
  if (!key) throw new RpcError("PASSWORD_REQUIRED", "Container password is required to lock (master key is not loaded)");
  const now = new Date().toISOString();
  if (effectiveLocked(p)) {
    unlockedKeys.delete(name);
    return containerStatus(name, p.cfg);
  }
  const protectedMode = usesProtectedContainer(p.cfg.encryption);
  const bp = boxPaths(name, p.cfg.storagePath, p.cfg.ramDisk, protectedMode);
  ensureDir(p.dir);
  ensureDir(bp.root);
  if (!protectedMode) {
    ensureDir(bp.upper);
    ensureDir(bp.work);
  }
  const tempTar = path.join(p.dir, `.lock-${process.pid}-${randomBytes(4).toString("hex")}.tar.gz`);
  const tmpEnc = p.data + ".tmp";
  try {
    const tarArgs = protectedMode
      ? ["-czf", tempTar, "-C", bp.overlay, "upper"]
      : ["-czf", tempTar, "-C", bp.root, "upper"];
    const tarRes = spawnSync("tar", tarArgs, { encoding: "utf8" });
    if (tarRes.status !== 0) {
      throw new RpcError("LOCK_FAILED", (tarRes.stderr || tarRes.stdout || "tar failed").trim());
    }
    writeEncryptedFile(tempTar, tmpEnc, key, {
      v: 1,
      alg: "aes-256-gcm",
      kdf: "raw",
      meta: { type: "container-upper", box: name, version: 1 },
    });
    renameSync(tmpEnc, p.data);
    try {
      chmodSync(p.data, 0o600);
    } catch {
      /* ignore */
    }
    const size = statSync(p.data).size;
    if (protectedMode) {
      stopProtectedMountSync(name, p.cfg);
    } else {
      forceRemoveTree(bp.upper);
      forceRemoveTree(bp.work);
    }
    writeContainerState(p.root, { locked: true, updatedAt: now, size });
    unlockedKeys.delete(name);
    return containerStatus(name, p.cfg);
  } catch (error) {
    try {
      if (existsSync(tmpEnc)) unlinkSync(tmpEnc);
    } catch {
      /* ignore */
    }
    if (error instanceof RpcError) throw error;
    throw new RpcError("LOCK_FAILED", error instanceof Error ? error.message : String(error));
  } finally {
    try {
      if (existsSync(tempTar)) unlinkSync(tempTar);
    } catch {
      /* ignore */
    }
  }
}

export function autoLockContainer(name: string, config?: BoxConfig): void {
  const cfg = config ?? readConfig(name);
  if (!cfg || !cfg.encryption.enabled || !cfg.encryption.autoLock) return;
  if (!unlockedKeys.has(name)) return;
  try {
    lockContainer(name, { auto: true, config: cfg });
  } catch {
    /* best effort: never break stop/exit handlers */
  }
}

export async function prepareContainerForStart(name: string, config: BoxConfig, password?: string): Promise<void> {
  if (!config.encryption.enabled) return;
  const status = containerStatus(name, config);
  if (!status.initialized) {
    throw new RpcError(
      "CONTAINER_NOT_INITIALIZED",
      `Container for "${name}" is not initialized; run: sandbox container ${name} init`,
    );
  }
  if (usesProtectedContainer(config.encryption)) {
    const p = containerPaths(name, config);
    if (isProtectedMountActive(name, config)) {
      const cached = getContainerMasterKey(name, config);
      if (!cached && password) {
        const key = deriveContainerMasterKey(name, password, config);
        unlockedKeys.set(name, { key, root: p.root, at: new Date().toISOString() });
      }
      return;
    }
    const cached = getContainerMasterKey(name, config);
    if (cached) {
      try {
        await startProtectedMount(name, config, cached);
      } catch (error) {
        throw new RpcError("PROTECTED_MOUNT_FAILED", error instanceof Error ? error.message : String(error));
      }
      writeContainerState(p.root, { ...(readContainerState(p.root) ?? {}), locked: false, updatedAt: new Date().toISOString() });
      return;
    }
    if (!password) {
      throw new RpcError(
        "CONTAINER_LOCKED",
        `Container for "${name}" is locked; pass --password / SANDBOX_CONTAINER_PASSWORD or unlock it first`,
      );
    }
    await unlockContainer(name, password, config);
    return;
  }
  const bp = boxPaths(name, config.storagePath, config.ramDisk);
  if (status.locked) {
    if (!password) {
      throw new RpcError(
        "CONTAINER_LOCKED",
        `Container for "${name}" is locked; pass --password / SANDBOX_CONTAINER_PASSWORD or unlock it first`,
      );
    }
    await unlockContainer(name, password, config);
    return;
  }
  if (!status.keyLoaded) {
    if (!password) {
      throw new RpcError(
        "CONTAINER_LOCKED",
        `Container key for "${name}" is not loaded; pass --password / SANDBOX_CONTAINER_PASSWORD`,
      );
    }
    const key = deriveContainerMasterKey(name, password, config);
    unlockedKeys.set(name, { key, root: bp.root, at: new Date().toISOString() });
  }
  ensureDir(bp.upper);
  ensureDir(bp.work);
}

export function containerBackupKey(
  name: string,
  opts: { password?: string; out?: string; config?: BoxConfig } = {},
): { path: string; masterKey: string; createdAt: string } {
  const p = containerPaths(name, opts.config);
  const header = readContainerHeader(name, p.cfg);
  if (!header) throw new RpcError("CONTAINER_NOT_INITIALIZED", `Container for "${name}" is not initialized`);
  let key: Buffer | undefined = opts.password ? deriveMasterKey(header, opts.password) : undefined;
  if (!key) {
    const cached = unlockedKeys.get(name);
    if (cached && cached.root === p.root) key = cached.key;
  }
  if (!key) throw new RpcError("PASSWORD_REQUIRED", "Container password is required to back up the master key");
  let outPath = p.backup;
  if (opts.out) {
    const raw = opts.out.trim();
    const expanded = raw === "~" || raw.startsWith("~/") ? path.join(os.homedir(), raw.slice(1)) : raw;
    outPath = path.resolve(expanded);
  }
  ensureDir(path.dirname(outPath));
  const now = new Date().toISOString();
  const backup = {
    format: "sandbox-container-master-key",
    version: 1,
    box: name,
    algorithm: header.algorithm,
    createdAt: now,
    masterKey: key.toString("hex"),
    kdf: header.kdf,
    wrappedKey: header.wrappedKey,
    note: "Keep this recovery key offline. Anyone with it can decrypt the container without the password.",
  };
  writeFileSync(outPath, JSON.stringify(backup, null, 2) + "\n", { mode: 0o600 });
  try {
    chmodSync(outPath, 0o600);
  } catch {
    /* ignore */
  }
  return { path: outPath, masterKey: key.toString("hex"), createdAt: now };
}

export function forgetContainer(name: string): void {
  try {
    stopProtectedMountSync(name, readConfig(name) ?? undefined);
  } catch {
    /* ignore */
  }
  unlockedKeys.delete(name);
}

export function containerIsLocked(name: string, config?: BoxConfig): boolean {
  const p = containerPaths(name, config);
  if (!p.cfg.encryption.enabled) return false;
  if (!existsSync(p.header)) return false;
  return effectiveLocked(p);
}

export function requireContainerUnlocked(name: string, config: BoxConfig, action: string): void {
  if (!config.encryption.enabled) return;
  const status = containerStatus(name, config);
  if (!status.initialized) {
    throw new RpcError("CONTAINER_NOT_INITIALIZED", `Container for "${name}" is not initialized`);
  }
  if (status.locked) {
    throw new RpcError("CONTAINER_LOCKED", `Container for "${name}" is locked; unlock it before ${action}`);
  }
}
