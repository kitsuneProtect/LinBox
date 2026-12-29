import { chmodSync, cpSync, existsSync, mkdirSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { randomBytes } from "node:crypto";
import { dirname, join } from "node:path";
import {
  applyPreset,
  createDefaultBoxConfig,
  isValidBoxName,
  normalizeBoxConfig,
  normalizeEncryptionConfig,
  normalizeGuiConfig,
  normalizeIsolationConfig,
  normalizeLimitsConfig,
  normalizeNetworkConfig,
  normalizePrivacyConfig,
  normalizePrivilegedConfig,
  normalizeProgramsConfig,
  mergeSpoofingConfig,
  normalizeSecurityConfig,
  normalizeSpoofingConfig,
  normalizeTriggersConfig,
  normalizeUserConfig,
  usesProtectedContainer,
  type BoxConfig,
  type BoxInfo,
  type BoxRuntime,
  type CreateBoxInput,
} from "@sandbox/shared";
import { boxConfigPath, boxPaths, boxesConfigDir, boxesDataDir, resolveStoragePath } from "./paths";
import { isProtectedMountActive } from "./protected-mount";
import { removeBtrfsSnapshotFiles } from "./btrfs";
import { killCgroup } from "./cgroup";
import { repairUpperPermissions } from "./user";
import { validateNetworkConfig } from "./netns";
import { validateSpoofingConfig } from "./spoofing";

function ensureDir(dir: string) {
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
}

/** TUI/CLI send a complete normalized SpoofingConfig; RPC callers may send partial patches. */
function isFullSpoofingConfig(value: unknown): boolean {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const v = value as Record<string, unknown>;
  const keys = [
    "enabled", "seed", "consistency", "profile", "browser",
    "cpu", "memory", "dmi", "disks", "gpu", "network", "monitors", "input",
    "audio", "usb", "pci", "os", "sensors", "tcp", "antiVm",
  ];
  return keys.every((k) => k in v);
}

function validateSecurityConfig(sec: BoxConfig["security"]): void {
  if (sec.landlock.enabled && sec.landlock.mode === "allowlist" && sec.landlock.allow.length === 0) {
    throw new RpcError("INVALID_ARGUMENT", "Landlock allowlist mode requires at least one allow path");
  }
  if (sec.landlock.enabled && sec.landlock.network.enabled) {
    for (const port of sec.landlock.network.connectPorts) {
      if (port < 1 || port > 65535) throw new RpcError("INVALID_ARGUMENT", `Invalid Landlock connect port: ${port}`);
    }
  }
}

function validatePrivacyConfig(privacy: BoxConfig["privacy"]): void {
  for (const item of privacy.maskPaths) {
    const raw = item.trim();
    if (!raw || raw === "/" || raw.includes("\n") || raw.includes("\0")) {
      throw new RpcError("INVALID_ARGUMENT", `Invalid privacy mask path: ${item}`);
    }
  }
}

function forceRemoveTree(root: string): void {
  if (!existsSync(root)) return;
  const fix = (dir: string) => {
    try {
      chmodSync(dir, 0o700);
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const full = `${dir}/${entry.name}`;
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

export function listBoxNames(): string[] {
  ensureDir(boxesConfigDir());
  return readdirSync(boxesConfigDir())
    .filter((f) => f.endsWith(".json"))
    .map((f) => f.slice(0, -5))
    .sort();
}

export function readConfig(name: string): BoxConfig | null {
  const file = boxConfigPath(name);
  if (!existsSync(file)) return null;
  try {
    const parsed = JSON.parse(readFileSync(file, "utf8")) as BoxConfig;
    return normalizeBoxConfig(parsed);
  } catch {
    return null;
  }
}

export function writeConfig(config: BoxConfig): void {
  const file = boxConfigPath(config.name);
  ensureDir(dirname(file));
  writeFileSync(file, JSON.stringify(config, null, 2) + "\n");
}

export function readRuntime(name: string): BoxRuntime {
  const cfg = readConfig(name);
  const paths = boxPaths(name, cfg?.storagePath, cfg?.ramDisk);
  if (!existsSync(paths.runtime)) return { status: "stopped" };
  try {
    const runtime = JSON.parse(readFileSync(paths.runtime, "utf8")) as BoxRuntime;
    if (runtime.status === "running" && runtime.pid) {
      try {
        process.kill(runtime.pid, 0);
      } catch {
        runtime.status = "exited";
        runtime.exitedAt = runtime.exitedAt ?? new Date().toISOString();
        runtime.exitCode = runtime.exitCode ?? null;
        // Clear stale handles so cleanup logic cannot act on recycled pids
        // or the previous run's network supervisor/cgroup.
        runtime.pid = undefined;
        runtime.netPid = undefined;
        runtime.netAuxPid = undefined;
        runtime.netBackend = undefined;
        runtime.netProxyUrl = undefined;
        runtime.cgroup = undefined;
        writeRuntime(name, runtime);
      }
    }
    return runtime;
  } catch {
    return { status: "stopped" };
  }
}

export function writeRuntime(name: string, runtime: BoxRuntime): void {
  const cfg = readConfig(name);
  const paths = boxPaths(name, cfg?.storagePath, cfg?.ramDisk);
  ensureDir(paths.root);
  writeFileSync(paths.runtime, JSON.stringify(runtime, null, 2) + "\n");
}

export function createBox(input: CreateBoxInput): BoxConfig {
  if (!isValidBoxName(input.name)) {
    throw new RpcError("INVALID_NAME", "Box name must match [a-zA-Z0-9][a-zA-Z0-9._-]{0,47}");
  }
  if (readConfig(input.name)) {
    throw new RpcError("ALREADY_EXISTS", `Box "${input.name}" already exists`);
  }
  let config = createDefaultBoxConfig(input);
  if (input.preset) {
    try {
      config = applyPreset(config, input.preset);
    } catch (error) {
      throw new RpcError("INVALID_PRESET", error instanceof Error ? error.message : String(error));
    }
  }
  if (config.spoofing.enabled && !config.spoofing.seed) {
    config.spoofing = { ...config.spoofing, seed: randomBytes(16).toString("hex") };
  }
  try {
    validateNetworkConfig(config.network, { allowHostTransparent: config.isolation?.backend === "microvm" });
    validateSecurityConfig(config.security);
    validatePrivacyConfig(config.privacy);
    validateSpoofingConfig(config.spoofing);
    if (config.privileged.packageInstall) {
      if (config.isolation?.backend === "microvm") {
        throw new RpcError("INVALID_ARGUMENT", "Package install mode is supported only with the namespace backend");
      }
      if (config.filesystem.mode !== "overlay") {
        throw new RpcError("INVALID_ARGUMENT", "Package install mode requires filesystem.mode=overlay");
      }
    }
  } catch (error) {
    if (error instanceof RpcError) throw error;
    throw new RpcError("INVALID_ARGUMENT", error instanceof Error ? error.message : String(error));
  }
  try {
    config.storagePath = resolveStoragePath(config.storagePath);
  } catch (error) {
    throw new RpcError("INVALID_PATH", error instanceof Error ? error.message : String(error));
  }
  const root = boxPaths(config.name, config.storagePath, config.ramDisk).root;
  if (existsSync(root) && readdirSync(root).length > 0) {
    throw new RpcError("ALREADY_EXISTS", `Data path already exists and is not empty: ${root}`);
  }
  writeConfig(config);
  ensureDir(root);
  return config;
}

export function updateBox(name: string, patch: Partial<BoxConfig>): BoxConfig {
  const current = readConfig(name);
  if (!current) throw new RpcError("NOT_FOUND", `Box "${name}" not found`);
  const nextRamDisk = typeof patch.ramDisk === "boolean" ? patch.ramDisk : current.ramDisk;
  let nextStorage = current.storagePath;
  if (Object.prototype.hasOwnProperty.call(patch, "storagePath")) {
    try {
      nextStorage = resolveStoragePath(patch.storagePath);
    } catch (error) {
      throw new RpcError("INVALID_PATH", error instanceof Error ? error.message : String(error));
    }
  }
  const oldRoot = boxPaths(name, current.storagePath, current.ramDisk).root;
  const newRoot = boxPaths(name, nextStorage, nextRamDisk).root;
  if (newRoot !== oldRoot) {
    const runtime = readRuntime(name);
    if (runtime.status === "running") {
      throw new RpcError("ALREADY_RUNNING", "Stop the box before changing its data path");
    }
    if (current.encryption.enabled && current.encryption.rootProtection && isProtectedMountActive(name, current)) {
      throw new RpcError("ALREADY_RUNNING", "Lock the protected container before changing its data path");
    }
    if (existsSync(oldRoot)) {
      if (existsSync(newRoot)) {
        if (readdirSync(newRoot).length > 0) {
          throw new RpcError("ALREADY_EXISTS", `Target data path already exists: ${newRoot}`);
        }
        rmSync(newRoot, { recursive: true, force: true });
      }
      ensureDir(dirname(newRoot));
      try {
        renameSync(oldRoot, newRoot);
      } catch {
        try {
          const oldWork = `${oldRoot}/work`;
          cpSync(oldRoot, newRoot, {
            recursive: true,
            filter: (src) => src !== oldWork && !src.startsWith(oldWork + "/"),
          });
          ensureDir(`${newRoot}/work`);
          forceRemoveTree(oldRoot);
        } catch (error) {
          throw new RpcError("MOVE_FAILED", error instanceof Error ? error.message : String(error));
        }
      }
    } else {
      ensureDir(newRoot);
    }
  }
  const nextEncryption = normalizeEncryptionConfig({
    ...current.encryption,
    ...(patch.encryption ?? {}),
  });
  if (current.encryption.enabled && nextEncryption.rootProtection !== current.encryption.rootProtection) {
    throw new RpcError(
      "INVALID_ARGUMENT",
      "encryption.rootProtection cannot be changed after the container is enabled; create a new box instead",
    );
  }
  if (current.encryption.enabled && !nextEncryption.enabled) {
    const containerDir = `${newRoot}/container`;
    const headerFile = `${containerDir}/header.json`;
    if (existsSync(headerFile)) {
      let locked = true;
      try {
        const st = JSON.parse(readFileSync(`${containerDir}/state.json`, "utf8")) as { locked?: boolean };
        locked = typeof st.locked === "boolean" ? st.locked : true;
      } catch {
        locked = true;
      }
      if (existsSync(`${containerDir}/data.enc`) || !existsSync(`${newRoot}/upper`)) locked = true;
      if (locked) {
        throw new RpcError("CONTAINER_LOCKED", "Unlock the container before disabling encryption");
      }
      forceRemoveTree(containerDir);
    }
  }
  const { storagePath: _ignoredStoragePath, ramDisk: _ignoredRamDisk, encryption: _ignoredEncryption, ...restPatch } = patch;
  const nextSecurity = patch.security
    ? normalizeSecurityConfig({
        ...current.security,
        ...patch.security,
        landlock: patch.security.landlock
          ? {
              ...current.security.landlock,
              ...patch.security.landlock,
              network: {
                ...current.security.landlock.network,
                ...(patch.security.landlock.network ?? {}),
              },
            }
          : current.security.landlock,
      })
    : current.security;
  const nextPrivacy = patch.privacy
    ? normalizePrivacyConfig({
        ...current.privacy,
        ...patch.privacy,
        fingerprint: { ...current.privacy.fingerprint, ...(patch.privacy.fingerprint ?? {}) },
      })
    : current.privacy;
  const nextTriggers = patch.triggers
    ? normalizeTriggersConfig({ ...current.triggers, ...patch.triggers })
    : current.triggers;
  const nextPrograms = patch.programs
    ? normalizeProgramsConfig({ ...current.programs, ...patch.programs })
    : current.programs;
  const nextPrivileged = patch.privileged
    ? normalizePrivilegedConfig({ ...current.privileged, ...patch.privileged })
    : current.privileged;
  const nextUser = patch.user ? normalizeUserConfig({ ...current.user, ...patch.user }) : current.user;
  const nextIsolation = patch.isolation
    ? normalizeIsolationConfig({
        ...current.isolation,
        ...patch.isolation,
        microvm: { ...current.isolation.microvm, ...(patch.isolation.microvm ?? {}) },
      })
    : current.isolation;
  let nextSpoofing = patch.spoofing
    ? isFullSpoofingConfig(patch.spoofing)
      ? normalizeSpoofingConfig(patch.spoofing as Parameters<typeof normalizeSpoofingConfig>[0])
      : mergeSpoofingConfig(current.spoofing, patch.spoofing)
    : current.spoofing;
  if (patch.spoofing && nextSpoofing.enabled && !nextSpoofing.seed) {
    nextSpoofing = { ...nextSpoofing, seed: randomBytes(16).toString("hex") };
  }
  const next: BoxConfig = {
    ...current,
    ...restPatch,
    storagePath: nextStorage,
    name: current.name,
    filesystem: { ...current.filesystem, ...(patch.filesystem ?? {}) },
    network: normalizeNetworkConfig({ ...current.network, ...(patch.network ?? {}) }),
    gui: normalizeGuiConfig({ ...current.gui, ...(patch.gui ?? {}) }),
    security: nextSecurity,
    isolation: nextIsolation,
    privacy: nextPrivacy,
    spoofing: nextSpoofing,
    encryption: nextEncryption,
    ramDisk: nextRamDisk,
    triggers: nextTriggers,
    programs: nextPrograms,
    privileged: nextPrivileged,
    user: nextUser,
    limits: patch.limits ? normalizeLimitsConfig(patch.limits) : current.limits,
    env: { ...current.env, ...(patch.env ?? {}) },
    createdAt: current.createdAt,
    updatedAt: new Date().toISOString(),
  };
  try {
    validateNetworkConfig(next.network, { allowHostTransparent: next.isolation?.backend === "microvm" });
    validateSecurityConfig(next.security);
    validatePrivacyConfig(next.privacy);
    validateSpoofingConfig(next.spoofing);
    if (next.privileged.packageInstall) {
      if (next.isolation?.backend === "microvm") {
        throw new RpcError("INVALID_ARGUMENT", "Package install mode is supported only with the namespace backend");
      }
      if (next.filesystem.mode !== "overlay") {
        throw new RpcError("INVALID_ARGUMENT", "Package install mode requires filesystem.mode=overlay");
      }
    }
  } catch (error) {
    if (error instanceof RpcError) throw error;
    throw new RpcError("INVALID_NETWORK", error instanceof Error ? error.message : String(error));
  }
  writeConfig(next);
  return next;
}

export function deleteBox(name: string, purge = true): void {
  const config = readConfig(name);
  if (!config) throw new RpcError("NOT_FOUND", `Box "${name}" not found`);
  const runtime = readRuntime(name);
  if (runtime.status === "running" && runtime.pid) {
    const target = runtime.netPid ?? runtime.pid;
    try {
      process.kill(-target, "SIGTERM");
    } catch {
      try {
        process.kill(target, "SIGTERM");
      } catch {
        /* ignore */
      }
    }
    try {
      process.kill(runtime.pid, "SIGTERM");
    } catch {
      /* ignore */
    }
    // Never purge under a live box: wait for the process group to die, then
    // escalate through the cgroup (SIGKILL) before removing data.
    const alive = (pid: number) => {
      try {
        process.kill(pid, 0);
        return true;
      } catch {
        return false;
      }
    };
    const deadline = Date.now() + 3000;
    while (Date.now() < deadline && (alive(target) || alive(runtime.pid))) {
      Bun.sleepSync(100);
    }
    if (alive(target) || alive(runtime.pid)) {
      if (runtime.cgroup) killCgroup(runtime.cgroup);
      try {
        process.kill(-target, "SIGKILL");
      } catch {
        /* ignore */
      }
      try {
        process.kill(runtime.pid, "SIGKILL");
      } catch {
        /* ignore */
      }
    }
  }
  if (purge) {
    // Remove data first: if deletion fails, the config stays so the user can retry.
    repairUpperPermissions(config);
    const root = boxPaths(name, config.storagePath, config.ramDisk).root;
    removeBtrfsSnapshotFiles(join(root, "snapshots"));
    forceRemoveTree(root);
    rmSync(boxConfigPath(name), { force: true });
  } else {
    rmSync(boxConfigPath(name), { force: true });
    writeRuntime(name, { status: "stopped" });
  }
}

export function getBox(name: string): BoxInfo {
  const config = readConfig(name);
  if (!config) throw new RpcError("NOT_FOUND", `Box "${name}" not found`);
  const runtime = readRuntime(name);
  const p = boxPaths(name, config.storagePath, config.ramDisk, usesProtectedContainer(config.encryption));
  return {
    config,
    runtime,
    paths: { root: p.root, upper: p.upper, work: p.work, log: p.log },
  };
}

export function listBoxes(): BoxInfo[] {
  return listBoxNames().map((name) => getBox(name));
}

export class RpcError extends Error {
  constructor(
    public code: string,
    message: string,
  ) {
    super(message);
  }
}
