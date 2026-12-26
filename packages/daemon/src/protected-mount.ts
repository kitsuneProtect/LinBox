import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { existsSync, mkdirSync, openSync, closeSync, rmSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import type { BoxConfig } from "@sandbox/shared";
import { usesProtectedContainer } from "@sandbox/shared";
import { boxPaths } from "./paths";
import { effectiveOverlaySpecs, resolveBoxUser } from "./user";

interface ProtectedMount {
  name: string;
  root: string;
  mount: string;
  child: ChildProcess;
  log: string;
  ready: boolean;
}

const mounts = new Map<string, ProtectedMount>();

export function protectedMountDir(name: string, config: BoxConfig): string {
  return boxPaths(name, config.storagePath, config.ramDisk, usesProtectedContainer(config.encryption)).overlay;
}

export function protectedUpperDir(name: string, config: BoxConfig): string {
  return boxPaths(name, config.storagePath, config.ramDisk, usesProtectedContainer(config.encryption)).upper;
}

export function protectedWorkDir(name: string, config: BoxConfig): string {
  return boxPaths(name, config.storagePath, config.ramDisk, usesProtectedContainer(config.encryption)).work;
}

export function isProtectedMountActive(name: string, config?: BoxConfig): boolean {
  const entry = mounts.get(name);
  if (!entry) return false;
  if (config) {
    const p = boxPaths(name, config.storagePath, config.ramDisk, true);
    if (entry.root !== p.root) return false;
  }
  if (entry.child.exitCode !== null || entry.child.signalCode !== null) {
    mounts.delete(name);
    return false;
  }
  return entry.ready;
}

export function ensureFuseHelperBin(): string | null {
  const src = fileURLToPath(new URL("../native/sandbox-fuse.c", import.meta.url));
  const bin = fileURLToPath(new URL("../bin/sandbox-fuse", import.meta.url));
  try {
    if (!existsSync(src)) return null;
    if (!existsSync(bin) || statSync(bin).mtimeMs < statSync(src).mtimeMs) {
      mkdirSync(path.dirname(bin), { recursive: true });
      const pc = spawnSync("pkg-config", ["--cflags", "--libs", "fuse3"], { encoding: "utf8" });
      const pcArgs = pc.status === 0 ? (pc.stdout || "").trim().split(/\s+/).filter(Boolean) : [];
      const base = ["-O2", "-o", bin, src, ...pcArgs];
      if (pc.status !== 0) base.push("-I/usr/include/fuse3", "-D_FILE_OFFSET_BITS=64", "-lfuse3");
      base.push("-lcrypto", "-lpthread");
      const res = spawnSync("gcc", base, { stdio: "ignore" });
      if (res.status !== 0 || !existsSync(bin)) return null;
      try {
        // chmod via spawnSync to avoid importing chmodSync twice elsewhere
        spawnSync("chmod", ["0755", bin], { stdio: "ignore" });
      } catch {
        /* ignore */
      }
    }
    return bin;
  } catch {
    return null;
  }
}

function cleanStaleMount(mount: string): void {
  // existsSync() returns false for a stale FUSE mount (ENOTCONN), so always ask
  // fusermount3 to detach the mountpoint first.
  try {
    spawnSync("fusermount3", ["-u", "-z", mount], { stdio: "ignore", timeout: 3000 });
  } catch {
    /* ignore */
  }
  try {
    if (existsSync(mount)) rmSync(mount, { recursive: true, force: true });
  } catch {
    /* ignore */
  }
}

function parseEventLine(line: string): { event?: string; message?: string } | null {
  try {
    return JSON.parse(line) as { event?: string; message?: string };
  } catch {
    return null;
  }
}

export async function startProtectedMount(name: string, config: BoxConfig, key?: Buffer): Promise<void> {
  if (!usesProtectedContainer(config.encryption)) return;
  if (isProtectedMountActive(name, config)) return;
  const existing = mounts.get(name);
  if (existing) {
    stopProtectedMountSync(name, config);
  }
  const bin = ensureFuseHelperBin();
  if (!bin) {
    throw new Error("Protected container requires gcc, libfuse3/fuse3 headers and OpenSSL (libcrypto) to build sandbox-fuse");
  }
  const p = boxPaths(name, config.storagePath, config.ramDisk, true);
  mkdirSync(p.root, { recursive: true });
  cleanStaleMount(p.overlay);
  mkdirSync(p.overlay, { recursive: true });
  const log = path.join(p.root, "protected-mount.log");
  const logFd = openSync(log, "a");
  const dataPath = path.join(p.root, "container", "data.enc");
  const altArgs: string[] = [];
  const boxUser = resolveBoxUser(config);
  if (boxUser.subuid && boxUser.subuidStart && boxUser.subgidStart) {
    // Derive the upper-dir index exactly like buildBwrapArgs: iterate the
    // overlay specs, skipping non-clean specs whose host source does not
    // exist (no index bump), counting clean specs unconditionally.
    let cleanIndex = -1;
    let index = 0;
    const fsMode = config.filesystem.mode;
    for (const spec of effectiveOverlaySpecs(config)) {
      if (spec.clean) {
        if (cleanIndex < 0 && (spec.path === "/home" || spec.path.startsWith("/home/"))) {
          cleanIndex = index;
        }
        index++;
        continue;
      }
      if (!existsSync(spec.source)) continue;
      if (fsMode === "overlay" || fsMode === "ephemeral") index++;
    }
    if (cleanIndex >= 0) {
      altArgs.push(
        "--alt-prefix",
        `/upper/${cleanIndex}`,
        "--alt-uid",
        String(boxUser.subuidStart),
        "--alt-gid",
        String(boxUser.subgidStart),
      );
    }
  }
  let child: ChildProcess;
  try {
    child = spawn(
      bin,
      [
        "--mount",
        p.overlay,
        "--daemon-pid",
        String(process.pid),
        "--uid",
        String(typeof process.getuid === "function" ? process.getuid() : 0),
        "--gid",
        String(typeof process.getgid === "function" ? process.getgid() : 0),
        ...altArgs,
        "--data",
        dataPath,
      ],
      { stdio: ["pipe", "pipe", logFd], env: { ...process.env } },
    );
  } finally {
    closeSync(logFd);
  }
  const entry: ProtectedMount = { name, root: p.root, mount: p.overlay, child, log, ready: false };
  mounts.set(name, entry);

  const initial = existsSync(dataPath) ? `KEY ${key ? key.toString("hex") : ""}\n` : "NODATA\n";
  try {
    child.stdin?.write(initial);
  } catch {
    /* handled by exit */
  }

  await new Promise<void>((resolve, reject) => {
    let settled = false;
    let buffer = "";
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try {
        child.kill("SIGTERM");
      } catch {
        /* ignore */
      }
      mounts.delete(name);
      cleanStaleMount(p.overlay);
      reject(new Error(`Protected mount for "${name}" did not become ready in time`));
    }, 30000);
    const finish = (err?: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) {
        mounts.delete(name);
        try {
          child.kill("SIGTERM");
        } catch {
          /* ignore */
        }
        cleanStaleMount(p.overlay);
        reject(err);
      } else {
        entry.ready = true;
        resolve();
      }
    };
    child.stdout?.on("data", (chunk: Buffer) => {
      buffer += chunk.toString("utf8");
      let nl: number;
      while ((nl = buffer.indexOf("\n")) >= 0) {
        const line = buffer.slice(0, nl).trim();
        buffer = buffer.slice(nl + 1);
        if (!line) continue;
        const ev = parseEventLine(line);
        if (ev?.event === "ready") finish();
        else if (ev?.event === "error") finish(new Error(ev.message || "Protected mount failed"));
      }
    });
    child.on("error", (err) => finish(new Error(`Failed to start protected mount: ${err.message}`)));
    child.on("exit", (code, signal) => {
      entry.ready = false;
      if (mounts.get(name) === entry) mounts.delete(name);
      finish(new Error(`Protected mount exited before ready (code=${code ?? "?"} signal=${signal ?? "?"})`));
    });
  });
  // Do not treat a later normal exit as an error for the promise; keep exit handler cleanup.
  child.removeAllListeners("exit");
  child.on("exit", () => {
    entry.ready = false;
    if (mounts.get(name) === entry) mounts.delete(name);
  });
}

export function stopProtectedMountSync(name: string, config?: BoxConfig): void {
  const entry = mounts.get(name);
  const p = config ? boxPaths(name, config.storagePath, config.ramDisk, true) : null;
  const mount = entry?.mount ?? p?.overlay;
  if (entry) {
    mounts.delete(name);
    entry.ready = false;
    try {
      entry.child.kill("SIGTERM");
    } catch {
      /* ignore */
    }
    const deadline = Date.now() + 5000;
    while (Date.now() < deadline) {
      if (entry.child.exitCode !== null || entry.child.signalCode !== null) break;
      // Blocking short wait; daemon only stops mounts on stop/lock/delete paths.
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25);
    }
    if (entry.child.exitCode === null && entry.child.signalCode === null) {
      try {
        entry.child.kill("SIGKILL");
      } catch {
        /* ignore */
      }
    }
  }
  if (mount) {
    cleanStaleMount(mount);
    try {
      if (existsSync(mount)) rmSync(mount, { recursive: true, force: true });
    } catch {
      /* ignore */
    }
  }
}

export function stopAllProtectedMountsSync(): void {
  for (const name of [...mounts.keys()]) stopProtectedMountSync(name);
}
