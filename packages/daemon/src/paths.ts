import os from "node:os";
import path from "node:path";

export function portableHome(): string | null {
  const raw = process.env.SANDBOX_HOME?.trim();
  if (!raw) return null;
  const expanded = raw === "~" || raw.startsWith("~/") ? path.join(os.homedir(), raw.slice(1)) : raw;
  return path.resolve(expanded);
}

export function configDir(): string {
  const portable = portableHome();
  if (portable) return path.join(portable, "config");
  return process.env.XDG_CONFIG_HOME
    ? path.join(process.env.XDG_CONFIG_HOME, "sandbox")
    : path.join(os.homedir(), ".config", "sandbox");
}

export function dataDir(): string {
  const portable = portableHome();
  if (portable) return path.join(portable, "data");
  return process.env.XDG_DATA_HOME
    ? path.join(process.env.XDG_DATA_HOME, "sandbox")
    : path.join(os.homedir(), ".local", "share", "sandbox");
}

export function runtimeDir(): string {
  const portable = portableHome();
  if (portable) return path.join(portable, "run");
  const base = process.env.XDG_RUNTIME_DIR || path.join("/tmp", `sandbox-${process.getuid?.() ?? "user"}`);
  return path.join(base, "sandbox");
}

export function socketPath(): string {
  if (process.env.SANDBOX_SOCKET) return process.env.SANDBOX_SOCKET;
  const portable = portableHome();
  if (portable) return path.join(portable, "run", "sandboxd.sock");
  return path.join(runtimeDir(), "sandboxd.sock");
}

export function boxesConfigDir(): string {
  return path.join(configDir(), "boxes");
}

export function boxConfigPath(name: string): string {
  return path.join(boxesConfigDir(), `${name}.json`);
}

export function boxesDataDir(): string {
  return path.join(dataDir(), "boxes");
}

export function boxDataDir(name: string): string {
  return path.join(boxesDataDir(), name);
}

export function resolveStoragePath(input?: string): string | undefined {
  const raw = input?.trim();
  if (!raw) return undefined;
  const expanded = raw === "~" || raw.startsWith("~/") ? path.join(os.homedir(), raw.slice(1)) : raw;
  const resolved = path.resolve(expanded);
  if (resolved === "/" || resolved === os.homedir()) {
    throw new Error("Invalid storage path: choose a dedicated subdirectory");
  }
  return resolved;
}

export function ramDiskBaseDir(): string {
  const uid = typeof process.getuid === "function" ? process.getuid() : 0;
  return path.join("/dev/shm", `sandbox-${uid}`, "boxes");
}

export function ramDiskRoot(name: string): string {
  return path.join(ramDiskBaseDir(), name);
}

export function boxPaths(name: string, storagePath?: string, ramDisk = false, protectedOverlay = false) {
  const custom = resolveStoragePath(storagePath);
  const root = ramDisk ? ramDiskRoot(name) : (custom ?? boxDataDir(name));
  const overlay = path.join(root, "overlay");
  return {
    root,
    overlay,
    upper: protectedOverlay ? path.join(overlay, "upper") : path.join(root, "upper"),
    work: protectedOverlay ? path.join(overlay, "work") : path.join(root, "work"),
    log: path.join(root, "log.txt"),
    runtime: path.join(root, "runtime.json"),
  };
}
