import { accessSync, constants, existsSync, mkdirSync, readFileSync, readdirSync, rmdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import type { LimitsConfig } from "@sandbox/shared";

function readCgroupPath(): string {
  try {
    const raw = readFileSync("/proc/self/cgroup", "utf8");
    for (const line of raw.split("\n")) {
      const m = /^0::(.*)$/.exec(line.trim());
      if (m) return m[1];
    }
  } catch {
    /* ignore */
  }
  return "";
}

function isWritableDir(dir: string): boolean {
  try {
    accessSync(dir, constants.W_OK);
    return true;
  } catch {
    return false;
  }
}

export function findCgroupBase(): string | null {
  const cgRoot = "/sys/fs/cgroup";
  if (!existsSync(cgRoot)) return null;
  const current = readCgroupPath();
  const full = path.join(cgRoot, current);
  // Prefer the user's app.slice so boxes are siblings of regular user apps.
  const idx = current.indexOf("/app.slice");
  if (idx >= 0) {
    const appSlice = path.join(cgRoot, current.slice(0, idx + "/app.slice".length));
    if (isWritableDir(appSlice)) return appSlice;
  }
  if (current && isWritableDir(full)) return full;
  return null;
}

export function hasLimits(limits: LimitsConfig | undefined): boolean {
  if (!limits) return false;
  return Boolean(
    (limits.memoryMb && limits.memoryMb > 0) ||
      (limits.pidsMax && limits.pidsMax > 0) ||
      (limits.cpuPercent && limits.cpuPercent > 0),
  );
}

function collectTreePids(rootPid: number): number[] {
  const result: number[] = [];
  const queue = [rootPid];
  const seen = new Set<number>();
  while (queue.length > 0) {
    const pid = queue.shift()!;
    if (seen.has(pid)) continue;
    seen.add(pid);
    result.push(pid);
    try {
      const raw = readFileSync(`/proc/${pid}/task/${pid}/children`, "utf8").trim();
      if (raw) {
        for (const child of raw.split(/\s+/)) {
          const n = Number(child);
          if (Number.isFinite(n) && n > 0) queue.push(n);
        }
      }
    } catch {
      /* process exited */
    }
  }
  return result;
}

function writePid(cgroupProcs: string, pid: number) {
  try {
    writeFileSync(cgroupProcs, `${pid}\n`);
  } catch {
    /* process may have exited or already moved */
  }
}

/**
 * Create a cgroup v2 leaf for a box and move the whole process tree into it.
 * Returns the cgroup directory or undefined when cgroup v2 is unavailable.
 */
export function setupCgroup(name: string, rootPid: number, limits?: LimitsConfig): string | undefined {
  const base = findCgroupBase();
  if (!base) return undefined;
  // Make sure the controllers we need are delegated to children of the base.
  try {
    const subtree = path.join(base, "cgroup.subtree_control");
    const current = existsSync(subtree) ? readFileSync(subtree, "utf8") : "";
    const wanted = ["cpu", "memory", "pids"].filter((c) => !current.split(/\s+/).includes(c));
    if (wanted.length > 0) {
      writeFileSync(subtree, wanted.map((c) => `+${c}`).join(" "));
    }
  } catch {
    /* some controllers may not be delegated; continue best-effort */
  }
  const safeName = name.replace(/[^a-zA-Z0-9._-]/g, "_");
  const dir = path.join(base, `sandbox-${safeName}-${rootPid}`);
  try {
    mkdirSync(dir, { recursive: true });
  } catch {
    return undefined;
  }
  const procs = path.join(dir, "cgroup.procs");
  // Move the root first so future children inherit the cgroup, then catch existing descendants.
  writePid(procs, rootPid);
  for (let round = 0; round < 3; round++) {
    const pids = collectTreePids(rootPid);
    if (pids.length <= 1) break;
    for (const pid of pids) {
      if (pid !== rootPid) writePid(procs, pid);
    }
  }
  if (limits) {
    try {
      if (limits.memoryMb && limits.memoryMb > 0) {
        writeFileSync(path.join(dir, "memory.max"), `${Math.floor(limits.memoryMb * 1024 * 1024)}\n`);
      }
    } catch {
      /* controller may be unavailable */
    }
    try {
      if (limits.pidsMax && limits.pidsMax > 0) {
        writeFileSync(path.join(dir, "pids.max"), `${Math.floor(limits.pidsMax)}\n`);
      }
    } catch {
      /* ignore */
    }
    try {
      if (limits.cpuPercent && limits.cpuPercent > 0) {
        const quota = Math.max(1000, Math.floor(limits.cpuPercent * 1000));
        writeFileSync(path.join(dir, "cpu.max"), `${quota} 100000\n`);
      }
    } catch {
      /* ignore */
    }
  }
  return dir;
}

/** Move a single (host) PID into the box cgroup, e.g. an nsenter command. */
export function joinCgroup(cgroupDir: string | undefined, pid: number): void {
  if (!cgroupDir) return;
  try {
    writeFileSync(path.join(cgroupDir, "cgroup.procs"), `${pid}\n`);
  } catch {
    /* ignore */
  }
}

/** Move a PID and all its current descendants into the box cgroup. */
export function joinCgroupTree(cgroupDir: string | undefined, rootPid: number): void {
  if (!cgroupDir) return;
  const procs = path.join(cgroupDir, "cgroup.procs");
  for (const pid of collectTreePids(rootPid)) writePid(procs, pid);
}

export function killCgroup(cgroupDir: string | undefined): void {
  if (!cgroupDir) return;
  try {
    writeFileSync(path.join(cgroupDir, "cgroup.kill"), "1\n");
  } catch {
    /* ignore */
  }
}

export function removeCgroup(cgroupDir: string | undefined): void {
  if (!cgroupDir) return;
  try {
    rmdirSync(cgroupDir);
  } catch {
    /* still populated or already gone */
  }
}

export function cgroupAvailable(): boolean {
  return findCgroupBase() !== null;
}

export function cgroupPids(cgroupDir: string): number[] {
  try {
    return readFileSync(path.join(cgroupDir, "cgroup.procs"), "utf8")
      .split(/\s+/)
      .map(Number)
      .filter((n) => Number.isFinite(n) && n > 0);
  } catch {
    return [];
  }
}
