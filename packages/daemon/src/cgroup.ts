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
      (limits.cpuPercent && limits.cpuPercent > 0) ||
      (limits.processMemoryMb && limits.processMemoryMb > 0) ||
      (limits.memoryHighMb && limits.memoryHighMb > 0) ||
      limits.memorySwapMaxMb !== undefined ||
      limits.cpuWeight ||
      limits.ioWeight ||
      limits.ioMax ||
      limits.cpusetCpus ||
      limits.cpusetMems,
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
  const subtree = path.join(base, "cgroup.subtree_control");
  for (const controller of ["cpuset", "cpu", "memory", "pids", "io"]) {
    try {
      const current = existsSync(subtree) ? readFileSync(subtree, "utf8") : "";
      if (!current.split(/\s+/).includes(controller)) {
        writeFileSync(subtree, `+${controller}`);
      }
    } catch {
      /* some controllers may not be delegated; continue best-effort */
    }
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
    const writeLimit = (file: string, value: string) => {
      try {
        writeFileSync(path.join(dir, file), value);
      } catch {
        /* controller may be unavailable */
      }
    };
    if (limits.memoryMb && limits.memoryMb > 0) {
      writeLimit("memory.max", `${Math.floor(limits.memoryMb * 1024 * 1024)}\n`);
    }
    if (limits.memoryHighMb && limits.memoryHighMb > 0) {
      writeLimit("memory.high", `${Math.floor(limits.memoryHighMb * 1024 * 1024)}\n`);
    }
    if (limits.memorySwapMaxMb !== undefined) {
      writeLimit("memory.swap.max", `${Math.floor(limits.memorySwapMaxMb * 1024 * 1024)}\n`);
    }
    if (limits.pidsMax && limits.pidsMax > 0) {
      writeLimit("pids.max", `${Math.floor(limits.pidsMax)}\n`);
    }
    if (limits.cpuPercent && limits.cpuPercent > 0) {
      const quota = Math.max(1000, Math.floor(limits.cpuPercent * 1000));
      writeLimit("cpu.max", `${quota} 100000\n`);
    }
    if (limits.cpuWeight && limits.cpuWeight > 0) {
      writeLimit("cpu.weight", `${Math.floor(limits.cpuWeight)}\n`);
    }
    if (limits.ioWeight && limits.ioWeight > 0) {
      writeLimit("io.weight", `${Math.floor(limits.ioWeight)}\n`);
    }
    if (limits.ioMax?.trim()) {
      for (const rawLine of limits.ioMax.split(/[;\n]+/)) {
        const line = rawLine.trim();
        if (!line) continue;
        writeLimit("io.max", `${line}\n`);
      }
    }
    const cpus = limits.cpusetCpus?.trim();
    const mems = limits.cpusetMems?.trim();
    if (cpus || mems) {
      let effectiveCpus = cpus;
      let effectiveMems = mems;
      if (!effectiveMems) {
        try {
          effectiveMems = readFileSync(path.join(base, "cpuset.mems.effective"), "utf8").trim();
        } catch {
          try {
            effectiveMems = readFileSync(path.join(base, "cpuset.mems"), "utf8").trim();
          } catch {
            effectiveMems = undefined;
          }
        }
      }
      if (!effectiveCpus) {
        try {
          effectiveCpus = readFileSync(path.join(base, "cpuset.cpus.effective"), "utf8").trim();
        } catch {
          try {
            effectiveCpus = readFileSync(path.join(base, "cpuset.cpus"), "utf8").trim();
          } catch {
            effectiveCpus = undefined;
          }
        }
      }
      if (effectiveCpus) writeLimit("cpuset.cpus", `${effectiveCpus}\n`);
      if (effectiveMems) writeLimit("cpuset.mems", `${effectiveMems}\n`);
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
  // cgroup.kill is asynchronous with process reaping: wait (bounded) for the
  // group to drain, then retry the rmdir a few times before giving up.
  const procsFile = path.join(cgroupDir, "cgroup.procs");
  const deadline = Date.now() + 2000;
  while (Date.now() < deadline) {
    try {
      if (readFileSync(procsFile, "utf8").trim() === "") break;
    } catch {
      return; // already gone
    }
    Bun.sleepSync(25);
  }
  for (let attempt = 0; attempt < 5; attempt++) {
    try {
      rmdirSync(cgroupDir);
      return;
    } catch {
      Bun.sleepSync(50);
    }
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
