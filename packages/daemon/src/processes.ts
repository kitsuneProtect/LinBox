import { readFileSync } from "node:fs";
import type { BoxConfig, BoxRuntime, ProcessNode, ProcessesResult } from "@sandbox/shared";
import { readRuntime } from "./store";

interface RawProc {
  pid: number;
  ppid: number;
  name: string;
  uid: number;
  nspid: number[];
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

/** Host PIDs belonging to a box (cgroup members + descendants of the bwrap root). */
export function collectBoxPids(runtime: BoxRuntime): number[] {
  const pids = new Set<number>();
  if (runtime.cgroup) {
    try {
      const raw = readFileSync(`${runtime.cgroup}/cgroup.procs`, "utf8");
      for (const line of raw.split(/\s+/)) {
        const n = Number(line);
        if (Number.isFinite(n) && n > 0) pids.add(n);
      }
    } catch {
      /* cgroup gone */
    }
  }
  if (runtime.pid) {
    for (const pid of collectTreePids(runtime.pid)) pids.add(pid);
  }
  const live: number[] = [];
  for (const pid of pids) {
    try {
      process.kill(pid, 0);
      live.push(pid);
    } catch {
      /* exited */
    }
  }
  return live;
}

function readProc(pid: number): RawProc | null {
  try {
    const status = readFileSync(`/proc/${pid}/status`, "utf8");
    const comm = readFileSync(`/proc/${pid}/comm`, "utf8").trim() || `pid-${pid}`;
    const ppid = Number(/^PPid:\s+(\d+)/m.exec(status)?.[1] ?? 0);
    const uid = Number(/^Uid:\s+(\d+)/m.exec(status)?.[1] ?? -1);
    const nspidRaw = /^NSpid:\s+(.+)$/m.exec(status)?.[1] ?? "";
    const nspid = nspidRaw
      .split(/\s+/)
      .map(Number)
      .filter((n) => Number.isFinite(n) && n > 0);
    return { pid, ppid, name: comm, uid: uid >= 0 ? uid : 0, nspid };
  } catch {
    return null;
  }
}

export function listProcesses(config: BoxConfig): ProcessesResult {
  const runtime = readRuntime(config.name);
  if (runtime.status !== "running" || !runtime.pid) return { processes: [], running: false };
  if (runtime.backend === "microvm" || (!runtime.backend && config.isolation?.backend === "microvm")) {
    // Guest processes live inside a separate kernel and are not visible in host /proc.
    // Expose the QEMU/KVM process that hosts the microVM.
    return {
      processes: [
        {
          pid: runtime.pid,
          ppid: 0,
          name: "qemu-microvm",
          uid: typeof process.getuid === "function" ? process.getuid() : 0,
          children: [],
        },
      ],
      running: true,
    };
  }
  const pids = collectBoxPids(runtime);
  if (pids.length === 0) return { processes: [], running: true };

  const procs = new Map<number, RawProc>();
  for (const pid of pids) {
    // Skip host-namespace helpers (outer bwrap, nsenter wrappers) and the inner bwrap
    // init (PID 1 inside the sandbox PID namespace) so the tree starts at real box processes.
    if (pid === runtime.pid) continue;
    const info = readProc(pid);
    if (!info) continue;
    if (info.nspid.length === 1) continue;
    if (info.name === "bwrap" && info.nspid.length > 1 && info.nspid[info.nspid.length - 1] === 1) continue;
    if (info.name === "sandbox-init") continue;
    procs.set(pid, info);
  }

  const nodes = new Map<number, ProcessNode>();
  for (const p of procs.values()) {
    nodes.set(p.pid, { pid: p.pid, ppid: p.ppid, name: p.name, uid: p.uid, children: [] });
  }
  const roots: ProcessNode[] = [];
  for (const p of procs.values()) {
    const node = nodes.get(p.pid)!;
    const parent = procs.has(p.ppid) ? nodes.get(p.ppid) : undefined;
    if (parent) parent.children.push(node);
    else roots.push(node);
  }
  const sortNodes = (list: ProcessNode[]) => {
    list.sort((a, b) => a.pid - b.pid);
    for (const node of list) sortNodes(node.children);
  };
  sortNodes(roots);
  return { processes: roots, running: true };
}
