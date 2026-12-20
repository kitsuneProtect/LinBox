import { existsSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import type { BoxConfig, ConnectionEntry, FileActivity, FileGraphResult, TraceResult } from "@sandbox/shared";
import { boxPaths } from "./paths";
import { effectiveOverlayPaths } from "./user";
import { readRuntime } from "./store";
import { listChanges } from "./changes";

interface RawEvent {
  ts: number;
  pid: number;
  ppid: number;
  comm: string;
  pcomm?: string;
  op: string;
  path?: string;
  old?: string;
  flags?: number;
  addr?: string;
  family?: string;
  fd?: number;
  domain?: number;
  type?: number;
  proto?: number;
  service?: string;
  argv?: string;
  mode?: string;
  backlog?: number;
}

interface ProcRecord {
  comm: string;
  ppid: number;
  pcomm?: string;
}

function auditLogPath(config: BoxConfig): string {
  const root = boxPaths(config.name, config.storagePath, config.ramDisk).root;
  return config.isolation?.backend === "microvm" ? path.join(root, "vmio", "audit.log") : path.join(root, "audit.log");
}

function traceLogPath(config: BoxConfig): string {
  const root = boxPaths(config.name, config.storagePath, config.ramDisk).root;
  return config.isolation?.backend === "microvm" ? path.join(root, "vmio", "trace.log") : path.join(root, "trace.log");
}

function readJsonLines(file: string, tail = 8000): RawEvent[] {
  if (!existsSync(file)) return [];
  let text = "";
  try {
    text = readFileSync(file, "utf8");
  } catch {
    return [];
  }
  const lines = text.split("\n").slice(-tail);
  const events: RawEvent[] = [];
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    try {
      const ev = JSON.parse(trimmed) as RawEvent;
      if (typeof ev.pid === "number" && typeof ev.op === "string") events.push(ev);
    } catch {
      /* ignore partial line */
    }
  }
  return events;
}

function overlayRoots(config: BoxConfig): string[] {
  return effectiveOverlayPaths(config).map((r) => path.resolve(r));
}

function isUnderRoots(file: string, roots: string[]): boolean {
  return roots.some((root) => file === root || file.startsWith(root + path.sep));
}

const TRACE_NOISE_PREFIXES = ["/proc/", "/sys/", "/dev/", "/run/", "/tmp/.sandbox-"];

function isTraceNoise(file: string): boolean {
  return TRACE_NOISE_PREFIXES.some((p) => file.startsWith(p));
}

function buildProcMap(events: RawEvent[]): Map<number, ProcRecord> {
  const procs = new Map<number, ProcRecord>();
  for (const ev of events) {
    const existing = procs.get(ev.pid);
    const rec: ProcRecord = {
      comm: ev.comm || existing?.comm || "?",
      ppid: ev.ppid || existing?.ppid || 0,
      pcomm: ev.pcomm || existing?.pcomm,
    };
    procs.set(ev.pid, rec);
  }
  return procs;
}

function buildChainForEvent(procs: Map<number, ProcRecord>, ev: RawEvent): string[] {
  const names: string[] = [];
  if (ev.comm && ev.comm !== "?") names.push(ev.comm);
  const seen = new Set<number>([ev.pid]);
  let ppid = ev.ppid;
  for (let depth = 0; depth < 16; depth++) {
    if (!ppid || ppid <= 1 || seen.has(ppid)) break;
    seen.add(ppid);
    const rec = procs.get(ppid);
    if (rec) {
      if (rec.comm && rec.comm !== "?") names.push(rec.comm);
      ppid = rec.ppid;
      continue;
    }
    if (ev.pcomm && ev.pcomm !== "?" && ev.pcomm !== ev.comm) names.push(ev.pcomm);
    break;
  }
  return names.reverse();
}

function isWriteOpenFlags(flags: number): boolean {
  const acc = flags & 3;
  if (acc === 1 || acc === 2) return true;
  // O_CREAT=0x40, O_TRUNC=0x200, O_APPEND=0x400 on Linux
  return (flags & (0x40 | 0x200 | 0x400)) !== 0;
}

export function fileGraph(config: BoxConfig): FileGraphResult {
  const runtime = readRuntime(config.name);
  const auditFile = auditLogPath(config);
  const traceFile = traceLogPath(config);
  const auditAvailable = existsSync(auditFile);
  const auditEvents = readJsonLines(auditFile, 5000);
  const traceEvents = config.trace ? readJsonLines(traceFile, 8000) : [];
  const procs = buildProcMap([...auditEvents, ...traceEvents]);
  const roots = overlayRoots(config);
  const byKey = new Map<string, FileActivity>();
  const seenPaths = new Set<string>();
  const writeCovered = new Set<string>();

  const makeActivity = (
    ev: RawEvent,
    file: string,
    action: string,
    source: "audit" | "trace" | "overlay",
  ): FileActivity => {
    const chain = buildChainForEvent(procs, ev);
    const labelChain = chain.length > 0 ? chain : [ev.comm || "?"];
    return {
      path: file,
      action,
      pid: ev.pid,
      ppid: ev.ppid,
      process: ev.comm || "?",
      parentProcess: ev.pcomm,
      chain: labelChain,
      ts: ev.ts,
      source,
      oldPath: ev.old ? path.resolve(ev.old) : undefined,
    };
  };

  // 1. Audit log: write-intent operations in overlay roots (provenance graph).
  for (const ev of auditEvents) {
    if (ev.op === "proc") continue;
    if (!ev.path) continue;
    const file = path.resolve(ev.path);
    if (!isUnderRoots(file, roots)) continue;
    const chain = buildChainForEvent(procs, ev);
    const labelChain = chain.length > 0 ? chain : [ev.comm || "?"];
    let action: string;
    switch (ev.op) {
      case "open":
      case "create":
        action = seenPaths.has(file) || existsSync(file) ? "modify" : "create";
        seenPaths.add(file);
        break;
      case "delete":
        action = "delete";
        seenPaths.delete(file);
        break;
      case "rename":
        action = "rename";
        seenPaths.add(file);
        break;
      case "mkdir":
        action = "mkdir";
        break;
      case "rmdir":
        action = "rmdir";
        break;
      case "symlink":
      case "link":
        action = "link";
        break;
      default:
        action = ev.op;
    }
    const key = `${labelChain.join(">")}|${file}|${action}`;
    if (action !== "mkdir" && action !== "rmdir") writeCovered.add(file);
    const prev = byKey.get(key);
    if (!prev || prev.ts <= ev.ts) byKey.set(key, makeActivity(ev, file, action, "audit"));
  }

  // 2. Trace log (when trace=true): reads, exec and writes outside audit coverage.
  if (config.trace) {
    for (const ev of traceEvents) {
      if (ev.op === "proc") continue;
      if (!ev.path) continue;
      const file = path.resolve(ev.path);
      if (isTraceNoise(file)) continue;
      if (file === auditFile || file === traceFile) continue;
      let action: string | null = null;
      switch (ev.op) {
        case "open": {
          const flags = ev.flags ?? 0;
          if (isWriteOpenFlags(flags)) {
            action = seenPaths.has(file) || existsSync(file) ? "modify" : "create";
            seenPaths.add(file);
          } else {
            action = "read";
          }
          break;
        }
        case "fopen": {
          const write = /[wa+]/.test(ev.mode ?? "");
          if (write) {
            action = seenPaths.has(file) || existsSync(file) ? "modify" : "create";
            seenPaths.add(file);
          } else {
            action = "read";
          }
          break;
        }
        case "create":
          action = seenPaths.has(file) || existsSync(file) ? "modify" : "create";
          seenPaths.add(file);
          break;
        case "delete":
          action = "delete";
          seenPaths.delete(file);
          break;
        case "rename":
          action = "rename";
          seenPaths.add(file);
          break;
        case "mkdir":
          action = "mkdir";
          break;
        case "rmdir":
          action = "rmdir";
          break;
        case "symlink":
        case "link":
          action = "link";
          break;
        case "exec":
          action = "exec";
          break;
        default:
          break;
      }
      if (!action) continue;
      const chain = buildChainForEvent(procs, ev);
      const labelChain = chain.length > 0 ? chain : [ev.comm || "?"];
      const key = `${labelChain.join(">")}|${file}|${action}`;
      if (action !== "read" && action !== "exec" && action !== "mkdir" && action !== "rmdir") writeCovered.add(file);
      const prev = byKey.get(key);
      if (prev && prev.source === "audit") continue;
      if (!prev || prev.ts <= ev.ts) byKey.set(key, makeActivity(ev, file, action, "trace"));
    }
  }

  // 3. Overlay fallback for changed files without write attribution.
  const changes = listChanges(config);
  for (const c of changes.changes) {
    if (writeCovered.has(c.path)) continue;
    const action = c.action === "added" ? "create" : c.action === "modified" ? "modify" : "delete";
    byKey.set(`overlay|${c.path}|${action}`, {
      path: c.path,
      action,
      pid: 0,
      ppid: 0,
      process: "overlay",
      chain: ["overlay (no audit)"],
      ts: 0,
      source: "overlay",
    });
  }
  const activities = [...byKey.values()].sort((a, b) => {
    if (a.path !== b.path) return a.path.localeCompare(b.path);
    return a.ts - b.ts;
  });
  return {
    activities,
    running: runtime.status === "running",
    auditAvailable: config.audit && auditAvailable,
    auditLogPath: auditFile,
    traceEnabled: config.trace,
  };
}

function parseTraceAddr(addr: string | undefined, family: string | undefined): { address: string; port: number } {
  if (!addr) return { address: "", port: 0 };
  if (family === "unix") return { address: addr, port: 0 };
  if (addr.startsWith("[")) {
    const idx = addr.lastIndexOf("]:");
    if (idx >= 0) return { address: addr.slice(1, idx), port: Number(addr.slice(idx + 2)) || 0 };
  }
  const idx = addr.lastIndexOf(":");
  if (idx < 0) return { address: addr, port: 0 };
  return { address: addr.slice(0, idx), port: Number(addr.slice(idx + 1)) || 0 };
}

export function traceConnections(config: BoxConfig): ConnectionEntry[] {
  if (!config.trace) return [];
  const events = readJsonLines(traceLogPath(config), 8000);
  if (events.length === 0) return [];
  const procs = buildProcMap(events);
  const fds = new Map<string, { protocol: ConnectionEntry["protocol"]; localAddress: string; localPort: number }>();
  const out: ConnectionEntry[] = [];

  const chainFor = (ev: RawEvent): string[] => {
    const chain = buildChainForEvent(procs, ev);
    if (chain.length > 0) return chain;
    return [ev.comm || "?"];
  };
  const push = (ev: RawEvent, fields: Partial<ConnectionEntry> & { protocol: ConnectionEntry["protocol"] }) => {
    out.push({
      pid: ev.pid,
      process: ev.comm || "?",
      protocol: fields.protocol,
      localAddress: fields.localAddress ?? "",
      localPort: fields.localPort ?? 0,
      remoteAddress: fields.remoteAddress ?? "",
      remotePort: fields.remotePort ?? 0,
      remoteHost: fields.remoteHost,
      state: fields.state ?? "",
      chain: chainFor(ev),
      source: "trace",
      ts: ev.ts,
    });
  };

  for (const ev of events) {
    if (ev.op === "proc" || ev.op === "exec") continue;
    const fdKey = ev.fd !== undefined ? `${ev.pid}:${ev.fd}` : "";
    if (ev.op === "socket") {
      const domain = ev.domain ?? 0;
      const type = (ev.type ?? 0) & 0xf;
      const family = domain === 10 ? "inet6" : domain === 1 ? "unix" : "inet";
      const base = domain === 1 ? "unix" : type === 2 ? "udp" : "tcp";
      const protocol: ConnectionEntry["protocol"] = base === "unix" ? "unix" : ((base + (domain === 10 ? "6" : "")) as ConnectionEntry["protocol"]);
      if (ev.fd !== undefined) fds.set(fdKey, { protocol, localAddress: "", localPort: 0 });
      continue;
    }
    if (ev.op === "bind") {
      const parsed = parseTraceAddr(ev.addr, ev.family);
      const info = fds.get(fdKey);
      if (info) {
        info.localAddress = parsed.address;
        info.localPort = parsed.port;
      }
      continue;
    }
    if (ev.op === "listen") {
      const info = fds.get(fdKey);
      push(ev, {
        protocol: info?.protocol ?? "tcp",
        localAddress: info?.localAddress ?? "",
        localPort: info?.localPort ?? 0,
        state: "LISTEN",
      });
      continue;
    }
    if (ev.op === "connect") {
      const info = fds.get(fdKey);
      const remote = parseTraceAddr(ev.addr, ev.family);
      push(ev, {
        protocol: info?.protocol ?? (ev.family === "inet6" ? "tcp6" : ev.family === "unix" ? "unix" : "tcp"),
        localAddress: info?.localAddress ?? "",
        localPort: info?.localPort ?? 0,
        remoteAddress: remote.address,
        remotePort: remote.port,
        state: "CONNECT",
      });
      continue;
    }
    if (ev.op === "accept") {
      const remote = parseTraceAddr(ev.addr, ev.family);
      push(ev, {
        protocol: ev.family === "inet6" ? "tcp6" : ev.family === "unix" ? "unix" : "tcp",
        remoteAddress: remote.address,
        remotePort: remote.port,
        state: "ACCEPT",
      });
      continue;
    }
    if (ev.op === "sendto" || ev.op === "recvfrom") {
      const info = fds.get(fdKey);
      const remote = parseTraceAddr(ev.addr, ev.family);
      push(ev, {
        protocol: info?.protocol ?? (ev.family === "inet6" ? "udp6" : ev.family === "unix" ? "unix" : "udp"),
        localAddress: info?.localAddress ?? "",
        localPort: info?.localPort ?? 0,
        remoteAddress: remote.address,
        remotePort: remote.port,
        state: ev.op === "sendto" ? "SENDTO" : "RECVFROM",
      });
      continue;
    }
    if (ev.op === "dns") {
      const port = Number(ev.service);
      push(ev, {
        protocol: "dns",
        remoteHost: ev.path ?? "",
        remotePort: Number.isFinite(port) && port > 0 ? port : 0,
        state: "DNS",
      });
    }
  }
  return out.slice(-500);
}

function readTraceTail(config: BoxConfig, lines: number): string {
  const file = traceLogPath(config);
  if (!existsSync(file)) return "";
  try {
    const all = readFileSync(file, "utf8").split("\n");
    return all.slice(-Math.max(1, lines)).join("\n");
  } catch {
    return "";
  }
}

export function readTrace(config: BoxConfig, lines = 400): TraceResult {
  const runtime = readRuntime(config.name);
  return {
    content: readTraceTail(config, lines),
    path: traceLogPath(config),
    enabled: config.trace,
    running: runtime.status === "running",
  };
}

export function clearTrace(config: BoxConfig): { cleared: true } {
  writeFileSync(traceLogPath(config), "");
  return { cleared: true };
}
