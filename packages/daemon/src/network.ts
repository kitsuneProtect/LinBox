import { existsSync, readFileSync, readdirSync, readlinkSync } from "node:fs";
import { reverse } from "node:dns/promises";
import type { BoxConfig, ConnectionEntry, ConnectionsResult } from "@sandbox/shared";
import { readRuntime } from "./store";
import { collectBoxPids } from "./processes";

interface ProcInfo {
  pid: number;
  comm: string;
}

const TCP_STATES: Record<string, string> = {
  "01": "ESTABLISHED",
  "02": "SYN_SENT",
  "03": "SYN_RECV",
  "04": "FIN_WAIT1",
  "05": "FIN_WAIT2",
  "06": "TIME_WAIT",
  "07": "CLOSE",
  "08": "CLOSE_WAIT",
  "09": "LAST_ACK",
  "0A": "LISTEN",
  "0B": "CLOSING",
  "0C": "NEW_SYN_RECV",
};

function readComm(pid: number): string {
  try {
    return readFileSync(`/proc/${pid}/comm`, "utf8").trim() || `pid-${pid}`;
  } catch {
    return `pid-${pid}`;
  }
}

function collectSocketInodes(pids: number[]): Map<string, ProcInfo> {
  const map = new Map<string, ProcInfo>();
  for (const pid of pids) {
    const comm = readComm(pid);
    let fds: string[];
    try {
      fds = readdirSync(`/proc/${pid}/fd`);
    } catch {
      continue;
    }
    for (const fd of fds) {
      try {
        const link = readlinkSync(`/proc/${pid}/fd/${fd}`);
        const m = /^socket:\[(\d+)\]$/.exec(link);
        if (m && !map.has(m[1])) {
          map.set(m[1], { pid, comm });
        }
      } catch {
        /* fd closed / permission */
      }
    }
  }
  return map;
}

function parseIPv4(hex: string): string {
  if (hex.length !== 8) return "0.0.0.0";
  const b = Buffer.from(hex, "hex");
  return `${b[3]}.${b[2]}.${b[1]}.${b[0]}`;
}

function formatIPv6(bytes: Buffer): string {
  const groups: number[] = [];
  for (let i = 0; i < 16; i += 2) groups.push((bytes[i] << 8) | bytes[i + 1]);
  // Compress the longest run of zero groups.
  let bestStart = -1;
  let bestLen = 0;
  for (let i = 0; i < 8; ) {
    if (groups[i] !== 0) {
      i++;
      continue;
    }
    let j = i;
    while (j < 8 && groups[j] === 0) j++;
    if (j - i > bestLen && j - i > 1) {
      bestStart = i;
      bestLen = j - i;
    }
    i = j;
  }
  const hex = groups.map((g) => g.toString(16));
  if (bestStart < 0) return hex.join(":");
  const left = hex.slice(0, bestStart).join(":");
  const right = hex.slice(bestStart + bestLen).join(":");
  return `${left}::${right}`;
}

function parseIPv6(hex: string): string {
  if (hex.length !== 32) return "::";
  const raw = Buffer.from(hex, "hex");
  const out = Buffer.alloc(16);
  for (let g = 0; g < 4; g++) {
    for (let i = 0; i < 4; i++) {
      out[g * 4 + i] = raw[g * 4 + (3 - i)];
    }
  }
  return formatIPv6(out);
}

function parseAddress(hex: string, v6: boolean): { address: string; port: number } {
  const [addrHex, portHex] = hex.split(":");
  const port = parseInt(portHex ?? "0", 16) || 0;
  if (!addrHex) return { address: v6 ? "::" : "0.0.0.0", port };
  return { address: v6 ? parseIPv6(addrHex) : parseIPv4(addrHex), port };
}

function isUnspecified(addr: string): boolean {
  return addr === "0.0.0.0" || addr === "::" || addr === "::ffff:0.0.0.0";
}

function isLoopback(addr: string): boolean {
  return addr === "::1" || addr.startsWith("127.") || addr.startsWith("::ffff:127.");
}

const hostCache = new Map<string, string | undefined>();

async function resolveHost(ip: string): Promise<string | undefined> {
  if (isLoopback(ip) || isUnspecified(ip)) return undefined;
  if (hostCache.has(ip)) return hostCache.get(ip);
  let host: string | undefined;
  try {
    const timeout = new Promise<never>((_, reject) => setTimeout(() => reject(new Error("timeout")), 600));
    const names = await Promise.race([reverse(ip), timeout]);
    host = names[0]?.replace(/\.$/, "") || undefined;
  } catch {
    host = undefined;
  }
  hostCache.set(ip, host);
  return host;
}

function parseProcNet(
  pid: number,
  file: string,
  protocol: ConnectionEntry["protocol"],
  inodes: Map<string, ProcInfo>,
  out: ConnectionEntry[],
  includeUnknown: boolean,
): void {
  const path = `/proc/${pid}/net/${file}`;
  if (!existsSync(path)) return;
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch {
    return;
  }
  const v6 = protocol === "tcp6" || protocol === "udp6";
  const isUdp = protocol === "udp" || protocol === "udp6";
  const lines = text.split("\n").slice(1);
  for (const line of lines) {
    const cols = line.trim().split(/\s+/);
    if (cols.length < 10) continue;
    const local = parseAddress(cols[1], v6);
    const remote = parseAddress(cols[2], v6);
    const stateCode = cols[3].toUpperCase();
    const inode = cols[9];
    let proc = inodes.get(inode);
    if (!proc) {
      if (!includeUnknown) continue;
      proc = { pid: 0, comm: "?" };
    }
    let state = TCP_STATES[stateCode] ?? stateCode;
    if (isUdp && stateCode === "07") state = "UNCONN";
    out.push({
      pid: proc.pid,
      process: proc.comm,
      protocol,
      localAddress: local.address,
      localPort: local.port,
      remoteAddress: remote.address,
      remotePort: remote.port,
      state,
      source: "live",
    });
  }
}

export async function listConnections(config: BoxConfig): Promise<ConnectionsResult> {
  const runtime = readRuntime(config.name);
  if (runtime.status !== "running" || !runtime.pid) {
    return { connections: [], running: false };
  }
  const pids = collectBoxPids(runtime);
  if (pids.length === 0) return { connections: [], running: true };
  const inodes = collectSocketInodes(pids);
  const connections: ConnectionEntry[] = [];
  // Confidential boxes make /proc/<pid>/fd unreadable for non-ancestors (dumpable=0).
  // In isolated/managed netns every socket in /proc/<pid>/net belongs to the box, so
  // still show endpoints with an unknown process instead of dropping the list.
  const includeUnknown = Boolean(config.security?.confidential) && config.network.mode !== "host";
  const insidePid = (pid: number): boolean => {
    try {
      const status = readFileSync(`/proc/${pid}/status`, "utf8");
      const raw = /^NSpid:\s+(.+)$/m.exec(status)?.[1] ?? "";
      return raw.trim().split(/\s+/).length > 1;
    } catch {
      return false;
    }
  };
  const netPid =
    pids.find((pid) => insidePid(pid) && existsSync(`/proc/${pid}/net/tcp`)) ??
    pids.find((pid) => existsSync(`/proc/${pid}/net/tcp`)) ??
    pids[0];
  if (netPid) {
    parseProcNet(netPid, "tcp", "tcp", inodes, connections, includeUnknown);
    parseProcNet(netPid, "tcp6", "tcp6", inodes, connections, includeUnknown);
    parseProcNet(netPid, "udp", "udp", inodes, connections, includeUnknown);
    parseProcNet(netPid, "udp6", "udp6", inodes, connections, includeUnknown);
  }
  // Resolve reverse DNS for remote IPs (deduplicated, cached, short timeout).
  const ips = [...new Set(connections.map((c) => c.remoteAddress).filter((ip) => !isUnspecified(ip)))];
  const resolved = new Map<string, string | undefined>();
  await Promise.all(
    ips.map(async (ip) => {
      resolved.set(ip, await resolveHost(ip));
    }),
  );
  for (const c of connections) {
    if (!isUnspecified(c.remoteAddress)) {
      const host = resolved.get(c.remoteAddress);
      if (host) c.remoteHost = host;
    }
  }
  connections.sort((a, b) => {
    if (a.process !== b.process) return a.process.localeCompare(b.process);
    if (a.protocol !== b.protocol) return a.protocol.localeCompare(b.protocol);
    return a.localPort - b.localPort;
  });
  return { connections, running: true };
}
