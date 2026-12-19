import { chmodSync, mkdirSync, readFileSync, unlinkSync } from "node:fs";
import { createSocket, type Socket as DgramSocket } from "node:dgram";
import { connect, createServer, type Server as NetServer, type Socket } from "node:net";
import path from "node:path";
import type { NetworkDnsConfig } from "@sandbox/shared";
import { resolveDnsServers } from "./netns";

export interface DnsStats {
  queries: number;
  allowed: number;
  denied: number;
  failed: number;
}

interface DnsServerEntry {
  server: NetServer;
  socketPath: string;
}

const running = new Map<string, DnsServerEntry>();
const stats = new Map<string, DnsStats>();

function statsFor(name: string): DnsStats {
  let s = stats.get(name);
  if (!s) {
    s = { queries: 0, allowed: 0, denied: 0, failed: 0 };
    stats.set(name, s);
  }
  return s;
}

export function getDnsStats(name: string): DnsStats {
  return { ...statsFor(name) };
}

export async function stopDnsServer(name: string): Promise<void> {
  const entry = running.get(name);
  if (!entry) return;
  running.delete(name);
  await new Promise<void>((resolve) => {
    try {
      entry.server.close(() => resolve());
    } catch {
      resolve();
    }
    try {
      entry.server.unref();
    } catch {
      /* ignore */
    }
  });
  try {
    unlinkSync(entry.socketPath);
  } catch {
    /* ignore */
  }
}

export async function startDnsServer(name: string, dnsConfig: NetworkDnsConfig, socketPath: string): Promise<void> {
  await stopDnsServer(name);
  mkdirSync(path.dirname(socketPath), { recursive: true });
  try {
    unlinkSync(socketPath);
  } catch {
    /* ignore */
  }
  stats.set(name, { queries: 0, allowed: 0, denied: 0, failed: 0 });
  let hostResolv = "";
  try {
    hostResolv = readFileSync("/etc/resolv.conf", "utf8");
  } catch {
    hostResolv = "";
  }
  const upstreams = resolveDnsServers(dnsConfig, hostResolv);
  const config: NetworkDnsConfig = {
    enabled: dnsConfig.enabled,
    mode: dnsConfig.mode,
    allow: [...dnsConfig.allow],
    deny: [...dnsConfig.deny],
    servers: [...dnsConfig.servers],
  };

  const handle = async (query: Buffer): Promise<Buffer> => {
    const s = statsFor(name);
    s.queries++;
    const q = parseQuestion(query);
    if (!q) {
      s.failed++;
      return errorResponse(query, 12, 1);
    }
    if (!config.enabled) {
      s.denied++;
      return errorResponse(query, q.end, 5);
    }
    if (config.deny.some((p) => domainMatches(q.name, p))) {
      s.denied++;
      return errorResponse(query, q.end, 5);
    }
    if (config.mode === "allow" && !config.allow.some((p) => domainMatches(q.name, p))) {
      s.denied++;
      return errorResponse(query, q.end, 5);
    }
    s.allowed++;
    const response = await forwardQuery(query, upstreams);
    if (!response) {
      s.failed++;
      return errorResponse(query, q.end, 2);
    }
    return response;
  };

  const server = createServer((socket: Socket) => {
    let buffer = Buffer.alloc(0);
    socket.on("data", (chunk: Buffer) => {
      buffer = Buffer.concat([buffer, chunk]);
      while (buffer.length >= 2) {
        const len = buffer.readUInt16BE(0);
        if (len === 0 || len > 65535) {
          socket.destroy();
          return;
        }
        if (buffer.length < 2 + len) break;
        const query = Buffer.from(buffer.subarray(2, 2 + len));
        buffer = buffer.subarray(2 + len);
        void handle(query).then((response) => {
          if (socket.destroyed) return;
          const header = Buffer.alloc(2);
          header.writeUInt16BE(response.length, 0);
          socket.write(Buffer.concat([header, response]));
        });
      }
    });
    socket.on("error", () => {});
  });

  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error) => reject(err);
    server.once("error", onError);
    server.listen(socketPath, () => {
      server.removeListener("error", onError);
      resolve();
    });
  });
  try {
    chmodSync(socketPath, 0o600);
  } catch {
    /* ignore */
  }
  running.set(name, { server, socketPath });
}

function parseQuestion(query: Buffer): { name: string; end: number } | null {
  if (query.length < 12) return null;
  let off = 12;
  const labels: string[] = [];
  let terminated = false;
  while (off < query.length) {
    const len = query[off++];
    if (len === 0) {
      terminated = true;
      break;
    }
    if ((len & 0xc0) !== 0 || len > 63 || off + len > query.length) return null;
    labels.push(query.subarray(off, off + len).toString("ascii"));
    off += len;
  }
  if (!terminated || off + 4 > query.length) return null;
  return { name: labels.join(".").toLowerCase(), end: off + 4 };
}

function domainMatches(host: string, pattern: string): boolean {
  const h = host.toLowerCase().replace(/\.$/, "");
  let p = pattern.trim().toLowerCase().replace(/\.$/, "");
  if (!p) return false;
  if (p === "*") return true;
  if (p.startsWith("*.")) {
    const suffix = p.slice(2);
    return h.endsWith("." + suffix);
  }
  if (p.startsWith(".")) {
    const suffix = p.slice(1);
    return h.endsWith("." + suffix);
  }
  return h === p || h.endsWith("." + p);
}

function errorResponse(query: Buffer, questionEnd: number, rcode: number): Buffer {
  const end = Math.min(Math.max(questionEnd, 0), query.length);
  const length = Math.max(12, end);
  const res = Buffer.alloc(length);
  query.copy(res, 0, 0, Math.min(end, query.length));
  if (query.length >= 2) res.writeUInt16BE(query.readUInt16BE(0), 0);
  const flags = query.length >= 4 ? query.readUInt16BE(2) : 0x0100;
  const opcode = flags & 0x7800;
  const rd = flags & 0x0100;
  res.writeUInt16BE(0x8000 | opcode | rd | 0x0080 | (rcode & 0x0f), 2);
  res.writeUInt16BE(query.length >= 6 ? query.readUInt16BE(4) : 0, 4);
  res.writeUInt16BE(0, 6);
  res.writeUInt16BE(0, 8);
  res.writeUInt16BE(0, 10);
  return res;
}

function queryUdp(query: Buffer, host: string, port: number, timeoutMs = 2500): Promise<Buffer | null> {
  return new Promise((resolve) => {
    const family = host.includes(":") ? "udp6" : "udp4";
    let socket: DgramSocket;
    try {
      socket = createSocket(family);
    } catch {
      resolve(null);
      return;
    }
    let done = false;
    const finish = (value: Buffer | null) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try {
        socket.close();
      } catch {
        /* ignore */
      }
      resolve(value);
    };
    const timer = setTimeout(() => finish(null), timeoutMs);
    socket.on("error", () => finish(null));
    socket.on("message", (msg) => finish(msg));
    socket.send(query, port, host, (err) => {
      if (err) finish(null);
    });
  });
}

function queryTcp(query: Buffer, host: string, port: number, timeoutMs = 2500): Promise<Buffer | null> {
  return new Promise((resolve) => {
    let done = false;
    let socket: Socket;
    const finish = (value: Buffer | null) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try {
        socket?.destroy();
      } catch {
        /* ignore */
      }
      resolve(value);
    };
    const timer = setTimeout(() => finish(null), timeoutMs);
    socket = connect({ host, port });
    socket.once("connect", () => {
      const header = Buffer.alloc(2);
      header.writeUInt16BE(query.length, 0);
      socket.write(Buffer.concat([header, query]));
    });
    let buffer = Buffer.alloc(0);
    socket.on("data", (chunk: Buffer) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.length >= 2) {
        const len = buffer.readUInt16BE(0);
        if (buffer.length >= 2 + len) finish(Buffer.from(buffer.subarray(2, 2 + len)));
      }
    });
    socket.on("error", () => finish(null));
    socket.on("close", () => finish(null));
  });
}

async function forwardQuery(query: Buffer, servers: Array<{ host: string; port: number }>): Promise<Buffer | null> {
  for (const server of servers) {
    const udp = await queryUdp(query, server.host, server.port);
    if (!udp) continue;
    if (udp.length >= 4 && (udp[2] & 0x02) !== 0) {
      const tcp = await queryTcp(query, server.host, server.port);
      if (tcp) return tcp;
    }
    return udp;
  }
  return null;
}
