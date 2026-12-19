import { chmodSync, existsSync, mkdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { createSocket, type Socket as DgramSocket } from "node:dgram";
import { connect, createServer, type Server as NetServer, type Socket } from "node:net";
import path from "node:path";
import type { DnsStats, NetworkDnsConfig } from "@sandbox/shared";
import { resolveDnsServers } from "./netns";

export type { DnsStats };

interface DnsServerEntry {
  server: NetServer;
  socketPath: string;
}

interface CacheEntry {
  response: Buffer;
  expiresAt: number;
}

const CACHE_MAX_ENTRIES = 512;
const CACHE_MAX_TTL_SEC = 3600;
const NEGATIVE_TTL_SEC = 30;

const running = new Map<string, DnsServerEntry>();
const stats = new Map<string, DnsStats>();
const statsPaths = new Map<string, string>();
const saveTimers = new Map<string, ReturnType<typeof setTimeout>>();

function defaultStats(): DnsStats {
  const now = new Date().toISOString();
  return {
    queries: 0,
    allowed: 0,
    denied: 0,
    failed: 0,
    cacheHits: 0,
    cacheMisses: 0,
    since: now,
    updatedAt: now,
  };
}

function normalizeLoadedStats(raw: unknown): DnsStats {
  const base = defaultStats();
  if (!raw || typeof raw !== "object") return base;
  const obj = raw as Record<string, unknown>;
  const num = (key: string): number => {
    const n = Number(obj[key]);
    return Number.isFinite(n) && n >= 0 ? Math.floor(n) : 0;
  };
  return {
    queries: num("queries"),
    allowed: num("allowed"),
    denied: num("denied"),
    failed: num("failed"),
    cacheHits: num("cacheHits"),
    cacheMisses: num("cacheMisses"),
    since: typeof obj.since === "string" && obj.since ? obj.since : base.since,
    updatedAt: typeof obj.updatedAt === "string" && obj.updatedAt ? obj.updatedAt : base.updatedAt,
  };
}

function statsPathForSocket(socketPath: string): string {
  return path.join(path.dirname(socketPath), "dns-stats.json");
}

function statsFor(name: string): DnsStats {
  let s = stats.get(name);
  if (s) return s;
  const file = statsPaths.get(name);
  if (file && existsSync(file)) {
    try {
      s = normalizeLoadedStats(JSON.parse(readFileSync(file, "utf8")));
    } catch {
      s = defaultStats();
    }
  } else {
    s = defaultStats();
  }
  stats.set(name, s);
  return s;
}

function saveStatsNow(name: string): void {
  const file = statsPaths.get(name);
  const s = stats.get(name);
  if (!file || !s) return;
  s.updatedAt = new Date().toISOString();
  try {
    mkdirSync(path.dirname(file), { recursive: true });
    const tmp = `${file}.tmp-${process.pid}`;
    writeFileSync(tmp, JSON.stringify(s, null, 2), { mode: 0o600 });
    renameSync(tmp, file);
  } catch {
    /* best effort */
  }
}

function scheduleSave(name: string): void {
  if (!statsPaths.has(name)) return;
  if (saveTimers.has(name)) return;
  const timer = setTimeout(() => {
    saveTimers.delete(name);
    saveStatsNow(name);
  }, 500);
  timer.unref?.();
  saveTimers.set(name, timer);
}

function bump(name: string, key: "queries" | "allowed" | "denied" | "failed" | "cacheHits" | "cacheMisses"): void {
  const s = statsFor(name);
  s[key]++;
  s.updatedAt = new Date().toISOString();
  scheduleSave(name);
}

export function getDnsStats(name: string, statsPath?: string): DnsStats {
  if (statsPath) statsPaths.set(name, statsPath);
  return { ...statsFor(name) };
}

export function clearDnsStats(name: string): void {
  const timer = saveTimers.get(name);
  if (timer) {
    clearTimeout(timer);
    saveTimers.delete(name);
  }
  stats.delete(name);
  statsPaths.delete(name);
}

export function resetDnsStats(name: string, statsPath?: string): DnsStats {
  if (statsPath) statsPaths.set(name, statsPath);
  const fresh = defaultStats();
  stats.set(name, fresh);
  saveStatsNow(name);
  return { ...fresh };
}

export async function stopDnsServer(name: string): Promise<void> {
  const timer = saveTimers.get(name);
  if (timer) {
    clearTimeout(timer);
    saveTimers.delete(name);
  }
  saveStatsNow(name);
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

function cacheKeyFor(query: Buffer, q: ParsedQuestion): string | null {
  if (query.length < 12) return null;
  const flags = query.readUInt16BE(2);
  if ((flags & 0x8000) !== 0) return null; // response, not query
  if (((flags >> 11) & 0x0f) !== 0) return null; // only standard queries
  const qdcount = query.readUInt16BE(4);
  if (qdcount !== 1) return null;
  const arcount = query.readUInt16BE(10);
  return `${q.name}|${q.qtype}|${q.qclass}|${arcount > 0 ? 1 : 0}`;
}

function skipDnsName(buf: Buffer, start: number): number | null {
  let off = start;
  let hops = 0;
  while (off < buf.length) {
    const len = buf[off];
    if (len === 0) return off + 1;
    if ((len & 0xc0) === 0xc0) {
      if (off + 1 >= buf.length) return null;
      return off + 2;
    }
    if ((len & 0xc0) !== 0) return null;
    off += 1 + len;
    if (off > buf.length) return null;
    if (++hops > 128) return null;
  }
  return null;
}

function cacheTtlForResponse(response: Buffer): number {
  if (response.length < 12) return 0;
  const flags = response.readUInt16BE(2);
  if ((flags & 0x0200) !== 0) return 0; // truncated, do not cache
  const rcode = flags & 0x0f;
  if (rcode !== 0 && rcode !== 3) return 0;
  const qdcount = response.readUInt16BE(4);
  const ancount = response.readUInt16BE(6);
  let off = 12;
  for (let i = 0; i < qdcount; i++) {
    const next = skipDnsName(response, off);
    if (next === null || next + 4 > response.length) return 0;
    off = next + 4;
  }
  let minTtl = Infinity;
  for (let i = 0; i < ancount; i++) {
    const next = skipDnsName(response, off);
    if (next === null || next + 10 > response.length) return 0;
    const ttl = response.readUInt32BE(next + 4);
    const rdlength = response.readUInt16BE(next + 8);
    off = next + 10 + rdlength;
    if (off > response.length) return 0;
    if (ttl < minTtl) minTtl = ttl;
  }
  if (!Number.isFinite(minTtl)) {
    if (rcode === 3 || (rcode === 0 && ancount === 0)) return NEGATIVE_TTL_SEC;
    return 0;
  }
  if (minTtl <= 0) return 0;
  return Math.min(minTtl, CACHE_MAX_TTL_SEC);
}

function cacheStore(cache: Map<string, CacheEntry>, key: string, response: Buffer): void {
  const ttl = cacheTtlForResponse(response);
  if (ttl <= 0) return;
  if (cache.size >= CACHE_MAX_ENTRIES && !cache.has(key)) {
    const oldest = cache.keys().next().value;
    if (oldest !== undefined) cache.delete(oldest);
  }
  cache.set(key, {
    response: Buffer.from(response),
    expiresAt: Date.now() + ttl * 1000,
  });
}

export async function startDnsServer(name: string, dnsConfig: NetworkDnsConfig, socketPath: string): Promise<void> {
  await stopDnsServer(name);
  mkdirSync(path.dirname(socketPath), { recursive: true });
  try {
    unlinkSync(socketPath);
  } catch {
    /* ignore */
  }
  const statsPath = statsPathForSocket(socketPath);
  statsPaths.set(name, statsPath);
  statsFor(name);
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
  const cache = new Map<string, CacheEntry>();

  const handle = async (query: Buffer): Promise<Buffer> => {
    bump(name, "queries");
    const q = parseQuestion(query);
    if (!q) {
      bump(name, "failed");
      return errorResponse(query, 12, 1);
    }
    if (!config.enabled) {
      bump(name, "denied");
      return errorResponse(query, q.end, 5);
    }
    if (config.deny.some((p) => domainMatches(q.name, p))) {
      bump(name, "denied");
      return errorResponse(query, q.end, 5);
    }
    if (config.mode === "allow" && !config.allow.some((p) => domainMatches(q.name, p))) {
      bump(name, "denied");
      return errorResponse(query, q.end, 5);
    }
    bump(name, "allowed");
    const cacheKey = cacheKeyFor(query, q);
    if (cacheKey) {
      const cached = cache.get(cacheKey);
      if (cached) {
        if (cached.expiresAt > Date.now()) {
          bump(name, "cacheHits");
          cache.delete(cacheKey);
          cache.set(cacheKey, cached);
          const out = Buffer.from(cached.response);
          out.writeUInt16BE(query.readUInt16BE(0), 0);
          return out;
        }
        cache.delete(cacheKey);
      }
      bump(name, "cacheMisses");
    }
    const response = await forwardQuery(query, upstreams);
    if (!response) {
      bump(name, "failed");
      return errorResponse(query, q.end, 2);
    }
    if (cacheKey) cacheStore(cache, cacheKey, response);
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

interface ParsedQuestion {
  name: string;
  end: number;
  qtype: number;
  qclass: number;
}

function parseQuestion(query: Buffer): ParsedQuestion | null {
  if (query.length < 12) return null;
  const qdcount = query.readUInt16BE(4);
  if (qdcount < 1) return null;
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
  const qtype = query.readUInt16BE(off);
  const qclass = query.readUInt16BE(off + 2);
  return { name: labels.join(".").toLowerCase(), end: off + 4, qtype, qclass };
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
