/**
 * Runs inside the per-box user+network namespace created by pasta, slirp4netns
 * (via unshare) or the veth helper. Waits for the interface to be ready,
 * applies nftables policy, starts DNS relay and optional transparent proxy,
 * then spawns bwrap (sharing the managed netns) and waits for it.
 */
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { closeSync, existsSync, openSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { createSocket } from "node:dgram";
import { createConnection, createServer } from "node:net";

const DNS_RELAY_PORT = 15353;

interface AgentConfig {
  bwrapBin: string;
  bwrapArgs: string[];
  seccompFile?: string;
  pidFile?: string;
  nftRuleset: string;
  sysctls?: Array<{ path: string; value: string }>;
  ifaceRename?: { to: string };
  ifaceMtu?: number;
  dns?: { socketPath: string; enabled: boolean };
  networkSetup?: {
    backend: "pasta" | "slirp4netns" | "veth" | "tap";
    iface?: string;
    ipWithPrefix?: string;
    gateway?: string;
    mac?: string;
    ipv6WithPrefix?: string;
    gateway6?: string;
  };
  tlsProxy?: {
    bin: string;
    configPath: string;
    readyFile?: string;
  };
  transProxy?: {
    bin: string;
    listenTcp: string[];
    udpQueue?: number;
    proxyKind: "http" | "socks5";
    proxyHost: string;
    proxyPort: number;
    hostV4?: string;
    hostV6?: string;
    proxyUser?: string;
    proxyPass?: string;
    rules: Array<{ action: "allow" | "deny"; cidr?: string; port?: string; protocol?: string }>;
  };
}

function readConfig(): AgentConfig {
  const args = process.argv.slice(2);
  let configPath = "";
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--config" && args[i + 1]) configPath = args[++i];
  }
  if (!configPath) {
    console.error("netns-agent: --config <path> is required");
    process.exit(2);
  }
  return JSON.parse(readFileSync(configPath, "utf8")) as AgentConfig;
}

const config = readConfig();

const sleepArray = new Int32Array(new SharedArrayBuffer(4));
function sleepSync(ms: number): void {
  Atomics.wait(sleepArray, 0, 0, ms);
}

function runIp(args: string[]): { status: number; output: string } {
  const res = spawnSync("ip", args, { encoding: "utf8" });
  return {
    status: res.status ?? 1,
    output: `${res.stdout ?? ""}${res.stderr ?? ""}${res.error ? String(res.error) : ""}`.trim(),
  };
}

function waitUntil(predicate: () => boolean, timeoutMs = 10000): boolean {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return true;
    sleepSync(50);
  }
  return predicate();
}

// Loopback must be up for the DNS relay and transparent proxy listeners.
runIp(["link", "set", "lo", "up"]);

const setup = config.networkSetup;
if (setup?.backend === "slirp4netns") {
  const ok = waitUntil(() => {
    const r = runIp(["-4", "-o", "addr", "show", "dev", "tap0"]);
    return r.status === 0 && /\binet\s/.test(r.output);
  }, 10000);
  if (!ok) {
    console.error("netns-agent: slirp4netns did not configure tap0 in time");
    process.exit(1);
  }
} else if (setup?.backend === "veth") {
  const iface = setup.iface || "eth0";
  const ok = waitUntil(() => runIp(["link", "show", "dev", iface]).status === 0, 10000);
  if (!ok) {
    console.error(`netns-agent: veth interface ${iface} did not appear in time`);
    process.exit(1);
  }
  const cmds: string[][] = [];
  if (setup.mac) cmds.push(["link", "set", "dev", iface, "address", setup.mac]);
  if (setup.ipWithPrefix) cmds.push(["addr", "add", setup.ipWithPrefix, "dev", iface]);
  cmds.push(["link", "set", "dev", iface, "up"]);
  if (setup.gateway) cmds.push(["route", "add", "default", "via", setup.gateway, "dev", iface]);
  if (setup.ipv6WithPrefix) cmds.push(["-6", "addr", "add", setup.ipv6WithPrefix, "nodad", "dev", iface]);
  if (setup.gateway6) cmds.push(["-6", "route", "add", "default", "via", setup.gateway6, "dev", iface]);
  for (const cmd of cmds) {
    const r = runIp(cmd);
    if (r.status !== 0) {
      console.error(`netns-agent: ip ${cmd.join(" ")} failed: ${r.output}`);
      process.exit(1);
    }
  }
}

if (config.ifaceRename?.to && /^[a-zA-Z0-9_.-]{1,15}$/.test(config.ifaceRename.to)) {
  const list = runIp(["-o", "link", "show"]);
  if (list.status === 0) {
    for (const line of list.output.split("\n")) {
      const m = /^\d+:\s+([^:@]+)(?:@[^:]*)?:/.exec(line.trim());
      if (!m) continue;
      const name = m[1];
      if (name === "lo" || name === config.ifaceRename.to) continue;
      const r = runIp(["link", "set", "dev", name, "name", config.ifaceRename.to]);
      if (r.status !== 0) {
        console.error(`netns-agent: rename ${name} -> ${config.ifaceRename.to} failed: ${r.output}`);
      }
      break;
    }
  }
}

if (config.ifaceMtu && config.ifaceMtu >= 576 && config.ifaceMtu <= 65535) {
  const target = config.ifaceRename?.to || (setup?.backend === "slirp4netns" ? "tap0" : "eth0");
  const r = runIp(["link", "set", "dev", target, "mtu", String(config.ifaceMtu)]);
  if (r.status !== 0) console.error(`netns-agent: set mtu ${config.ifaceMtu} on ${target} failed: ${r.output}`);
}

for (const item of config.sysctls ?? []) {
  if (!/^net\/[a-z0-9_\-/]+$/.test(item.path) || !/^[0-9]+$/.test(item.value)) continue;
  try {
    writeFileSync(`/proc/sys/${item.path}`, item.value + "\n");
  } catch (error) {
    console.error(`netns-agent: sysctl ${item.path}=${item.value} failed: ${error instanceof Error ? error.message : String(error)}`);
  }
}

if (config.nftRuleset.trim()) {
  const res = spawnSync("nft", ["-f", "-"], {
    input: config.nftRuleset,
    encoding: "utf8",
  });
  if (res.error || res.status !== 0) {
    console.error(`netns-agent: nft failed: ${res.stderr || res.stdout || String(res.error)}`);
    process.exit(1);
  }
}

let proxyChild: ChildProcess | undefined;
if (config.transProxy) {
  const tp = config.transProxy;
  const args: string[] = [];
  for (const l of tp.listenTcp ?? []) args.push("--listen", l);
  if (tp.udpQueue !== undefined) args.push("--udp-queue", String(tp.udpQueue));
  args.push(
    "--proxy-kind",
    tp.proxyKind,
    "--proxy-host",
    tp.proxyHost,
    "--proxy-port",
    String(tp.proxyPort),
  );
  if (tp.hostV4) args.push("--host-v4", tp.hostV4);
  if (tp.hostV6) args.push("--host-v6", tp.hostV6);
  if (tp.proxyUser) args.push("--proxy-user", tp.proxyUser);
  if (tp.proxyPass) args.push("--proxy-pass", tp.proxyPass);
  for (const rule of tp.rules) {
    args.push("--rule", `${rule.action},${rule.cidr ?? "*"},${rule.port ?? "*"},${rule.protocol ?? "any"}`);
  }
  proxyChild = spawn(tp.bin, args, { stdio: ["ignore", "inherit", "inherit"] });
  proxyChild.on("error", (err) => console.error(`netns-agent: transproxy error: ${String(err)}`));
}

function servfail(query: Buffer): Buffer {
  const res = Buffer.alloc(Math.max(12, query.length));
  query.copy(res);
  if (res.length >= 12) {
    const flags = query.length >= 4 ? query.readUInt16BE(2) : 0x0100;
    const rd = flags & 0x0100;
    res.writeUInt16BE(0x8000 | rd | 0x0080 | 2, 2);
    res.writeUInt16BE(query.length >= 6 ? query.readUInt16BE(4) : 0, 4);
    res.writeUInt16BE(0, 6);
    res.writeUInt16BE(0, 8);
    res.writeUInt16BE(0, 10);
  }
  return res;
}

let dnsSocketPath = "";
function relayQuery(query: Buffer): Promise<Buffer | null> {
  return new Promise((resolve) => {
    let done = false;
    let socket: ReturnType<typeof createConnection>;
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
    const timer = setTimeout(() => finish(null), 3000);
    socket = createConnection(dnsSocketPath);
    let buffer = Buffer.alloc(0);
    socket.on("connect", () => {
      const header = Buffer.alloc(2);
      header.writeUInt16BE(query.length, 0);
      socket.write(Buffer.concat([header, query]));
    });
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

let udpServer: ReturnType<typeof createSocket> | undefined;
let tcpServer: ReturnType<typeof createServer> | undefined;
const stopFns: Array<() => void> = [];

async function startUdpRelay(family: "udp4" | "udp6", address: string): Promise<void> {
  const udp = createSocket(family);
  udp.on("message", (msg, rinfo) => {
    const query = Buffer.from(msg);
    void relayQuery(query).then((response) => {
      try {
        udp.send(response ?? servfail(query), rinfo.port, rinfo.address);
      } catch {
        /* ignore */
      }
    });
  });
  udp.on("error", (err) => console.error(`netns-agent: dns ${family} error: ${String(err)}`));
  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error) => reject(err);
    udp.once("error", onError);
    udp.bind(DNS_RELAY_PORT, address, () => {
      udp.removeListener("error", onError);
      resolve();
    });
  });
  if (family === "udp4") udpServer = udp;
  stopFns.push(() => {
    try {
      udp.close();
    } catch {
      /* ignore */
    }
  });
}

async function startTcpRelay(address: string): Promise<void> {
  const tcp = createServer((socket) => {
    let buffer = Buffer.alloc(0);
    socket.on("data", (chunk: Buffer) => {
      buffer = Buffer.concat([buffer, chunk]);
      while (buffer.length >= 2) {
        const len = buffer.readUInt16BE(0);
        if (len === 0) {
          socket.destroy();
          return;
        }
        if (buffer.length < 2 + len) break;
        const query = Buffer.from(buffer.subarray(2, 2 + len));
        buffer = buffer.subarray(2 + len);
        void relayQuery(query).then((response) => {
          if (socket.destroyed) return;
          const out = response ?? servfail(query);
          const header = Buffer.alloc(2);
          header.writeUInt16BE(out.length, 0);
          socket.write(Buffer.concat([header, out]));
        });
      }
    });
    socket.on("error", () => {});
  });
  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error) => reject(err);
    tcp.once("error", onError);
    tcp.listen({ port: DNS_RELAY_PORT, host: address, ipv6Only: address.includes(":") }, () => {
      tcp.removeListener("error", onError);
      resolve();
    });
  });
  tcpServer = tcp;
  stopFns.push(() => {
    try {
      tcp.close();
    } catch {
      /* ignore */
    }
  });
}

async function startDnsRelay(socketPath: string): Promise<void> {
  dnsSocketPath = socketPath;
  for (const [family, address] of [
    ["udp4", "127.0.0.1"],
    ["udp6", "::1"],
  ] as const) {
    try {
      await startUdpRelay(family, address);
    } catch (err) {
      if (family === "udp4") console.error(`netns-agent: dns ${family} bind failed: ${String(err)}`);
    }
  }
  for (const address of ["127.0.0.1", "::1"]) {
    try {
      await startTcpRelay(address);
    } catch (err) {
      if (address === "127.0.0.1") console.error(`netns-agent: dns tcp bind failed: ${String(err)}`);
    }
  }
}

if (config.dns) await startDnsRelay(config.dns.socketPath);

let tlsChild: ChildProcess | undefined;
if (config.tlsProxy) {
  const tp = config.tlsProxy;
  if (tp.readyFile) {
    try {
      unlinkSync(tp.readyFile);
    } catch {
      /* ignore */
    }
  }
  tlsChild = spawn(tp.bin, ["--run", tp.configPath], { stdio: ["ignore", "inherit", "inherit"] });
  tlsChild.on("error", (err) => console.error(`netns-agent: tlsproxy error: ${String(err)}`));
  let ready = false;
  if (tp.readyFile) {
    const deadline = Date.now() + 8000;
    while (Date.now() < deadline) {
      if (existsSync(tp.readyFile)) {
        ready = true;
        break;
      }
      if (tlsChild.exitCode !== null) break;
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
  } else {
    await new Promise((resolve) => setTimeout(resolve, 150));
    ready = tlsChild.exitCode === null;
  }
  if (!ready) {
    console.error("netns-agent: TLS helper did not become ready");
    try {
      tlsChild.kill("SIGKILL");
    } catch {
      /* ignore */
    }
    process.exit(1);
  }
}

let child: ChildProcess;
try {
  const stdio: Array<"ignore" | "inherit" | number> = ["ignore", "inherit", "inherit"];
  let seccompFd: number | undefined;
  if (config.seccompFile) {
    seccompFd = openSync(config.seccompFile, "r");
    stdio.push(seccompFd);
  }
  try {
    child = spawn(config.bwrapBin, config.bwrapArgs, { stdio });
  } finally {
    if (seccompFd !== undefined) {
      try {
        closeSync(seccompFd);
      } catch {
        /* ignore */
      }
    }
  }
} catch (err) {
  console.error(`netns-agent: failed to spawn bwrap: ${String(err)}`);
  process.exit(1);
}

if (config.pidFile && child.pid) {
  writeFileSync(config.pidFile, `${child.pid}\n`);
}

let cleaned = false;
function cleanup(): void {
  if (cleaned) return;
  cleaned = true;
  for (const fn of stopFns) fn();
  if (tlsChild && tlsChild.exitCode === null) {
    try {
      tlsChild.kill("SIGTERM");
    } catch {
      /* ignore */
    }
  }
  if (proxyChild && proxyChild.exitCode === null) {
    try {
      proxyChild.kill("SIGTERM");
    } catch {
      /* ignore */
    }
  }
  if (config.pidFile) {
    try {
      unlinkSync(config.pidFile);
    } catch {
      /* ignore */
    }
  }
}

child.on("error", (err) => {
  console.error(`netns-agent: bwrap error: ${String(err)}`);
  cleanup();
  process.exit(1);
});

child.on("exit", (code, signal) => {
  cleanup();
  process.exit(code ?? (signal ? 128 : 1));
});

for (const sig of ["SIGTERM", "SIGINT"] as const) {
  process.on(sig, () => {
    try {
      child.kill("SIGTERM");
    } catch {
      /* ignore */
    }
    setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch {
        /* ignore */
      }
      cleanup();
      process.exit(143);
    }, 2000);
  });
}
