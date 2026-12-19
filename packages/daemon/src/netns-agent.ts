/**
 * Runs inside the per-box user+network namespace created by pasta.
 * Applies nftables policy, starts DNS relay and optional transparent proxy,
 * then spawns bwrap (sharing the managed netns) and waits for it.
 */
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { closeSync, openSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { createSocket } from "node:dgram";
import { createConnection, createServer } from "node:net";

const DNS_RELAY_PORT = 15353;

interface AgentConfig {
  bwrapBin: string;
  bwrapArgs: string[];
  seccompFile?: string;
  pidFile?: string;
  nftRuleset: string;
  dns?: { socketPath: string; enabled: boolean };
  transProxy?: {
    bin: string;
    listenPort: number;
    proxyKind: "http" | "socks5";
    proxyHost: string;
    proxyPort: number;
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
  const args = [
    "--listen",
    `127.0.0.1:${tp.listenPort}`,
    "--proxy-kind",
    tp.proxyKind,
    "--proxy-host",
    tp.proxyHost,
    "--proxy-port",
    String(tp.proxyPort),
  ];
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

async function startDnsRelay(socketPath: string): Promise<void> {
  dnsSocketPath = socketPath;
  try {
    const udp = createSocket("udp4");
    udpServer = udp;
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
    udp.on("error", (err) => console.error(`netns-agent: dns udp error: ${String(err)}`));
    await new Promise<void>((resolve, reject) => {
      const onError = (err: Error) => reject(err);
      udp.once("error", onError);
      udp.bind(DNS_RELAY_PORT, "127.0.0.1", () => {
        udp.removeListener("error", onError);
        resolve();
      });
    });
    stopFns.push(() => {
      try {
        udp.close();
      } catch {
        /* ignore */
      }
    });
  } catch (err) {
    console.error(`netns-agent: dns udp bind failed: ${String(err)}`);
  }
  try {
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
    tcpServer = tcp;
    await new Promise<void>((resolve, reject) => {
      const onError = (err: Error) => reject(err);
      tcp.once("error", onError);
      tcp.listen(DNS_RELAY_PORT, "127.0.0.1", () => {
        tcp.removeListener("error", onError);
        resolve();
      });
    });
    stopFns.push(() => {
      try {
        tcp.close();
      } catch {
        /* ignore */
      }
    });
  } catch (err) {
    console.error(`netns-agent: dns tcp bind failed: ${String(err)}`);
  }
}

if (config.dns) await startDnsRelay(config.dns.socketPath);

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
