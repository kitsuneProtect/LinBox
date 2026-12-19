import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { existsSync, mkdirSync, openSync, closeSync, renameSync, statSync, unlinkSync } from "node:fs";
import type { RpcRequest, RpcResponse } from "@sandbox/shared";

export function sandboxSocketPath(): string {
  if (process.env.SANDBOX_SOCKET) return process.env.SANDBOX_SOCKET;
  const base = process.env.XDG_RUNTIME_DIR || path.join("/tmp", `sandbox-${process.getuid?.() ?? "user"}`);
  return path.join(base, "sandbox", "sandboxd.sock");
}

export function sandboxDataDir(): string {
  return process.env.XDG_DATA_HOME
    ? path.join(process.env.XDG_DATA_HOME, "sandbox")
    : path.join(os.homedir(), ".local", "share", "sandbox");
}

let nextId = 1;

export async function rpcCall<T = unknown>(method: string, params?: unknown, timeoutMs = 120000): Promise<T> {
  const sock = sandboxSocketPath();
  return await new Promise<T>((resolve, reject) => {
    const socket = net.createConnection(sock);
    let buffer = "";
    const id = nextId++;
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error(`RPC timeout: ${method}`));
    }, timeoutMs);
    const finish = (fn: () => void) => {
      clearTimeout(timer);
      socket.end();
      fn();
    };
    socket.setEncoding("utf8");
    socket.on("connect", () => {
      const req: RpcRequest = { id, method, params };
      socket.write(JSON.stringify(req) + "\n");
    });
    socket.on("data", (chunk) => {
      buffer += chunk;
      const idx = buffer.indexOf("\n");
      if (idx < 0) return;
      const line = buffer.slice(0, idx);
      try {
        const res = JSON.parse(line) as RpcResponse;
        if (res.error) {
          finish(() => reject(new Error(`${res.error!.code}: ${res.error!.message}`)));
        } else {
          finish(() => resolve(res.result as T));
        }
      } catch (error) {
        finish(() => reject(error));
      }
    });
    socket.on("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

export async function isDaemonAlive(): Promise<boolean> {
  try {
    await rpcCall("ping", undefined, 500);
    return true;
  } catch {
    return false;
  }
}

function rotateFileIfNeeded(file: string): void {
  const maxRaw = Number(process.env.SANDBOX_LOG_MAX_MB);
  const maxMb = Number.isFinite(maxRaw) && maxRaw > 0 ? maxRaw : 10;
  const keepRaw = Number(process.env.SANDBOX_LOG_KEEP);
  const keep = Number.isInteger(keepRaw) && keepRaw >= 0 ? keepRaw : 3;
  const maxBytes = Math.max(1, Math.floor(maxMb * 1024 * 1024));
  try {
    if (!existsSync(file) || statSync(file).size < maxBytes) return;
    if (keep <= 0) {
      unlinkSync(file);
      return;
    }
    try {
      unlinkSync(`${file}.${keep}`);
    } catch {
      /* ignore */
    }
    for (let i = keep - 1; i >= 1; i--) {
      if (existsSync(`${file}.${i}`)) renameSync(`${file}.${i}`, `${file}.${i + 1}`);
    }
    renameSync(file, `${file}.1`);
  } catch {
    /* best effort */
  }
}

export async function ensureDaemon(): Promise<void> {
  if (await isDaemonAlive()) return;
  const daemonEntry = fileURLToPath(new URL("../../daemon/src/index.ts", import.meta.url));
  if (!existsSync(daemonEntry)) throw new Error(`Daemon entry not found: ${daemonEntry}`);
  const data = sandboxDataDir();
  mkdirSync(data, { recursive: true });
  const logFile = path.join(data, "daemon.log");
  rotateFileIfNeeded(logFile);
  const fd = openSync(logFile, "a");
  try {
    const proc = Bun.spawn([process.execPath, daemonEntry], {
      stdin: "ignore",
      stdout: fd,
      stderr: fd,
      detached: true,
      env: { ...process.env },
    });
    proc.unref();
  } finally {
    closeSync(fd);
  }
  const deadline = Date.now() + 5000;
  while (Date.now() < deadline) {
    await Bun.sleep(100);
    if (await isDaemonAlive()) return;
  }
  throw new Error(`sandboxd failed to start. See ${logFile}`);
}
