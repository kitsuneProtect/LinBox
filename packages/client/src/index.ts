import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { existsSync, mkdirSync, openSync, closeSync, renameSync, statSync, unlinkSync } from "node:fs";
import type { EventFilter, PtyEvent, PtyOpenResult, RpcRequest, RpcResponse, TickEvent } from "@sandbox/shared";

export function portableHome(): string | null {
  const raw = process.env.SANDBOX_HOME?.trim();
  if (!raw) return null;
  const expanded = raw === "~" || raw.startsWith("~/") ? path.join(os.homedir(), raw.slice(1)) : raw;
  return path.resolve(expanded);
}

export function sandboxSocketPath(): string {
  if (process.env.SANDBOX_SOCKET) return process.env.SANDBOX_SOCKET;
  const portable = portableHome();
  if (portable) return path.join(portable, "run", "sandboxd.sock");
  const base = process.env.XDG_RUNTIME_DIR || path.join("/tmp", `sandbox-${process.getuid?.() ?? "user"}`);
  return path.join(base, "sandbox", "sandboxd.sock");
}

export function sandboxDataDir(): string {
  const portable = portableHome();
  if (portable) return path.join(portable, "data");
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

export interface EventStream {
  close(): void;
  setFilter(filter: EventFilter): void;
}

export function openEventStream(
  handlers: { onEvent: (event: TickEvent) => void; onError?: (error: Error) => void },
  initial: EventFilter = {},
): Promise<EventStream> {
  const sock = sandboxSocketPath();
  return new Promise((resolve, reject) => {
    const socket = net.createConnection(sock);
    let buffer = "";
    let settled = false;
    let closedByUser = false;
    const subscribeId = nextId++;
    const stream: EventStream = {
      close() {
        closedByUser = true;
        try {
          socket.end();
        } catch {
          /* ignore */
        }
        try {
          socket.destroy();
        } catch {
          /* ignore */
        }
      },
      setFilter(filter: EventFilter) {
        if (socket.destroyed) return;
        try {
          socket.write(JSON.stringify({ id: nextId++, method: "events.setFilter", params: filter }) + "\n");
        } catch {
          /* ignore */
        }
      },
    };
    socket.setEncoding("utf8");
    socket.on("connect", () => {
      socket.write(JSON.stringify({ id: subscribeId, method: "events.subscribe", params: initial }) + "\n");
    });
    socket.on("data", (chunk) => {
      buffer += chunk;
      let idx: number;
      while ((idx = buffer.indexOf("\n")) >= 0) {
        const line = buffer.slice(0, idx).trim();
        buffer = buffer.slice(idx + 1);
        if (!line) continue;
        let msg: any;
        try {
          msg = JSON.parse(line);
        } catch {
          continue;
        }
        if (msg.event === "tick") {
          handlers.onEvent(msg.data as TickEvent);
          continue;
        }
        if (msg.id === subscribeId) {
          if (msg.error) {
            if (!settled) {
              settled = true;
              reject(new Error(`${msg.error.code}: ${msg.error.message}`));
            }
            socket.destroy();
          } else if (!settled) {
            settled = true;
            resolve(stream);
          }
        }
      }
    });
    const fail = (err: Error) => {
      if (!settled) {
        settled = true;
        reject(err);
      } else if (!closedByUser) {
        handlers.onError?.(err);
      }
    };
    socket.on("error", (err) => fail(err instanceof Error ? err : new Error(String(err))));
    socket.on("close", () => {
      if (!settled) {
        settled = true;
        reject(new Error("Event stream closed"));
      } else if (!closedByUser) {
        handlers.onError?.(new Error("Event stream closed"));
      }
    });
  });
}

export interface PtyStream {
  id: string;
  pid: number;
  cols: number;
  rows: number;
  write(data: string): void;
  resize(cols: number, rows: number): void;
  close(): void;
}

export function openPtyStream(
  name: string,
  opts: { command?: string; cols: number; rows: number },
  onEvent: (event: PtyEvent) => void,
): Promise<PtyStream> {
  const sock = sandboxSocketPath();
  return new Promise((resolve, reject) => {
    const socket = net.createConnection(sock);
    let buffer = "";
    let settled = false;
    let closedByUser = false;
    const openId = nextId++;
    const send = (method: string, params: unknown) => {
      if (socket.destroyed) return;
      try {
        socket.write(JSON.stringify({ id: nextId++, method, params }) + "\n");
      } catch {
        /* ignore */
      }
    };
    socket.setEncoding("utf8");
    socket.on("connect", () => {
      socket.write(JSON.stringify({ id: openId, method: "pty.open", params: { name, ...opts } }) + "\n");
    });
    socket.on("data", (chunk) => {
      buffer += chunk;
      let idx: number;
      while ((idx = buffer.indexOf("\n")) >= 0) {
        const line = buffer.slice(0, idx).trim();
        buffer = buffer.slice(idx + 1);
        if (!line) continue;
        let msg: any;
        try {
          msg = JSON.parse(line);
        } catch {
          continue;
        }
        if (msg.event === "pty") {
          const ev: PtyEvent = { type: msg.type, data: msg.data, exitCode: msg.exitCode, signal: msg.signal };
          onEvent(ev);
          continue;
        }
        if (msg.id === openId) {
          if (settled) continue;
          if (msg.error) {
            settled = true;
            reject(new Error(`${msg.error.code}: ${msg.error.message}`));
            socket.destroy();
            continue;
          }
          settled = true;
          const res = msg.result as PtyOpenResult;
          const stream: PtyStream = {
            id: res.id,
            pid: res.pid,
            cols: res.cols,
            rows: res.rows,
            write(data: string) {
              send("pty.write", { id: res.id, data });
            },
            resize(cols: number, rows: number) {
              send("pty.resize", { id: res.id, cols, rows });
            },
            close() {
              closedByUser = true;
              send("pty.close", { id: res.id });
              try {
                socket.end();
              } catch {
                /* ignore */
              }
            },
          };
          resolve(stream);
        }
      }
    });
    socket.on("error", (err) => {
      if (!settled) {
        settled = true;
        reject(err instanceof Error ? err : new Error(String(err)));
      } else if (!closedByUser) {
        onEvent({ type: "exit", exitCode: null, signal: null });
      }
    });
    socket.on("close", () => {
      if (!settled) {
        settled = true;
        reject(new Error("PTY connection closed"));
      } else if (!closedByUser) {
        onEvent({ type: "exit", exitCode: null, signal: null });
      }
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
