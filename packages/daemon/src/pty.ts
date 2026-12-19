import { randomBytes } from "node:crypto";
import { existsSync } from "node:fs";
import type { BoxConfig, PtyEvent } from "@sandbox/shared";
import { RpcError, readRuntime } from "./store";
import { buildRunningBoxCommand } from "./runtime";
import { joinCgroup, joinCgroupTree } from "./cgroup";

interface PtySession {
  id: string;
  name: string;
  term: Bun.Terminal;
  proc: Bun.Subprocess;
  decoder: TextDecoder;
  buffer: string;
  listeners: Set<(ev: PtyEvent) => void>;
  exited: boolean;
  exitCode: number | null;
  cols: number;
  rows: number;
}

const sessions = new Map<string, PtySession>();

export function createPtySession(
  name: string,
  config: BoxConfig,
  opts: { command?: string; cols?: number; rows?: number } = {},
): { id: string; pid: number; cols: number; rows: number } {
  const runtime = readRuntime(name);
  if (runtime.status !== "running" || !runtime.pid) {
    throw new RpcError("NOT_RUNNING", `Box "${name}" is not running; start it before opening a terminal`);
  }
  const cols = Math.max(20, Math.min(500, Math.floor(Number(opts.cols) || 80)));
  const rows = Math.max(5, Math.min(200, Math.floor(Number(opts.rows) || 24)));
  const shell = config.env?.SHELL || (existsSync("/bin/bash") ? "/bin/bash" : "/bin/sh");
  const command = opts.command?.trim() || `exec ${shell}`;
  const built = buildRunningBoxCommand(config, runtime.pid, command);
  if (!built) throw new RpcError("NOT_RUNNING", `Box "${name}" has no live sandbox process`);
  const id = `pty-${randomBytes(6).toString("hex")}`;
  const decoder = new TextDecoder("utf-8");
  const session: PtySession = {
    id,
    name,
    term: undefined as unknown as Bun.Terminal,
    proc: undefined as unknown as Bun.Subprocess,
    decoder,
    buffer: "",
    listeners: new Set(),
    exited: false,
    exitCode: null,
    cols,
    rows,
  };
  const emit = (ev: PtyEvent) => {
    for (const listener of [...session.listeners]) {
      try {
        listener(ev);
      } catch {
        /* ignore */
      }
    }
  };
  const term = new Bun.Terminal({
    cols,
    rows,
    data: (_term, data) => {
      const text = session.decoder.decode(data, { stream: true });
      if (!text) return;
      session.buffer = (session.buffer + text).slice(-200_000);
      emit({ type: "data", data: text });
    },
  });
  session.term = term;
  const env: Record<string, string> = {
    ...(process.env as Record<string, string>),
    ...built.env,
    TERM: "xterm-256color",
    COLORTERM: "truecolor",
    SANDBOX_PTY: "1",
  };
  let proc: Bun.Subprocess;
  try {
    proc = Bun.spawn(["nsenter", ...built.args], { terminal: term, env });
  } catch (error) {
    try {
      term.close();
    } catch {
      /* ignore */
    }
    throw new RpcError("PTY_FAILED", error instanceof Error ? error.message : String(error));
  }
  session.proc = proc;
  if (runtime.cgroup) {
    try {
      joinCgroup(runtime.cgroup, proc.pid);
      joinCgroupTree(runtime.cgroup, proc.pid);
    } catch {
      /* best effort */
    }
  }
  sessions.set(id, session);
  proc.exited
    .then((code) => {
      session.exited = true;
      session.exitCode = typeof code === "number" ? code : null;
      emit({ type: "exit", exitCode: session.exitCode, signal: null });
    })
    .catch(() => {
      session.exited = true;
      session.exitCode = null;
      emit({ type: "exit", exitCode: null, signal: null });
    });
  return { id, pid: proc.pid, cols, rows };
}

export function attachPtyListener(id: string, listener: (ev: PtyEvent) => void): () => void {
  const session = sessions.get(id);
  if (!session) throw new RpcError("NOT_FOUND", `PTY session "${id}" not found`);
  session.listeners.add(listener);
  if (session.buffer) listener({ type: "snapshot", data: session.buffer });
  if (session.exited) listener({ type: "exit", exitCode: session.exitCode, signal: null });
  return () => {
    session.listeners.delete(listener);
  };
}

export function writePty(id: string, data: string): void {
  const session = sessions.get(id);
  if (!session) throw new RpcError("NOT_FOUND", `PTY session "${id}" not found`);
  if (session.exited) return;
  session.term.write(data);
}

export function resizePty(id: string, cols: number, rows: number): void {
  const session = sessions.get(id);
  if (!session) throw new RpcError("NOT_FOUND", `PTY session "${id}" not found`);
  const c = Math.max(10, Math.min(500, Math.floor(Number(cols) || 80)));
  const r = Math.max(2, Math.min(200, Math.floor(Number(rows) || 24)));
  session.cols = c;
  session.rows = r;
  try {
    session.term.resize(c, r);
  } catch {
    /* ignore */
  }
}

export function closePty(id: string): void {
  const session = sessions.get(id);
  if (!session) return;
  sessions.delete(id);
  try {
    session.term.close();
  } catch {
    /* ignore */
  }
  if (!session.exited) {
    try {
      session.proc.kill("SIGHUP");
    } catch {
      /* ignore */
    }
    const timer = setTimeout(() => {
      try {
        session.proc.kill("SIGKILL");
      } catch {
        /* ignore */
      }
    }, 300);
    try {
      (timer as unknown as { unref?: () => void }).unref?.();
    } catch {
      /* ignore */
    }
  }
}

export function closeAllPty(): void {
  for (const id of [...sessions.keys()]) closePty(id);
}
