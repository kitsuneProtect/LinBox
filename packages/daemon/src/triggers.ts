import { spawn } from "node:child_process";
import { appendFileSync, existsSync, mkdirSync } from "node:fs";
import path from "node:path";
import type { BoxConfig, TriggerEvent } from "@sandbox/shared";
import { boxPaths } from "./paths";
import { readConfig } from "./store";

export interface TriggerRunResult {
  event: TriggerEvent;
  command: string;
  exitCode: number | null;
  timedOut: boolean;
  output: string;
  durationMs: number;
}

function runOne(
  command: string,
  env: Record<string, string>,
  timeoutMs: number,
): Promise<{ exitCode: number | null; timedOut: boolean; output: string }> {
  return new Promise((resolve) => {
    let output = "";
    let timedOut = false;
    let settled = false;
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn("/bin/sh", ["-c", command], {
        env,
        detached: true,
        stdio: ["ignore", "pipe", "pipe"],
      });
    } catch (error) {
      resolve({ exitCode: null, timedOut: false, output: error instanceof Error ? error.message : String(error) });
      return;
    }
    const append = (chunk: Buffer | string) => {
      output += String(chunk);
      if (output.length > 65536) output = output.slice(-65536);
    };
    child.stdout?.on("data", append);
    child.stderr?.on("data", append);
    const timer = setTimeout(() => {
      timedOut = true;
      try {
        if (child.pid) process.kill(-child.pid, "SIGKILL");
      } catch {
        try {
          child.kill("SIGKILL");
        } catch {
          /* ignore */
        }
      }
    }, timeoutMs);
    const finish = (code: number | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({ exitCode: code, timedOut, output });
    };
    child.on("error", (error) => {
      append(String(error));
      finish(null);
    });
    child.on("exit", (code, signal) => {
      finish(code ?? (signal ? 128 : null));
    });
  });
}

const exitTriggerRuns = new Map<string, Promise<TriggerRunResult[]>>();

/**
 * Fire the `exit` trigger at most once per box run. Natural exit handlers and
 * stopBox() can race; both call this helper and await the same promise so the
 * trigger runs exactly once and `stop` always sees it completed first.
 */
export function runExitTriggersOnce(
  name: string,
  config?: BoxConfig,
  runId?: number | string,
): Promise<TriggerRunResult[]> {
  const key = `${name}:${runId ?? "current"}`;
  const existing = exitTriggerRuns.get(key);
  if (existing) return existing;
  const run = runTriggers(name, "exit", config).catch(() => [] as TriggerRunResult[]);
  exitTriggerRuns.set(key, run);
  if (exitTriggerRuns.size > 512) {
    const oldest = exitTriggerRuns.keys().next().value;
    if (oldest !== undefined) exitTriggerRuns.delete(oldest);
  }
  return run;
}

/**
 * Run configured host-side trigger commands for a box event.
 * Errors/timeouts are logged into the box log and never fail the caller.
 */
export async function runTriggers(
  name: string,
  event: TriggerEvent,
  config?: BoxConfig,
): Promise<TriggerRunResult[]> {
  const cfg = config ?? readConfig(name);
  if (!cfg) return [];
  const commands = cfg.triggers?.[event] ?? [];
  if (commands.length === 0) return [];
  const p = boxPaths(name, cfg.storagePath, cfg.ramDisk);
  try {
    if (!existsSync(p.root)) mkdirSync(p.root, { recursive: true });
  } catch {
    /* ignore */
  }
  const results: TriggerRunResult[] = [];
  for (const command of commands) {
    const started = Date.now();
    const env: Record<string, string> = {
      ...(process.env as Record<string, string>),
      SANDBOX_BOX: name,
      SANDBOX_EVENT: event,
      SANDBOX_BOX_ROOT: p.root,
      SANDBOX_TRIGGER_TIMEOUT_MS: String(cfg.triggers.timeoutMs ?? 10000),
    };
    const res = await runOne(command, env, cfg.triggers.timeoutMs ?? 10000);
    const durationMs = Date.now() - started;
    const entry = `\n=== ${new Date().toISOString()} trigger ${event}: ${command} ===\n${res.output}${res.output && !res.output.endsWith("\n") ? "\n" : ""}[trigger exit ${res.exitCode ?? "?"}${res.timedOut ? " timeout" : ""} ${durationMs}ms]\n`;
    try {
      appendFileSync(p.log, entry);
    } catch {
      /* ignore */
    }
    results.push({
      event,
      command,
      exitCode: res.exitCode,
      timedOut: res.timedOut,
      output: res.output,
      durationMs,
    });
  }
  return results;
}
