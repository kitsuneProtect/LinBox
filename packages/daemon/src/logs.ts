import { existsSync, renameSync, statSync, unlinkSync } from "node:fs";
import type { BoxConfig } from "@sandbox/shared";
import { boxPaths } from "./paths";

export interface RotationOptions {
  /** Rotate when the file is at least this many bytes */
  maxBytes: number;
  /** Number of rotated generations to keep (file.1 .. file.N) */
  keep: number;
}

export function rotationOptions(): RotationOptions {
  const maxRaw = Number(process.env.SANDBOX_LOG_MAX_MB);
  const maxMb = Number.isFinite(maxRaw) && maxRaw > 0 ? maxRaw : 10;
  const keepRaw = Number(process.env.SANDBOX_LOG_KEEP);
  const keep = Number.isInteger(keepRaw) && keepRaw >= 0 ? keepRaw : 3;
  return { maxBytes: Math.max(1, Math.floor(maxMb * 1024 * 1024)), keep };
}

/** Size-based rotation: file -> file.1, file.1 -> file.2, ... (oldest removed). */
export function rotateFileIfNeeded(file: string, opts: RotationOptions = rotationOptions()): boolean {
  let size: number;
  try {
    if (!existsSync(file)) return false;
    size = statSync(file).size;
  } catch {
    return false;
  }
  if (size < opts.maxBytes) return false;
  if (opts.keep <= 0) {
    try {
      unlinkSync(file);
    } catch {
      /* ignore */
    }
    return true;
  }
  try {
    unlinkSync(`${file}.${opts.keep}`);
  } catch {
    /* ignore */
  }
  for (let i = opts.keep - 1; i >= 1; i--) {
    const from = `${file}.${i}`;
    const to = `${file}.${i + 1}`;
    if (!existsSync(from)) continue;
    try {
      renameSync(from, to);
    } catch {
      /* ignore */
    }
  }
  try {
    renameSync(file, `${file}.1`);
    return true;
  } catch {
    return false;
  }
}

/** Rotate box logs (log.txt, audit.log, trace.log). Call only while the box is not running. */
export function rotateBoxLogs(name: string, config: BoxConfig, opts: RotationOptions = rotationOptions()): string[] {
  const p = boxPaths(name, config.storagePath, config.ramDisk);
  const rotated: string[] = [];
  const logDir = config.isolation?.backend === "microvm" ? `${p.root}/vmio` : p.root;
  for (const file of [p.log, `${logDir}/audit.log`, `${logDir}/trace.log`]) {
    if (rotateFileIfNeeded(file, opts)) rotated.push(file);
  }
  return rotated;
}
