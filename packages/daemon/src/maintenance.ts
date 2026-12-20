import { chmodSync, existsSync, lstatSync, mkdirSync, readdirSync, rmSync, statSync, unlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import type { BoxConfig, SecureEraseResult } from "@sandbox/shared";
import { boxPaths } from "./paths";
import { usesProtectedContainer } from "@sandbox/shared";
import { readConfig, readRuntime, RpcError } from "./store";
import { containerStatus } from "./container";
import { wipeFile } from "./crypto";
import { listSnapshots, wipeAllSnapshots } from "./snapshots";

function ensureDir(dir: string): void {
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
}

function forceRemoveTree(root: string): void {
  if (!existsSync(root)) return;
  const fix = (dir: string) => {
    try {
      chmodSync(dir, 0o700);
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        // Never chmod through symlinks: spoof trees contain relative symlinks to
        // directories (e.g. dev/disk/by-id -> ../../sda); following them would
        // strip the execute bit from the target directory and make rmSync fail.
        if (entry.isSymbolicLink()) continue;
        if (entry.isDirectory()) fix(full);
        else {
          try {
            chmodSync(full, 0o600);
          } catch {
            /* ignore */
          }
        }
      }
    } catch {
      /* ignore */
    }
  };
  fix(root);
  rmSync(root, { recursive: true, force: true });
}

function wipeTree(root: string, passes: number): { files: number; bytes: number } {
  let files = 0;
  let bytes = 0;
  if (!existsSync(root)) return { files, bytes };
  const walk = (dir: string) => {
    try {
      chmodSync(dir, 0o700);
    } catch {
      /* ignore */
    }
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      let st;
      try {
        st = lstatSync(full);
      } catch {
        continue;
      }
      if (st.isDirectory()) {
        walk(full);
      } else if (st.isFile()) {
        bytes += wipeFile(full, passes);
        files++;
      } else {
        try {
          unlinkSync(full);
          files++;
        } catch {
          /* ignore */
        }
      }
    }
  };
  walk(root);
  forceRemoveTree(root);
  return { files, bytes };
}

export interface SecureEraseOptions {
  snapshots?: boolean;
  logs?: boolean;
  passes?: number;
}

export function secureEraseBox(name: string, opts: SecureEraseOptions = {}): SecureEraseResult {
  const cfg = readConfig(name);
  if (!cfg) throw new RpcError("NOT_FOUND", `Box "${name}" not found`);
  const runtime = readRuntime(name);
  if (runtime.status === "running") {
    throw new RpcError("ALREADY_RUNNING", `Stop box "${name}" before secure erase`);
  }
  const passes = Math.max(1, Math.min(7, Math.floor(opts.passes ?? 1)));
  const p = boxPaths(name, cfg.storagePath, cfg.ramDisk, usesProtectedContainer(cfg.encryption));
  let wiped = 0;
  let bytes = 0;
  let snapshots = 0;
  let logs = 0;

  const status = cfg.encryption.enabled ? containerStatus(name, cfg) : null;
  const containerDir = path.join(p.root, "container");
  const dataFile = path.join(containerDir, "data.enc");
  if (existsSync(dataFile)) {
    bytes += wipeFile(dataFile, passes);
    wiped++;
  }
  const tmpData = `${dataFile}.tmp`;
  if (existsSync(tmpData)) {
    bytes += wipeFile(tmpData, passes);
    wiped++;
  }

  const upperWipe = wipeTree(p.upper, passes);
  wiped += upperWipe.files;
  bytes += upperWipe.bytes;
  const workWipe = wipeTree(p.work, passes);
  wiped += workWipe.files;
  bytes += workWipe.bytes;

  if (status?.initialized && status.locked) {
    ensureDir(containerDir);
    writeFileSync(
      path.join(containerDir, "state.json"),
      JSON.stringify({ locked: true, updatedAt: new Date().toISOString(), size: 0 }, null, 2) + "\n",
      { mode: 0o600 },
    );
  } else {
    ensureDir(p.upper);
    ensureDir(p.work);
  }

  if (opts.snapshots) {
    for (const info of listSnapshots(name)) {
      try {
        if (existsSync(info.path) && statSync(info.path).isFile()) {
          bytes += wipeFile(info.path, passes);
        }
      } catch {
        /* ignore */
      }
      snapshots++;
    }
    wipeAllSnapshots(name, cfg);
  }

  if (opts.logs) {
    for (const file of readdirSync(p.root)) {
      if (!/^(log\.txt|audit\.log|trace\.log)(\.\d+)?$/.test(file)) continue;
      const full = path.join(p.root, file);
      try {
        if (statSync(full).isFile()) {
          bytes += wipeFile(full, passes);
          logs++;
        }
      } catch {
        /* ignore */
      }
    }
  }

  return { wiped, bytes, snapshots, logs };
}
