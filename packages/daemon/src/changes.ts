import {
  chmodSync,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import type { BoxConfig, ChangeEntry, ChangesResult, CommitResult, SnapshotInfo } from "@sandbox/shared";
import { boxPaths } from "./paths";
import { readConfig, readRuntime, RpcError } from "./store";

function ensureDir(dir: string) {
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
}

function forceRemoveTree(root: string): void {
  if (!existsSync(root)) return;
  const fix = (dir: string) => {
    try {
      chmodSync(dir, 0o700);
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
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

function overlayRoots(config: BoxConfig): string[] {
  const paths = config.filesystem.overlayPaths.length > 0 ? config.filesystem.overlayPaths : [process.env.HOME ?? "/home"];
  return paths.filter((p) => existsSync(p));
}

function isWhiteout(st: NonNullable<ReturnType<typeof lstatSync>>): boolean {
  return st.isCharacterDevice() && (st as unknown as { rdev: number }).rdev === 0;
}

export function listChanges(config: BoxConfig): ChangesResult {
  const changes: ChangeEntry[] = [];
  let totalSize = 0;
  if (config.filesystem.mode !== "overlay") return { changes, totalSize };
  const p = boxPaths(config.name, config.storagePath);
  const roots = overlayRoots(config);
  roots.forEach((lower, index) => {
    const upper = path.join(p.upper, String(index));
    if (!existsSync(upper)) return;
    const walk = (dir: string, relDir: string) => {
      let entries;
      try {
        entries = readdirSync(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const entry of entries) {
        const full = path.join(dir, entry.name);
        const rel = relDir ? path.join(relDir, entry.name) : entry.name;
        let st: NonNullable<ReturnType<typeof lstatSync>> | undefined;
        try {
          st = lstatSync(full);
        } catch {
          continue;
        }
        if (!st) continue;
        if (st.isDirectory()) {
          walk(full, rel);
          continue;
        }
        const target = path.join(lower, rel);
        let action: ChangeEntry["action"];
        let size = st.size;
        if (isWhiteout(st)) {
          action = "deleted";
          size = 0;
        } else if (st.isSymbolicLink()) {
          action = existsSync(target) ? "modified" : "added";
          size = 0;
        } else if (st.isFile()) {
          action = existsSync(target) ? "modified" : "added";
        } else {
          continue;
        }
        changes.push({
          path: target,
          rel,
          index,
          action,
          size,
          mode: st.mode & 0o777,
        });
        totalSize += size;
      }
    };
    walk(upper, "");
  });
  changes.sort((a, b) => a.path.localeCompare(b.path));
  return { changes, totalSize };
}

function safeTarget(lower: string, rel: string): string {
  const target = path.resolve(lower, rel);
  const base = path.resolve(lower);
  if (target !== base && !target.startsWith(base + path.sep)) {
    throw new Error(`Refusing path outside overlay root: ${rel}`);
  }
  return target;
}

export function commitChanges(
  config: BoxConfig,
  selectedPaths?: string[],
  deleteOnHost = true,
): CommitResult {
  const result: CommitResult = { committed: 0, deleted: 0, skipped: 0, errors: [] };
  if (config.filesystem.mode !== "overlay") {
    result.errors.push("Only overlay boxes can commit changes");
    return result;
  }
  const p = boxPaths(config.name, config.storagePath);
  const roots = overlayRoots(config);
  const wanted = selectedPaths ? new Set(selectedPaths) : undefined;
  const { changes } = listChanges(config);
  for (const change of changes) {
    if (wanted && !wanted.has(change.path)) continue;
    const lower = roots[change.index];
    if (!lower) {
      result.skipped++;
      continue;
    }
    let target: string;
    try {
      target = safeTarget(lower, change.rel);
    } catch (error) {
      result.errors.push(error instanceof Error ? error.message : String(error));
      result.skipped++;
      continue;
    }
    const upperFile = path.join(p.upper, String(change.index), change.rel);
    try {
      if (change.action === "deleted") {
        if (deleteOnHost && existsSync(target)) {
          rmSync(target, { force: true });
          result.deleted++;
        } else {
          result.skipped++;
        }
        continue;
      }
      const st = lstatSync(upperFile);
      if (st.isSymbolicLink() || !st.isFile()) {
        result.skipped++;
        continue;
      }
      ensureDir(path.dirname(target));
      copyFileSync(upperFile, target);
      try {
        chmodSync(target, change.mode ?? st.mode & 0o777);
      } catch {
        /* ignore chmod failures */
      }
      result.committed++;
    } catch (error) {
      result.errors.push(`${change.rel}: ${error instanceof Error ? error.message : String(error)}`);
    }
  }
  return result;
}

function snapshotsDir(name: string): string {
  return path.join(boxPaths(name, readConfig(name)?.storagePath).root, "snapshots");
}

export function listSnapshots(name: string): SnapshotInfo[] {
  const dir = snapshotsDir(name);
  if (!existsSync(dir)) return [];
  const out: SnapshotInfo[] = [];
  for (const file of readdirSync(dir)) {
    if (!file.endsWith(".tar.gz")) continue;
    const full = path.join(dir, file);
    try {
      const st = statSync(full);
      out.push({
        id: file.slice(0, -".tar.gz".length),
        path: full,
        size: st.size,
        createdAt: st.mtime.toISOString(),
      });
    } catch {
      /* ignore */
    }
  }
  return out.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export function createSnapshot(name: string): SnapshotInfo {
  const runtime = readRuntime(name);
  if (runtime.status === "running") {
    throw new RpcError("ALREADY_RUNNING", `Stop box "${name}" before taking a snapshot`);
  }
  const p = boxPaths(name, readConfig(name)?.storagePath);
  ensureDir(p.root);
  ensureDir(p.upper);
  const dir = snapshotsDir(name);
  ensureDir(dir);
  const now = new Date();
  const id = now.toISOString().replace(/[-:]/g, "").replace(/\..*$/, "").replace("T", "-");
  let snapId = id;
  let n = 1;
  while (existsSync(path.join(dir, `${snapId}.tar.gz`))) snapId = `${id}-${n++}`;
  const snapPath = path.join(dir, `${snapId}.tar.gz`);
  const proc = Bun.spawnSync(["tar", "-czf", snapPath, "-C", p.root, "upper"], {
    stdout: "ignore",
    stderr: "pipe",
  });
  if (proc.exitCode !== 0) {
    rmSync(snapPath, { force: true });
    const err = proc.stderr ? new TextDecoder().decode(proc.stderr).trim() : `tar exited ${proc.exitCode}`;
    throw new RpcError("SNAPSHOT_FAILED", err);
  }
  const st = statSync(snapPath);
  return { id: snapId, path: snapPath, size: st.size, createdAt: st.mtime.toISOString() };
}

export function restoreSnapshot(name: string, id: string): { restored: true; id: string } {
  if (!/^[a-zA-Z0-9._-]+$/.test(id)) throw new RpcError("INVALID_ID", "Invalid snapshot id");
  const runtime = readRuntime(name);
  if (runtime.status === "running") {
    throw new RpcError("ALREADY_RUNNING", `Stop box "${name}" before restoring a snapshot`);
  }
  const snapPath = path.join(snapshotsDir(name), `${id}.tar.gz`);
  if (!existsSync(snapPath)) throw new RpcError("NOT_FOUND", `Snapshot "${id}" not found`);
  const p = boxPaths(name, readConfig(name)?.storagePath);
  forceRemoveTree(p.upper);
  forceRemoveTree(p.work);
  ensureDir(p.upper);
  ensureDir(p.work);
  const proc = Bun.spawnSync(["tar", "-xzf", snapPath, "-C", p.root, "upper"], {
    stdout: "ignore",
    stderr: "pipe",
  });
  if (proc.exitCode !== 0) {
    const err = proc.stderr ? new TextDecoder().decode(proc.stderr).trim() : `tar exited ${proc.exitCode}`;
    throw new RpcError("RESTORE_FAILED", err);
  }
  return { restored: true, id };
}

export function deleteSnapshot(name: string, id: string): { deleted: true } {
  if (!/^[a-zA-Z0-9._-]+$/.test(id)) throw new RpcError("INVALID_ID", "Invalid snapshot id");
  const snapPath = path.join(snapshotsDir(name), `${id}.tar.gz`);
  if (!existsSync(snapPath)) throw new RpcError("NOT_FOUND", `Snapshot "${id}" not found`);
  rmSync(snapPath, { force: true });
  return { deleted: true };
}
