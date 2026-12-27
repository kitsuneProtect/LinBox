import { chmodSync, copyFileSync, existsSync, lstatSync, mkdirSync, readdirSync, rmSync } from "node:fs";
import path from "node:path";
import type { BoxConfig, ChangeEntry, ChangesResult, CommitResult } from "@sandbox/shared";
import { boxPaths } from "./paths";
import { usesProtectedContainer } from "@sandbox/shared";
import { requireContainerUnlocked } from "./container";
import { effectiveOverlaySpecs, repairUpperPermissions } from "./user";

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
        // Never chmod through symlinks: wine dosdevices links point back into the
        // prefix tree (c: -> ../drive_c); following them would strip the x bit
        // from the target directory and make rmSync fail with EACCES.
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

function overlayRoots(config: BoxConfig): string[] {
  return effectiveOverlaySpecs(config)
    .filter((spec) => spec.clean || existsSync(spec.source))
    .map((spec) => spec.path);
}

function isWhiteout(st: NonNullable<ReturnType<typeof lstatSync>>): boolean {
  return st.isCharacterDevice() && (st as unknown as { rdev: number }).rdev === 0;
}

export function listChanges(config: BoxConfig): ChangesResult {
  const changes: ChangeEntry[] = [];
  let totalSize = 0;
  if (config.filesystem.mode !== "overlay") return { changes, totalSize };
  requireContainerUnlocked(config.name, config, "listing changes");
  repairUpperPermissions(config);
  const p = boxPaths(config.name, config.storagePath, config.ramDisk, usesProtectedContainer(config.encryption));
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
  requireContainerUnlocked(config.name, config, "committing changes");
  repairUpperPermissions(config);
  const p = boxPaths(config.name, config.storagePath, config.ramDisk, usesProtectedContainer(config.encryption));
  const specs = effectiveOverlaySpecs(config).filter((spec) => spec.clean || existsSync(spec.source));
  const roots = specs.map((spec) => spec.path);
  const wanted = selectedPaths ? new Set(selectedPaths) : undefined;
  const { changes } = listChanges(config);
  for (const change of changes) {
    if (wanted && !wanted.has(change.path)) continue;
    const spec = specs[change.index];
    const lower = roots[change.index];
    if (!lower || !spec || spec.clean) {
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
          // Whiteouts are emitted for deleted directories too; remove them
          // recursively so directory deletions commit to the host.
          const st = lstatSync(target);
          rmSync(target, { force: true, recursive: st.isDirectory() });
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
