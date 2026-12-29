import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  readdirSync,
  renameSync,
  rmSync,
  statSync,
} from "node:fs";
import path from "node:path";

function ensureDir(dir: string): void {
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
}

export function statFsType(root: string): string {
  const res = spawnSync("stat", ["-f", "-c", "%T", root], { encoding: "utf8" });
  return (res.stdout || "").trim();
}

export function isBtrfsSubvolume(dir: string): boolean {
  try {
    const st = statSync(dir);
    if (!st.isDirectory()) return false;
    /* btrfs subvolume roots always use inode 256; `btrfs subvolume show`
     * needs CAP_SYS_ADMIN on some kernels and fails for unprivileged users. */
    return st.ino === 256 && statFsType(dir) === "btrfs";
  } catch {
    return false;
  }
}

function removeTree(root: string): void {
  if (!existsSync(root)) return;
  const fix = (dir: string) => {
    try {
      chmodSync(dir, 0o700);
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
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

/**
 * Delete a btrfs subvolume even as an unprivileged user. `btrfs subvolume
 * delete` needs CAP_SYS_ADMIN on some setups; fall back to clearing the
 * read-only flag and unlinking the contents + rmdir (which works for the
 * owner of the subvolume). Plain directories use the normal recursive remove.
 */
export function removeBtrfsSubvolume(dir: string): void {
  if (!existsSync(dir)) return;
  if (!isBtrfsSubvolume(dir)) {
    removeTree(dir);
    return;
  }
  const res = spawnSync("btrfs", ["subvolume", "delete", dir], { encoding: "utf8", timeout: 15000 });
  if (res.status === 0) return;
  spawnSync("btrfs", ["property", "set", "-ts", dir, "ro", "false"], { encoding: "utf8", timeout: 5000 });
  removeTree(dir);
  if (existsSync(dir)) {
    throw new Error((res.stderr || res.stdout || "btrfs subvolume delete failed").trim());
  }
}

/** Remove native btrfs snapshot subvolumes (e.g. snapshots/*.btrfs) before a plain recursive rm. */
export function removeBtrfsSnapshotFiles(dir: string): void {
  if (!existsSync(dir)) return;
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (!entry.name.endsWith(".btrfs")) continue;
    const full = path.join(dir, entry.name);
    try {
      if (isBtrfsSubvolume(full)) removeBtrfsSubvolume(full);
    } catch {
      /* ignore */
    }
  }
}

/**
 * Ensure the box upper directory is a btrfs subvolume when it lives on btrfs,
 * so native `snapshots.create native=true` can use `btrfs subvolume snapshot`.
 * On other filesystems (tmpfs, ext4, zfs, ...) this is just mkdir -p.
 * Existing plain directories (legacy boxes) are migrated in place by copying
 * into a fresh subvolume and atomically swapping directory names.
 */
export function ensureBtrfsUpper(upper: string): void {
  const parent = path.dirname(upper);
  ensureDir(parent);
  if (!existsSync(upper)) {
    if (statFsType(parent) === "btrfs") {
      const res = spawnSync("btrfs", ["subvolume", "create", upper], {
        encoding: "utf8",
        timeout: 15000,
      });
      if (res.status === 0) return;
    }
    ensureDir(upper);
    return;
  }
  if (statFsType(upper) !== "btrfs" || isBtrfsSubvolume(upper)) return;
  const suffix = `${process.pid}-${randomBytes(4).toString("hex")}`;
  const tmp = `${upper}.btrfs-tmp-${suffix}`;
  const created = spawnSync("btrfs", ["subvolume", "create", tmp], {
    encoding: "utf8",
    timeout: 15000,
  });
  if (created.status !== 0) return;
  const copied = spawnSync("cp", ["-a", `${upper}/.`, `${tmp}/`], {
    encoding: "utf8",
    timeout: 120000,
  });
  if (copied.status !== 0) {
    try {
      removeTree(tmp);
    } catch {
      /* ignore */
    }
    return;
  }
  const old = `${upper}.btrfs-old-${suffix}`;
  try {
    renameSync(upper, old);
    renameSync(tmp, upper);
  } catch {
    try {
      if (!existsSync(upper) && existsSync(old)) renameSync(old, upper);
    } catch {
      /* ignore */
    }
    try {
      if (existsSync(tmp)) removeTree(tmp);
    } catch {
      /* ignore */
    }
    return;
  }
  try {
    removeTree(old);
  } catch {
    /* ignore */
  }
}
