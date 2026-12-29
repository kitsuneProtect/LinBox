import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  readlinkSync,
  renameSync,
  symlinkSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";
import type { BoxConfig, SnapshotFileEntry, SnapshotInfo, SnapshotKind } from "@sandbox/shared";
import { boxPaths } from "./paths";
import { ensureBtrfsUpper, isBtrfsSubvolume, removeBtrfsSubvolume, statFsType } from "./btrfs";
import { usesProtectedContainer } from "@sandbox/shared";
import { readConfig, readRuntime, RpcError } from "./store";
import { repairUpperPermissions } from "./user";
import {
  getContainerMasterKey,
  deriveContainerMasterKey,
  deriveMasterKeyFromContainerHeader,
  readContainerHeader,
  requireContainerUnlocked,
  type ContainerHeader,
} from "./container";
import {
  decryptFileTo,
  keyFromPasswordHeader,
  passwordKdf,
  readEncryptedHeader,
  writeEncryptedFile,
  type EncryptedFileHeader,
} from "./crypto";

interface SnapshotMeta {
  id: string;
  kind: SnapshotKind;
  createdAt: string;
  /** Archive file name relative to snapshots dir (tar kinds) */
  file?: string;
  encrypted?: boolean;
  keyMode?: "password" | "container";
  parent?: string;
  note?: string;
  /** zfs dataset/snapshot and materialized upper path */
  nativeDataset?: string;
  nativeSnapshot?: string;
  nativePath?: string;
  /** Reflink snapshots: whiteout (deleted) paths relative to the upper dir */
  deleted?: string[];
}

export interface CreateSnapshotOptions {
  incremental?: boolean;
  native?: boolean;
  /** Directory snapshot via reflink CoW (instant on btrfs/xfs; plain copy fallback). */
  reflink?: boolean;
  encrypt?: boolean;
  password?: string;
  note?: string;
}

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

function dirSize(dir: string): number {
  let total = 0;
  try {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      try {
        if (entry.isDirectory()) total += dirSize(full);
        else if (entry.isFile()) total += statSync(full).size;
      } catch {
        /* ignore */
      }
    }
  } catch {
    /* ignore */
  }
  return total;
}

function validateId(id: string): string {
  if (!id || !/^[a-zA-Z0-9._-]+$/.test(id) || id === "." || id === "..") {
    throw new RpcError("INVALID_ID", "Invalid snapshot id");
  }
  return id;
}

function requireConfig(name: string): BoxConfig {
  const cfg = readConfig(name);
  if (!cfg) throw new RpcError("NOT_FOUND", `Box "${name}" not found`);
  return cfg;
}

function boxAndSnapshots(name: string, cfg = requireConfig(name)) {
  const p = boxPaths(name, cfg.storagePath, cfg.ramDisk, usesProtectedContainer(cfg.encryption));
  const dir = path.join(p.root, "snapshots");
  return { cfg, p, dir };
}

function metaPath(dir: string, id: string): string {
  return path.join(dir, `${id}.json`);
}

function readMetaFile(dir: string, id: string): SnapshotMeta | null {
  const file = metaPath(dir, id);
  if (!existsSync(file)) return null;
  try {
    const parsed = JSON.parse(readFileSync(file, "utf8")) as SnapshotMeta;
    if (!parsed || parsed.id !== id) return null;
    if (parsed.kind !== "full" && parsed.kind !== "incremental" && parsed.kind !== "btrfs" && parsed.kind !== "zfs" && parsed.kind !== "reflink" && parsed.kind !== "image") {
      parsed.kind = "full";
    }
    return parsed;
  } catch {
    return null;
  }
}

function writeMetaFile(dir: string, meta: SnapshotMeta): void {
  ensureDir(dir);
  const file = metaPath(dir, meta.id);
  writeFileSync(file, JSON.stringify(meta, null, 2) + "\n", { mode: 0o600 });
  try {
    chmodSync(file, 0o600);
  } catch {
    /* ignore */
  }
}

function reflinkCopyContents(src: string, dst: string): void {
  // Copy directory CONTENTS (note "/."): dst may pre-exist.
  const res = spawnSync("cp", ["-a", "--reflink=auto", `${src}/.`, `${dst}/`], { encoding: "utf8" });
  if (res.status !== 0) {
    throw new RpcError("SNAPSHOT_FAILED", (res.stderr || res.stdout || `cp exited ${res.status}`).trim());
  }
}

/** Copy a single upper tree entry, skipping overlayfs whiteouts (chardev 0:0). */
function copyTreeEntrySkippingWhiteouts(srcRoot: string, dstRoot: string, deleted: string[]): void {
  const walk = (sDir: string, dDir: string, rel: string) => {
    ensureDir(dDir);
    let entries;
    try {
      entries = readdirSync(sDir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = path.join(sDir, entry.name);
      const relFull = rel ? `${rel}/${entry.name}` : entry.name;
      const dstFull = path.join(dDir, entry.name);
      let st;
      try {
        st = lstatSync(full);
      } catch {
        continue;
      }
      if (st.isCharacterDevice() && (st as unknown as { rdev: number }).rdev === 0) {
        deleted.push(relFull);
        continue;
      }
      if (st.isDirectory()) {
        walk(full, dstFull, relFull);
        continue;
      }
      if (st.isSymbolicLink()) {
        try {
          unlinkSync(dstFull);
        } catch {
          /* absent */
        }
        symlinkSync(readlinkSync(full), dstFull);
        continue;
      }
      if (!st.isFile()) continue;
      try {
        unlinkSync(dstFull);
      } catch {
        /* absent */
      }
      const res = spawnSync("cp", ["-a", "--reflink=auto", full, dstFull], { stdio: "ignore" });
      if (res.status !== 0) {
        const res2 = spawnSync("cp", ["-a", full, dstFull], { stdio: "ignore" });
        if (res2.status !== 0) {
          throw new RpcError("SNAPSHOT_FAILED", `cp failed for ${relFull}`);
        }
      }
    }
  };
  walk(srcRoot, dstRoot, "");
}

function createReflinkSnapshot(p: { upper: string; work: string }, dir: string, id: string, note?: string): SnapshotMeta {
  const dst = path.join(dir, id);
  ensureDir(dst);
  // Whiteouts (char devices 0:0) record deletions: cp cannot create them
  // unprivileged, so they are collected and stored in the meta.
  const deleted: string[] = [];
  const collectWhiteouts = (root: string, rel: string) => {
    let entries;
    try {
      entries = readdirSync(root, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = path.join(root, entry.name);
      const relFull = rel ? `${rel}/${entry.name}` : entry.name;
      let st;
      try {
        st = lstatSync(full);
      } catch {
        continue;
      }
      if (st.isCharacterDevice() && (st as unknown as { rdev: number }).rdev === 0) {
        deleted.push(relFull);
      } else if (st.isDirectory()) {
        collectWhiteouts(full, relFull);
      }
    }
  };
  collectWhiteouts(p.upper, "");
  if (deleted.length === 0) {
    // Fast path: single CoW copy (btrfs/xfs reflinks; plain copy fallback).
    reflinkCopyContents(p.upper, dst);
  } else {
    copyTreeEntrySkippingWhiteouts(p.upper, dst, deleted);
  }
  const meta: SnapshotMeta = {
    id,
    kind: "reflink",
    createdAt: new Date().toISOString(),
    note,
    deleted: deleted.length > 0 ? deleted : undefined,
  };
  try {
    chmodSync(dst, 0o700);
  } catch {
    /* ignore */
  }
  return meta;
}

function snapshotPath(dir: string, meta: SnapshotMeta): string {
  if (meta.kind === "btrfs" || meta.kind === "zfs") {
    return meta.nativePath ?? path.join(dir, `${meta.id}.btrfs`);
  }
  if (meta.kind === "reflink") return path.join(dir, meta.id);
  if (meta.file) return path.join(dir, meta.file);
  return path.join(dir, `${meta.id}.tar.gz${meta.encrypted ? ".enc" : ""}`);
}

function metaToInfo(dir: string, meta: SnapshotMeta): SnapshotInfo {
  const full = snapshotPath(dir, meta);
  let size = 0;
  let createdAt = meta.createdAt;
  try {
    if (meta.kind === "btrfs" || meta.kind === "zfs" || meta.kind === "reflink") {
      size = dirSize(full);
      if (!createdAt) createdAt = statSync(full).mtime.toISOString();
    } else {
      const st = statSync(full);
      size = st.size;
      if (!createdAt) createdAt = st.mtime.toISOString();
    }
  } catch {
    /* ignore */
  }
  return {
    id: meta.id,
    path: full,
    size,
    createdAt,
    kind: meta.kind,
    parent: meta.parent,
    encrypted: Boolean(meta.encrypted),
    keyMode: meta.keyMode,
    note: meta.note,
  };
}

function loadMeta(dir: string, id: string): SnapshotMeta {
  const meta = readMetaFile(dir, id);
  if (meta) return meta;
  for (const candidate of [
    { file: `${id}.tar.gz`, encrypted: false, keyMode: undefined },
    { file: `${id}.tar.gz.enc`, encrypted: true, keyMode: "password" as const },
  ]) {
    const full = path.join(dir, candidate.file);
    if (existsSync(full)) {
      return {
        id,
        kind: "full",
        createdAt: statSync(full).mtime.toISOString(),
        file: candidate.file,
        encrypted: candidate.encrypted,
        keyMode: candidate.keyMode,
      };
    }
  }
  if (existsSync(path.join(dir, `${id}.btrfs`))) {
    const nativePath = path.join(dir, `${id}.btrfs`);
    return {
      id,
      kind: "btrfs",
      createdAt: statSync(nativePath).mtime.toISOString(),
      nativePath,
    };
  }
  if (existsSync(path.join(dir, id)) && statSync(path.join(dir, id)).isDirectory()) {
    const reflinkPath = path.join(dir, id);
    let deleted: string[] | undefined;
    try {
      const parsed = JSON.parse(readFileSync(metaPath(dir, id), "utf8")) as SnapshotMeta;
      deleted = parsed.deleted;
    } catch {
      /* ignore */
    }
    return {
      id,
      kind: "reflink",
      createdAt: statSync(reflinkPath).mtime.toISOString(),
      deleted,
    };
  }
  throw new RpcError("NOT_FOUND", `Snapshot "${id}" not found`);
}

function listAllMetas(dir: string): SnapshotMeta[] {
  if (!existsSync(dir)) return [];
  const ids = new Set<string>();
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const name = entry.name;
    if (name.endsWith(".json")) {
      ids.add(name.slice(0, -5));
    } else if (name.endsWith(".tar.gz")) {
      ids.add(name.slice(0, -7));
    } else if (name.endsWith(".tar.gz.enc")) {
      ids.add(name.slice(0, -11));
    } else if (entry.isDirectory() && name.endsWith(".btrfs")) {
      ids.add(name.slice(0, -6));
    } else if (entry.isFile() && name.endsWith(".img")) {
      ids.add(name.slice(0, -4));
    } else if (entry.isDirectory()) {
      // reflink (directory) snapshot without a sidecar meta
      ids.add(name);
    }
  }
  const metas: SnapshotMeta[] = [];
  for (const id of ids) {
    if (id.startsWith(".")) continue;
    try {
      validateId(id);
      metas.push(loadMeta(dir, id));
    } catch {
      /* ignore broken entries */
    }
  }
  return metas;
}

export function listSnapshots(name: string): SnapshotInfo[] {
  const { dir } = boxAndSnapshots(name);
  return listAllMetas(dir)
    .map((meta) => metaToInfo(dir, meta))
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt) || b.id.localeCompare(a.id));
}

function findZfsDataset(root: string): { dataset: string; mountPoint: string } | null {
  let best: { dataset: string; mountPoint: string } | null = null;
  try {
    for (const line of readFileSync("/proc/mounts", "utf8").split("\n")) {
      const parts = line.split(" ");
      if (parts.length < 3) continue;
      const source = parts[0];
      const mountPoint = parts[1].replace(/\\040/g, " ");
      if (!mountPoint || !source || source.startsWith("/") || source.startsWith("none") || source.startsWith("tmpfs")) continue;
      if (root === mountPoint || root.startsWith(mountPoint.endsWith("/") ? mountPoint : mountPoint + "/")) {
        if (!best || mountPoint.length > best.mountPoint.length) best = { dataset: source, mountPoint };
      }
    }
  } catch {
    /* ignore */
  }
  if (!best) return null;
  const res = spawnSync("zfs", ["list", "-H", "-o", "name", best.dataset], { encoding: "utf8" });
  if (res.status !== 0) return null;
  return best;
}

function createNativeSnapshot(
  name: string,
  cfg: BoxConfig,
  p: ReturnType<typeof boxPaths>,
  dir: string,
  id: string,
): SnapshotMeta {
  const fsType = statFsType(p.root);
  if (fsType !== "btrfs") ensureDir(p.upper);
  if (fsType === "btrfs") {
    ensureBtrfsUpper(p.upper);
    const dest = path.join(dir, `${id}.btrfs`);
    const res = spawnSync("btrfs", ["subvolume", "snapshot", "-r", p.upper, dest], { encoding: "utf8" });
    if (res.status !== 0) {
      const msg = (res.stderr || res.stdout || "btrfs snapshot failed").trim();
      throw new RpcError(
        "NATIVE_SNAPSHOT_FAILED",
        `btrfs subvolume snapshot failed: ${msg}. Native btrfs snapshots require the upper directory to be a btrfs subvolume and CAP_SYS_ADMIN (or use an incremental snapshot).`,
      );
    }
    return {
      id,
      kind: "btrfs",
      createdAt: new Date().toISOString(),
      nativePath: dest,
    };
  }
  if (fsType === "zfs") {
    const ds = findZfsDataset(p.root);
    if (!ds) {
      throw new RpcError(
        "NATIVE_SNAPSHOT_FAILED",
        `Could not determine the ZFS dataset for ${p.root}; native ZFS snapshots need a mounted ZFS dataset`,
      );
    }
    const snapName = `sandbox-${name}-${id}`.replace(/[^a-zA-Z0-9._:-]/g, "-");
    const res = spawnSync("zfs", ["snapshot", `${ds.dataset}@${snapName}`], { encoding: "utf8" });
    if (res.status !== 0) {
      const msg = (res.stderr || res.stdout || "zfs snapshot failed").trim();
      throw new RpcError("NATIVE_SNAPSHOT_FAILED", `zfs snapshot failed: ${msg}`);
    }
    const rel = path.relative(ds.mountPoint, p.root);
    const nativePath = path.join(ds.mountPoint, ".zfs", "snapshot", snapName, rel, "upper");
    return {
      id,
      kind: "zfs",
      createdAt: new Date().toISOString(),
      nativeDataset: ds.dataset,
      nativeSnapshot: snapName,
      nativePath,
    };
  }
  throw new RpcError(
    "UNSUPPORTED",
    `Native snapshots require btrfs or zfs (current filesystem: ${fsType || "unknown"}); use an incremental snapshot instead`,
  );
}

function snapshotKey(
  name: string,
  cfg: BoxConfig,
  password?: string,
): { key: Buffer; header: EncryptedFileHeader; keyMode: "password" | "container" } {
  if (password) {
    const kdf = passwordKdf(password);
    return { key: kdf.key, header: kdf.header, keyMode: "password" };
  }
  const cached = getContainerMasterKey(name, cfg);
  if (cached) {
    const containerHeader = readContainerHeader(name, cfg);
    const header: EncryptedFileHeader = {
      v: 1,
      alg: "aes-256-gcm",
      kdf: "container",
      meta: {
        box: name,
        containerHeader,
      },
    };
    return { key: cached, header, keyMode: "container" };
  }
  throw new RpcError(
    "PASSWORD_REQUIRED",
    "Encrypted snapshot requires a password or an unlocked container (--password / SANDBOX_SNAPSHOT_PASSWORD)",
  );
}

export function createSnapshot(name: string, opts: CreateSnapshotOptions = {}): SnapshotInfo {
  const { cfg, p, dir } = boxAndSnapshots(name);
  repairUpperPermissions(cfg);
  const runtime = readRuntime(name);
  if (runtime.status === "running") {
    throw new RpcError("ALREADY_RUNNING", `Stop box "${name}" before taking a snapshot`);
  }
  requireContainerUnlocked(name, cfg, "taking a snapshot");
  ensureDir(p.root);
  ensureDir(p.upper);
  ensureDir(dir);
  const now = new Date();
  const baseId = now.toISOString().replace(/[-:]/g, "").replace(/\..*$/, "").replace("T", "-");
  let id = baseId;
  let n = 1;
  const idTaken = (candidate: string) =>
    existsSync(metaPath(dir, candidate)) ||
    existsSync(path.join(dir, `${candidate}.tar.gz`)) ||
    existsSync(path.join(dir, `${candidate}.tar.gz.enc`)) ||
    existsSync(path.join(dir, `${candidate}.btrfs`)) ||
    existsSync(path.join(dir, `${candidate}.img`)) ||
    existsSync(path.join(dir, candidate)) ||
    listAllMetas(dir).some((m) => m.id === candidate);
  while (idTaken(id)) id = `${baseId}-${n++}`;
  const wantsEncrypt = opts.encrypt ?? cfg.encryption.encryptSnapshots;
  if (opts.native) {
    if (usesProtectedContainer(cfg.encryption)) {
      throw new RpcError("UNSUPPORTED", "Native snapshots are not supported with encryption.rootProtection; use incremental/full snapshots");
    }
    if (wantsEncrypt) {
      throw new RpcError("INVALID_ARGUMENT", "Native btrfs/zfs snapshots cannot be encrypted; use an incremental or full snapshot");
    }
    const meta = createNativeSnapshot(name, cfg, p, dir, id);
    if (opts.note) meta.note = opts.note;
    writeMetaFile(dir, meta);
    return metaToInfo(dir, meta);
  }
  if (opts.reflink) {
    if (usesProtectedContainer(cfg.encryption)) {
      throw new RpcError("UNSUPPORTED", "Reflink snapshots are not supported with encryption.rootProtection; use tar snapshots");
    }
    if (wantsEncrypt) {
      throw new RpcError("INVALID_ARGUMENT", "Reflink (directory) snapshots cannot be encrypted; use a full tar snapshot with encryption");
    }
    const meta = createReflinkSnapshot(p, dir, id, opts.note);
    writeMetaFile(dir, meta);
    return metaToInfo(dir, meta);
  }
  const meta: SnapshotMeta = {
    id,
    kind: opts.incremental ? "incremental" : "full",
    createdAt: now.toISOString(),
    note: opts.note,
  };
  let tmpTar: string;
  const snapRoot = usesProtectedContainer(cfg.encryption) ? p.overlay : p.root;
  const snarPath = path.join(dir, ".incremental.snar");
  const tempSnar = path.join(dir, `.tmp-${id}.snar`);
  if (opts.incremental) {
    const prev = listAllMetas(dir)
      .filter((m) => (m.kind === "full" || m.kind === "incremental") && m.id !== id)
      .sort((a, b) => b.createdAt.localeCompare(a.createdAt))[0];
    const hasChain = Boolean(prev) && existsSync(snarPath);
    meta.parent = hasChain ? prev!.id : undefined;
    if (hasChain) copyFileSync(snarPath, tempSnar);
    tmpTar = path.join(dir, `.tmp-${id}.tar.gz`);
    const args = [`--listed-incremental=${tempSnar}`, "-czf", tmpTar, "-C", snapRoot, "upper"];
    const res = spawnSync("tar", args, { encoding: "utf8" });
    if (res.status !== 0) {
      try {
        if (existsSync(tmpTar)) unlinkSync(tmpTar);
        if (existsSync(tempSnar)) unlinkSync(tempSnar);
      } catch {
        /* ignore */
      }
      throw new RpcError("SNAPSHOT_FAILED", (res.stderr || res.stdout || `tar exited ${res.status}`).trim());
    }
  } else {
    // A full snapshot also resets the incremental chain: capture the tar state so the
    // next incremental snapshot is relative to this full snapshot.
    tmpTar = path.join(dir, `.tmp-${id}.tar.gz`);
    const res = spawnSync("tar", [`--listed-incremental=${tempSnar}`, "-czf", tmpTar, "-C", snapRoot, "upper"], {
      encoding: "utf8",
    });
    if (res.status !== 0) {
      try {
        if (existsSync(tmpTar)) unlinkSync(tmpTar);
        if (existsSync(tempSnar)) unlinkSync(tempSnar);
      } catch {
        /* ignore */
      }
      throw new RpcError("SNAPSHOT_FAILED", (res.stderr || res.stdout || `tar exited ${res.status}`).trim());
    }
  }
  try {
    if (wantsEncrypt) {
      const { key, header, keyMode } = snapshotKey(name, cfg, opts.password);
      const encName = `${id}.tar.gz.enc`;
      const encPath = path.join(dir, encName);
      writeEncryptedFile(tmpTar, encPath, key, header);
      try {
        unlinkSync(tmpTar);
      } catch {
        /* ignore */
      }
      try {
        chmodSync(encPath, 0o600);
      } catch {
        /* ignore */
      }
      meta.file = encName;
      meta.encrypted = true;
      meta.keyMode = keyMode;
    } else {
      const tarName = `${id}.tar.gz`;
      renameSync(tmpTar, path.join(dir, tarName));
      meta.file = tarName;
      meta.encrypted = false;
    }
  } catch (error) {
    try {
      if (existsSync(tmpTar)) unlinkSync(tmpTar);
      if (existsSync(tempSnar)) unlinkSync(tempSnar);
    } catch {
      /* ignore */
    }
    throw error;
  }
  writeMetaFile(dir, meta);
  try {
    if (existsSync(tempSnar)) renameSync(tempSnar, snarPath);
  } catch {
    /* ignore */
  }
  return metaToInfo(dir, meta);
}

function decryptSnapshotArchive(
  name: string,
  cfg: BoxConfig,
  meta: SnapshotMeta,
  encPath: string,
  outTar: string,
  password?: string,
): void {
  let header: EncryptedFileHeader;
  try {
    header = readEncryptedHeader(encPath).header;
  } catch (error) {
    throw new RpcError("SNAPSHOT_CORRUPT", error instanceof Error ? error.message : String(error));
  }
  if (header.kdf === "scrypt") {
    if (!password) throw new RpcError("PASSWORD_REQUIRED", "Encrypted snapshot requires a password");
    let key: Buffer;
    try {
      key = keyFromPasswordHeader(password, header);
    } catch (error) {
      throw new RpcError("BAD_PASSWORD", error instanceof Error ? error.message : "Invalid password");
    }
    try {
      decryptFileTo(encPath, outTar, key);
    } catch {
      throw new RpcError("BAD_PASSWORD", "Invalid snapshot password or corrupted snapshot");
    }
    return;
  }
  if (header.kdf === "container") {
    const candidates: Buffer[] = [];
    const cached = getContainerMasterKey(name, cfg);
    if (cached) candidates.push(cached);
    if (password) {
      const embedded = header.meta?.containerHeader as ContainerHeader | undefined;
      if (embedded) {
        try {
          const embeddedKey = deriveMasterKeyFromContainerHeader(embedded, password);
          if (!candidates.some((c) => c.equals(embeddedKey))) candidates.push(embeddedKey);
        } catch {
          /* try box header below */
        }
      }
      try {
        const boxKey = deriveContainerMasterKey(name, password, cfg);
        if (!candidates.some((c) => c.equals(boxKey))) candidates.push(boxKey);
      } catch {
        /* ignore */
      }
    }
    if (candidates.length === 0) {
      throw new RpcError("PASSWORD_REQUIRED", "Encrypted snapshot requires a password or an unlocked container");
    }
    for (const key of candidates) {
      try {
        decryptFileTo(encPath, outTar, key);
        return;
      } catch {
        /* try next candidate */
      }
    }
    throw new RpcError("BAD_PASSWORD", "Invalid snapshot password or container key");
  }
  throw new RpcError("UNSUPPORTED", `Unsupported snapshot encryption mode: ${header.kdf}`);
}

interface Materialized {
  root: string;
  tempDir?: string;
  meta: SnapshotMeta;
}

function materializeSnapshot(name: string, id: string, password?: string): Materialized {
  validateId(id);
  const { cfg, p, dir } = boxAndSnapshots(name);
  const meta = loadMeta(dir, id);
  if (meta.kind === "btrfs" || meta.kind === "zfs") {
    const root = snapshotPath(dir, meta);
    if (!existsSync(root)) throw new RpcError("NOT_FOUND", `Native snapshot data for "${id}" not found at ${root}`);
    return { root, meta };
  }
  if (meta.kind === "reflink") {
    const root = snapshotPath(dir, meta);
    if (!existsSync(root)) throw new RpcError("NOT_FOUND", `Reflink snapshot data for "${id}" not found at ${root}`);
    return { root, meta };
  }
  if (meta.kind === "image") {
    throw new RpcError("UNSUPPORTED", "microVM image snapshots are restored as whole images, not as file trees");
  }
  // Build incremental chain root -> target
  const chain: SnapshotMeta[] = [];
  let cur: SnapshotMeta | undefined = meta;
  const seen = new Set<string>();
  while (cur) {
    if (seen.has(cur.id)) throw new RpcError("SNAPSHOT_CHAIN", "Snapshot parent cycle detected");
    seen.add(cur.id);
    chain.unshift(cur);
    if (cur.kind === "incremental" && cur.parent) {
      try {
        cur = loadMeta(dir, cur.parent);
      } catch {
        throw new RpcError("SNAPSHOT_CHAIN", `Parent snapshot "${cur.parent}" of "${cur.id}" is missing`);
      }
    } else {
      cur = undefined;
    }
  }
  ensureDir(p.root);
  const tempDir = path.join(p.root, `.snapshot-restore-${process.pid}-${randomBytes(4).toString("hex")}`);
  ensureDir(tempDir);
  try {
    for (let i = 0; i < chain.length; i++) {
      const link = chain[i];
      const archive = snapshotPath(dir, link);
      if (!existsSync(archive)) {
        throw new RpcError("NOT_FOUND", `Snapshot archive for "${link.id}" not found: ${archive}`);
      }
      let tarPath = archive;
      let decrypted: string | undefined;
      if (link.encrypted || archive.endsWith(".enc")) {
        decrypted = path.join(tempDir, `.dec-${i}.tar.gz`);
        decryptSnapshotArchive(name, cfg, link, archive, decrypted, password);
        tarPath = decrypted;
      }
      const args = ["-xzf", tarPath, "-C", tempDir];
      if (i > 0) args.unshift("--listed-incremental=/dev/null");
      const res = spawnSync("tar", args, { encoding: "utf8" });
      if (decrypted) {
        try {
          unlinkSync(decrypted);
        } catch {
          /* ignore */
        }
      }
      if (res.status !== 0) {
        throw new RpcError("RESTORE_FAILED", (res.stderr || res.stdout || `tar exited ${res.status}`).trim());
      }
    }
    const root = path.join(tempDir, "upper");
    if (!existsSync(root)) ensureDir(root);
    return { root, tempDir, meta };
  } catch (error) {
    forceRemoveTree(tempDir);
    throw error;
  }
}

function normalizeRelPath(raw: string): string {
  let rel = raw.trim().replace(/\\/g, "/");
  while (rel.startsWith("./")) rel = rel.slice(2);
  rel = rel.replace(/\/+$/, "");
  if (!rel || rel.startsWith("/") || rel.split("/").some((seg) => seg === ".." || seg === "")) {
    throw new RpcError("INVALID_PATH", `Invalid snapshot path: ${raw}`);
  }
  return rel;
}

function copyTree(src: string, dst: string): void {
  const res = spawnSync("cp", ["-a", `${src}/.`, `${dst}/`], { encoding: "utf8" });
  if (res.status !== 0) {
    throw new RpcError("RESTORE_FAILED", (res.stderr || res.stdout || "cp failed").trim());
  }
}

function copyPath(src: string, dst: string): void {
  ensureDir(path.dirname(dst));
  const res = spawnSync("cp", ["-a", src, dst], { encoding: "utf8" });
  if (res.status !== 0) {
    throw new RpcError("RESTORE_FAILED", (res.stderr || res.stdout || "cp failed").trim());
  }
}

export function restoreSnapshot(
  name: string,
  id: string,
  opts: { paths?: string[]; password?: string } = {},
): { restored: true; id: string; paths?: string[] } {
  const { cfg, p, dir } = boxAndSnapshots(name);
  repairUpperPermissions(cfg);
  const runtime = readRuntime(name);
  if (runtime.status === "running") {
    throw new RpcError("ALREADY_RUNNING", `Stop box "${name}" before restoring a snapshot`);
  }
  requireContainerUnlocked(name, cfg, "restoring a snapshot");
  let relPaths: string[] | undefined;
  if (opts.paths !== undefined) {
    if (!Array.isArray(opts.paths) || opts.paths.length === 0) {
      throw new RpcError("INVALID_ARGUMENT", "No paths selected for selective recovery");
    }
    relPaths = [...new Set(opts.paths.map(normalizeRelPath))];
  }
  const mat = materializeSnapshot(name, id, opts.password);
  try {
    if (!relPaths) {
      const nativeBtrfs =
        mat.meta.kind === "btrfs" &&
        statFsType(p.root) === "btrfs" &&
        isBtrfsSubvolume(mat.root);
      if (isBtrfsSubvolume(p.upper)) removeBtrfsSubvolume(p.upper);
      else forceRemoveTree(p.upper);
      forceRemoveTree(p.work);
      ensureDir(p.work);
      if (nativeBtrfs) {
        // CoW restore: make a writable snapshot of the read-only native snapshot.
        const res = spawnSync("btrfs", ["subvolume", "snapshot", mat.root, p.upper], { encoding: "utf8" });
        if (res.status !== 0) {
          throw new RpcError("RESTORE_FAILED", (res.stderr || res.stdout || "btrfs subvolume snapshot failed").trim());
        }
      } else {
        ensureDir(p.upper);
        if (mat.meta.kind === "reflink") {
          // Reflink restore: the upper was just wiped; CoW-copy the snapshot
          // contents back. Whiteout paths recorded in the meta are absent from
          // the snapshot, so deletions are restored automatically.
          reflinkCopyContents(mat.root, p.upper);
        } else {
          copyTree(mat.root, p.upper);
        }
      }
    } else {
      ensureBtrfsUpper(p.upper);
      for (const rel of relPaths) {
        const src = path.join(mat.root, rel);
        const dst = path.join(p.upper, rel);
        let exists = false;
        try {
          lstatSync(src);
          exists = true;
        } catch {
          exists = false;
        }
        if (exists) {
          try {
            lstatSync(dst);
            forceRemoveTree(dst);
          } catch {
            /* dst absent */
          }
          copyPath(src, dst);
        } else {
          try {
            lstatSync(dst);
            forceRemoveTree(dst);
          } catch {
            /* dst absent */
          }
        }
      }
    }
    // Reset incremental chain state after a restore so the next incremental snapshot starts a new chain.
    try {
      const snar = path.join(dir, ".incremental.snar");
      if (existsSync(snar)) unlinkSync(snar);
    } catch {
      /* ignore */
    }
    return relPaths ? { restored: true, id, paths: relPaths } : { restored: true, id };
  } finally {
    if (mat.tempDir) forceRemoveTree(mat.tempDir);
  }
}

export function listSnapshotFiles(name: string, id: string, password?: string): SnapshotFileEntry[] {
  const mat = materializeSnapshot(name, id, password);
  const out: SnapshotFileEntry[] = [];
  const walk = (dir: string, relDir: string) => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const full = path.join(dir, entry.name);
      const rel = relDir ? `${relDir}/${entry.name}` : entry.name;
      let st;
      try {
        st = lstatSync(full);
      } catch {
        continue;
      }
      if (st.isDirectory()) {
        out.push({ path: rel, size: 0, type: "dir" });
        walk(full, rel);
      } else if (st.isSymbolicLink()) {
        let target = "";
        try {
          target = readlinkSync(full);
        } catch {
          /* ignore */
        }
        out.push({ path: rel, size: Buffer.byteLength(target), type: "symlink" });
      } else if (st.isFile()) {
        out.push({ path: rel, size: st.size, type: "file" });
      } else {
        out.push({ path: rel, size: 0, type: "other" });
      }
    }
  };
  try {
    walk(mat.root, "");
  } finally {
    if (mat.tempDir) forceRemoveTree(mat.tempDir);
  }
  out.sort((a, b) => a.path.localeCompare(b.path));
  return out;
}

export function deleteSnapshot(name: string, id: string): { deleted: true } {
  validateId(id);
  const { dir } = boxAndSnapshots(name);
  const meta = loadMeta(dir, id);
  const children = listAllMetas(dir).filter((m) => m.parent === id);
  if (children.length > 0) {
    throw new RpcError(
      "SNAPSHOT_HAS_CHILDREN",
      `Snapshot "${id}" is a parent of ${children.map((c) => c.id).join(", ")}; delete the incremental children first`,
    );
  }
  if (meta.kind === "btrfs" || meta.kind === "zfs") {
    if (meta.kind === "zfs" && meta.nativeDataset && meta.nativeSnapshot) {
      const res = spawnSync("zfs", ["destroy", `${meta.nativeDataset}@${meta.nativeSnapshot}`], { encoding: "utf8" });
      if (res.status !== 0) {
        throw new RpcError("DELETE_FAILED", (res.stderr || res.stdout || "zfs destroy failed").trim());
      }
    } else if (meta.kind === "btrfs") {
      const nativePath = snapshotPath(dir, meta);
      try {
        removeBtrfsSubvolume(nativePath);
      } catch (error) {
        throw new RpcError("DELETE_FAILED", error instanceof Error ? error.message : String(error));
      }
    }
  } else if (meta.kind === "reflink") {
    forceRemoveTree(snapshotPath(dir, meta));
  } else {
    const archive = snapshotPath(dir, meta);
    try {
      if (existsSync(archive)) unlinkSync(archive);
    } catch (error) {
      throw new RpcError("DELETE_FAILED", error instanceof Error ? error.message : String(error));
    }
  }
  try {
    if (existsSync(metaPath(dir, id))) unlinkSync(metaPath(dir, id));
  } catch {
    /* ignore */
  }
  // The incremental tar state may refer to the deleted snapshot; reset the chain so the
  // next incremental snapshot starts a new chain root instead of mis-parenting.
  try {
    const snar = path.join(dir, ".incremental.snar");
    if (existsSync(snar)) unlinkSync(snar);
  } catch {
    /* ignore */
  }
  return { deleted: true };
}

/** Used by secure erase to wipe all snapshots. */
export function wipeAllSnapshots(name: string, cfg: BoxConfig): number {
  const { dir } = boxAndSnapshots(name, cfg);
  if (!existsSync(dir)) return 0;
  let count = 0;
  for (const meta of listAllMetas(dir)) {
    try {
      if (meta.kind === "btrfs" || meta.kind === "zfs") {
        const nativePath = snapshotPath(dir, meta);
        if (meta.kind === "zfs" && meta.nativeDataset && meta.nativeSnapshot) {
          spawnSync("zfs", ["destroy", `${meta.nativeDataset}@${meta.nativeSnapshot}`], { encoding: "utf8" });
        } else {
          try {
            removeBtrfsSubvolume(nativePath);
          } catch {
            /* ignore */
          }
        }
      } else if (meta.kind === "reflink") {
        forceRemoveTree(snapshotPath(dir, meta));
      }
      count++;
    } catch {
      /* ignore */
    }
  }
  forceRemoveTree(dir);
  return count;
}
