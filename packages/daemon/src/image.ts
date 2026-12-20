import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import {
  chmodSync,
  closeSync,
  copyFileSync,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  readdirSync,
  rmSync,
  statSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { isValidBoxName, normalizeBoxConfig, type BoxConfig, type BoxExportResult, type BoxImportResult } from "@sandbox/shared";
import { boxPaths, dataDir } from "./paths";
import { usesProtectedContainer } from "@sandbox/shared";
import { isProtectedMountActive } from "./protected-mount";
import { readConfig, readRuntime, writeConfig, RpcError } from "./store";
import { decryptFileTo, keyFromPasswordHeader, passwordKdf, readEncryptedHeader, writeEncryptedFile } from "./crypto";

const MAGIC_PLAIN = Buffer.from("SBXBOX0\n", "utf8");
const MAGIC_ENC = Buffer.from("SBXENC1\n", "utf8");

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

function writeAll(fd: number, buf: Buffer): void {
  let offset = 0;
  while (offset < buf.length) offset += writeSync(fd, buf, offset, buf.length - offset);
}

function copyFileWithMagic(src: string, dst: string, magic: Buffer): void {
  const inFd = openSync(src, "r");
  const outFd = openSync(dst, "w", 0o600);
  try {
    writeAll(outFd, magic);
    const chunk = Buffer.alloc(1024 * 1024);
    while (true) {
      const n = readSync(inFd, chunk, 0, chunk.length, null);
      if (n <= 0) break;
      writeAll(outFd, chunk.subarray(0, n));
    }
  } finally {
    try {
      closeSync(inFd);
    } catch {
      /* ignore */
    }
    try {
      closeSync(outFd);
    } catch {
      /* ignore */
    }
  }
}

function copyRangeToFile(src: string, dst: string, startOffset: number): void {
  const inFd = openSync(src, "r");
  const outFd = openSync(dst, "w", 0o600);
  try {
    const chunk = Buffer.alloc(1024 * 1024);
    let position = startOffset;
    while (true) {
      const n = readSync(inFd, chunk, 0, chunk.length, position);
      if (n <= 0) break;
      writeAll(outFd, chunk.subarray(0, n));
      position += n;
    }
  } finally {
    try {
      closeSync(inFd);
    } catch {
      /* ignore */
    }
    try {
      closeSync(outFd);
    } catch {
      /* ignore */
    }
  }
}

function resolvePath(raw: string): string {
  const trimmed = raw.trim();
  const expanded = trimmed === "~" || trimmed.startsWith("~/") ? path.join(os.homedir(), trimmed.slice(1)) : trimmed;
  return path.resolve(expanded);
}

export type BoxArchiveFormat = "box" | "tar" | "tar.gz" | "tar.xz" | "7z";

export interface ExportBoxOptions {
  path?: string;
  encrypt?: boolean;
  password?: string;
  snapshots?: boolean;
  format?: BoxArchiveFormat | string;
}

function normalizeArchiveFormat(raw?: string): BoxArchiveFormat | undefined {
  if (!raw) return undefined;
  const v = raw.trim().toLowerCase();
  if (v === "box" || v === ".box") return "box";
  if (v === "tar" || v === ".tar") return "tar";
  if (v === "tar.gz" || v === "tgz" || v === "tar-gz") return "tar.gz";
  if (v === "tar.xz" || v === "txz" || v === "tar-xz") return "tar.xz";
  if (v === "7z" || v === ".7z") return "7z";
  throw new RpcError("INVALID_ARGUMENT", `Unsupported archive format "${raw}" (use box|tar|tar.gz|tar.xz|7z)`);
}

function inferArchiveFormat(filePath: string): BoxArchiveFormat {
  const lower = filePath.toLowerCase();
  if (lower.endsWith(".tar.xz") || lower.endsWith(".txz")) return "tar.xz";
  if (lower.endsWith(".tar.gz") || lower.endsWith(".tgz")) return "tar.gz";
  if (lower.endsWith(".tar")) return "tar";
  if (lower.endsWith(".7z")) return "7z";
  return "box";
}

function defaultExtension(format: BoxArchiveFormat): string {
  switch (format) {
    case "tar":
      return ".tar";
    case "tar.gz":
      return ".tar.gz";
    case "tar.xz":
      return ".tar.xz";
    case "7z":
      return ".7z";
    default:
      return ".box";
  }
}

function findBsdtar(): string | null {
  try {
    return Bun.which("bsdtar") || null;
  } catch {
    return null;
  }
}

function find7zBinary(): string | null {
  try {
    return Bun.which("7z") || Bun.which("7zz") || Bun.which("7za") || null;
  } catch {
    return null;
  }
}

function validateArchiveEntries(entries: string[]): string | null {
  for (const entry of entries) {
    const clean = entry.replace(/^\.\//, "").trim();
    if (!clean || clean === ".") continue;
    if (clean.startsWith("/") || clean.split("/").includes("..")) return entry;
  }
  return null;
}

function listArchiveEntries(format: BoxArchiveFormat, file: string): { entries: string[]; error?: string } {
  if (format === "7z") {
    const bsdtar = findBsdtar();
    if (bsdtar) {
      const res = spawnSync(bsdtar, ["-tf", file], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
      if (res.status !== 0) return { entries: [], error: (res.stderr || res.stdout || "bsdtar list failed").trim() };
      return { entries: (res.stdout || "").split("\n").filter(Boolean) };
    }
    const seven = find7zBinary();
    if (seven) {
      const res = spawnSync(seven, ["l", "-slt", file], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
      if (res.status !== 0) return { entries: [], error: (res.stderr || res.stdout || "7z list failed").trim() };
      const entries: string[] = [];
      for (const line of (res.stdout || "").split("\n")) {
        const m = /^Path = (.+)$/.exec(line.trim());
        if (m && m[1] !== file) entries.push(m[1]);
      }
      return { entries };
    }
    return { entries: [], error: "7z archive support requires bsdtar or 7z/7zz/7za" };
  }
  const args = format === "tar" ? ["-tf", file] : format === "tar.xz" ? ["-tJf", file] : ["-tzf", file];
  const res = spawnSync("tar", args, { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
  if (res.status !== 0) return { entries: [], error: (res.stderr || res.stdout || "tar list failed").trim() };
  return { entries: (res.stdout || "").split("\n").filter(Boolean) };
}

function extractArchive(format: BoxArchiveFormat, file: string, dest: string): { error?: string } {
  if (format === "7z") {
    const bsdtar = findBsdtar();
    if (bsdtar) {
      const res = spawnSync(bsdtar, ["-xf", file, "-C", dest], { encoding: "utf8" });
      return res.status === 0 ? {} : { error: (res.stderr || res.stdout || "bsdtar extract failed").trim() };
    }
    const seven = find7zBinary();
    if (seven) {
      const res = spawnSync(seven, ["x", "-y", `-o${dest}`, file], { encoding: "utf8" });
      return res.status === 0 ? {} : { error: (res.stderr || res.stdout || "7z extract failed").trim() };
    }
    return { error: "7z archive support requires bsdtar or 7z/7zz/7za" };
  }
  const args = format === "tar" ? ["-xf", file, "-C", dest] : format === "tar.xz" ? ["-xJf", file, "-C", dest] : ["-xzf", file, "-C", dest];
  const res = spawnSync("tar", args, { encoding: "utf8" });
  return res.status === 0 ? {} : { error: (res.stderr || res.stdout || "tar extract failed").trim() };
}

export function exportBox(name: string, opts: ExportBoxOptions = {}): BoxExportResult {
  const cfg = readConfig(name);
  if (!cfg) throw new RpcError("NOT_FOUND", `Box "${name}" not found`);
  const runtime = readRuntime(name);
  if (runtime.status === "running") {
    throw new RpcError("ALREADY_RUNNING", `Stop box "${name}" before exporting it`);
  }
  const protectedMode = usesProtectedContainer(cfg.encryption);
  if (protectedMode && isProtectedMountActive(name, cfg)) {
    throw new RpcError("ALREADY_UNLOCKED", `Lock the container for "${name}" before exporting a root-protected box`);
  }
  const p = boxPaths(name, cfg.storagePath, cfg.ramDisk, protectedMode);
  const stamp = new Date().toISOString().replace(/[-:]/g, "").replace(/\..*$/, "").replace("T", "-");
  const requestedFormat = normalizeArchiveFormat(opts.format);
  let outPath: string;
  if (opts.path && opts.path.trim()) {
    outPath = resolvePath(opts.path);
  } else {
    const fmt = requestedFormat ?? "box";
    outPath = path.join(dataDir(), "images", `${name}-${stamp}${defaultExtension(fmt)}`);
  }
  const format: BoxArchiveFormat = requestedFormat ?? inferArchiveFormat(outPath);
  if (format !== "box" && opts.encrypt) {
    throw new RpcError("INVALID_ARGUMENT", "Encryption is only supported for .box images; tar/7z archives are plain (use a .box image for encrypted export)");
  }
  if (format === "7z" && !findBsdtar() && !find7zBinary()) {
    throw new RpcError("UNSUPPORTED", "7z archive export requires bsdtar or 7z/7zz/7za");
  }
  ensureDir(path.dirname(outPath));
  const staging = path.join(os.tmpdir(), `sandbox-box-export-${process.pid}-${randomBytes(4).toString("hex")}`);
  const tmpTar = `${staging}.tar.gz`;
  try {
    ensureDir(staging);
    const dataStaging = path.join(staging, "data");
    ensureDir(dataStaging);
    const exportCfg: BoxConfig = { ...cfg, storagePath: undefined };
    writeFileSync(
      path.join(staging, "manifest.json"),
      JSON.stringify(
        {
          format: "sandbox-box-image",
          version: 1,
          name,
          exportedAt: new Date().toISOString(),
          includesSnapshots: Boolean(opts.snapshots),
          encrypted: Boolean(opts.encrypt),
          archiveFormat: format,
          config: exportCfg,
        },
        null,
        2,
      ) + "\n",
    );
    writeFileSync(path.join(staging, "box.json"), JSON.stringify(exportCfg, null, 2) + "\n");
    const copyInto = (src: string, dst: string) => {
      const res = spawnSync("cp", ["-a", src, dst], { encoding: "utf8" });
      if (res.status !== 0) throw new RpcError("EXPORT_FAILED", (res.stderr || res.stdout || "cp failed").trim());
    };
    if (existsSync(p.upper)) copyInto(p.upper, path.join(dataStaging, "upper"));
    const containerDir = path.join(p.root, "container");
    if (existsSync(containerDir)) {
      const cDst = path.join(dataStaging, "container");
      ensureDir(cDst);
      for (const entry of readdirSync(containerDir)) {
        if (entry === "master-key.backup" || entry.startsWith(".")) continue;
        copyInto(path.join(containerDir, entry), path.join(cDst, entry));
      }
    }
    const microvmDir = path.join(p.root, "microvm");
    if (existsSync(microvmDir)) {
      const mDst = path.join(dataStaging, "microvm");
      ensureDir(mDst);
      for (const entry of readdirSync(microvmDir)) {
        if (entry.endsWith(".log") || entry.endsWith(".sock")) continue;
        copyInto(path.join(microvmDir, entry), path.join(mDst, entry));
      }
    }
    if (opts.snapshots && existsSync(path.join(p.root, "snapshots"))) {
      copyInto(path.join(p.root, "snapshots"), path.join(dataStaging, "snapshots"));
    }
    if (format === "box") {
      const tarRes = spawnSync("tar", ["-czf", tmpTar, "-C", staging, "."], { encoding: "utf8" });
      if (tarRes.status !== 0) {
        throw new RpcError("EXPORT_FAILED", (tarRes.stderr || tarRes.stdout || "tar failed").trim());
      }
      if (opts.encrypt) {
        const password = opts.password || process.env.SANDBOX_BOX_PASSWORD || "";
        if (!password) {
          throw new RpcError("PASSWORD_REQUIRED", "Encrypted .box image requires a password (--password / SANDBOX_BOX_PASSWORD)");
        }
        const kdf = passwordKdf(password);
        writeEncryptedFile(tmpTar, outPath, kdf.key, {
          ...kdf.header,
          meta: { type: "box-image", box: name },
        });
      } else {
        copyFileWithMagic(tmpTar, outPath, MAGIC_PLAIN);
      }
    } else if (format === "7z") {
      const bsdtar = findBsdtar();
      if (bsdtar) {
        const res = spawnSync(bsdtar, ["-a", "-cf", outPath, "-C", staging, "."], { encoding: "utf8" });
        if (res.status !== 0) throw new RpcError("EXPORT_FAILED", (res.stderr || res.stdout || "bsdtar failed").trim());
      } else {
        const seven = find7zBinary()!;
        const res = spawnSync(seven, ["a", "-t7z", "-y", outPath, "."], { cwd: staging, encoding: "utf8" });
        if (res.status !== 0) throw new RpcError("EXPORT_FAILED", (res.stderr || res.stdout || "7z failed").trim());
      }
    } else {
      const flag = format === "tar" ? "-cf" : format === "tar.xz" ? "-cJf" : "-czf";
      const res = spawnSync("tar", [flag, outPath, "-C", staging, "."], { encoding: "utf8" });
      if (res.status !== 0) throw new RpcError("EXPORT_FAILED", (res.stderr || res.stdout || "tar failed").trim());
    }
    try {
      chmodSync(outPath, 0o600);
    } catch {
      /* ignore */
    }
    return { path: outPath, size: statSync(outPath).size, encrypted: Boolean(opts.encrypt && format === "box") };
  } catch (error) {
    try {
      if (existsSync(outPath)) unlinkSync(outPath);
    } catch {
      /* ignore */
    }
    if (error instanceof RpcError) throw error;
    throw new RpcError("EXPORT_FAILED", error instanceof Error ? error.message : String(error));
  } finally {
    forceRemoveTree(staging);
    try {
      if (existsSync(tmpTar)) unlinkSync(tmpTar);
    } catch {
      /* ignore */
    }
  }
}

export interface ImportBoxOptions {
  path: string;
  name?: string;
  password?: string;
}

export function importBox(opts: ImportBoxOptions): BoxImportResult {
  if (!opts?.path) throw new RpcError("INVALID_ARGUMENT", "Image path is required");
  const imagePath = resolvePath(opts.path);
  if (!existsSync(imagePath)) throw new RpcError("NOT_FOUND", `Image not found: ${imagePath}`);
  const staging = path.join(os.tmpdir(), `sandbox-box-import-${process.pid}-${randomBytes(4).toString("hex")}`);
  const tmpTar = `${staging}.tar.gz`;
  try {
    const fd = openSync(imagePath, "r");
    let magic = Buffer.alloc(512);
    try {
      const n = readSync(fd, magic, 0, 512, 0);
      magic = magic.subarray(0, n);
    } finally {
      closeSync(fd);
    }
    const first8 = magic.subarray(0, 8);
    if (first8.equals(MAGIC_ENC)) {
      let header;
      try {
        header = readEncryptedHeader(imagePath).header;
      } catch (error) {
        throw new RpcError("INVALID_IMAGE", error instanceof Error ? error.message : String(error));
      }
      if (header.kdf !== "scrypt" || header.meta?.type !== "box-image") {
        throw new RpcError("INVALID_IMAGE", "Unsupported encrypted .box image format");
      }
      const password = opts.password || process.env.SANDBOX_BOX_PASSWORD || "";
      if (!password) throw new RpcError("PASSWORD_REQUIRED", "Encrypted .box image requires a password");
      let key: Buffer;
      try {
        key = keyFromPasswordHeader(password, header);
      } catch (error) {
        throw new RpcError("BAD_PASSWORD", error instanceof Error ? error.message : "Invalid password");
      }
      try {
        decryptFileTo(imagePath, tmpTar, key);
      } catch {
        throw new RpcError("BAD_PASSWORD", "Invalid image password or corrupted image");
      }
      ensureDir(staging);
      const listing = listArchiveEntries("tar.gz", tmpTar);
      const bad = validateArchiveEntries(listing.entries);
      if (bad) throw new RpcError("INVALID_IMAGE", `Unsafe path in image archive: ${bad}`);
      const ext = extractArchive("tar.gz", tmpTar, staging);
      if (ext.error) throw new RpcError("INVALID_IMAGE", ext.error);
    } else if (first8.equals(MAGIC_PLAIN)) {
      copyRangeToFile(imagePath, tmpTar, MAGIC_PLAIN.length);
      ensureDir(staging);
      const listing = listArchiveEntries("tar.gz", tmpTar);
      const bad = validateArchiveEntries(listing.entries);
      if (bad) throw new RpcError("INVALID_IMAGE", `Unsafe path in image archive: ${bad}`);
      const ext = extractArchive("tar.gz", tmpTar, staging);
      if (ext.error) throw new RpcError("INVALID_IMAGE", ext.error);
    } else {
      const lower = imagePath.toLowerCase();
      const is7zMagic = magic.length >= 6 && magic[0] === 0x37 && magic[1] === 0x7a && magic[2] === 0xbc && magic[3] === 0xaf && magic[4] === 0x27 && magic[5] === 0x1c;
      const isXzMagic = magic.length >= 6 && magic[0] === 0xfd && magic[1] === 0x37 && magic[2] === 0x7a && magic[3] === 0x58 && magic[4] === 0x5a && magic[5] === 0x00;
      const isGzipMagic = magic.length >= 2 && magic[0] === 0x1f && magic[1] === 0x8b;
      const isTarMagic = magic.length >= 262 && magic.subarray(257, 262).toString("utf8") === "ustar";
      let fmt: BoxArchiveFormat | null = null;
      if (is7zMagic || lower.endsWith(".7z")) fmt = "7z";
      else if (isXzMagic || lower.endsWith(".tar.xz") || lower.endsWith(".txz")) fmt = "tar.xz";
      else if (isGzipMagic || lower.endsWith(".tar.gz") || lower.endsWith(".tgz")) fmt = "tar.gz";
      else if (isTarMagic || lower.endsWith(".tar")) fmt = "tar";
      if (!fmt) throw new RpcError("INVALID_IMAGE", "Not a Sandbox .box image or supported archive (tar / tar.gz / tar.xz / 7z)");
      const listing = listArchiveEntries(fmt, imagePath);
      if (listing.error) throw new RpcError("INVALID_IMAGE", listing.error);
      const bad = validateArchiveEntries(listing.entries);
      if (bad) throw new RpcError("INVALID_IMAGE", `Unsafe path in image archive: ${bad}`);
      ensureDir(staging);
      const ext = extractArchive(fmt, imagePath, staging);
      if (ext.error) throw new RpcError("INVALID_IMAGE", ext.error);
    }
    const readJsonFile = (file: string): any | null => {
      try {
        const st = lstatSync(file);
        if (!st.isFile()) return null;
        return JSON.parse(readFileSync(file, "utf8"));
      } catch {
        return null;
      }
    };
    const manifest = readJsonFile(path.join(staging, "manifest.json"));
    const boxJson = readJsonFile(path.join(staging, "box.json"));
    const rawConfig = manifest?.config ?? boxJson;
    if (!rawConfig || typeof rawConfig !== "object") {
      throw new RpcError("INVALID_IMAGE", "Image is missing manifest.json / box.json");
    }
    const originalName = typeof rawConfig.name === "string" ? rawConfig.name : typeof manifest?.name === "string" ? manifest.name : "";
    const targetName = (opts.name?.trim() || originalName).trim();
    if (!isValidBoxName(targetName)) {
      throw new RpcError("INVALID_NAME", "Box name must match [a-zA-Z0-9][a-zA-Z0-9._-]{0,47}");
    }
    if (readConfig(targetName)) {
      throw new RpcError("ALREADY_EXISTS", `Box "${targetName}" already exists`);
    }
    const normalized = normalizeBoxConfig({ ...(rawConfig as BoxConfig), name: targetName, storagePath: undefined });
    const protectedMode = usesProtectedContainer(normalized.encryption);
    const target = boxPaths(targetName, undefined, normalized.ramDisk, protectedMode);
    if (existsSync(target.root) && readdirSync(target.root).length > 0) {
      throw new RpcError("ALREADY_EXISTS", `Data path already exists and is not empty: ${target.root}`);
    }
    ensureDir(target.root);
    const dataDirStaging = path.join(staging, "data");
    const copyData = (name: string, dst: string) => {
      const src = path.join(dataDirStaging, name);
      if (!existsSync(src)) return;
      const res = spawnSync("cp", ["-a", src, dst], { encoding: "utf8" });
      if (res.status !== 0) throw new RpcError("IMPORT_FAILED", (res.stderr || res.stdout || "cp failed").trim());
    };
    const hasUpperData = existsSync(path.join(dataDirStaging, "upper"));
    if (protectedMode && hasUpperData) {
      throw new RpcError(
        "INVALID_IMAGE",
        "Root-protected container image contains plaintext upper; export the box while its container is locked",
      );
    }
    if (!protectedMode) copyData("upper", target.upper);
    copyData("container", path.join(target.root, "container"));
    copyData("microvm", path.join(target.root, "microvm"));
    copyData("snapshots", path.join(target.root, "snapshots"));
    const snapshotsDir = path.join(target.root, "snapshots");
    if (existsSync(snapshotsDir)) {
      // Native btrfs snapshots are stored inside snapshots/<id>.btrfs; rewrite absolute paths for the imported box.
      for (const entry of readdirSync(snapshotsDir)) {
        if (!entry.endsWith(".json")) continue;
        const metaFile = path.join(snapshotsDir, entry);
        try {
          const meta = JSON.parse(readFileSync(metaFile, "utf8")) as Record<string, unknown>;
          if (meta.kind === "btrfs") {
            const id = String(meta.id ?? entry.slice(0, -5));
            const relocated = path.join(snapshotsDir, `${id}.btrfs`);
            if (existsSync(relocated)) {
              meta.nativePath = relocated;
              writeFileSync(metaFile, JSON.stringify(meta, null, 2) + "\n", { mode: 0o600 });
            }
          }
        } catch {
          /* ignore malformed metadata */
        }
      }
    }
    const containerDir = path.join(target.root, "container");
    const headerFile = path.join(containerDir, "header.json");
    const dataFile = path.join(containerDir, "data.enc");
    if (existsSync(headerFile)) {
      const hasUpper = existsSync(target.upper);
      const locked = protectedMode ? true : existsSync(dataFile) || !hasUpper;
      let size: number | undefined;
      if (locked && existsSync(dataFile)) {
        try {
          size = statSync(dataFile).size;
        } catch {
          /* ignore */
        }
      }
      writeFileSync(
        path.join(containerDir, "state.json"),
        JSON.stringify({ locked, updatedAt: new Date().toISOString(), ...(size !== undefined ? { size } : {}) }, null, 2) + "\n",
        { mode: 0o600 },
      );
    } else if (!normalized.encryption.enabled) {
      ensureDir(target.upper);
      ensureDir(target.work);
    }
    const now = new Date().toISOString();
    const finalConfig = normalizeBoxConfig({
      ...normalized,
      name: targetName,
      storagePath: undefined,
      createdAt: normalized.createdAt || now,
      updatedAt: now,
    });
    writeConfig(finalConfig);
    return { name: targetName, config: finalConfig };
  } catch (error) {
    if (error instanceof RpcError) throw error;
    throw new RpcError("IMPORT_FAILED", error instanceof Error ? error.message : String(error));
  } finally {
    forceRemoveTree(staging);
    try {
      if (existsSync(tmpTar)) unlinkSync(tmpTar);
    } catch {
      /* ignore */
    }
  }
}
