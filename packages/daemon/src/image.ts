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

export interface ExportBoxOptions {
  path?: string;
  encrypt?: boolean;
  password?: string;
  snapshots?: boolean;
}

export function exportBox(name: string, opts: ExportBoxOptions = {}): BoxExportResult {
  const cfg = readConfig(name);
  if (!cfg) throw new RpcError("NOT_FOUND", `Box "${name}" not found`);
  const runtime = readRuntime(name);
  if (runtime.status === "running") {
    throw new RpcError("ALREADY_RUNNING", `Stop box "${name}" before exporting it`);
  }
  const p = boxPaths(name, cfg.storagePath, cfg.ramDisk);
  const stamp = new Date().toISOString().replace(/[-:]/g, "").replace(/\..*$/, "").replace("T", "-");
  let outPath: string;
  if (opts.path && opts.path.trim()) {
    outPath = resolvePath(opts.path);
  } else {
    outPath = path.join(dataDir(), "images", `${name}-${stamp}.box`);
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
    if (opts.snapshots && existsSync(path.join(p.root, "snapshots"))) {
      copyInto(path.join(p.root, "snapshots"), path.join(dataStaging, "snapshots"));
    }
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
    try {
      chmodSync(outPath, 0o600);
    } catch {
      /* ignore */
    }
    return { path: outPath, size: statSync(outPath).size, encrypted: Boolean(opts.encrypt) };
  } catch (error) {
    try {
      if (existsSync(outPath) && !(error instanceof RpcError)) unlinkSync(outPath);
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
    let magic = Buffer.alloc(8);
    try {
      const n = readSync(fd, magic, 0, 8, 0);
      magic = magic.subarray(0, n);
    } finally {
      closeSync(fd);
    }
    if (magic.equals(MAGIC_ENC)) {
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
    } else if (magic.equals(MAGIC_PLAIN)) {
      copyRangeToFile(imagePath, tmpTar, MAGIC_PLAIN.length);
    } else if (magic.length >= 2 && magic[0] === 0x1f && magic[1] === 0x8b) {
      copyFileSync(imagePath, tmpTar);
    } else {
      throw new RpcError("INVALID_IMAGE", "Not a Sandbox .box image");
    }
    const listRes = spawnSync("tar", ["-tzf", tmpTar], { encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
    if (listRes.status !== 0) {
      throw new RpcError("INVALID_IMAGE", (listRes.stderr || listRes.stdout || "invalid tar archive").trim());
    }
    for (const entry of (listRes.stdout || "").split("\n")) {
      const clean = entry.replace(/^\.\//, "").trim();
      if (!clean || clean === ".") continue;
      if (clean.startsWith("/") || clean.split("/").includes("..")) {
        throw new RpcError("INVALID_IMAGE", `Unsafe path in image archive: ${entry}`);
      }
    }
    ensureDir(staging);
    const extractRes = spawnSync("tar", ["-xzf", tmpTar, "-C", staging], { encoding: "utf8" });
    if (extractRes.status !== 0) {
      throw new RpcError("INVALID_IMAGE", (extractRes.stderr || extractRes.stdout || "tar extraction failed").trim());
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
    const target = boxPaths(targetName, undefined, normalized.ramDisk);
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
    copyData("upper", target.upper);
    copyData("container", path.join(target.root, "container"));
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
      const locked = existsSync(dataFile) || !hasUpper;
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
