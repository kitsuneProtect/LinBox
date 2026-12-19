import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from "node:crypto";
import { closeSync, existsSync, fstatSync, fsyncSync, openSync, readSync, unlinkSync, writeSync } from "node:fs";

export const SCRYPT_N = 1 << 15;
export const SCRYPT_R = 8;
export const SCRYPT_P = 1;
export const SCRYPT_MAXMEM = 128 * 1024 * 1024;
export const GCM_IV_LEN = 12;
export const GCM_TAG_LEN = 16;
export const ENC_MAGIC = Buffer.from("SBXENC1\n", "utf8");
const CHUNK = 1024 * 1024;

export interface KdfParams {
  salt: string;
  N: number;
  r: number;
  p: number;
}

export interface EncryptedFileHeader {
  v: 1;
  alg: "aes-256-gcm";
  kdf: "scrypt" | "container" | "raw";
  salt?: string;
  N?: number;
  r?: number;
  p?: number;
  meta?: Record<string, unknown>;
}

export function passwordKdf(password: string): { header: EncryptedFileHeader; key: Buffer } {
  if (!password || password.length === 0) throw new Error("Password is required");
  const salt = randomBytes(16);
  const key = scryptSync(password, salt, 32, {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: SCRYPT_MAXMEM,
  });
  return {
    header: {
      v: 1,
      alg: "aes-256-gcm",
      kdf: "scrypt",
      salt: salt.toString("base64"),
      N: SCRYPT_N,
      r: SCRYPT_R,
      p: SCRYPT_P,
    },
    key,
  };
}

export function keyFromPasswordHeader(password: string, header: EncryptedFileHeader): Buffer {
  if (!password || password.length === 0) throw new Error("Password is required");
  if (!header.salt) throw new Error("Encrypted header is missing salt");
  const salt = Buffer.from(header.salt, "base64");
  const N = Number(header.N) || SCRYPT_N;
  const r = Number(header.r) || SCRYPT_R;
  const p = Number(header.p) || SCRYPT_P;
  if (!Number.isInteger(N) || N < 1024 || N > (1 << 20) || !Number.isInteger(r) || r < 1 || r > 32 || !Number.isInteger(p) || p < 1 || p > 16) {
    throw new Error("Unsupported KDF parameters");
  }
  return scryptSync(password, salt, 32, { N, r, p, maxmem: SCRYPT_MAXMEM });
}

export function encryptBuffer(key: Buffer, plaintext: Buffer, aad?: Buffer): { iv: string; tag: string; data: string } {
  const iv = randomBytes(GCM_IV_LEN);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  if (aad) cipher.setAAD(aad);
  const data = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { iv: iv.toString("base64"), tag: tag.toString("base64"), data: data.toString("base64") };
}

export function decryptBuffer(
  key: Buffer,
  payload: { iv: string; tag: string; data: string },
  aad?: Buffer,
): Buffer {
  try {
    const iv = Buffer.from(payload.iv, "base64");
    const tag = Buffer.from(payload.tag, "base64");
    const data = Buffer.from(payload.data, "base64");
    const decipher = createDecipheriv("aes-256-gcm", key, iv);
    if (aad) decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(data), decipher.final()]);
  } catch {
    throw new Error("Decryption failed (wrong password or corrupted data)");
  }
}

function writeAll(fd: number, buf: Buffer): void {
  let offset = 0;
  while (offset < buf.length) {
    offset += writeSync(fd, buf, offset, buf.length - offset);
  }
}

function readExact(fd: number, length: number, position?: number): Buffer {
  const buf = Buffer.alloc(length);
  let offset = 0;
  while (offset < length) {
    const n = readSync(fd, buf, offset, length - offset, position === undefined ? null : position + offset);
    if (n <= 0) throw new Error("Unexpected end of encrypted file");
    offset += n;
  }
  return buf;
}

/**
 * Encrypt a file to the SBXENC1 format:
 * magic (8) | header length (4 BE) | header JSON | iv (12) | ciphertext | tag (16)
 * The header and magic are authenticated as GCM AAD.
 */
export function writeEncryptedFile(srcPath: string, dstPath: string, key: Buffer, header: EncryptedFileHeader): void {
  const headerBuf = Buffer.from(JSON.stringify(header), "utf8");
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(headerBuf.length, 0);
  const aad = Buffer.concat([ENC_MAGIC, lenBuf, headerBuf]);
  const iv = randomBytes(GCM_IV_LEN);
  let inFd: number | undefined;
  let outFd: number | undefined;
  try {
    inFd = openSync(srcPath, "r");
    outFd = openSync(dstPath, "w", 0o600);
    writeAll(outFd, Buffer.concat([ENC_MAGIC, lenBuf, headerBuf, iv]));
    const cipher = createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(aad);
    const chunk = Buffer.alloc(CHUNK);
    while (true) {
      const n = readSync(inFd, chunk, 0, CHUNK, null);
      if (n <= 0) break;
      const out = cipher.update(chunk.subarray(0, n));
      if (out.length > 0) writeAll(outFd, out);
    }
    const tail = cipher.final();
    if (tail.length > 0) writeAll(outFd, tail);
    writeAll(outFd, cipher.getAuthTag());
    closeSync(outFd);
    outFd = undefined;
    closeSync(inFd);
    inFd = undefined;
  } catch (error) {
    if (outFd !== undefined) {
      try {
        closeSync(outFd);
      } catch {
        /* ignore */
      }
    }
    if (inFd !== undefined) {
      try {
        closeSync(inFd);
      } catch {
        /* ignore */
      }
    }
    try {
      unlinkSync(dstPath);
    } catch {
      /* ignore */
    }
    throw error;
  }
}

export interface ParsedEncryptedFile {
  header: EncryptedFileHeader;
  headerLength: number;
  dataOffset: number;
  dataLength: number;
}

export function readEncryptedHeader(filePath: string): ParsedEncryptedFile {
  const fd = openSync(filePath, "r");
  try {
    const size = fstatSync(fd).size;
    const magic = readExact(fd, ENC_MAGIC.length, 0);
    if (!magic.equals(ENC_MAGIC)) throw new Error("Not an encrypted SBXENC1 file");
    const lenBuf = readExact(fd, 4, ENC_MAGIC.length);
    const headerLength = lenBuf.readUInt32BE(0);
    if (headerLength <= 0 || headerLength > 1024 * 1024) throw new Error("Invalid encrypted header length");
    const headerOffset = ENC_MAGIC.length + 4;
    const headerBuf = readExact(fd, headerLength, headerOffset);
    let header: EncryptedFileHeader;
    try {
      header = JSON.parse(headerBuf.toString("utf8")) as EncryptedFileHeader;
    } catch {
      throw new Error("Invalid encrypted header JSON");
    }
    if (!header || header.v !== 1 || header.alg !== "aes-256-gcm") throw new Error("Unsupported encrypted file format");
    const dataOffset = headerOffset + headerLength + GCM_IV_LEN;
    const dataLength = size - dataOffset - GCM_TAG_LEN;
    if (dataLength < 0) throw new Error("Truncated encrypted file");
    return { header, headerLength, dataOffset, dataLength };
  } finally {
    closeSync(fd);
  }
}

export function decryptFileTo(encPath: string, dstPath: string, key: Buffer): void {
  let inFd: number | undefined;
  let outFd: number | undefined;
  try {
    const parsed = readEncryptedHeader(encPath);
    const headerOffset = ENC_MAGIC.length + 4;
    inFd = openSync(encPath, "r");
    const lenBuf = readExact(inFd, 4, ENC_MAGIC.length);
    const headerBuf = readExact(inFd, parsed.headerLength, headerOffset);
    const aad = Buffer.concat([ENC_MAGIC, lenBuf, headerBuf]);
    const iv = readExact(inFd, GCM_IV_LEN, headerOffset + parsed.headerLength);
    const tag = readExact(inFd, GCM_TAG_LEN, parsed.dataOffset + parsed.dataLength);
    const decipher = createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAAD(aad);
    decipher.setAuthTag(tag);
    outFd = openSync(dstPath, "w", 0o600);
    const chunk = Buffer.alloc(CHUNK);
    let remaining = parsed.dataLength;
    let position = parsed.dataOffset;
    while (remaining > 0) {
      const want = Math.min(CHUNK, remaining);
      const buf = readExact(inFd, want, position);
      position += want;
      remaining -= want;
      const out = decipher.update(buf);
      if (out.length > 0) writeAll(outFd, out);
    }
    const tail = decipher.final();
    if (tail.length > 0) writeAll(outFd, tail);
    closeSync(outFd);
    outFd = undefined;
    closeSync(inFd);
    inFd = undefined;
  } catch (error) {
    if (outFd !== undefined) {
      try {
        closeSync(outFd);
      } catch {
        /* ignore */
      }
    }
    if (inFd !== undefined) {
      try {
        closeSync(inFd);
      } catch {
        /* ignore */
      }
    }
    try {
      if (existsSync(dstPath)) unlinkSync(dstPath);
    } catch {
      /* ignore */
    }
    if (error instanceof Error && /Unsupported|Truncated|Invalid|Not an encrypted/.test(error.message)) throw error;
    throw new Error("Decryption failed (wrong password or corrupted data)");
  }
}

export function isEncryptedFile(filePath: string): boolean {
  try {
    const fd = openSync(filePath, "r");
    try {
      const magic = readExact(fd, ENC_MAGIC.length, 0);
      return magic.equals(ENC_MAGIC);
    } finally {
      closeSync(fd);
    }
  } catch {
    return false;
  }
}

/** Overwrite a regular file with random bytes before unlinking (best effort secure erase). */
export function wipeFile(filePath: string, passes = 1): number {
  let size = 0;
  let fd: number | undefined;
  try {
    fd = openSync(filePath, "r+");
    size = fstatSync(fd).size;
    const chunk = Buffer.alloc(Math.min(CHUNK, 256 * 1024));
    for (let pass = 0; pass < Math.max(1, passes); pass++) {
      let offset = 0;
      while (offset < size) {
        const n = Math.min(chunk.length, size - offset);
        randomBytes(n).copy(chunk, 0, 0, n);
        writeSync(fd, chunk, 0, n, offset);
        offset += n;
      }
      try {
        fsyncSync(fd);
      } catch {
        /* ignore */
      }
    }
  } catch {
    /* ignore */
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        /* ignore */
      }
    }
  }
  try {
    unlinkSync(filePath);
  } catch {
    /* ignore */
  }
  return size;
}
