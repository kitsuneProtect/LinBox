import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, statSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/** Build/return the LD_PRELOAD spoofing/audit shim used by namespace boxes and microVM guests. */
export function ensureAuditLib(): string | null {
  const src = fileURLToPath(new URL("../native/sandbox-audit.c", import.meta.url));
  const hdr = fileURLToPath(new URL("../native/cpuid-decode.h", import.meta.url));
  const bin = fileURLToPath(new URL("../bin/libsandbox-audit.so", import.meta.url));
  try {
    if (!existsSync(src)) return null;
    const newest = Math.max(statSync(src).mtimeMs, existsSync(hdr) ? statSync(hdr).mtimeMs : 0);
    if (!existsSync(bin) || statSync(bin).mtimeMs < newest) {
      mkdirSync(path.dirname(bin), { recursive: true });
      const res = spawnSync("gcc", ["-shared", "-fPIC", "-O2", "-o", bin, src, "-ldl"], { stdio: "ignore" });
      if (res.status !== 0 || !existsSync(bin)) return null;
    }
    return bin;
  } catch {
    return null;
  }
}
