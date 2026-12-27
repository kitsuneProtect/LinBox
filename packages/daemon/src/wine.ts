import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";
import type { BoxConfig } from "@sandbox/shared";
import { RpcError } from "./store";
import { resolveBoxUser } from "./user";

/**
 * Wine (WinVM) runtime layer.
 *
 * Wine itself is NOT an isolation boundary: a "wine" backend box runs on the
 * namespace stack (bwrap + seccomp/Landlock/userns/network/spoofing) and only
 * adds a Windows application layer on top — a per-box WINEPREFIX stored on the
 * box's overlay (so it is owned by the box user even with subuid mapping),
 * a DOS drive view limited to the prefix plus explicitly allowed host paths,
 * and registry-based Windows version / virtual-desktop settings applied on
 * every start.
 */

const WINE_VERSION_KEY = "HKCU\\Software\\Wine";
const WINE_EXPLORER_KEY = "HKCU\\Software\\Wine\\Explorer";
const WINE_DESKTOPS_KEY = "HKCU\\Software\\Wine\\Explorer\\Desktops";

function shellSingleQuote(value: string): string {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

export function findWineBin(): string | null {
  for (const dir of (process.env.PATH ?? "").split(":")) {
    if (!dir) continue;
    const candidate = path.join(dir, "wine");
    try {
      if (existsSync(candidate)) return candidate;
    } catch {
      /* ignore */
    }
  }
  return null;
}

export function wineVersionString(): string | null {
  const bin = findWineBin();
  if (!bin) return null;
  try {
    const res = spawnSync(bin, ["--version"], { encoding: "utf8", timeout: 5000 });
    const out = (res.stdout ?? "").trim().split("\n")[0] ?? "";
    return out || null;
  } catch {
    return null;
  }
}

export interface WineStatus {
  available: boolean;
  wine: string | null;
  version: string | null;
  /** wine-mono installed on the host (needed for .NET applications) */
  mono: boolean;
  /** wine-gecko installed on the host (needed for embedded HTML) */
  gecko: boolean;
  message: string;
}

/** wine-mono / wine-gecko: shared system dirs that Wine syncs into new prefixes. */
function wineAddonDir(kind: "mono" | "gecko"): string | null {
  const candidates = ["/usr/lib/wine", "/usr/lib32/wine", "/usr/share/wine"];
  for (const base of candidates) {
    const dir = path.join(base, kind);
    try {
      if (existsSync(dir)) return dir;
    } catch {
      /* ignore */
    }
  }
  return null;
}

export function wineMonoDir(): string | null {
  return wineAddonDir("mono");
}

export function wineGeckoDir(): string | null {
  return wineAddonDir("gecko");
}

export function wineStatus(): WineStatus {
  const wine = findWineBin();
  const version = wineVersionString();
  const mono = wineMonoDir() !== null;
  const gecko = wineGeckoDir() !== null;
  const available = Boolean(wine);
  const problems: string[] = [];
  if (!wine) problems.push("wine not found in PATH (install the wine package; the box runs the namespace stack with a per-box WINEPREFIX)");
  if (!mono) problems.push("wine-mono is not installed - .NET applications will fail (install the wine-mono package)");
  if (!gecko) problems.push("wine-gecko is not installed - embedded HTML (MSHTML) will fail (install the wine-gecko package)");
  const message = available
    ? `Wine backend available (${version ?? wine})${mono ? "" : " - mono: missing"}${gecko ? "" : " - gecko: missing"}`
    : problems.join("; ");
  return { available, wine, version, mono, gecko, message };
}

/** Prefix path inside the box: $HOME/.wine (HOME is a box overlay when filesystem is writable). */
export function winePrefixInside(config: BoxConfig): string {
  return `${resolveBoxUser(config).home}/.wine`;
}

/** Host path containing wine's own application support files (mono, gecko). */
export function wineShareDir(): string | null {
  for (const candidate of ["/usr/share/wine", "/usr/lib/wine"]) {
    try {
      if (existsSync(candidate)) return candidate;
    } catch {
      /* ignore */
    }
  }
  return null;
}

/** Host directories that must be mounted into the box. */
export function wineBindDirs(
  config: BoxConfig,
): Array<{ host: string; inside: string; writable: boolean; purpose: "mono" | "drive" }> {
  const binds: Array<{ host: string; inside: string; writable: boolean; purpose: "mono" | "drive" }> = [];
  // wine locates its bundled runtime through the Z: drive path
  // (Z:\\usr\\share\\wine\\mono\\...). hideHostFs removes Z:, so expose only
  // /usr/share/wine read-only; wineWrapCommand links Z: there during prefix init.
  const share = wineShareDir();
  if (config.isolation.wine.hideHostFs && share) {
    binds.push({ host: share, inside: share, writable: false, purpose: "mono" });
  }
  for (const drive of config.isolation.wine.drives) {
    binds.push({ host: drive.path, inside: drive.path, writable: false, purpose: "drive" });
  }
  return binds;
}

/** Environment for Windows applications inside the box (merged after boxEnv). */
export function wineEnv(config: BoxConfig): Record<string, string> {
  const env: Record<string, string> = {
    WINEPREFIX: winePrefixInside(config),
    // Quiet default logging; the prefix init below overrides this to capture errors.
    WINEDEBUG: "-all",
    // Do not create host .desktop entries from Windows installers.
    WINEDLLOVERRIDES: "winemenubuilder.exe=d",
  };
  if (config.isolation.wine.esync) env.WINEESYNC = "1";
  if (config.isolation.wine.fsync) env.WINEFSYNC = "1";
  return env;
}

const WIN_EXT = /\.(exe|msi|bat|cmd|com|lnk|scr)$/i;

function firstToken(command: string): string {
  return command.trim().split(/\s+/)[0] ?? "";
}

export function isWineCommandCandidate(command: string): boolean {
  return WIN_EXT.test(firstToken(command));
}

/**
 * Build the sh -c payload executed inside the box: prefix init (first start),
 * idempotent registry settings, DOS drive mapping, then the user command.
 * Unix commands still run inside the wine box (same namespace stack).
 */
export function wineWrapCommand(config: BoxConfig, rawCommand: string): string {
  const wine = config.isolation.wine;
  const quiet = ">/dev/null 2>&1 || true";
  const parts: string[] = [];
  // The box home directory is created by bwrap as uid 0; wine refuses to create a
  // prefix under a $HOME owned by another uid, so create the prefix directory as
  // the box user first (home ACLs allow it), then run wineboot.
  parts.push(`mkdir -p "$WINEPREFIX"`);
  parts.push(
    `if [ ! -f "$WINEPREFIX/system.reg" ]; then WINEARCH=${wine.arch === "win32" ? "win32" : "win64"} WINEDEBUG=err+all,fixme-all wineboot -i; rm -f "$WINEPREFIX/dosdevices/z:"; fi`,
  );
  // Without host wine-mono/wine-gecko a .NET/embedded-HTML app would try to
  // download an MSI at runtime (and fail without network): warn once per prefix.
  if (!wineMonoDir()) {
    parts.push(
      `if [ ! -f "$WINEPREFIX/.sandbox-mono-warned" ]; then echo "sandbox-wine: wine-mono is not installed on the host - .NET applications will fail (install the wine-mono package)"; touch "$WINEPREFIX/.sandbox-mono-warned"; fi`,
    );
  }
  if (!wineGeckoDir()) {
    parts.push(
      `if [ ! -f "$WINEPREFIX/.sandbox-gecko-warned" ]; then echo "sandbox-wine: wine-gecko is not installed on the host - embedded HTML will fail (install the wine-gecko package)"; touch "$WINEPREFIX/.sandbox-gecko-warned"; fi`,
    );
  }
  // hideHostFs removed Z:, but wine's mscoree locates its bundled runtime through
  // Z:\\usr\\share\\wine\\mono — restore Z: pointing at the read-only wine support
  // bind (only /usr/share/wine is visible, not the whole host filesystem).
  const share = wineShareDir();
  if (wine.hideHostFs && share) {
    parts.push(`ln -sfn ${shellSingleQuote(share)} "$WINEPREFIX/dosdevices/z:"`);
  }
  parts.push(`wine reg add ${shellSingleQuote(WINE_VERSION_KEY)} /v Version /d ${wine.windowsVersion} /f ${quiet}`);
  if (wine.virtualDesktop) {
    parts.push(`wine reg add ${shellSingleQuote(WINE_EXPLORER_KEY)} /v Desktop /d Default /f ${quiet}`);
    parts.push(
      `wine reg add ${shellSingleQuote(WINE_DESKTOPS_KEY)} /v Default /d ${shellSingleQuote(wine.virtualDesktop)} /f ${quiet}`,
    );
  } else {
    parts.push(`wine reg delete ${shellSingleQuote(WINE_EXPLORER_KEY)} /v Desktop /f ${quiet}`);
  }
  for (const drive of wine.drives) {
    parts.push(`ln -sfn ${shellSingleQuote(drive.path)} "$WINEPREFIX/dosdevices/${drive.letter}:"`);
  }
  const cmd = rawCommand.trim();
  // No `exec`: a user command may contain `;`/`&&` — sh must run the whole line
  // and its exit status becomes the box exit status via the last command.
  if (/^wine(\s|$)/.test(cmd)) {
    parts.push(cmd);
    return parts.join("; ");
  }
  if (isWineCommandCandidate(cmd)) {
    if (/\.msi$/i.test(firstToken(cmd))) {
      parts.push(`wine msiexec /i ${cmd}`);
    } else {
      parts.push(`wine ${cmd}`);
    }
    return parts.join("; ");
  }
  parts.push(cmd);
  return parts.join("; ");
}

/** Fail fast with clear errors before the box is spawned. */
export function validateWineRuntime(config: BoxConfig): void {
  const wine = config.isolation.wine;
  if (!findWineBin()) {
    throw new RpcError(
      "WINE_REQUIRED",
      "Wine backend requires the wine package (wine/wineboot/wineserver not found in PATH)",
    );
  }
  if (config.filesystem.mode !== "overlay" && config.filesystem.mode !== "ephemeral") {
    throw new RpcError(
      "INVALID_WINE_CONFIG",
      `Wine backend requires a writable prefix: filesystem.mode must be overlay or ephemeral (got "${config.filesystem.mode}")`,
    );
  }
  if (wine.virtualDesktop && !/^\d{2,5}x\d{2,5}$/.test(wine.virtualDesktop)) {
    throw new RpcError("INVALID_WINE_CONFIG", `wine.virtualDesktop must be WxH, got "${wine.virtualDesktop}"`);
  }
  for (const drive of wine.drives) {
    if (!/^[A-Z]$/.test(drive.letter)) {
      throw new RpcError("INVALID_WINE_CONFIG", `wine drive letter must be A-Z, got "${drive.letter}"`);
    }
    if (!drive.path.startsWith("/") || drive.path.includes("..")) {
      throw new RpcError("INVALID_WINE_CONFIG", `wine drive ${drive.letter} path must be an absolute host path`);
    }
    if (!existsSync(drive.path)) {
      throw new RpcError("INVALID_WINE_CONFIG", `wine drive ${drive.letter} path does not exist: ${drive.path}`);
    }
  }
}
