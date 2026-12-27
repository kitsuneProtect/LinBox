import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, statSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { usesProtectedContainer, type BoxConfig } from "@sandbox/shared";
import { boxPaths } from "./paths";

export interface SubIdRange {
  start: number;
  count: number;
}

export interface ResolvedBoxUser {
  enabled: boolean;
  name: string;
  /** Home directory inside the sandbox. */
  home: string;
  /** UID/GID inside the sandbox user namespace. */
  insideUid: number;
  insideGid: number;
  /** UID/GID used for files created on the host. */
  hostUid: number;
  hostGid: number;
  daemonUid: number;
  daemonGid: number;
  /** True when a real subordinate host UID/GID is mapped (separate from the host user). */
  subuid: boolean;
  subuidStart?: number;
  subgidStart?: number;
}

export interface OverlaySpec {
  /** Path inside the sandbox (and target of the overlay mount). */
  path: string;
  /** Host lower directory; empty for a clean per-box home overlay. */
  source: string;
  /** True for the isolated per-box home (clean lower skeleton). */
  clean: boolean;
}

/** System directories overlaid in root-in-userns package install mode. */
export const PACKAGE_INSTALL_OVERLAY_PATHS = ["/usr", "/etc", "/var/lib", "/var/cache", "/var/log", "/opt"] as const;

export function packageInstallEnabled(config: BoxConfig): boolean {
  return config.privileged?.packageInstall === true;
}

export interface PackageAccount {
  name: string;
  home: string;
  uid: number;
  gid: number;
}

/** Account used for su/user console in package-install mode. */
export function resolvePackageAccount(config: BoxConfig): PackageAccount {
  const name = config.user?.name || "sandbox";
  const configuredHome = config.user?.home?.trim();
  const home =
    configuredHome && configuredHome.startsWith("/home/") && !configuredHome.split("/").includes("..")
      ? configuredHome
      : `/home/${name}`;
  return { name, home, uid: 1000, gid: 1000 };
}

function hostIdentity(): { name: string; uid: number; gid: number; home: string } {
  try {
    const info = os.userInfo();
    return {
      name: info.username || process.env.USER || "user",
      uid: typeof info.uid === "number" ? info.uid : process.getuid?.() ?? 1000,
      gid: typeof info.gid === "number" ? info.gid : process.getgid?.() ?? 1000,
      home: process.env.HOME || info.homedir || os.homedir() || "/home",
    };
  } catch {
    return {
      name: process.env.USER || "user",
      uid: process.getuid?.() ?? 1000,
      gid: process.getgid?.() ?? 1000,
      home: process.env.HOME || os.homedir() || "/home",
    };
  }
}

let cachedSubUid: SubIdRange | null | undefined;
let cachedSubGid: SubIdRange | null | undefined;
let cachedSubUidMtime = -1;
let cachedSubGidMtime = -1;
let cachedSetfacl: boolean | undefined;

function subIdFileMtime(file: string): number {
  try {
    return statSync(file).mtimeMs;
  } catch {
    return 0;
  }
}

function readSubId(file: string, name: string, uid: number): SubIdRange | null {
  try {
    for (const line of readFileSync(file, "utf8").split("\n")) {
      const parts = line.trim().split(":");
      if (parts.length < 3) continue;
      if (parts[0] !== name && parts[0] !== String(uid)) continue;
      const start = Number(parts[1]);
      const count = Number(parts[2]);
      if (Number.isInteger(start) && Number.isInteger(count) && start > 0 && count > 0) {
        return { start, count };
      }
    }
  } catch {
    /* ignore */
  }
  return null;
}

function subuidRange(): SubIdRange | null {
  // Re-read when /etc/subuid changes (mtime 0 = file missing), so entries
  // provisioned after daemon start are picked up without a restart.
  const mtime = subIdFileMtime("/etc/subuid");
  if (cachedSubUid === undefined || cachedSubUidMtime !== mtime) {
    const host = hostIdentity();
    cachedSubUid = readSubId("/etc/subuid", host.name, host.uid);
    cachedSubUidMtime = mtime;
  }
  return cachedSubUid;
}

function subgidRange(): SubIdRange | null {
  const mtime = subIdFileMtime("/etc/subgid");
  if (cachedSubGid === undefined || cachedSubGidMtime !== mtime) {
    const host = hostIdentity();
    cachedSubGid = readSubId("/etc/subgid", host.name, host.uid);
    cachedSubGidMtime = mtime;
  }
  return cachedSubGid;
}

function hasSetfacl(): boolean {
  if (cachedSetfacl !== undefined) return cachedSetfacl;
  try {
    cachedSetfacl = spawnSync("setfacl", ["--version"], { stdio: "ignore" }).status === 0;
  } catch {
    cachedSetfacl = false;
  }
  return cachedSetfacl;
}

export function resolveBoxUser(config: BoxConfig): ResolvedBoxUser {
  const host = hostIdentity();
  const pkgInstall = config.privileged?.packageInstall === true;
  const enabled = Boolean(config.user?.enabled);
  const uidRange = subuidRange();
  const gidRange = subgidRange();
  const subuidTools = Boolean(uidRange && gidRange) && hasSetfacl();
  if (pkgInstall && !enabled) {
    // Root-only package install mode runs as uid 0 inside the user namespace.
    // Map uid/gid 1000 to subuid as well when available so `su <user>` works.
    const canMap = subuidTools;
    return {
      enabled: false,
      name: host.name,
      home: host.home,
      insideUid: canMap ? 1000 : 0,
      insideGid: canMap ? 1000 : 0,
      hostUid: canMap ? uidRange!.start : host.uid,
      hostGid: canMap ? gidRange!.start : host.gid,
      daemonUid: host.uid,
      daemonGid: host.gid,
      subuid: canMap,
      subuidStart: canMap ? uidRange!.start : undefined,
      subgidStart: canMap ? gidRange!.start : undefined,
    };
  }
  const name = config.user?.name || "sandbox";
  // With user isolation enabled in package-install mode, the interactive
  // process runs as uid 1000 and root (uid 0) stays available via sudo/su.
  const insideUid = pkgInstall ? 1000 : (config.privileged?.uid ?? 1000);
  const insideGid = pkgInstall ? 1000 : (config.privileged?.gid ?? 1000);
  if (!enabled) {
    return {
      enabled: false,
      name: host.name,
      home: host.home,
      insideUid,
      insideGid,
      hostUid: host.uid,
      hostGid: host.gid,
      daemonUid: host.uid,
      daemonGid: host.gid,
      subuid: false,
    };
  }
  const configuredHome = config.user?.home?.trim();
  const home =
    configuredHome && configuredHome.startsWith("/home/") && !configuredHome.split("/").includes("..")
      ? configuredHome
      : `/home/${name}`;
  // Managed network backends (pasta/slirp4netns) create their own user namespace;
  // keep the in-sandbox user/home there but fall back to the host UID for now.
  // Package-install user mode needs the pre-mapped outer namespace so that both
  // uid 0 (host user) and uid 1000 (subuid) are mapped; the managed agent supports it.
  const canMapSubuid =
    insideUid > 0 &&
    insideGid > 0 &&
    (config.network?.mode !== "managed" || pkgInstall) &&
    subuidTools;
  return {
    enabled: true,
    name,
    home,
    insideUid,
    insideGid,
    hostUid: canMapSubuid ? uidRange!.start : host.uid,
    hostGid: canMapSubuid ? gidRange!.start : host.gid,
    daemonUid: host.uid,
    daemonGid: host.gid,
    subuid: canMapSubuid,
    subuidStart: canMapSubuid ? uidRange!.start : undefined,
    subgidStart: canMapSubuid ? gidRange!.start : undefined,
  };
}

/**
 * Overlay entries in the order they are mounted (index = upper/<index>).
 * In user mode the host home entry is replaced by a clean per-box home; other
 * explicitly configured overlay paths are preserved.
 */
export function effectiveOverlaySpecs(config: BoxConfig): OverlaySpec[] {
  const hostHome = hostIdentity().home;
  const raw = config.filesystem.overlayPaths.length > 0 ? config.filesystem.overlayPaths : [hostHome];
  const user = resolveBoxUser(config);
  let out: OverlaySpec[];
  if (!user.enabled) {
    out = raw.map((p) => ({ path: p, source: p, clean: false }));
  } else {
    const hostResolved = path.resolve(hostHome);
    const homeResolved = path.resolve(user.home);
    out = [];
    let inserted = false;
    for (const p of raw) {
      const resolved = path.resolve(p);
      if (resolved === hostResolved || resolved === homeResolved) {
        if (!inserted) {
          out.push({ path: user.home, source: "", clean: true });
          inserted = true;
        }
        continue;
      }
      out.push({ path: p, source: p, clean: false });
    }
    if (!inserted) out.push({ path: user.home, source: "", clean: true });
  }
  if (packageInstallEnabled(config)) {
    const seen = new Set(out.map((spec) => path.resolve(spec.path)));
    for (const p of PACKAGE_INSTALL_OVERLAY_PATHS) {
      const resolved = path.resolve(p);
      if (!existsSync(p) || seen.has(resolved)) continue;
      seen.add(resolved);
      out.push({ path: p, source: p, clean: false });
    }
    if (!user.enabled && user.subuid) {
      const account = resolvePackageAccount(config);
      const accountHome = path.resolve(account.home);
      if (!seen.has(accountHome)) {
        seen.add(accountHome);
        out.push({ path: account.home, source: "", clean: true });
      }
    }
  }
  return out;
}

export function effectiveOverlayPaths(config: BoxConfig): string[] {
  return effectiveOverlaySpecs(config).map((spec) => spec.path);
}

/** Grant the daemon and the subordinate host UID access to an overlay upper directory. */
export function applyUpperAcl(upperDir: string, config: BoxConfig): void {
  const user = resolveBoxUser(config);
  if (!user.subuid) return;
  const acl = `u:${user.daemonUid}:rwx,u:${user.hostUid}:rwx`;
  try {
    spawnSync("setfacl", ["-R", "-m", acl, upperDir], { stdio: "ignore", timeout: 10000 });
  } catch {
    /* ignore */
  }
  const def = `u::rwx,u:${user.daemonUid}:rwx,u:${user.hostUid}:rwx,g::rwx,m::rwx,o::---`;
  try {
    spawnSync("find", [upperDir, "-type", "d", "-exec", "setfacl", "-d", "-m", def, "{}", "+"], {
      stdio: "ignore",
      timeout: 10000,
    });
  } catch {
    /* ignore */
  }
}

/**
 * Sandbox processes create private directories (0700) whose POSIX ACL mask
 * hides the daemon's named ACL entry. Run setfacl as the subordinate host UID
 * (owner of those files) to restore daemon access before daemon-side upper
 * operations (changes, snapshots, lock, export, delete).
 */
export function repairUpperPermissions(config: BoxConfig): void {
  if (!config.user?.enabled) return;
  const uidRange = subuidRange();
  const gidRange = subgidRange();
  if (!uidRange || !gidRange || !hasSetfacl()) return;
  const host = hostIdentity();
  const p = boxPaths(config.name, config.storagePath, config.ramDisk, usesProtectedContainer(config.encryption));
  const dir = p.upper;
  if (!existsSync(dir)) return;
  try {
    spawnSync(
      "unshare",
      [
        "--user",
        `--map-users=0:${uidRange.start}:1`,
        `--map-users=1:${host.uid}:1`,
        `--map-groups=0:${gidRange.start}:1`,
        `--map-groups=1:${host.gid}:1`,
        "--setuid",
        "0",
        "--setgid",
        "0",
        "--",
        "setfacl",
        "-R",
        "-m",
        "u:1:rwx,d:u:1:rwx",
        dir,
      ],
      { stdio: "ignore", timeout: 15000 },
    );
  } catch {
    /* best effort */
  }
  // Wine checks prefix ownership (stat uid == euid); a restore materializes the
  // upper as the daemon uid, so re-own it for the subordinate host UID (mapped to
  // 0 inside the user namespace). POSIX ACLs are not enough for wine.
  if (config.isolation?.backend === "wine") {
    try {
      spawnSync(
        "unshare",
        [
          "--user",
          `--map-users=0:${uidRange.start}:1`,
          `--map-users=1:${host.uid}:1`,
          `--map-groups=0:${gidRange.start}:1`,
          `--map-groups=1:${host.gid}:1`,
          "--setuid",
          "0",
          "--setgid",
          "0",
          "--",
          "chown",
          "-R",
          "-h",
          "0:0",
          dir,
        ],
        { stdio: "ignore", timeout: 60000 },
      );
    } catch {
      /* best effort */
    }
  }
}
