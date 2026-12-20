import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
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
let cachedSetfacl: boolean | undefined;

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
  if (cachedSubUid !== undefined) return cachedSubUid;
  const host = hostIdentity();
  cachedSubUid = readSubId("/etc/subuid", host.name, host.uid);
  return cachedSubUid;
}

function subgidRange(): SubIdRange | null {
  if (cachedSubGid !== undefined) return cachedSubGid;
  const host = hostIdentity();
  cachedSubGid = readSubId("/etc/subgid", host.name, host.uid);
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
  const enabled = Boolean(config.user?.enabled);
  const name = config.user?.name || "sandbox";
  const insideUid = config.privileged?.uid ?? 1000;
  const insideGid = config.privileged?.gid ?? 1000;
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
  const uidRange = subuidRange();
  const gidRange = subgidRange();
  // Managed network backends (pasta/slirp4netns) create their own user namespace;
  // keep the in-sandbox user/home there but fall back to the host UID for now.
  const canMapSubuid =
    insideUid > 0 &&
    insideGid > 0 &&
    config.network?.mode !== "managed" &&
    Boolean(uidRange && gidRange) &&
    hasSetfacl();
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
  if (!user.enabled) {
    return raw.map((p) => ({ path: p, source: p, clean: false }));
  }
  const hostResolved = path.resolve(hostHome);
  const homeResolved = path.resolve(user.home);
  const out: OverlaySpec[] = [];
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
}
