import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { existsSync, mkdirSync, openSync, closeSync, readFileSync, readdirSync, statSync, unlinkSync, chmodSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import type { AudioPolicy, BoxConfig, ClipboardPolicy } from "@sandbox/shared";
import { boxPaths } from "./paths";
import { RpcError } from "./store";
import { resolveBoxUser } from "./user";
import { buildSpoofModel, spoofWaylandArgs, spoofingForcesNestedWayland, spoofingSuppressesX11 } from "./spoofing";

function x11SocketName(display: string): string | null {
  const m = /^:?(\d+)(?:\.\d+)?$/.exec(display.trim());
  if (!m) return null;
  return `X${m[1]}`;
}

export interface DesktopHost {
  name: string;
  dir: string;
  runtimeDir: string | null;
  protect: boolean;
  effectiveX11: boolean;
  audioPolicy: AudioPolicy;
  clipboard: ClipboardPolicy;
  x11?: {
    socketPath: string;
    insidePath: string;
    pid?: number;
  };
  pipewire?: {
    socketPath: string;
    insidePath: string;
    pid?: number;
  };
  wayland?: {
    nested: boolean;
    displayName: string;
    sourcePath: string;
    insidePath: string;
    pid?: number;
  };
  dbus?: {
    filtered: boolean;
    address: string;
    sourcePath: string;
    insidePath: string;
    pid?: number;
  };
  host: {
    runtimeDir: string | null;
    wayland: { name: string; path: string } | null;
    x11Dir: string | null;
    display: string | null;
    xauthority: string | null;
    pipewire: string | null;
    pipewireLock: string | null;
    pulseNative: string | null;
    dbus: { address: string; path: string } | null;
  };
  cleanup(): void;
}

interface HostDesktopInfo {
  runtimeDir: string | null;
  wayland: { name: string; path: string } | null;
  x11Dir: string | null;
  display: string | null;
  xauthority: string | null;
  pipewire: string | null;
  pipewireLock: string | null;
  pulseNative: string | null;
  dbus: { address: string; path: string } | null;
}

const activeHosts = new Map<string, DesktopHost>();

function isSocketFile(file: string): boolean {
  try {
    return statSync(file).isSocket();
  } catch {
    return false;
  }
}

function detectHostDesktop(): HostDesktopInfo {
  const runtimeDir =
    process.env.XDG_RUNTIME_DIR && existsSync(process.env.XDG_RUNTIME_DIR) ? process.env.XDG_RUNTIME_DIR : null;
  let wayland: { name: string; path: string } | null = null;
  if (runtimeDir) {
    const candidates: string[] = [];
    if (process.env.WAYLAND_DISPLAY) candidates.push(process.env.WAYLAND_DISPLAY);
    try {
      for (const f of readdirSync(runtimeDir)) {
        if (/^wayland-[0-9]+$/.test(f)) candidates.push(f);
      }
    } catch {
      /* ignore */
    }
    for (const name of candidates) {
      const full = name.startsWith("/") ? name : path.join(runtimeDir, name);
      if (isSocketFile(full)) {
        wayland = { name, path: full };
        break;
      }
    }
  }
  const display = process.env.DISPLAY || null;
  const x11Dir = display && existsSync("/tmp/.X11-unix") ? "/tmp/.X11-unix" : null;
  let xauthority: string | null = null;
  const home = process.env.HOME || "/home";
  for (const candidate of [process.env.XAUTHORITY, path.join(home, ".Xauthority")]) {
    if (candidate && existsSync(candidate)) {
      xauthority = candidate;
      break;
    }
  }
  const pipewire =
    runtimeDir && isSocketFile(path.join(runtimeDir, "pipewire-0")) ? path.join(runtimeDir, "pipewire-0") : null;
  const pipewireLock =
    runtimeDir && existsSync(path.join(runtimeDir, "pipewire-0.lock")) ? path.join(runtimeDir, "pipewire-0.lock") : null;
  const pulseNative =
    runtimeDir && isSocketFile(path.join(runtimeDir, "pulse", "native")) ? path.join(runtimeDir, "pulse", "native") : null;
  let dbus: { address: string; path: string } | null = null;
  const busAddress = process.env.DBUS_SESSION_BUS_ADDRESS || "";
  const busMatch = /^unix:path=([^,;]+)/.exec(busAddress);
  const busPath = busMatch ? busMatch[1] : runtimeDir ? path.join(runtimeDir, "bus") : null;
  if (busPath && isSocketFile(busPath)) {
    dbus = {
      address: busAddress && busMatch ? busAddress : `unix:path=${busPath}`,
      path: busPath,
    };
  }
  return { runtimeDir, wayland, x11Dir, display, xauthority, pipewire, pipewireLock, pulseNative, dbus };
}

function ensureDir(dir: string): void {
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
}

function pkgConfigFlags(pkg: string): string[] {
  const res = spawnSync("pkg-config", ["--cflags", "--libs", pkg], { encoding: "utf8" });
  if (res.status !== 0) return [];
  return (res.stdout || "").trim().split(/\s+/).filter(Boolean);
}

function ensureNativeBin(sourceName: string, binName: string, extraArgs: string[], pkg?: string): string | null {
  const src = fileURLToPath(new URL(`../native/${sourceName}`, import.meta.url));
  const bin = fileURLToPath(new URL(`../bin/${binName}`, import.meta.url));
  try {
    if (!existsSync(src)) return null;
    if (!existsSync(bin) || statSync(bin).mtimeMs < statSync(src).mtimeMs) {
      mkdirSync(path.dirname(bin), { recursive: true });
      const pkgArgs = pkg ? pkgConfigFlags(pkg) : [];
      if (pkg && pkgArgs.length === 0) return null;
      const res = spawnSync("gcc", [...extraArgs, "-o", bin, src, ...pkgArgs], { stdio: "ignore" });
      if (res.status !== 0 || !existsSync(bin)) return null;
    }
    return bin;
  } catch {
    return null;
  }
}

export function ensureWaylandCompBin(): string | null {
  return ensureNativeBin("sandbox-wayland-comp.c", "sandbox-wayland-comp", ["-O2", "-DWLR_USE_UNSTABLE"], "wlroots-0.20 wayland-server wayland-client xkbcommon");
}

export function ensureWlProxyBin(): string | null {
  return ensureNativeBin("sandbox-wlproxy.c", "sandbox-wlproxy", ["-O2"]);
}

export function ensureDbusProxyBin(): string | null {
  return ensureNativeBin("sandbox-dbusproxy.c", "sandbox-dbusproxy", ["-O2"], "dbus-1");
}

export function ensureXProxyBin(): string | null {
  return ensureNativeBin("sandbox-xproxy.c", "sandbox-xproxy", ["-O2"]);
}

export function ensurePwProxyBin(): string | null {
  return ensureNativeBin("sandbox-pwproxy.c", "sandbox-pwproxy", ["-O2"]);
}

async function waitForSocket(file: string, timeoutMs: number, child?: ChildProcess): Promise<boolean> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (isSocketFile(file)) return true;
    if (child && child.exitCode !== null) return false;
    await Bun.sleep(25);
  }
  return isSocketFile(file);
}

function killPid(pid?: number): void {
  if (!pid) return;
  try {
    process.kill(pid, "SIGTERM");
  } catch {
    return;
  }
  const timer = setTimeout(() => {
    try {
      process.kill(pid, "SIGKILL");
    } catch {
      /* ignore */
    }
  }, 400);
  try {
    (timer as unknown as { unref?: () => void }).unref?.();
  } catch {
    /* ignore */
  }
}

function tailFile(file: string, lines = 6): string {
  try {
    return readFileSync(file, "utf8").trim().split("\n").slice(-lines).join("\n");
  } catch {
    return "";
  }
}

export function getActiveDesktop(name: string): DesktopHost | undefined {
  return activeHosts.get(name);
}

export function effectiveGuiPolicy(gui: BoxConfig["gui"]): {
  protect: boolean;
  clipboard: ClipboardPolicy;
  audioPolicy: AudioPolicy;
  dbusFilter: boolean;
  nestedWayland: boolean;
  x11: boolean;
} {
  // Each feature is controlled by its own toggle. "protect" only enables the extra
  // screenshot/keylogging portal denies in the D-Bus proxy; the TUI/CLI apply a preset
  // of the individual toggles when it is switched on, but the user can override any of them.
  const protect = Boolean(gui.protect);
  const nestedWayland = Boolean(gui.wayland && (gui.nestedWayland || gui.clipboard !== "host"));
  const clipboard: ClipboardPolicy = nestedWayland && gui.clipboard === "host" ? "private" : gui.clipboard;
  const audioPolicy: AudioPolicy = gui.audioPolicy === "pulse" ? "pulse" : "full";
  const dbusFilter = Boolean(gui.dbusFilter);
  const x11 = Boolean(gui.x11);
  return { protect, clipboard, audioPolicy, dbusFilter, nestedWayland, x11 };
}

export async function prepareDesktopHost(name: string, config: BoxConfig): Promise<DesktopHost> {
  const existing = activeHosts.get(name);
  if (existing) return existing;
  const p = boxPaths(name, config.storagePath, config.ramDisk);
  ensureDir(p.root);
  const dir = path.join(p.root, "desktop");
  ensureDir(dir);
  const host = detectHostDesktop();
  const policy = effectiveGuiPolicy(config.gui);
  const gui = config.gui;
  const nestedWayland = Boolean(policy.nestedWayland || spoofingForcesNestedWayland(config));
  const monSpoof = Boolean(config.spoofing?.enabled && config.spoofing.monitors.enabled);
  const xproxyAvailable = monSpoof && Boolean(ensureXProxyBin());
  const x11Allowed = Boolean(gui.enabled && policy.x11 && (!spoofingSuppressesX11(config) || xproxyAvailable));
  const clipboard = nestedWayland && policy.clipboard === "host" ? "private" : policy.clipboard;
  const desktop: DesktopHost = {
    name,
    dir,
    runtimeDir: host.runtimeDir,
    protect: policy.protect,
    effectiveX11: x11Allowed,
    audioPolicy: policy.audioPolicy,
    clipboard,
    host,
    cleanup: () => {},
  };
  const pids: number[] = [];
  const cleanup = () => {
    for (const pid of pids) killPid(pid);
    activeHosts.delete(name);
  };
  desktop.cleanup = cleanup;
  try {
    if (gui.enabled && gui.wayland && host.wayland) {
      if (nestedWayland) {
        const bin = ensureWaylandCompBin();
        if (!bin) {
          throw new RpcError(
            "DESKTOP_START_FAILED",
            "Failed to build nested Wayland compositor (install wlroots 0.20 headers/libs and gcc)",
          );
        }
        const sourcePath = path.join(dir, "wayland.sock");
        try {
          unlinkSync(sourcePath);
        } catch {
          /* ignore */
        }
        const displayName = `sandbox-wayland-${name}`;
        const insideRuntimeDir = host.runtimeDir || `/tmp/sandbox-runtime-${process.getuid?.() ?? 0}`;
        const insidePath = path.join(insideRuntimeDir, displayName);
        const logPath = path.join(dir, "wayland-comp.log");
        const wlSpoofArgs = spoofWaylandArgs(config);
        const internalPath = path.join(dir, "wayland-internal.sock");
        /* Always front the nested compositor with the stable wlproxy socket: the
         * sandbox bind-mounts this socket file, and the compositor is restarted
         * after its host window is closed (unlinking the upstream socket). */
        const compSocket = internalPath;
        try {
          unlinkSync(internalPath);
        } catch {
          /* ignore */
        }
        const compArgs = [
          "--socket",
          compSocket,
          "--width",
          String(config.spoofing?.enabled && config.spoofing.monitors.enabled ? config.spoofing.monitors.width ?? 1024 : 1024),
          "--height",
          String(config.spoofing?.enabled && config.spoofing.monitors.enabled ? config.spoofing.monitors.height ?? 720 : 720),
          "--clipboard",
          clipboard === "none" ? "none" : "private",
          ...(wlSpoofArgs ?? []),
        ];
        const compEnv = {
          // Create the host-visible nested output only when a GUI Wayland client connects,
          // so CLI probes (fastfetch) and other CLI commands do not flash a blank window.
          ...process.env,
          WLR_BACKENDS: "wayland",
          WLR_WL_OUTPUTS: "0",
        };
        const spawnCompositor = (): ChildProcess => {
          const logFd = openSync(logPath, "a");
          try {
            return spawn(bin, compArgs, { env: compEnv, stdio: ["ignore", logFd, logFd] });
          } finally {
            closeSync(logFd);
          }
        };
        const watchCompositor = (proc: ChildProcess) => {
          proc.on("exit", () => {
            if (activeHosts.get(name) !== desktop) return;
            const timer = setTimeout(() => {
              if (activeHosts.get(name) !== desktop) return;
              const next = spawnCompositor();
              if (!next.pid) return;
              pids.push(next.pid);
              if (desktop.wayland) desktop.wayland.pid = next.pid;
              watchCompositor(next);
            }, 150);
            try {
              (timer as unknown as { unref?: () => void }).unref?.();
            } catch {
              /* ignore */
            }
          });
        };
        const child = spawnCompositor();
        if (!child.pid) {
          throw new RpcError("DESKTOP_START_FAILED", "Failed to spawn nested Wayland compositor");
        }
        pids.push(child.pid);
        const ok = await waitForSocket(compSocket, 4000, child);
        if (!ok) {
          const tail = tailFile(logPath);
          throw new RpcError(
            "DESKTOP_START_FAILED",
            `Nested Wayland compositor failed to start${tail ? `: ${tail}` : ""}`,
          );
        }
        watchCompositor(child);
        {
          const proxyBin = ensureWlProxyBin();
          if (!proxyBin) {
            throw new RpcError("DESKTOP_START_FAILED", "Failed to build Wayland output proxy (gcc is required)");
          }
          const flagMap: Record<string, string> = {
            "--output-make": "--make",
            "--output-model": "--model",
            "--output-serial": "--serial",
            "--output-width": "--width",
            "--output-height": "--height",
            "--output-refresh": "--refresh",
            "--output-scale": "--scale",
            "--output-phys-width": "--phys-width",
            "--output-phys-height": "--phys-height",
          };
          const proxyArgs = ["--listen", sourcePath, "--upstream", internalPath];
          for (let i = 0; i + 1 < (wlSpoofArgs?.length ?? 0); i += 2) {
            const mapped = flagMap[wlSpoofArgs![i]];
            if (mapped) proxyArgs.push(mapped, wlSpoofArgs![i + 1]);
          }
          const proxyLog = path.join(dir, "wlproxy.log");
          const proxyFd = openSync(proxyLog, "a");
          let proxy: ChildProcess;
          try {
            proxy = spawn(proxyBin, proxyArgs, { stdio: ["ignore", proxyFd, proxyFd] });
          } finally {
            closeSync(proxyFd);
          }
          if (!proxy.pid) {
            throw new RpcError("DESKTOP_START_FAILED", "Failed to spawn Wayland output proxy");
          }
          pids.push(proxy.pid);
          const proxyOk = await waitForSocket(sourcePath, 3000, proxy);
          if (!proxyOk) {
            const tail = tailFile(proxyLog);
            throw new RpcError(
              "DESKTOP_START_FAILED",
              `Wayland output proxy failed to start${tail ? `: ${tail}` : ""}`,
            );
          }
        }
        try {
          chmodSync(sourcePath, 0o666);
        } catch {
          /* ignore */
        }
        desktop.wayland = {
          nested: true,
          displayName,
          sourcePath,
          insidePath,
          pid: child.pid,
        };
      } else if (resolveBoxUser(config).enabled) {
        const proxyBin = ensureWlProxyBin();
        if (proxyBin) {
          const sourcePath = path.join(dir, "wayland.sock");
          try {
            unlinkSync(sourcePath);
          } catch {
            /* ignore */
          }
          const insideRuntimeDir = host.runtimeDir || `/tmp/sandbox-runtime-${process.getuid?.() ?? 0}`;
          const insidePath = path.join(insideRuntimeDir, host.wayland.name);
          const proxyLog = path.join(dir, "wlproxy.log");
          const proxyFd = openSync(proxyLog, "a");
          let proxy: ChildProcess;
          try {
            proxy = spawn(proxyBin, ["--listen", sourcePath, "--upstream", host.wayland.path], {
              stdio: ["ignore", proxyFd, proxyFd],
            });
          } finally {
            closeSync(proxyFd);
          }
          if (!proxy.pid) {
            throw new RpcError("DESKTOP_START_FAILED", "Failed to spawn Wayland socket proxy");
          }
          pids.push(proxy.pid);
          const proxyOk = await waitForSocket(sourcePath, 3000, proxy);
          if (!proxyOk) {
            const tail = tailFile(proxyLog);
            throw new RpcError("DESKTOP_START_FAILED", `Wayland socket proxy failed to start${tail ? `: ${tail}` : ""}`);
          }
          try {
            chmodSync(sourcePath, 0o666);
          } catch {
            /* ignore */
          }
          desktop.wayland = {
            nested: true,
            displayName: host.wayland.name,
            sourcePath,
            insidePath,
            pid: proxy.pid,
          };
        } else {
          desktop.wayland = {
            nested: false,
            displayName: host.wayland.name,
            sourcePath: host.wayland.path,
            insidePath: host.wayland.path,
          };
        }
      } else {
        desktop.wayland = {
          nested: false,
          displayName: host.wayland.name,
          sourcePath: host.wayland.path,
          insidePath: host.wayland.path,
        };
      }
    }
    if (gui.enabled && gui.dbus && host.dbus) {
      if (policy.dbusFilter) {
        const bin = ensureDbusProxyBin();
        if (!bin) {
          throw new RpcError(
            "DESKTOP_START_FAILED",
            "Failed to build filtering D-Bus proxy (install libdbus headers and gcc)",
          );
        }
        const sourcePath = path.join(dir, "dbus.sock");
        try {
          unlinkSync(sourcePath);
        } catch {
          /* ignore */
        }
        const insideRuntimeDir = host.runtimeDir || `/tmp/sandbox-runtime-${process.getuid?.() ?? 0}`;
        const insidePath = path.join(insideRuntimeDir, "sandbox-dbus");
        const logPath = path.join(dir, "dbus-proxy.log");
        const args = ["--listen", sourcePath, "--bus", host.dbus.address, "--log", logPath];
        if (policy.protect) args.push("--protect");
        for (const pat of gui.dbusAllow) args.push("--allow", pat);
        const spoofEnv: Record<string, string> = {};
        if (config.spoofing?.enabled) {
          // Fake services replace hard denies: the box sees a coherent
          // (spoofed) battery / disk service instead of nothing at all.
          const model = buildSpoofModel(config);
          if (config.spoofing.sensors.enabled) {
            args.push("--fake-upower");
            const s = model.sensors;
            spoofEnv.SANDBOX_DBUS_UPOWER_MODEL = s.batteryModel;
            spoofEnv.SANDBOX_DBUS_UPOWER_CAPACITY = String(s.batteryPercent);
            spoofEnv.SANDBOX_DBUS_UPOWER_STATE = s.acOnline ? "charging" : s.batteryStatus === "Discharging" ? "discharging" : "full";
            spoofEnv.SANDBOX_DBUS_UPOWER_ON_BATTERY = s.acOnline ? "0" : "1";
          }
          if (config.spoofing.disks.enabled) {
            args.push("--fake-udisks");
            spoofEnv.SANDBOX_DBUS_UDISKS_MODEL = model.disk.model;
            spoofEnv.SANDBOX_DBUS_UDISKS_SERIAL = model.disk.serial;
            spoofEnv.SANDBOX_DBUS_UDISKS_SIZE_GB = String(model.disk.sizeGb);
          }
        }
        for (const pat of [...gui.dbusDeny]) args.push("--deny", pat);
        const logFd = openSync(logPath, "a");
        let child: ChildProcess;
        try {
          child = spawn(bin, args, { stdio: ["ignore", logFd, logFd], env: { ...process.env, ...spoofEnv } });
        } finally {
          closeSync(logFd);
        }
        if (!child.pid) {
          throw new RpcError("DESKTOP_START_FAILED", "Failed to spawn D-Bus filtering proxy");
        }
        pids.push(child.pid);
        const ok = await waitForSocket(sourcePath, 3000, child);
        if (!ok) {
          const tail = tailFile(logPath);
          throw new RpcError("DESKTOP_START_FAILED", `D-Bus proxy failed to start${tail ? `: ${tail}` : ""}`);
        }
        try {
          chmodSync(sourcePath, 0o666);
        } catch {
          /* ignore */
        }
        desktop.dbus = {
          filtered: true,
          address: `unix:path=${insidePath}`,
          sourcePath,
          insidePath,
          pid: child.pid,
        };
      } else {
        desktop.dbus = {
          filtered: false,
          address: host.dbus.address,
          sourcePath: host.dbus.path,
          insidePath: host.dbus.path,
        };
      }
    }
    if (gui.enabled && gui.x11 && host.x11Dir && host.display && monSpoof && xproxyAvailable) {
      const sockName = x11SocketName(host.display);
      const upstreamName = sockName ? path.join(host.x11Dir, sockName) : null;
      if (upstreamName && isSocketFile(upstreamName)) {
        const bin = ensureXProxyBin();
        const model = buildSpoofModel(config);
        const mon = model.monitor;
        if (bin) {
          const sourcePath = path.join(dir, "x11.sock");
          try {
            unlinkSync(sourcePath);
          } catch {
            /* ignore */
          }
          const args = [
            "--listen",
            sourcePath,
            "--upstream",
            upstreamName,
            "--make",
            mon.make ?? "",
            "--model",
            mon.model ?? "",
            "--serial",
            mon.serial ?? "",
            "--conn",
            config.spoofing?.profile === "generic-laptop" ? "eDP-1" : "DP-1",
            "--width",
            String(mon.width ?? 1920),
            "--height",
            String(mon.height ?? 1080),
            "--width-mm",
            String(mon.widthMm ?? 520),
            "--height-mm",
            String(mon.heightMm ?? 290),
            "--refresh",
            String(Math.round((mon.refresh ?? 60) * 1000)),
          ];
          const logPath = path.join(dir, "xproxy.log");
          const logFd = openSync(logPath, "a");
          let child: ChildProcess;
          try {
            child = spawn(bin, args, { stdio: ["ignore", logFd, logFd] });
          } finally {
            closeSync(logFd);
          }
          if (child.pid) {
            pids.push(child.pid);
            const ok = await waitForSocket(sourcePath, 3000, child);
            if (ok) {
              try {
                chmodSync(sourcePath, 0o666);
              } catch {
                /* ignore */
              }
              desktop.x11 = {
                socketPath: sourcePath,
                insidePath: "/tmp/.X11-unix/X0",
                pid: child.pid,
              };
            }
          }
        }
      }
    }
    if (gui.enabled && gui.audio && host.pipewire && config.spoofing?.enabled && config.spoofing.audio?.enabled) {
      const bin = ensurePwProxyBin();
      if (bin) {
        const sourcePath = path.join(dir, "pipewire.sock");
        try {
          unlinkSync(sourcePath);
        } catch {
          /* ignore */
        }
        const user = resolveBoxUser(config);
        const args = [
          "--listen",
          sourcePath,
          "--upstream",
          host.pipewire,
          "--set",
          `application.process.host=${config.hostname || name}`,
          "--set",
          `application.process.user=${user.enabled ? user.name : "user"}`,
          "--set",
          "application.name=audio-client",
          "--set",
          "application.process.binary=/usr/bin/audio-client",
          "--set",
          "node.name=audio-client",
        ];
        const logPath = path.join(dir, "pwproxy.log");
        const logFd = openSync(logPath, "a");
        let child: ChildProcess;
        try {
          child = spawn(bin, args, { stdio: ["ignore", logFd, logFd] });
        } finally {
          closeSync(logFd);
        }
        if (child.pid) {
          pids.push(child.pid);
          const ok = await waitForSocket(sourcePath, 3000, child);
          if (ok) {
            try {
              chmodSync(sourcePath, 0o666);
            } catch {
              /* ignore */
            }
            desktop.pipewire = {
              socketPath: sourcePath,
              insidePath: host.pipewire,
              pid: child.pid,
            };
          }
        }
      }
    }
  } catch (error) {
    cleanup();
    throw error;
  }
  activeHosts.set(name, desktop);
  return desktop;
}

export function cleanupDesktopHost(name: string): void {
  const host = activeHosts.get(name);
  if (!host) return;
  try {
    host.cleanup();
  } catch {
    activeHosts.delete(name);
  }
}

export function cleanupAllDesktopHosts(): void {
  for (const name of [...activeHosts.keys()]) cleanupDesktopHost(name);
}
