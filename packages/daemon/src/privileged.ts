import { spawn, spawnSync } from "node:child_process";
import dgram from "node:dgram";
import net from "node:net";
import { chmodSync, existsSync, mkdirSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";
import type { BoxConfig, PortForward } from "@sandbox/shared";
import { RpcError } from "./store";

export interface RelayHandle {
  close(): void;
  /** Child process PID (best-effort cleanup after daemon restarts). */
  pid?: number;
}

export interface PrivilegedRelaySpec {
  proto: "tcp" | "udp";
  listenHost: string;
  listenPort: number;
  targetHost: string;
  targetPort: number;
}

function isPrivilegedHelper(file: string): boolean {
  if (process.getuid?.() === 0) return true;
  try {
    const st = statSync(file);
    return st.uid === 0 && (st.mode & 0o4000) !== 0;
  } catch {
    return false;
  }
}

export function ensurePrivHelperBin(): string | null {
  const src = fileURLToPath(new URL("../native/sandbox-privhelper.c", import.meta.url));
  const bin = fileURLToPath(new URL("../bin/sandbox-privhelper", import.meta.url));
  try {
    if (!existsSync(src)) return null;
    if (!existsSync(bin) || statSync(bin).mtimeMs < statSync(src).mtimeMs) {
      mkdirSync(path.dirname(bin), { recursive: true });
      const res = spawnSync("gcc", ["-O2", "-o", bin, src], { stdio: "ignore" });
      if (res.status !== 0 || !existsSync(bin)) return null;
      try {
        chmodSync(bin, 0o755);
      } catch {
        /* ignore */
      }
    }
    return bin;
  } catch {
    return null;
  }
}

export function findPrivHelper(): string | null {
  const override = process.env.SANDBOX_PRIVHELPER;
  if (override && existsSync(override)) return override;
  for (const candidate of ["/usr/local/libexec/sandbox-privhelper", "/usr/libexec/sandbox-privhelper"]) {
    if (existsSync(candidate) && isPrivilegedHelper(candidate)) return candidate;
  }
  if (process.getuid?.() === 0) {
    const bin = ensurePrivHelperBin();
    if (bin && existsSync(bin)) return bin;
  }
  return null;
}

function findNetHelperPath(): string | null {
  const override = process.env.SANDBOX_NETHELPER;
  if (override && existsSync(override)) return override;
  for (const candidate of ["/usr/local/libexec/sandbox-nethelper", "/usr/libexec/sandbox-nethelper"]) {
    if (existsSync(candidate) && isPrivilegedHelper(candidate)) return candidate;
  }
  return null;
}

export interface PrivilegedStatus {
  available: boolean;
  helper: string | null;
  root: boolean;
  helperStatus: Record<string, unknown> | null;
  netHelper: string | null;
  polkitPolicy: boolean;
  capabilities: string[];
  message: string;
}

export function privilegedStatus(): PrivilegedStatus {
  const helper = findPrivHelper();
  const netHelper = findNetHelperPath();
  const polkitPolicy = existsSync("/usr/share/polkit-1/actions/org.sandbox.privhelper.policy");
  let helperStatus: Record<string, unknown> | null = null;
  if (helper) {
    const res = spawnSync(helper, ["status"], { encoding: "utf8", timeout: 2000 });
    if (res.status === 0 && res.stdout) {
      try {
        helperStatus = JSON.parse(res.stdout.trim()) as Record<string, unknown>;
      } catch {
        helperStatus = null;
      }
    }
  }
  const capabilities: string[] = [];
  if (helper) capabilities.push("privileged-ports", "port-relay");
  if (netHelper) capabilities.push("veth-bridge");
  let message: string;
  if (!helper) {
    message =
      "sandbox-privhelper not found; install packages/daemon/bin/sandbox-privhelper setuid root at /usr/local/libexec/sandbox-privhelper (or set SANDBOX_PRIVHELPER) to use host ports <1024 / privileged mode";
  } else if (!netHelper) {
    message =
      "privileged port relay helper available; bridge/veth helper not found (optional: install sandbox-nethelper setuid root for network.backend=veth)";
  } else {
    message = "privileged helpers available";
  }
  return {
    available: Boolean(helper),
    helper,
    root: process.getuid?.() === 0,
    helperStatus,
    netHelper,
    polkitPolicy,
    capabilities,
    message,
  };
}

export function isLoopbackHost(host: string): boolean {
  const h = host.trim().toLowerCase();
  if (h === "localhost" || h === "::1") return true;
  if (/^127\.\d+\.\d+\.\d+$/.test(h)) return true;
  return false;
}

export function normalizeRelayHost(host?: string): string {
  return host?.trim() || "127.0.0.1";
}

export function startPrivilegedRelay(helper: string, spec: PrivilegedRelaySpec): Promise<RelayHandle> {
  return new Promise<RelayHandle>((resolve, reject) => {
    let child: ReturnType<typeof spawn>;
    try {
      child = spawn(
        helper,
        [
          "relay",
          "--proto",
          spec.proto,
          "--listen",
          spec.listenHost,
          "--port",
          String(spec.listenPort),
          "--target-host",
          spec.targetHost,
          "--target-port",
          String(spec.targetPort),
        ],
        { stdio: ["ignore", "pipe", "pipe"] },
      );
    } catch (error) {
      reject(new RpcError("PRIVHELPER_FAILED", error instanceof Error ? error.message : String(error)));
      return;
    }
    let out = "";
    let err = "";
    let settled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const fail = (message: string) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      try {
        child.kill("SIGKILL");
      } catch {
        /* ignore */
      }
      reject(new RpcError("PRIVHELPER_FAILED", `privileged relay ${spec.proto} ${spec.listenHost}:${spec.listenPort}: ${message}`));
    };
    timer = setTimeout(() => fail("timeout waiting for helper READY"), 4000);
    child.stdout?.on("data", (chunk) => {
      out += String(chunk);
      if (!settled && out.includes("READY")) {
        settled = true;
        if (timer) clearTimeout(timer);
        const handle: RelayHandle = {
          pid: child.pid,
          close() {
            try {
              child.kill("SIGTERM");
            } catch {
              /* ignore */
            }
            const k = setTimeout(() => {
              try {
                child.kill("SIGKILL");
              } catch {
                /* ignore */
              }
            }, 300);
            try {
              (k as unknown as { unref?: () => void }).unref?.();
            } catch {
              /* ignore */
            }
          },
        };
        resolve(handle);
      }
    });
    child.stderr?.on("data", (chunk) => {
      err += String(chunk);
      if (err.length > 8192) err = err.slice(-8192);
    });
    child.on("error", (error) => fail(error.message));
    child.on("exit", (code, signal) => {
      if (!settled) fail(`${err.trim() || `helper exited (${code ?? signal})`}`);
    });
  });
}

export async function startPrivilegedRelays(helper: string, specs: PrivilegedRelaySpec[]): Promise<RelayHandle[]> {
  const handles: RelayHandle[] = [];
  try {
    for (const spec of specs) {
      handles.push(await startPrivilegedRelay(helper, spec));
    }
    return handles;
  } catch (error) {
    for (const h of handles) {
      try {
        h.close();
      } catch {
        /* ignore */
      }
    }
    throw error;
  }
}

export function allocateUnprivilegedPort(proto: "tcp" | "udp"): Promise<number> {
  if (proto === "udp") {
    return new Promise<number>((resolve, reject) => {
      const sock = dgram.createSocket("udp4");
      sock.once("error", (err) => {
        try {
          sock.close();
        } catch {
          /* ignore */
        }
        reject(err);
      });
      sock.bind({ port: 0, address: "127.0.0.1", exclusive: true }, () => {
        const port = sock.address().port;
        sock.close(() => resolve(port));
      });
    });
  }
  return new Promise<number>((resolve, reject) => {
    const server = net.createServer();
    server.once("error", (err) => reject(err));
    server.listen({ port: 0, host: "127.0.0.1", exclusive: true }, () => {
      const addr = server.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      server.close(() => resolve(port));
    });
  });
}

export function needsPrivilegedRelay(config: BoxConfig, port: PortForward, helper: string | null): boolean {
  if (port.host < 1024) return true;
  if (config.privileged?.enabled && helper) return true;
  return false;
}
