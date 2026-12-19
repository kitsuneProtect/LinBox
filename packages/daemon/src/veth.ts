import dgram from "node:dgram";
import net from "node:net";
import type { PortForward } from "@sandbox/shared";
import { boxHashHex } from "./netns";
import { RpcError } from "./store";
import { isLoopbackHost, startPrivilegedRelay } from "./privileged";

export interface VethNames {
  bridge: string;
  veth: string;
  peer: string;
  table: string;
}

export function vethNames(name: string): VethNames {
  const h = boxHashHex(name);
  const bridge = process.env.SANDBOX_VETH_BRIDGE || "sandbox0";
  return {
    bridge,
    veth: `sbx${h}`,
    peer: `sbxp${h}`,
    table: `sbxv${h}`,
  };
}

export interface RelayHandle {
  close(): void;
}

function normalizeHost(host?: string): string {
  return host?.trim() || "127.0.0.1";
}

async function startTcpRelay(
  listenHost: string,
  listenPort: number,
  targetHost: string,
  targetPort: number,
): Promise<RelayHandle> {
  const server = net.createServer((client) => {
    const upstream = net.connect({ host: targetHost, port: targetPort });
    const destroyBoth = () => {
      client.destroy();
      upstream.destroy();
    };
    client.on("error", destroyBoth);
    upstream.on("error", destroyBoth);
    client.on("close", () => upstream.destroy());
    upstream.on("close", () => client.destroy());
    client.pipe(upstream);
    upstream.pipe(client);
  });
  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error) => reject(err);
    server.once("error", onError);
    server.listen({ port: listenPort, host: listenHost, exclusive: true }, () => {
      server.removeListener("error", onError);
      resolve();
    });
  });
  return {
    close() {
      try {
        server.close();
      } catch {
        /* ignore */
      }
    },
  };
}

async function startUdpRelay(
  listenHost: string,
  listenPort: number,
  targetHost: string,
  targetPort: number,
): Promise<RelayHandle> {
  const listenFamily = listenHost.includes(":") ? "udp6" : "udp4";
  const targetFamily = targetHost.includes(":") ? "udp6" : "udp4";
  const server = dgram.createSocket(listenFamily);
  interface ClientEntry {
    sock: dgram.Socket;
    timer: ReturnType<typeof setTimeout>;
    address: string;
    port: number;
  }
  const clients = new Map<string, ClientEntry>();
  const closeClient = (key: string) => {
    const entry = clients.get(key);
    if (!entry) return;
    clients.delete(key);
    clearTimeout(entry.timer);
    try {
      entry.sock.close();
    } catch {
      /* ignore */
    }
  };
  server.on("message", (msg, rinfo) => {
    const key = `${rinfo.address}:${rinfo.port}`;
    let entry = clients.get(key);
    if (!entry) {
      const sock = dgram.createSocket(targetFamily);
      const timer = setTimeout(() => closeClient(key), 60000);
      timer.unref?.();
      const created: ClientEntry = { sock, timer, address: rinfo.address, port: rinfo.port };
      entry = created;
      clients.set(key, entry);
      sock.on("message", (reply) => {
        try {
          server.send(reply, created.port, created.address);
        } catch {
          /* ignore */
        }
      });
      sock.on("error", () => closeClient(key));
    } else {
      entry.timer.refresh?.();
    }
    entry.sock.send(msg, targetPort, targetHost, (err) => {
      if (err) closeClient(key);
    });
  });
  await new Promise<void>((resolve, reject) => {
    const onError = (err: Error) => reject(err);
    server.once("error", onError);
    server.bind({ port: listenPort, address: listenHost, exclusive: true }, () => {
      server.removeListener("error", onError);
      resolve();
    });
  });
  return {
    close() {
      for (const key of [...clients.keys()]) closeClient(key);
      try {
        server.close();
      } catch {
        /* ignore */
      }
    },
  };
}

export interface VethRelayOptions {
  privHelper?: string | null;
  privAll?: boolean;
}

export async function startVethPortRelays(
  ports: PortForward[],
  guestIp: string,
  opts: VethRelayOptions = {},
): Promise<RelayHandle[]> {
  const handles: RelayHandle[] = [];
  try {
    for (const p of ports) {
      const host = normalizeHost(p.hostAddress);
      const proto = p.protocol === "udp" ? "udp" : "tcp";
      const usePriv = Boolean(opts.privHelper) && (p.host < 1024 || Boolean(opts.privAll));
      let handle: RelayHandle;
      if (usePriv) {
        if (p.host < 1024 && !isLoopbackHost(host) && process.getuid?.() !== 0) {
          throw new RpcError(
            "PRIVHELPER_FAILED",
            `privileged host port ${p.host} (<1024) is only allowed on loopback addresses for non-root callers`,
          );
        }
        handle = await startPrivilegedRelay(opts.privHelper!, {
          proto,
          listenHost: host,
          listenPort: p.host,
          targetHost: guestIp,
          targetPort: p.guest,
        });
      } else if (p.host < 1024) {
        throw new RpcError(
          "PRIVHELPER_REQUIRED",
          `host port ${p.host} (<1024) requires sandbox-privhelper (install setuid root helper or use a port >=1024)`,
        );
      } else {
        handle =
          proto === "udp"
            ? await startUdpRelay(host, p.host, guestIp, p.guest)
            : await startTcpRelay(host, p.host, guestIp, p.guest);
      }
      handles.push(handle);
    }
    return handles;
  } catch (error) {
    for (const h of handles) h.close();
    throw error;
  }
}

export function closeRelays(handles: RelayHandle[] | undefined): void {
  if (!handles) return;
  for (const h of handles) {
    try {
      h.close();
    } catch {
      /* ignore */
    }
  }
}
