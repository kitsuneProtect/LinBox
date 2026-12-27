import net from "node:net";
import { existsSync, mkdirSync, unlinkSync, chmodSync } from "node:fs";
import { dirname } from "node:path";
import type { BoxConfig, RpcRequest, RpcResponse } from "@sandbox/shared";
import { socketPath } from "./paths";
import { createBox, deleteBox, getBox, listBoxes, RpcError, updateBox } from "./store";
import {
  clearLogs,
  execBox,
  execInRunningBox,
  networkStatus,
  readLogs,
  resetBoxDnsStats,
  runInBox,
  spawnInBox,
  startBox,
  stopBox,
} from "./runtime";
import { commitChanges, listChanges } from "./changes";
import {
  createMicroVmSnapshot,
  deleteMicroVmSnapshot,
  listMicroVmSnapshotFiles,
  listMicroVmSnapshots,
  microVmChanges,
  commitMicroVmImage,
  restoreMicroVmSnapshot,
  activeIsMicroVm,
} from "./microvm";
import {
  createSnapshot,
  deleteSnapshot,
  listSnapshotFiles,
  listSnapshots,
  restoreSnapshot,
} from "./snapshots";
import { listConnections } from "./network";
import { listProcesses } from "./processes";
import { clearTrace, fileGraph, readTrace, traceConnections } from "./audit";
import { clearDnsStats } from "./dns";
import {
  containerBackupKey,
  containerStatus,
  forgetContainer,
  initContainer,
  lockContainer,
  unlockContainer,
} from "./container";
import { secureEraseBox } from "./maintenance";
import { exportBox, importBox } from "./image";
import { cleanupAllDesktopHosts, cleanupDesktopHost } from "./desktop";
import { createEventSubscription, type EventSubscription } from "./events";
import { runTriggers } from "./triggers";
import { applyAddon, listAddons } from "./addons";
import { privilegedStatus } from "./privileged";
import { microVmStatus } from "./microvm";
import { wineStatus } from "./wine";
import { buildSpoofModel, validateSpoofingConfig } from "./spoofing";
import { applyPreset, PRESETS } from "@sandbox/shared";
import { attachPtyListener, closeAllPty, closePty, createPtySession, resizePty, writePty } from "./pty";

const boxOpLocks = new Map<string, Promise<unknown>>();

/**
 * Serialize per-box lifecycle operations (start/stop/spawn/delete). The
 * runtime record is written late in startup (after managed-network setup),
 * so concurrent RPC calls must not double-spawn a box or race its teardown.
 */
function withBoxLock<T>(name: string, fn: () => Promise<T>): Promise<T> {
  const prev = boxOpLocks.get(name) ?? Promise.resolve();
  const next = prev.then(fn, fn);
  boxOpLocks.set(name, next);
  void next
    .finally(() => {
      if (boxOpLocks.get(name) === next) boxOpLocks.delete(name);
    })
    .catch(() => {});
  return next;
}

async function dispatch(method: string, params: any): Promise<unknown> {
  switch (method) {
    case "ping":
      return { pong: true, pid: process.pid, version: "0.1.0" };
    case "boxes.list":
      return listBoxes();
    case "boxes.get":
      return getBox(params?.name);
    case "boxes.create": {
      const input = params?.input ?? {};
      const config = createBox(input);
      if (config.encryption.enabled && input.containerPassword) {
        try {
          await initContainer(config.name, String(input.containerPassword), config);
        } catch (error) {
          deleteBox(config.name, true);
          throw error;
        }
      }
      await runTriggers(config.name, "init", config);
      return config;
    }
    case "boxes.update": {
      const patch = (params?.patch ?? {}) as Partial<BoxConfig>;
      const updated = updateBox(params?.name, patch);
      if (patch.encryption && patch.encryption.enabled === false) forgetContainer(params?.name);
      return updated;
    }
    case "boxes.delete": {
      return withBoxLock(params?.name, async () => {
        const box = getBox(params?.name);
        if (box.runtime.status === "running" && box.runtime.pid) {
          try {
            await stopBox(params.name);
          } catch {
            /* best effort */
          }
        }
        cleanupDesktopHost(params.name);
        clearDnsStats(params.name);
        forgetContainer(params.name);
        deleteBox(params?.name, params?.purge !== false);
        return { deleted: true };
      });
    }
    case "boxes.start": {
      const box = getBox(params?.name);
      return withBoxLock(params.name, () => startBox(params.name, box.config, params?.command, params?.password));
    }
    case "boxes.stop":
      return withBoxLock(params?.name, () => stopBox(params?.name));
    case "boxes.logs":
      return readLogs(params?.name, params?.lines ?? 200);
    case "boxes.clearLogs":
      clearLogs(params?.name);
      return { cleared: true };
    case "boxes.exec": {
      const box = getBox(params?.name);
      if (!params?.command) throw new RpcError("INVALID_ARGUMENT", "command is required");
      if (box.runtime.status === "running" && box.runtime.pid) {
        return execInRunningBox(
          box.config,
          box.runtime.pid,
          params.command,
          params?.timeoutMs ?? 30000,
          box.runtime.cgroup,
        );
      }
      return execBox(box.config, params.command, params?.timeoutMs ?? 30000);
    }
    case "boxes.run": {
      const box = getBox(params?.name);
      if (!params?.command) throw new RpcError("INVALID_ARGUMENT", "command is required");
      return runInBox(params.name, box.config, params.command, params?.timeoutMs ?? 30000);
    }
    case "boxes.spawn": {
      const box = getBox(params?.name);
      if (!params?.command) throw new RpcError("INVALID_ARGUMENT", "command is required");
      return withBoxLock(params.name, () => spawnInBox(params.name, box.config, params.command));
    }
    case "boxes.connections": {
      const box = getBox(params?.name);
      const live = await listConnections(box.config);
      return { ...live, traced: traceConnections(box.config) };
    }
    case "boxes.network": {
      const box = getBox(params?.name);
      return networkStatus(box.config);
    }
    case "boxes.resetDnsStats": {
      getBox(params?.name);
      return resetBoxDnsStats(params.name);
    }
    case "boxes.processes": {
      const box = getBox(params?.name);
      return listProcesses(box.config);
    }
    case "boxes.filegraph": {
      const box = getBox(params?.name);
      return fileGraph(box.config);
    }
    case "boxes.trace": {
      const box = getBox(params?.name);
      return readTrace(box.config, params?.lines ?? 400);
    }
    case "boxes.clearTrace": {
      const box = getBox(params?.name);
      return clearTrace(box.config);
    }
    case "boxes.changes": {
      const box = getBox(params?.name);
      return activeIsMicroVm(box.config)
        ? microVmChanges(box.config)
        : listChanges(box.config);
    }
    case "boxes.commit": {
      const box = getBox(params?.name);
      if (activeIsMicroVm(box.config)) {
        if (box.runtime.status === "running") {
          throw new RpcError("ALREADY_RUNNING", `Stop box "${box.config.name}" before committing image changes`);
        }
        const result = commitMicroVmImage(box.config);
        await runTriggers(box.config.name, "recovery", box.config);
        return result;
      }
      const result = commitChanges(box.config, params?.paths, params?.deleteOnHost !== false);
      await runTriggers(box.config.name, "recovery", box.config);
      return result;
    }
    case "boxes.spoofing": {
      const box = getBox(params?.name);
      return { enabled: box.config.spoofing.enabled, model: buildSpoofModel(box.config) };
    }
    case "boxes.container": {
      const box = getBox(params?.name);
      return containerStatus(box.config.name, box.config);
    }
    case "boxes.containerInit": {
      const box = getBox(params?.name);
      return await initContainer(box.config.name, String(params?.password ?? ""), box.config);
    }
    case "boxes.containerUnlock": {
      const box = getBox(params?.name);
      return await unlockContainer(box.config.name, String(params?.password ?? ""), box.config);
    }
    case "boxes.containerLock": {
      const box = getBox(params?.name);
      return lockContainer(box.config.name, { password: params?.password, config: box.config });
    }
    case "boxes.containerBackup": {
      const box = getBox(params?.name);
      return containerBackupKey(box.config.name, { password: params?.password, out: params?.out, config: box.config });
    }
    case "boxes.secureErase": {
      const box = getBox(params?.name);
      return secureEraseBox(box.config.name, {
        snapshots: params?.snapshots,
        logs: params?.logs,
        passes: params?.passes,
      });
    }
    case "boxes.export": {
      const box = getBox(params?.name);
      return exportBox(box.config.name, {
        path: params?.path,
        format: params?.format,
        encrypt: params?.encrypt,
        password: params?.password,
        snapshots: params?.snapshots,
      });
    }
    case "boxes.import": {
      const result = importBox({ path: params?.path, name: params?.name, password: params?.password });
      await runTriggers(result.name, "init", result.config);
      return result;
    }
    case "presets.list":
      return PRESETS;
    case "boxes.applyPreset": {
      const box = getBox(params?.name);
      const next = applyPreset(box.config, String(params?.preset ?? ""));
      const password = params?.password !== undefined ? String(params.password) : undefined;
      const currentContainer = containerStatus(box.config.name, box.config);
      if (next.encryption.enabled && !currentContainer.initialized && !password) {
        throw new RpcError(
          "PASSWORD_REQUIRED",
          `Preset "${next.preset}" enables the encrypted container; provide a password (CLI: --password / SANDBOX_CONTAINER_PASSWORD)`,
        );
      }
      const updated = updateBox(box.config.name, {
        gui: next.gui,
        security: next.security,
        privacy: next.privacy,
        network: next.network,
        filesystem: next.filesystem,
        isolation: next.isolation,
        encryption: next.encryption,
        audit: next.audit,
        trace: next.trace,
        preset: next.preset,
      });
      if (updated.encryption.enabled && !currentContainer.initialized && password) {
        await initContainer(updated.name, password, updated);
      }
      return updated;
    }
    case "addons.list":
      return listAddons();
    case "addons.apply": {
      const boxName = params?.box ?? params?.name;
      const addonName = params?.addon ?? params?.addonName;
      if (!boxName || !addonName) throw new RpcError("INVALID_ARGUMENT", "box and addon are required");
      return applyAddon(String(boxName), String(addonName));
    }
    case "privileged.status":
      return privilegedStatus();
    case "microvm.status":
      return microVmStatus();
    case "wine.status":
      return wineStatus();
    case "pty.write":
      writePty(String(params?.id ?? ""), String(params?.data ?? ""));
      return { ok: true };
    case "pty.resize":
      resizePty(String(params?.id ?? ""), Number(params?.cols), Number(params?.rows));
      return { ok: true };
    case "pty.close":
      closePty(String(params?.id ?? ""));
      return { ok: true };
    case "snapshots.list": {
      const box = getBox(params?.name);
      return activeIsMicroVm(box.config) ? listMicroVmSnapshots(box.config.name, box.config) : listSnapshots(params?.name);
    }
    case "snapshots.create": {
      const box = getBox(params?.name);
      if (activeIsMicroVm(box.config)) {
        if (box.runtime.status === "running") {
          throw new RpcError("ALREADY_RUNNING", `Stop box "${box.config.name}" before taking a snapshot`);
        }
        return createMicroVmSnapshot(box.config.name, box.config, { note: params?.note });
      }
      return createSnapshot(box.config.name, {
        incremental: params?.incremental,
        native: params?.native,
        reflink: params?.reflink,
        encrypt: params?.encrypt,
        password: params?.password,
        note: params?.note,
      });
    }
    case "snapshots.restore": {
      const box = getBox(params?.name);
      if (activeIsMicroVm(box.config)) {
        if (box.runtime.status === "running") {
          throw new RpcError("ALREADY_RUNNING", `Stop box "${box.config.name}" before restoring a snapshot`);
        }
        const result = restoreMicroVmSnapshot(box.config.name, box.config, params?.id);
        await runTriggers(box.config.name, "recovery", box.config);
        return result;
      }
      const result = restoreSnapshot(box.config.name, params?.id, {
        paths: params?.paths,
        password: params?.password,
      });
      await runTriggers(box.config.name, "recovery", box.config);
      return result;
    }
    case "snapshots.delete": {
      const box = getBox(params?.name);
      if (activeIsMicroVm(box.config)) return deleteMicroVmSnapshot(box.config.name, box.config, params?.id);
      return deleteSnapshot(params?.name, params?.id);
    }
    case "snapshots.listFiles": {
      const box = getBox(params?.name);
      if (activeIsMicroVm(box.config)) {
        const files = await listMicroVmSnapshotFiles(box.config.name, box.config, params?.id);
        return files;
      }
      return listSnapshotFiles(box.config.name, params?.id, params?.password);
    }
    default:
      throw new RpcError("UNKNOWN_METHOD", `Unknown method: ${method}`);
  }
}

export function startServer() {
  const sock = socketPath();
  mkdirSync(dirname(sock), { recursive: true, mode: 0o700 });
  if (existsSync(sock)) {
    try {
      unlinkSync(sock);
    } catch {
      /* ignore */
    }
  }

  const server = net.createServer((socket) => {
    let buffer = "";
    let eventSub: EventSubscription | null = null;
    const ptyIds: string[] = [];
    const writeLine = (obj: unknown) => {
      if (socket.destroyed) return;
      try {
        socket.write(JSON.stringify(obj) + "\n");
      } catch {
        /* ignore */
      }
    };
    const cleanup = () => {
      eventSub?.close();
      eventSub = null;
      for (const id of ptyIds.splice(0)) closePty(id);
    };
    socket.setEncoding("utf8");
    socket.on("data", async (chunk) => {
      buffer += chunk;
      // Guard against clients streaming unbounded bytes without a newline.
      if (buffer.length > 8 * 1024 * 1024) {
        writeLine({ id: 0, error: { code: "BAD_REQUEST", message: "Request buffer too large" } });
        socket.destroy();
        return;
      }
      let idx: number;
      while ((idx = buffer.indexOf("\n")) >= 0) {
        const line = buffer.slice(0, idx).trim();
        buffer = buffer.slice(idx + 1);
        if (!line) continue;
        let req: RpcRequest;
        try {
          req = JSON.parse(line) as RpcRequest;
        } catch {
          writeLine({ id: 0, error: { code: "BAD_JSON", message: "Invalid JSON" } });
          continue;
        }
        if (req.method === "events.subscribe") {
          eventSub?.close();
          eventSub = createEventSubscription(writeLine, (req.params ?? {}) as any);
          writeLine({ id: req.id, result: { subscribed: true } });
          eventSub.start();
          continue;
        }
        if (req.method === "events.setFilter") {
          eventSub?.update((req.params ?? {}) as any);
          writeLine({ id: req.id, result: { updated: true } });
          continue;
        }
        if (req.method === "pty.open") {
          try {
            const pp = (req.params ?? {}) as any;
            const box = getBox(pp.name);
            const res = await createPtySession(box.config.name, box.config, {
              command: pp.command,
              cols: pp.cols,
              rows: pp.rows,
            });
            ptyIds.push(res.id);
            writeLine({ id: req.id, result: res });
            const detach = attachPtyListener(res.id, (ev) => {
              writeLine({ event: "pty", id: res.id, ...ev });
            });
            socket.once("close", detach);
          } catch (error) {
            const err =
              error instanceof RpcError
                ? { code: error.code, message: error.message }
                : { code: "INTERNAL", message: error instanceof Error ? error.message : String(error) };
            writeLine({ id: req.id, error: err });
          }
          continue;
        }
        let response: RpcResponse;
        try {
          const result = await dispatch(req.method, req.params);
          response = { id: req.id, result };
        } catch (error) {
          const err =
            error instanceof RpcError
              ? { code: error.code, message: error.message }
              : { code: "INTERNAL", message: error instanceof Error ? error.message : String(error) };
          response = { id: req.id, error: err };
        }
        writeLine(response);
      }
    });
    socket.on("close", cleanup);
    socket.on("end", () => {
      cleanup();
      try {
        socket.end();
      } catch {
        /* ignore */
      }
    });
    socket.on("error", cleanup);
  });

  server.listen(sock, () => {
    try {
      chmodSync(sock, 0o600);
    } catch {
      /* ignore */
    }
    console.error(`[sandboxd] listening on ${sock}`);
  });

  const shutdown = () => {
    cleanupAllDesktopHosts();
    closeAllPty();
    server.close();
    try {
      unlinkSync(sock);
    } catch {
      /* ignore */
    }
    process.exit(0);
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);

  return server;
}
