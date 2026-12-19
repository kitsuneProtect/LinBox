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
import {
  commitChanges,
  createSnapshot,
  deleteSnapshot,
  listChanges,
  listSnapshots,
  restoreSnapshot,
} from "./changes";
import { listConnections } from "./network";
import { listProcesses } from "./processes";
import { clearTrace, fileGraph, readTrace, traceConnections } from "./audit";
import { clearDnsStats } from "./dns";

async function dispatch(method: string, params: any): Promise<unknown> {
  switch (method) {
    case "ping":
      return { pong: true, pid: process.pid, version: "0.1.0" };
    case "boxes.list":
      return listBoxes();
    case "boxes.get":
      return getBox(params?.name);
    case "boxes.create":
      return createBox(params?.input);
    case "boxes.update":
      return updateBox(params?.name, (params?.patch ?? {}) as Partial<BoxConfig>);
    case "boxes.delete": {
      const box = getBox(params?.name);
      if (box.runtime.status === "running" && box.runtime.pid) {
        try {
          await stopBox(params.name);
        } catch {
          /* best effort */
        }
      }
      deleteBox(params?.name, params?.purge !== false);
      clearDnsStats(params.name);
      return { deleted: true };
    }
    case "boxes.start": {
      const box = getBox(params?.name);
      return startBox(params.name, box.config, params?.command);
    }
    case "boxes.stop":
      return stopBox(params?.name);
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
      return spawnInBox(params.name, box.config, params.command);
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
      return listChanges(box.config);
    }
    case "boxes.commit": {
      const box = getBox(params?.name);
      return commitChanges(box.config, params?.paths, params?.deleteOnHost !== false);
    }
    case "snapshots.list":
      return listSnapshots(params?.name);
    case "snapshots.create":
      return createSnapshot(params?.name);
    case "snapshots.restore":
      return restoreSnapshot(params?.name, params?.id);
    case "snapshots.delete":
      return deleteSnapshot(params?.name, params?.id);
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
    socket.setEncoding("utf8");
    socket.on("data", async (chunk) => {
      buffer += chunk;
      let idx: number;
      while ((idx = buffer.indexOf("\n")) >= 0) {
        const line = buffer.slice(0, idx).trim();
        buffer = buffer.slice(idx + 1);
        if (!line) continue;
        let req: RpcRequest;
        try {
          req = JSON.parse(line) as RpcRequest;
        } catch {
          socket.write(JSON.stringify({ id: 0, error: { code: "BAD_JSON", message: "Invalid JSON" } }) + "\n");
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
        socket.write(JSON.stringify(response) + "\n");
      }
    });
    socket.on("error", () => {});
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
