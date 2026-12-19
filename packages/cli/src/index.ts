#!/usr/bin/env bun
import { fileURLToPath } from "node:url";
import { ensureDaemon, rpcCall } from "@sandbox/client";
import type {
  BoxInfo,
  ChangesResult,
  CommitResult,
  ConnectionsResult,
  CreateBoxInput,
  ExecResult,
  GuiConfig,
  LogsResult,
  SecurityConfig,
  SnapshotInfo,
} from "@sandbox/shared";

function usage(): never {
  console.log(`Sandbox CLI 0.1.0

Usage:
  sandbox list
  sandbox create <name> [--command <cmd>] [--data-dir <path>] [--net] [--proxy <url>] [--ephemeral] [--readonly]
                 [--no-gui] [--wayland|--no-wayland] [--x11|--no-x11] [--audio|--no-audio]
                 [--gpu|--no-gpu] [--dbus|--no-dbus] [--wayland-only] [--strict] [--no-seccomp]
                 [--audit|--no-audit] [--trace|--no-trace] [--memory MB] [--pids N] [--cpu PERCENT]
  sandbox info <name>
  sandbox update <name> [--description <text>] [--command <cmd>] [--hostname <name>] [--data-dir <path>]
                 [--net|--no-net] [--proxy <url>] [--overlay|--ephemeral|--readonly]
                 [--strict|--compat] [--seccomp|--no-seccomp] [--no-gui] [--wayland-only]
                 [--wayland|--no-wayland] [--x11|--no-x11] [--audio|--no-audio]
                 [--gpu|--no-gpu] [--dbus|--no-dbus] [--audit|--no-audit] [--trace|--no-trace]
                 [--memory MB] [--pids N] [--cpu PERCENT]
  sandbox start <name> [--command <cmd>]
  sandbox stop <name>
  sandbox logs <name> [--lines N] [--clear]
  sandbox exec <name> -- <command...>
  sandbox changes <name>
  sandbox commit <name>
  sandbox connections <name>
  sandbox filegraph <name>
  sandbox trace <name> [--lines N] [--clear]
  sandbox snapshots <name>
  sandbox snapshot create <name>
  sandbox snapshot restore <name> <id>
  sandbox snapshot delete <name> <id>
  sandbox rm <name> [--keep-data]
  sandbox tui
`);
  process.exit(1);
}

function parseFlags(args: string[]) {
  const positional: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--") {
      flags["--"] = args.slice(i + 1).join(" ");
      break;
    }
    if (a.startsWith("--")) {
      const next = args[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        flags[a] = next;
        i++;
      } else {
        flags[a] = true;
      }
    } else {
      positional.push(a);
    }
  }
  return { positional, flags };
}

async function main() {
  const argv = process.argv.slice(2);
  const cmd = argv[0];
  if (!cmd || cmd === "-h" || cmd === "--help") usage();

  await ensureDaemon();
  const { positional, flags } = parseFlags(argv.slice(1));

  switch (cmd) {
    case "list": {
      const boxes = await rpcCall<BoxInfo[]>("boxes.list");
      if (boxes.length === 0) {
        console.log("No sandboxes yet. Create one: sandbox create mybox");
        break;
      }
      console.log("NAME".padEnd(20) + "STATUS".padEnd(10) + "PID".padEnd(8) + "NET".padEnd(6) + "FS".padEnd(10) + "DESCRIPTION");
      for (const b of boxes) {
        console.log(
          b.config.name.padEnd(20) +
            b.runtime.status.padEnd(10) +
            String(b.runtime.pid ?? "-").padEnd(8) +
            (b.config.network.enabled ? "on" : "off").padEnd(6) +
            b.config.filesystem.mode.padEnd(10) +
            b.config.description,
        );
      }
      break;
    }
    case "create": {
      const name = positional[0];
      if (!name) usage();
      let wayland = true;
      let x11 = true;
      let audio = true;
      let gpu = true;
      let dbus = true;
      if (flags["--no-gui"]) {
        wayland = x11 = audio = gpu = dbus = false;
      } else {
        if (flags["--wayland-only"]) x11 = false;
        if (flags["--no-wayland"]) wayland = false;
        if (flags["--wayland"]) wayland = true;
        if (flags["--no-x11"]) x11 = false;
        if (flags["--x11"]) x11 = true;
        if (flags["--no-audio"]) audio = false;
        if (flags["--audio"]) audio = true;
        if (flags["--no-gpu"]) gpu = false;
        if (flags["--gpu"]) gpu = true;
        if (flags["--no-dbus"]) dbus = false;
        if (flags["--dbus"]) dbus = true;
      }
      const gui: Partial<GuiConfig> = {
        enabled: wayland || x11 || audio || gpu || dbus,
        wayland,
        x11,
        audio,
        gpu,
        dbus,
      };
      const security: Partial<SecurityConfig> = {
        seccomp: !flags["--no-seccomp"],
        disableUserns: Boolean(flags["--strict"]),
        dropCaps: true,
      };
      const num = (key: string): number | undefined => {
        const v = flags[key];
        if (typeof v !== "string") return undefined;
        const n = Number(v);
        return Number.isFinite(n) && n > 0 ? n : undefined;
      };
      const input: CreateBoxInput = {
        name,
        command: typeof flags["--command"] === "string" ? flags["--command"] : undefined,
        storagePath: typeof flags["--data-dir"] === "string" ? flags["--data-dir"] : undefined,
        networkEnabled: Boolean(flags["--net"]),
        proxy: typeof flags["--proxy"] === "string" ? flags["--proxy"] : undefined,
        filesystemMode: flags["--ephemeral"] ? "ephemeral" : flags["--readonly"] ? "readonly" : "overlay",
        gui,
        security,
        audit: flags["--no-audit"] ? false : flags["--audit"] ? true : undefined,
        trace: flags["--no-trace"] ? false : flags["--trace"] ? true : undefined,
        limits: {
          memoryMb: num("--memory"),
          pidsMax: num("--pids"),
          cpuPercent: num("--cpu"),
        },
      };
      const box = await rpcCall("boxes.create", { input });
      console.log(`Created sandbox "${name}"`);
      console.log(JSON.stringify(box, null, 2));
      break;
    }
    case "info": {
      const box = await rpcCall<BoxInfo>("boxes.get", { name: positional[0] });
      console.log(JSON.stringify(box, null, 2));
      break;
    }
    case "update": {
      const name = positional[0];
      if (!name) usage();
      const box = await rpcCall<BoxInfo>("boxes.get", { name });
      const patch: Record<string, unknown> = {};
      if (typeof flags["--description"] === "string") patch.description = flags["--description"];
      if (typeof flags["--command"] === "string") patch.command = flags["--command"];
      if (typeof flags["--hostname"] === "string") patch.hostname = flags["--hostname"];
      if (typeof flags["--data-dir"] === "string") patch.storagePath = flags["--data-dir"];
      if (flags["--audit"]) patch.audit = true;
      if (flags["--no-audit"]) patch.audit = false;
      if (flags["--trace"]) patch.trace = true;
      if (flags["--no-trace"]) patch.trace = false;
      if (flags["--net"]) patch.network = { ...box.config.network, enabled: true };
      if (flags["--no-net"]) patch.network = { ...box.config.network, enabled: false };
      if (typeof flags["--proxy"] === "string") {
        patch.network = { ...(patch.network as object ?? box.config.network), proxy: flags["--proxy"] };
      }
      if (flags["--overlay"]) patch.filesystem = { ...box.config.filesystem, mode: "overlay" };
      if (flags["--ephemeral"]) patch.filesystem = { ...box.config.filesystem, mode: "ephemeral" };
      if (flags["--readonly"]) patch.filesystem = { ...box.config.filesystem, mode: "readonly" };
      if (flags["--no-gui"]) {
        patch.gui = { ...box.config.gui, enabled: false, wayland: false, x11: false, audio: false, gpu: false, dbus: false };
      } else {
        const gui = { ...box.config.gui };
        if (flags["--wayland-only"]) gui.x11 = false;
        if (flags["--wayland"]) gui.wayland = true;
        if (flags["--no-wayland"]) gui.wayland = false;
        if (flags["--x11"]) gui.x11 = true;
        if (flags["--no-x11"]) gui.x11 = false;
        if (flags["--audio"]) gui.audio = true;
        if (flags["--no-audio"]) gui.audio = false;
        if (flags["--gpu"]) gui.gpu = true;
        if (flags["--no-gpu"]) gui.gpu = false;
        if (flags["--dbus"]) gui.dbus = true;
        if (flags["--no-dbus"]) gui.dbus = false;
        gui.enabled = gui.wayland || gui.x11 || gui.audio || gui.gpu || gui.dbus;
        if (JSON.stringify(gui) !== JSON.stringify(box.config.gui)) patch.gui = gui;
      }
      const security = { ...box.config.security };
      if (flags["--strict"]) security.disableUserns = true;
      if (flags["--compat"]) security.disableUserns = false;
      if (flags["--seccomp"]) security.seccomp = true;
      if (flags["--no-seccomp"]) security.seccomp = false;
      if (JSON.stringify(security) !== JSON.stringify(box.config.security)) patch.security = security;
      const limits = { ...box.config.limits };
      const setLimit = (flag: string, key: "memoryMb" | "pidsMax" | "cpuPercent") => {
        const v = flags[flag];
        if (typeof v !== "string") return;
        const n = Number(v);
        if (!Number.isFinite(n) || n < 0) throw new Error(`Invalid ${flag}: ${v}`);
        if (n === 0) delete limits[key];
        else limits[key] = n;
      };
      setLimit("--memory", "memoryMb");
      setLimit("--pids", "pidsMax");
      setLimit("--cpu", "cpuPercent");
      if (JSON.stringify(limits) !== JSON.stringify(box.config.limits)) patch.limits = limits;
      if (Object.keys(patch).length === 0) {
        console.log("No changes");
        break;
      }
      const updated = await rpcCall("boxes.update", { name, patch });
      console.log(`Updated sandbox "${name}"`);
      console.log(JSON.stringify(updated, null, 2));
      break;
    }
    case "start": {
      const name = positional[0];
      const res = await rpcCall("boxes.start", {
        name,
        command: typeof flags["--command"] === "string" ? flags["--command"] : undefined,
      });
      console.log(`Started "${name}":`, res);
      break;
    }
    case "stop": {
      const res = await rpcCall("boxes.stop", { name: positional[0] });
      console.log(`Stopped "${positional[0]}":`, res);
      break;
    }
    case "logs": {
      if (flags["--clear"]) {
        await rpcCall("boxes.clearLogs", { name: positional[0] });
        console.log("Logs cleared");
        break;
      }
      const lines = typeof flags["--lines"] === "string" ? Number(flags["--lines"]) : 100;
      const res = await rpcCall<LogsResult>("boxes.logs", { name: positional[0], lines });
      process.stdout.write(res.content);
      break;
    }
    case "exec": {
      const name = positional[0];
      const command = flags["--"];
      if (!name || !command) usage();
      const res = await rpcCall<ExecResult>("boxes.exec", { name, command });
      if (res.stdout) process.stdout.write(res.stdout);
      if (res.stderr) process.stderr.write(res.stderr);
      process.exit(res.exitCode ?? 1);
    }
    case "changes": {
      const name = positional[0];
      if (!name) usage();
      const res = await rpcCall<ChangesResult>("boxes.changes", { name });
      if (res.changes.length === 0) {
        console.log("No changes");
        break;
      }
      for (const c of res.changes) {
        console.log(`${c.action.padEnd(9)} ${String(c.size).padStart(10)}  ${c.path}`);
      }
      console.log(`${res.changes.length} change(s), ${res.totalSize} bytes`);
      break;
    }
    case "connections": {
      const name = positional[0];
      if (!name) usage();
      const res = await rpcCall<ConnectionsResult>("boxes.connections", { name });
      if (!res.running) {
        console.log("Sandbox is not running");
        break;
      }
      if (res.connections.length === 0) {
        console.log("No active connections");
        break;
      }
      for (const c of res.connections) {
        const remote =
          c.state === "LISTEN" || (c.remotePort === 0 && (c.remoteAddress === "0.0.0.0" || c.remoteAddress === "::"))
            ? "-"
            : `${c.remoteHost ? `${c.remoteHost} ` : ""}${c.remoteAddress}:${c.remotePort}`;
        console.log(
          `${c.process}(${c.pid})`.padEnd(22) +
            c.protocol.padEnd(6) +
            `${c.localAddress}:${c.localPort}`.padEnd(26) +
            "-> " +
            remote.padEnd(42) +
            c.state,
        );
      }
      break;
    }
    case "filegraph": {
      const name = positional[0];
      if (!name) usage();
      const res = await rpcCall<import("@sandbox/shared").FileGraphResult>("boxes.filegraph", { name });
      if (res.activities.length === 0) {
        console.log("No file activity recorded");
        break;
      }
      for (const a of res.activities) {
        const chain = a.chain.length > 0 ? a.chain.join(" -> ") : a.process;
        console.log(
          `${chain} (${a.pid})`.padEnd(34) +
            a.action.padEnd(12) +
            a.path +
            (a.oldPath ? ` (from ${a.oldPath})` : "") +
            ` [${a.source}]`,
        );
      }
      break;
    }
    case "trace": {
      const name = positional[0];
      if (!name) usage();
      if (flags["--clear"]) {
        await rpcCall("boxes.clearTrace", { name });
        console.log("Trace log cleared");
        break;
      }
      const lines = typeof flags["--lines"] === "string" ? Number(flags["--lines"]) : 200;
      const res = await rpcCall<import("@sandbox/shared").TraceResult>("boxes.trace", { name, lines });
      if (!res.enabled) console.log(`Tracing is disabled for "${name}" (enable with: sandbox update ${name} --trace)`);
      if (!res.content.trim()) {
        console.log("Trace log is empty");
        break;
      }
      process.stdout.write(res.content);
      break;
    }
    case "commit": {
      const name = positional[0];
      if (!name) usage();
      const res = await rpcCall<CommitResult>("boxes.commit", { name, deleteOnHost: Boolean(flags["--delete"]) });
      console.log(JSON.stringify(res, null, 2));
      break;
    }
    case "snapshots": {
      const name = positional[0];
      if (!name) usage();
      const list = await rpcCall<SnapshotInfo[]>("snapshots.list", { name });
      if (list.length === 0) {
        console.log("No snapshots");
        break;
      }
      for (const s of list) console.log(`${s.id}  ${s.size} bytes  ${s.createdAt}`);
      break;
    }
    case "snapshot": {
      const action = positional[0];
      const name = positional[1];
      const id = positional[2];
      if (!action || !name) usage();
      if (action === "create") {
        console.log(JSON.stringify(await rpcCall("snapshots.create", { name }), null, 2));
      } else if (action === "restore") {
        if (!id) usage();
        console.log(JSON.stringify(await rpcCall("snapshots.restore", { name, id }), null, 2));
      } else if (action === "delete") {
        if (!id) usage();
        console.log(JSON.stringify(await rpcCall("snapshots.delete", { name, id }), null, 2));
      } else usage();
      break;
    }
    case "rm": {
      await rpcCall("boxes.delete", { name: positional[0], purge: !flags["--keep-data"] });
      console.log(`Removed sandbox "${positional[0]}"`);
      break;
    }
    case "tui": {
      const tuiDir = fileURLToPath(new URL("../../tui", import.meta.url));
      await Bun.spawn([process.execPath, "run", "src/index.tsx"], {
        cwd: tuiDir,
        stdio: ["inherit", "inherit", "inherit"],
      }).exited;
      break;
    }
    default:
      usage();
  }
}

main().catch((error) => {
  console.error(error instanceof Error ? error.message : String(error));
  process.exit(1);
});
