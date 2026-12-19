#!/usr/bin/env bun
import { fileURLToPath } from "node:url";
import { ensureDaemon } from "../packages/client/src/index.ts";

const root = fileURLToPath(new URL("..", import.meta.url));
await ensureDaemon();

const tuiDir = fileURLToPath(new URL("../packages/tui", import.meta.url));
const proc = Bun.spawn([process.execPath, "run", "src/index.tsx"], {
  cwd: tuiDir,
  stdio: ["inherit", "inherit", "inherit"],
});
process.exit(await proc.exited);
