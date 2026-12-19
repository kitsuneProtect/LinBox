import { mkdirSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";

export interface CopyResult {
  ok: boolean;
  method: string;
  fallbackPath?: string;
}

async function pipeTo(cmd: string[], text: string): Promise<boolean> {
  try {
    const proc = Bun.spawn(cmd, {
      stdin: "pipe",
      stdout: "ignore",
      stderr: "ignore",
    });
    proc.stdin.write(text);
    await proc.stdin.end();
    const code = await proc.exited;
    return code === 0;
  } catch {
    return false;
  }
}

/**
 * Copy text to the system clipboard:
 *  1. wl-copy (Wayland)
 *  2. xclip (X11)
 *  3. OSC 52 via the OpenTUI renderer
 *  4. fallback: write to ~/.local/share/sandbox/clipboard.txt
 */
export async function copyToClipboard(
  text: string,
  osc52: (text: string) => boolean,
): Promise<CopyResult> {
  if (!text) return { ok: false, method: "empty" };

  if (process.env.WAYLAND_DISPLAY && Bun.which("wl-copy")) {
    if (await pipeTo(["wl-copy"], text)) return { ok: true, method: "wl-copy" };
  }
  if (process.env.DISPLAY && Bun.which("xclip")) {
    if (await pipeTo(["xclip", "-selection", "clipboard"], text)) return { ok: true, method: "xclip" };
  }
  try {
    if (osc52(text)) return { ok: true, method: "OSC 52" };
  } catch {
    /* ignore */
  }

  try {
    const dir = path.join(process.env.XDG_DATA_HOME ?? path.join(os.homedir(), ".local", "share"), "sandbox");
    mkdirSync(dir, { recursive: true });
    const file = path.join(dir, "clipboard.txt");
    writeFileSync(file, text);
    return { ok: false, method: "file", fallbackPath: file };
  } catch {
    return { ok: false, method: "none" };
  }
}
