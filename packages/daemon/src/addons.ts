import { existsSync, mkdirSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import {
  normalizeProgramsConfig,
  normalizeTriggersConfig,
  type BoxConfig,
  type GuiConfig,
  type NetworkConfig,
  type PrivacyInput,
  type ProgramsInput,
  type SecurityInput,
  type TriggersInput,
} from "@sandbox/shared";
import { configDir } from "./paths";
import { readConfig, RpcError, updateBox } from "./store";

export interface AddonPatch {
  gui?: Partial<GuiConfig>;
  security?: SecurityInput;
  privacy?: PrivacyInput;
  network?: Partial<NetworkConfig>;
  programs?: ProgramsInput;
  triggers?: TriggersInput;
  env?: Record<string, string>;
  audit?: boolean;
  trace?: boolean;
}

export interface AddonManifest {
  name: string;
  description?: string;
  patch: AddonPatch;
}

export interface AddonInfo extends AddonManifest {
  builtin: boolean;
}

const BUILTIN_ADDONS: AddonManifest[] = [
  {
    name: "gpu-dev",
    description: "Enable GPU render nodes and Wayland for development/graphics apps",
    patch: { gui: { enabled: true, gpu: true, wayland: true } },
  },
  {
    name: "browser-compat",
    description: "Compat seccomp + GPU/Wayland/X11/audio/D-Bus + filtered D-Bus (Chromium/Firefox friendly)",
    patch: {
      security: { seccomp: true, seccompMode: "deny", disableUserns: false, dropCaps: true, landlock: { enabled: false } },
      gui: {
        enabled: true,
        wayland: true,
        x11: true,
        audio: true,
        gpu: true,
        dbus: true,
        dbusFilter: true,
        nestedWayland: false,
        clipboard: "host",
        audioPolicy: "full",
        protect: false,
      },
    },
  },
  {
    name: "privacy-hardened",
    description: "Mask secrets, anti-fingerprinting, nested Wayland, private clipboard, filtered D-Bus, pulse-only audio",
    patch: {
      privacy: {
        maskSecrets: true,
        antiFingerprint: true,
        fingerprint: { machineId: true, passwd: true, mac: true, ip: true },
      },
      gui: {
        protect: true,
        nestedWayland: true,
        clipboard: "private",
        dbusFilter: true,
        audioPolicy: "pulse",
        x11: false,
      },
    },
  },
  {
    name: "tracing",
    description: "Enable audit and extended file/network tracing",
    patch: { audit: true, trace: true },
  },
];

function addonsDir(): string {
  return path.join(configDir(), "addons");
}

function normalizeManifest(raw: unknown, file?: string): AddonManifest | null {
  if (!raw || typeof raw !== "object") return null;
  const obj = raw as Record<string, unknown>;
  const name = typeof obj.name === "string" ? obj.name.trim() : "";
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$/.test(name)) return null;
  const patch = obj.patch && typeof obj.patch === "object" ? (obj.patch as AddonPatch) : {};
  if (patch.env && typeof patch.env === "object") {
    const env: Record<string, string> = {};
    for (const [k, v] of Object.entries(patch.env)) {
      if (typeof k === "string" && k && v !== undefined && v !== null) env[k] = String(v);
    }
    patch.env = env;
  }
  return {
    name,
    description: typeof obj.description === "string" ? obj.description : file ? `User addon (${file})` : undefined,
    patch,
  };
}

function loadUserAddons(): AddonManifest[] {
  const dir = addonsDir();
  if (!existsSync(dir)) return [];
  const out: AddonManifest[] = [];
  try {
    for (const file of readdirSync(dir).sort()) {
      if (!file.endsWith(".json")) continue;
      try {
        const raw = JSON.parse(readFileSync(path.join(dir, file), "utf8"));
        const manifest = normalizeManifest(raw, file);
        if (manifest) out.push(manifest);
      } catch {
        /* ignore broken addon file */
      }
    }
  } catch {
    /* ignore */
  }
  return out;
}

export function listAddons(): AddonInfo[] {
  const map = new Map<string, AddonInfo>();
  for (const addon of BUILTIN_ADDONS) map.set(addon.name, { ...addon, builtin: true });
  for (const addon of loadUserAddons()) map.set(addon.name, { ...addon, builtin: false });
  return [...map.values()].sort((a, b) => a.name.localeCompare(b.name));
}

function uniq(values: string[]): string[] {
  return [...new Set(values.map((s) => s.trim()).filter(Boolean))];
}

export function applyAddon(boxName: string, addonName: string): BoxConfig {
  const addon = listAddons().find((a) => a.name === addonName);
  if (!addon) {
    throw new RpcError("NOT_FOUND", `Addon "${addonName}" not found (available: ${listAddons().map((a) => a.name).join(", ")})`);
  }
  const current = readConfig(boxName);
  if (!current) throw new RpcError("NOT_FOUND", `Box "${boxName}" not found`);
  const p = addon.patch;
  const patch: Partial<BoxConfig> = {};
  if (p.gui) patch.gui = { ...current.gui, ...p.gui };
  if (p.security) {
    patch.security = {
      ...current.security,
      ...p.security,
      landlock: {
        ...current.security.landlock,
        ...(p.security.landlock ?? {}),
        network: {
          ...current.security.landlock.network,
          ...(p.security.landlock?.network ?? {}),
        },
      },
    };
  }
  if (p.privacy) {
    patch.privacy = {
      ...current.privacy,
      ...p.privacy,
      fingerprint: { ...current.privacy.fingerprint, ...(p.privacy.fingerprint ?? {}) },
    };
  }
  if (p.network) patch.network = { ...current.network, ...p.network };
  if (p.programs) {
    const merged = normalizeProgramsConfig({
      force: uniq([...current.programs.force, ...(p.programs.force ?? [])]),
      start: uniq([...current.programs.start, ...(p.programs.start ?? [])]),
    });
    patch.programs = merged;
  }
  if (p.triggers) {
    const merged = normalizeTriggersConfig({
      init: uniq([...current.triggers.init, ...(p.triggers.init ?? [])]),
      start: uniq([...current.triggers.start, ...(p.triggers.start ?? [])]),
      stop: uniq([...current.triggers.stop, ...(p.triggers.stop ?? [])]),
      exit: uniq([...current.triggers.exit, ...(p.triggers.exit ?? [])]),
      recovery: uniq([...current.triggers.recovery, ...(p.triggers.recovery ?? [])]),
      timeoutMs: p.triggers.timeoutMs ?? current.triggers.timeoutMs,
    });
    patch.triggers = merged;
  }
  if (p.env) patch.env = { ...current.env, ...p.env };
  if (p.audit !== undefined) patch.audit = p.audit;
  if (p.trace !== undefined) patch.trace = p.trace;
  return updateBox(boxName, patch);
}
