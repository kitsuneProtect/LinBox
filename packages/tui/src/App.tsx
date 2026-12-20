import { createEffect, createMemo, createSignal, For, onCleanup, onMount, Show } from "solid-js";
import { useKeyboard, usePaste, useRenderer, useTerminalDimensions } from "@opentui/solid";
import { ensureDaemon, openEventStream, openPtyStream, rpcCall, type EventStream, type PtyStream } from "@sandbox/client";
import type {
  BoxConfig,
  BoxInfo,
  ChangeEntry,
  ClipboardPolicy,
  ChangesResult,
  CommandLineRule,
  CommitResult,
  ConnectionEntry,
  ConnectionsResult,
  ContainerStatus,
  EventFilter,
  FileActivity,
  FileGraphResult,
  FilesystemMode,
  GuiConfig,
  IsolationBackend,
  LandlockAccess,
  LogsResult,
  NetworkRule,
  PortForward,
  NetworkBackend,
  NetworkMode,
  ProcessNode,
  ProcessesResult,
  PresetDefinition,
  ProxyMode,
  PtyEvent,
  SeccompMode,
  SnapshotFileEntry,
  SnapshotInfo,
  TickEvent,
} from "@sandbox/shared";
import { theme, statusColor, statusDot } from "./theme";
import { copyToClipboard } from "./clipboard";
import { PRESET_NAMES, PRESET_TRAIT_COLUMNS, PRESETS, resolvePresetName } from "@sandbox/shared";
import { buildConnectionGraph, buildFileGraph } from "./graph";
import { TerminalScreen, type TermSnapshot } from "./terminal";

type View =
  | "main"
  | "new"
  | "edit"
  | "logs"
  | "run"
  | "help"
  | "presets"
  | "confirm-delete"
  | "snapshots"
  | "snapshot-files"
  | "password"
  | "terminal"
  | "search";
type PreviewTab = "log" | "files" | "net";
const PREVIEW_TABS: PreviewTab[] = ["log", "files", "net"];
const SIDEBAR_WIDTH = 40;

const FS_MODES: FilesystemMode[] = ["overlay", "ephemeral", "readonly"];
const NET_MODES: NetworkMode[] = ["isolated", "host", "managed"];
const NET_BACKENDS: NetworkBackend[] = ["auto", "pasta", "slirp4netns", "veth"];
const PROXY_MODES: ProxyMode[] = ["off", "env", "transparent", "both"];
const SECCOMP_MODES: SeccompMode[] = ["deny", "allowlist"];
const CLIPBOARD_POLICIES: ClipboardPolicy[] = ["host", "private", "none"];
const ISOLATION_BACKENDS: IsolationBackend[] = ["namespace", "microvm"];
const DNS_MODES = ["any", "allow", "deny"] as const;
const LANDLOCK_MODES = ["denylist", "allowlist"] as const;
const LANDLOCK_ACCESS_LEVELS: LandlockAccess[] = ["read", "write", "full"];
const INCOMING_MODES = ["deny", "allow"] as const;
const FORM_FIELDS = [
  "name", "description", "command", "hostname", "workingDir", "dataDir", "ramDisk",
  "encrypt", "autoLock", "encryptSnapshots", "rootProtection", "filesystem", "preset",
  "network", "netMode", "netBackend", "proxy", "proxyMode",
  "dnsEnabled", "dnsMode", "dnsAllow", "dnsDeny", "dnsServers",
  "rules", "ports", "staticIp", "staticMac", "incoming",
  "wayland", "x11", "audio", "gpu", "dbus", "dbusFilter", "dbusAllow", "dbusDeny",
  "nestedWayland", "clipboard", "pulseOnly", "protect",
  "security", "seccomp", "seccompMode", "dropCaps", "confidential",
  "landlock", "landlockMode", "landlockAllow", "landlockDeny", "landlockAccess",
  "landlockNet", "landlockConnectPorts", "landlockBindPorts",
  "maskSecrets", "maskPaths", "antiFingerprint", "fpMachineId", "fpPasswd", "fpMac", "fpIp",
  "triggerInit", "triggerStart", "triggerStop", "triggerExit", "triggerRecovery", "triggerTimeout",
  "programForce", "programStart", "cmdlineRules", "privileged", "privUid", "privGid",
  "isolationBackend", "vmCpus", "vmMemory", "vmDisk", "vmKernel",
  "audit", "trace",
  "memory", "pids", "cpu", "processMemory", "memoryHigh", "swapMax",
  "cpuWeight", "ioWeight", "ioMax", "cpusetCpus", "cpusetMems",
] as const;
type FormField = (typeof FORM_FIELDS)[number];
const EDIT_FIELDS = [
  "description", "command", "hostname", "workingDir", "dataDir", "ramDisk",
  "encrypt", "autoLock", "encryptSnapshots", "rootProtection", "filesystem", "preset",
  "network", "netMode", "netBackend", "proxy", "proxyMode",
  "dnsEnabled", "dnsMode", "dnsAllow", "dnsDeny", "dnsServers",
  "rules", "ports", "staticIp", "staticMac", "incoming",
  "wayland", "x11", "audio", "gpu", "dbus", "dbusFilter", "dbusAllow", "dbusDeny",
  "nestedWayland", "clipboard", "pulseOnly", "protect",
  "security", "seccomp", "seccompMode", "dropCaps", "confidential",
  "landlock", "landlockMode", "landlockAllow", "landlockDeny", "landlockAccess",
  "landlockNet", "landlockConnectPorts", "landlockBindPorts",
  "maskSecrets", "maskPaths", "antiFingerprint", "fpMachineId", "fpPasswd", "fpMac", "fpIp",
  "triggerInit", "triggerStart", "triggerStop", "triggerExit", "triggerRecovery", "triggerTimeout",
  "programForce", "programStart", "cmdlineRules", "privileged", "privUid", "privGid",
  "isolationBackend", "vmCpus", "vmMemory", "vmDisk", "vmKernel",
  "audit", "trace",
  "memory", "pids", "cpu", "processMemory", "memoryHigh", "swapMax",
  "cpuWeight", "ioWeight", "ioMax", "cpusetCpus", "cpusetMems",
] as const;
type EditField = (typeof EDIT_FIELDS)[number];

function presetComparisonCopyText(): string {
  const yesNo = (v: boolean) => (v ? "YES" : "NO");
  const nameW = Math.max(16, ...PRESETS.map((p) => p.name.length));
  const labelW = Math.max(22, ...PRESETS.map((p) => p.label.length));
  const cols = PRESET_TRAIT_COLUMNS.map((c) => Math.max(c.label.length, 5));
  const lines: string[] = [];
  lines.push("Box preset comparison:");
  lines.push("");
  const header =
    "  " +
    "Preset".padEnd(nameW) +
    "  " +
    "Label".padEnd(labelW) +
    "  " +
    PRESET_TRAIT_COLUMNS.map((c, i) => c.label.padEnd(cols[i])).join("  ");
  lines.push(header);
  lines.push("  " + "─".repeat(header.length - 2));
  for (const p of PRESETS) {
    lines.push(
      "  " +
        p.name.padEnd(nameW) +
        "  " +
        p.label.padEnd(labelW) +
        "  " +
        PRESET_TRAIT_COLUMNS.map((c, i) => yesNo(Boolean(p.traits[c.key])).padEnd(cols[i])).join("  "),
    );
  }
  lines.push("");
  lines.push("Traits:");
  for (const c of PRESET_TRAIT_COLUMNS) lines.push(`  ${c.label}: ${c.short}`);
  lines.push("");
  lines.push("Presets:");
  for (const p of PRESETS) {
    lines.push(`  ${p.name} — ${p.label}: ${p.description}${p.requiresPassword ? " [requires password]" : ""}`);
  }
  lines.push("");
  lines.push("Apply: sandbox create <name> --preset <preset> | sandbox update <name> --preset <preset>");
  return lines.join("\n");
}
const PRESET_COMPARISON_TEXT = presetComparisonCopyText();

function truncate(s: string, max: number): string {
  if (s.length <= max) return s;
  return s.slice(0, Math.max(0, max - 1)) + "…";
}

const EDIT_TOGGLES = [
  "ramDisk", "encrypt", "autoLock", "encryptSnapshots", "rootProtection", "filesystem", "preset",
  "network", "netMode", "netBackend", "proxyMode", "dnsEnabled", "dnsMode", "incoming",
  "wayland", "x11", "audio", "gpu", "dbus", "dbusFilter", "nestedWayland", "clipboard", "pulseOnly", "protect",
  "security", "seccomp", "seccompMode", "dropCaps", "confidential",
  "landlock", "landlockMode", "landlockAccess", "landlockNet",
  "maskSecrets", "antiFingerprint", "fpMachineId", "fpPasswd", "fpMac", "fpIp",
  "privileged", "isolationBackend", "audit", "trace",
] as const;
const NEW_TOGGLES = [
  "ramDisk", "encrypt", "autoLock", "encryptSnapshots", "rootProtection", "filesystem", "preset",
  "network", "netMode", "netBackend", "proxyMode", "dnsEnabled", "dnsMode", "incoming",
  "wayland", "x11", "audio", "gpu", "dbus", "dbusFilter", "nestedWayland", "clipboard", "pulseOnly", "protect",
  "security", "seccomp", "seccompMode", "dropCaps", "confidential",
  "landlock", "landlockMode", "landlockAccess", "landlockNet",
  "maskSecrets", "antiFingerprint", "fpMachineId", "fpPasswd", "fpMac", "fpIp",
  "privileged", "isolationBackend", "audit", "trace",
] as const;

type GroupId = "network" | "gui" | "protect" | "hardening" | "privacy" | "triggers" | "programs" | "privileged" | "isolation" | "audit" | "limits";
type GroupKey = `group:${GroupId}`;
type AllFormField = FormField | EditField;
type FormNode = AllFormField | GroupKey;
type FormRowId = AllFormField | GroupKey;
interface VisibleFormRow {
  id: FormRowId;
  depth: number;
}

const GROUP_LABELS: Record<GroupId, string> = {
  network: "Network",
  gui: "Desktop",
  protect: "Protect",
  hardening: "Hardening",
  privacy: "Privacy",
  triggers: "Triggers",
  programs: "Programs",
  privileged: "Privileged",
  isolation: "Isolation",
  audit: "Audit",
  limits: "Limits",
};

const GROUP_CHILDREN: Record<GroupId, FormNode[]> = {
  network: [
    "network", "netMode", "netBackend", "proxy", "proxyMode",
    "dnsEnabled", "dnsMode", "dnsAllow", "dnsDeny", "dnsServers",
    "rules", "ports", "staticIp", "staticMac", "incoming",
  ],
  gui: ["wayland", "x11", "audio", "gpu", "dbus"],
  protect: ["protect", "dbusFilter", "dbusAllow", "dbusDeny", "nestedWayland", "clipboard", "pulseOnly"],
  hardening: [
    "security", "seccomp", "seccompMode", "dropCaps", "confidential",
    "landlock", "landlockMode", "landlockAllow", "landlockDeny", "landlockAccess",
    "landlockNet", "landlockConnectPorts", "landlockBindPorts",
  ],
  privacy: ["maskSecrets", "maskPaths", "antiFingerprint", "fpMachineId", "fpPasswd", "fpMac", "fpIp"],
  triggers: ["triggerInit", "triggerStart", "triggerStop", "triggerExit", "triggerRecovery", "triggerTimeout"],
  programs: ["programForce", "programStart", "cmdlineRules"],
  privileged: ["privileged", "privUid", "privGid"],
  isolation: ["isolationBackend", "vmCpus", "vmMemory", "vmDisk", "vmKernel"],
  audit: ["audit", "trace"],
  limits: [
    "memory", "pids", "cpu", "processMemory", "memoryHigh", "swapMax",
    "cpuWeight", "ioWeight", "ioMax", "cpusetCpus", "cpusetMems",
  ],
};

const NEW_TREE: FormNode[] = [
  "name", "description", "command", "hostname", "workingDir", "dataDir", "ramDisk",
  "encrypt", "autoLock", "encryptSnapshots", "rootProtection", "filesystem", "preset",
  "group:network", "group:gui", "group:protect", "group:hardening", "group:privacy",
  "group:triggers", "group:programs", "group:privileged", "group:isolation", "group:limits", "group:audit",
];

const EDIT_TREE: FormNode[] = [
  "description", "command", "hostname", "workingDir", "dataDir", "ramDisk",
  "encrypt", "autoLock", "encryptSnapshots", "rootProtection", "filesystem", "preset",
  "group:network", "group:gui", "group:protect", "group:hardening", "group:privacy",
  "group:triggers", "group:programs", "group:privileged", "group:isolation", "group:limits", "group:audit",
];

function isGroupKey(id: string): id is GroupKey {
  return id.startsWith("group:");
}

function groupIdFromKey(key: GroupKey): GroupId {
  return key.slice(6) as GroupId;
}

function visibleFormRows(tree: FormNode[], expanded: Set<GroupId>): VisibleFormRow[] {
  const out: VisibleFormRow[] = [];
  const walk = (nodes: FormNode[], depth: number) => {
    for (const node of nodes) {
      out.push({ id: node, depth });
      if (isGroupKey(node)) {
        const gid = groupIdFromKey(node);
        if (expanded.has(gid)) walk(GROUP_CHILDREN[gid], depth + 1);
      }
    }
  };
  walk(tree, 0);
  return out;
}

interface SearchableField {
  id: AllFormField;
  depth: number;
  groups: GroupId[];
}

function allFormFields(tree: FormNode[]): SearchableField[] {
  const out: SearchableField[] = [];
  const walk = (nodes: FormNode[], depth: number, groups: GroupId[]) => {
    for (const node of nodes) {
      if (isGroupKey(node)) {
        const gid = groupIdFromKey(node);
        walk(GROUP_CHILDREN[gid], depth + 1, [...groups, gid]);
      } else {
        out.push({ id: node, depth, groups });
      }
    }
  };
  walk(tree, 0, []);
  return out;
}

function splitCmdList(value: string): string[] {
  return value
    .split(" ;; ")
    .map((s) => s.trim())
    .filter(Boolean);
}

function joinCmdList(values: string[] | undefined): string {
  return (values ?? []).join(" ;; ");
}

function formatCmdlineRules(rules: CommandLineRule[] | undefined): string {
  return (rules ?? [])
    .map((r) => {
      const parts = [`exe=${r.exe}`, `action=${r.action}`];
      if (r.args) parts.push(`args=${r.args}`);
      if (r.match) parts.push(`match=${r.match}`);
      if (r.at === "start") parts.push("at=start");
      if (r.ifArg) parts.push(`ifArg=${r.ifArg}`);
      if (r.skipArg) parts.push(`skipArg=${r.skipArg}`);
      if (r.ifParent) parts.push(`ifParent=${r.ifParent}`);
      if (r.skipParent) parts.push(`skipParent=${r.skipParent}`);
      if (r.ifEmpty) parts.push("ifEmpty=1");
      if (r.ifNotEmpty) parts.push("ifNotEmpty=1");
      if (r.order !== undefined && r.order !== 100) parts.push(`order=${r.order}`);
      return parts.join(";");
    })
    .join("\n");
}

function parseCmdlineRulesField(value: string): CommandLineRule[] {
  const out: CommandLineRule[] = [];
  const lines = value.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  for (let li = 0; li < lines.length; li++) {
    const line = lines[li];
    if (line.startsWith("{") || line.startsWith("[")) {
      try {
        const parsed = JSON.parse(line);
        out.push(...(Array.isArray(parsed) ? parsed : [parsed]));
        continue;
      } catch (error) {
        throw new Error(`Command-line rules line ${li + 1}: ${error instanceof Error ? error.message : String(error)}`);
      }
    }
    const rule: Record<string, unknown> = { action: "add" };
    for (const part of line.split(";")) {
      if (!part.trim()) continue;
      const eq = part.indexOf("=");
      if (eq < 0) throw new Error(`Command-line rules line ${li + 1}: expected key=value`);
      const key = part.slice(0, eq).trim();
      const val = part.slice(eq + 1);
      const bool = /^(1|true|yes|y|on)$/i.test(val);
      switch (key) {
        case "exe": rule.exe = val; break;
        case "action":
          if (!["add", "remove", "replace", "set", "clear"].includes(val)) throw new Error(`Command-line rules line ${li + 1}: invalid action ${val}`);
          rule.action = val; break;
        case "args": rule.args = val; break;
        case "match": rule.match = val; break;
        case "at":
          if (val !== "start" && val !== "end") throw new Error(`Command-line rules line ${li + 1}: invalid at ${val}`);
          rule.at = val; break;
        case "ifArg": rule.ifArg = val; break;
        case "skipArg": rule.skipArg = val; break;
        case "ifParent": rule.ifParent = val; break;
        case "skipParent": rule.skipParent = val; break;
        case "ifEmpty": rule.ifEmpty = bool; break;
        case "ifNotEmpty": rule.ifNotEmpty = bool; break;
        case "order": rule.order = Number(val); break;
        case "id": rule.id = val; break;
        case "disabled": rule.disabled = bool; break;
        default: throw new Error(`Command-line rules line ${li + 1}: unknown field ${key}`);
      }
    }
    if (!rule.exe) throw new Error(`Command-line rules line ${li + 1}: exe=... is required`);
    out.push(rule as unknown as CommandLineRule);
  }
  return out;
}

const FIELD_LABELS: Partial<Record<AllFormField, string>> = {
  name: "Name",
  description: "Description",
  command: "Command",
  hostname: "Hostname",
  workingDir: "Work dir",
  dataDir: "Data dir",
  ramDisk: "RAM disk",
  encrypt: "Encrypt",
  autoLock: "Auto-lock",
  encryptSnapshots: "Encrypt snapshots",
  rootProtection: "Root protection",
  filesystem: "Filesystem",
  preset: "Preset",
  network: "Network",
  netMode: "Net mode",
  netBackend: "Net backend",
  proxy: "Proxy",
  proxyMode: "Proxy mode",
  dnsEnabled: "DNS enabled",
  dnsMode: "DNS mode",
  dnsAllow: "DNS allow",
  dnsDeny: "DNS deny",
  dnsServers: "DNS servers",
  rules: "Firewall rules",
  ports: "Port forwards",
  staticIp: "Static IP",
  staticMac: "Static MAC",
  incoming: "Incoming",
  wayland: "Wayland",
  x11: "X11",
  audio: "Audio",
  gpu: "GPU",
  dbus: "D-Bus",
  protect: "Portal deny",
  dbusFilter: "D-Bus filter",
  dbusAllow: "D-Bus allow",
  dbusDeny: "D-Bus deny",
  nestedWayland: "Nested WL",
  clipboard: "Clipboard",
  pulseOnly: "Pulse only",
  security: "Strict",
  seccomp: "Seccomp",
  seccompMode: "Seccomp mode",
  dropCaps: "Drop caps",
  confidential: "Confidential",
  landlock: "Landlock",
  landlockMode: "Landlock mode",
  landlockAllow: "Landlock allow",
  landlockDeny: "Landlock deny",
  landlockAccess: "Landlock access",
  landlockNet: "Landlock net",
  landlockConnectPorts: "Landlock connect ports",
  landlockBindPorts: "Landlock bind ports",
  maskSecrets: "Mask secrets",
  maskPaths: "Mask paths",
  antiFingerprint: "Anti-fingerprint",
  fpMachineId: "FP machine-id",
  fpPasswd: "FP passwd",
  fpMac: "FP MAC",
  fpIp: "FP IP",
  triggerInit: "Trigger init",
  triggerStart: "Trigger start",
  triggerStop: "Trigger stop",
  triggerExit: "Trigger exit",
  triggerRecovery: "Trigger recovery",
  triggerTimeout: "Trigger timeout ms",
  programForce: "Force programs",
  programStart: "Start programs",
  cmdlineRules: "Command-line rules",
  privileged: "Privileged mode",
  privUid: "Privileged UID",
  privGid: "Privileged GID",
  isolationBackend: "Isolation backend",
  vmCpus: "VM vCPUs",
  vmMemory: "VM memory MB",
  vmDisk: "VM disk MB",
  vmKernel: "VM kernel",
  audit: "Audit",
  trace: "Trace",
  memory: "Memory MB",
  pids: "PIDs max",
  cpu: "CPU %",
  processMemory: "Process memory MB",
  memoryHigh: "Memory high MB",
  swapMax: "Swap max MB",
  cpuWeight: "CPU weight",
  ioWeight: "IO weight",
  ioMax: "IO max",
  cpusetCpus: "CPUs",
  cpusetMems: "Memory nodes",
};

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
}

function splitCsvList(value: string): string[] {
  return value
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

function formatCsvList(values: string[] | undefined): string {
  return (values ?? []).join(", ");
}

function parseRulesField(value: string): NetworkRule[] {
  const rules: NetworkRule[] = [];
  for (const raw of value.split(";")) {
    const spec = raw.trim();
    if (!spec) continue;
    const parts = spec.split(/\s+/);
    const action = parts[0];
    if (action !== "allow" && action !== "deny") throw new Error(`Rules: "${spec}" — ожидается allow|deny CIDR [PORT] [PROTO]`);
    if (parts.length < 2) throw new Error(`Rules: "${spec}" — ожидается allow|deny CIDR [PORT] [PROTO]`);
    const cidr = parts[1] === "*" || parts[1] === "any" ? undefined : parts[1];
    const portRaw = parts[2] && parts[2] !== "*" ? parts[2] : undefined;
    const protoRaw = parts[3] ?? "any";
    if (!["tcp", "udp", "icmp", "any"].includes(protoRaw)) throw new Error(`Rules: неверный протокол "${protoRaw}" в "${spec}"`);
    rules.push({ action, cidr, port: portRaw, protocol: protoRaw as NetworkRule["protocol"] });
  }
  return rules;
}

function formatRulesField(rules: NetworkRule[] | undefined): string {
  return (rules ?? [])
    .map((r) => `${r.action} ${r.cidr ?? "*"} ${r.port ?? "*"} ${r.protocol ?? "any"}`)
    .join("; ");
}

function parsePortsField(value: string): PortForward[] {
  const ports: PortForward[] = [];
  for (const raw of value.split(",")) {
    let spec = raw.trim();
    if (!spec) continue;
    let protocol: "tcp" | "udp" = "tcp";
    const slash = spec.lastIndexOf("/");
    if (slash >= 0) {
      const p = spec.slice(slash + 1).toLowerCase();
      if (p !== "tcp" && p !== "udp") throw new Error(`Ports: неверный протокол в "${raw}"`);
      protocol = p;
      spec = spec.slice(0, slash);
    }
    let hostAddress: string | undefined;
    const at = spec.lastIndexOf("@");
    if (at >= 0) {
      hostAddress = spec.slice(0, at);
      spec = spec.slice(at + 1);
    }
    const m = /^(\d+):(\d+)$/.exec(spec);
    if (!m) throw new Error(`Ports: "${raw}" — ожидается host:guest[/tcp|udp]`);
    const host = Number(m[1]);
    const guest = Number(m[2]);
    if (!Number.isInteger(host) || host < 1 || host > 65535 || !Number.isInteger(guest) || guest < 1 || guest > 65535) {
      throw new Error(`Ports: "${raw}" — порт 1..65535`);
    }
    ports.push({ host, guest, protocol, hostAddress });
  }
  return ports;
}

function formatPortsField(ports: PortForward[] | undefined): string {
  return (ports ?? [])
    .map((p) => `${p.hostAddress ? `${p.hostAddress}@` : ""}${p.host}:${p.guest}${p.protocol === "udp" ? "/udp" : ""}`)
    .join(", ");
}

function parsePortListField(value: string, label: string): number[] {
  const out: number[] = [];
  for (const raw of value.split(",")) {
    const s = raw.trim();
    if (!s) continue;
    const n = Number(s);
    if (!Number.isInteger(n) || n < 0 || n > 65535) throw new Error(`${label}: порт 0..65535`);
    if (!out.includes(n)) out.push(n);
  }
  return out;
}

function parseNonNegField(value: string, label: string): number | undefined {
  const v = value.trim();
  if (v === "") return undefined;
  if (!/^\d+$/.test(v)) throw new Error(`${label}: целое число >= 0 или пусто`);
  return Number(v);
}

function parseWeightField(value: string, label: string): number | undefined {
  const v = value.trim();
  if (v === "") return undefined;
  if (!/^\d+$/.test(v)) throw new Error(`${label}: целое число 1..10000 или пусто`);
  const n = Number(v);
  if (n < 1 || n > 10000) throw new Error(`${label}: целое число 1..10000`);
  return n;
}

function parseTriggerTimeoutField(value: string): number {
  const v = value.trim();
  if (!/^\d+$/.test(v)) throw new Error("Trigger timeout: целое число 100..120000 мс");
  const n = Number(v);
  if (n < 100 || n > 120000) throw new Error("Trigger timeout: 100..120000 мс");
  return n;
}

function formatLimitsSummary(v: Record<string, string>): string {
  const parts = [
    v.memory?.trim() ? `mem:${v.memory.trim()}MB` : null,
    v.processMemory?.trim() ? `proc:${v.processMemory.trim()}MB` : null,
    v.memoryHigh?.trim() ? `high:${v.memoryHigh.trim()}MB` : null,
    v.swapMax?.trim() ? `swap:${v.swapMax.trim()}MB` : null,
    v.pids?.trim() ? `pids:${v.pids.trim()}` : null,
    v.cpu?.trim() ? `cpu:${v.cpu.trim()}%` : null,
    v.cpuWeight?.trim() ? `cw:${v.cpuWeight.trim()}` : null,
    v.ioWeight?.trim() ? `iow:${v.ioWeight.trim()}` : null,
    v.ioMax?.trim() ? "io.max" : null,
    v.cpusetCpus?.trim() ? `cpus:${v.cpusetCpus.trim()}` : null,
    v.cpusetMems?.trim() ? `mems:${v.cpusetMems.trim()}` : null,
  ].filter(Boolean);
  return parts.length ? parts.join(" · ") : "unlimited";
}

interface ProcessRow {
  prefix: string;
  name: string;
  uid: number;
}

function flattenProcessTree(nodes: ProcessNode[], maxWidth: number): ProcessRow[] {
  const rows: ProcessRow[] = [];
  const walk = (list: ProcessNode[], guides: boolean[]) => {
    list.forEach((node, idx) => {
      const last = idx === list.length - 1;
      const guide = guides.map((more) => (more ? "│  " : "   ")).join("");
      const prefix = `${guide}${last ? "└─" : "├─"}`;
      const uidText = `uid ${node.uid}`;
      const nameWidth = Math.max(4, maxWidth - prefix.length - 2 - uidText.length);
      rows.push({ prefix, name: truncate(node.name, nameWidth), uid: node.uid });
      if (node.children.length > 0) walk(node.children, [...guides, !last]);
    });
  };
  walk(nodes, []);
  return rows;
}

function terminalKeySequence(key: any): string {
  const name = String(key.name ?? "");
  if (key.ctrl) {
    if (name.length === 1 && name >= "a" && name <= "z") return String.fromCharCode(name.charCodeAt(0) - 96);
    if (name === "space" || name === " ") return "\x00";
    if (name === "[") return "\x1b";
    if (name === "\\") return "\x1c";
    if (name === "^") return "\x1e";
    if (name === "_") return "\x1f";
    if (name === "backspace") return "\x08";
  }
  const map: Record<string, string> = {
    return: "\r",
    enter: "\r",
    backspace: "\x7f",
    escape: "\x1b",
    tab: "\t",
    space: " ",
    up: "\x1b[A",
    down: "\x1b[B",
    right: "\x1b[C",
    left: "\x1b[D",
    home: "\x1b[H",
    end: "\x1b[F",
    delete: "\x1b[3~",
    pageup: "\x1b[5~",
    pagedown: "\x1b[6~",
    insert: "\x1b[2~",
    f1: "\x1bOP",
    f2: "\x1bOQ",
    f3: "\x1bOR",
    f4: "\x1bOS",
    f5: "\x1b[15~",
    f6: "\x1b[17~",
    f7: "\x1b[18~",
    f8: "\x1b[19~",
    f9: "\x1b[20~",
    f11: "\x1b[23~",
    f12: "\x1b[24~",
  };
  if (map[name]) return (key.meta ? "\x1b" : "") + map[name];
  if (key.meta && key.sequence) return "\x1b" + key.sequence;
  if (key.sequence && key.sequence.length > 0 && !key.ctrl) return key.sequence;
  return "";
}

export function App() {
  const dimensions = useTerminalDimensions();
  const renderer = useRenderer();
  const [boxes, setBoxes] = createSignal<BoxInfo[]>([]);
  const [processTrees, setProcessTrees] = createSignal<Record<string, ProcessNode[]>>({});
  const [selected, setSelected] = createSignal(0);
  const [view, setView] = createSignal<View>("main");
  const [logs, setLogs] = createSignal("");
  const [logScroll, setLogScroll] = createSignal(0);
  const [previewLogScroll, setPreviewLogScroll] = createSignal(0);
  const [previewTab, setPreviewTab] = createSignal<PreviewTab>("log");
  const [previewRows, setPreviewRows] = createSignal(8);
  const [toast, setToast] = createSignal<{ kind: "info" | "error" | "success"; text: string } | null>(null);
  const [lastError, setLastError] = createSignal("");
  const [connected, setConnected] = createSignal(false);
  const [busy, setBusy] = createSignal(false);

  // new-box form
  const [field, setField] = createSignal<FormRowId>("name");
  const [fExpanded, setFExpanded] = createSignal<Set<GroupId>>(new Set());
  const [fName, setFName] = createSignal("");
  const [fDesc, setFDesc] = createSignal("");
  const [fCommand, setFCommand] = createSignal("/bin/sh -c 'echo Sandbox ready; id; pwd; exec sleep 3600'");
  const [fHostname, setFHostname] = createSignal("");
  const [fWorkingDir, setFWorkingDir] = createSignal("");
  const [fDataDir, setFDataDir] = createSignal("");
  const [fRamDisk, setFRamDisk] = createSignal(false);
  const [fEncrypt, setFEncrypt] = createSignal(false);
  const [fAutoLock, setFAutoLock] = createSignal(true);
  const [fEncryptSnapshots, setFEncryptSnapshots] = createSignal(false);
  const [fRootProtection, setFRootProtection] = createSignal(false);
  const [fMode, setFMode] = createSignal<FilesystemMode>("overlay");
  const [fNet, setFNet] = createSignal(false);
  const [fNetMode, setFNetMode] = createSignal<NetworkMode>("isolated");
  const [fNetBackend, setFNetBackend] = createSignal<NetworkBackend>("auto");
  const [fProxy, setFProxy] = createSignal("");
  const [fProxyMode, setFProxyMode] = createSignal<ProxyMode>("off");
  const [fDnsEnabled, setFDnsEnabled] = createSignal(true);
  const [fDnsMode, setFDnsMode] = createSignal<(typeof DNS_MODES)[number]>("any");
  const [fDnsAllow, setFDnsAllow] = createSignal("");
  const [fDnsDeny, setFDnsDeny] = createSignal("");
  const [fDnsServers, setFDnsServers] = createSignal("");
  const [fRules, setFRules] = createSignal("");
  const [fPorts, setFPorts] = createSignal("");
  const [fStaticIp, setFStaticIp] = createSignal("");
  const [fStaticMac, setFStaticMac] = createSignal("");
  const [fIncoming, setFIncoming] = createSignal<(typeof INCOMING_MODES)[number]>("deny");
  const [fWayland, setFWayland] = createSignal(true);
  const [fX11, setFX11] = createSignal(true);
  const [fAudio, setFAudio] = createSignal(true);
  const [fGpu, setFGpu] = createSignal(true);
  const [fDbus, setFDbus] = createSignal(true);
  const [fDbusFilter, setFDbusFilter] = createSignal(true);
  const [fDbusAllow, setFDbusAllow] = createSignal("");
  const [fDbusDeny, setFDbusDeny] = createSignal("");
  const [fNestedWayland, setFNestedWayland] = createSignal(false);
  const [fClipboard, setFClipboard] = createSignal<ClipboardPolicy>("host");
  const [fPulseOnly, setFPulseOnly] = createSignal(false);
  const [fProtect, setFProtect] = createSignal(false);
  const [fStrict, setFStrict] = createSignal(false);
  const [fSeccomp, setFSeccomp] = createSignal(true);
  const [fSeccompMode, setFSeccompMode] = createSignal<SeccompMode>("deny");
  const [fDropCaps, setFDropCaps] = createSignal(true);
  const [fConfidential, setFConfidential] = createSignal(false);
  const [fLandlock, setFLandlock] = createSignal(false);
  const [fLandlockMode, setFLandlockMode] = createSignal<(typeof LANDLOCK_MODES)[number]>("denylist");
  const [fLandlockAllow, setFLandlockAllow] = createSignal("");
  const [fLandlockDeny, setFLandlockDeny] = createSignal("~/.ssh,~/.gnupg,~/.local/share/keyrings");
  const [fLandlockAccess, setFLandlockAccess] = createSignal<LandlockAccess>("full");
  const [fLandlockNet, setFLandlockNet] = createSignal(false);
  const [fLandlockConnectPorts, setFLandlockConnectPorts] = createSignal("");
  const [fLandlockBindPorts, setFLandlockBindPorts] = createSignal("");
  const [fMaskSecrets, setFMaskSecrets] = createSignal(false);
  const [fMaskPaths, setFMaskPaths] = createSignal("");
  const [fAntiFingerprint, setFAntiFingerprint] = createSignal(false);
  const [fFpMachineId, setFFpMachineId] = createSignal(false);
  const [fFpPasswd, setFFpPasswd] = createSignal(false);
  const [fFpMac, setFFpMac] = createSignal(false);
  const [fFpIp, setFFpIp] = createSignal(false);
  const [fPreset, setFPreset] = createSignal("none");
  const [fTrigInit, setFTrigInit] = createSignal("");
  const [fTrigStart, setFTrigStart] = createSignal("");
  const [fTrigStop, setFTrigStop] = createSignal("");
  const [fTrigExit, setFTrigExit] = createSignal("");
  const [fTrigRecovery, setFTrigRecovery] = createSignal("");
  const [fTrigTimeout, setFTrigTimeout] = createSignal("10000");
  const [fProgramForce, setFProgramForce] = createSignal("");
  const [fProgramStart, setFProgramStart] = createSignal("");
  const [fCmdlineRules, setFCmdlineRules] = createSignal("");
  const [fPrivileged, setFPrivileged] = createSignal(false);
  const [fPrivUid, setFPrivUid] = createSignal("");
  const [fPrivGid, setFPrivGid] = createSignal("");
  const [fIsolationBackend, setFIsolationBackend] = createSignal<IsolationBackend>("namespace");
  const [fVmCpus, setFVmCpus] = createSignal("2");
  const [fVmMemory, setFVmMemory] = createSignal("1024");
  const [fVmDisk, setFVmDisk] = createSignal("2048");
  const [fVmKernel, setFVmKernel] = createSignal("");
  const [fAudit, setFAudit] = createSignal(true);
  const [fTrace, setFTrace] = createSignal(false);
  const [fMem, setFMem] = createSignal("");
  const [fPids, setFPids] = createSignal("");
  const [fCpu, setFCpu] = createSignal("");
  const [fProcessMem, setFProcessMem] = createSignal("");
  const [fMemoryHigh, setFMemoryHigh] = createSignal("");
  const [fSwapMax, setFSwapMax] = createSignal("");
  const [fCpuWeight, setFCpuWeight] = createSignal("");
  const [fIoWeight, setFIoWeight] = createSignal("");
  const [fIoMax, setFIoMax] = createSignal("");
  const [fCpusetCpus, setFCpusetCpus] = createSignal("");
  const [fCpusetMems, setFCpusetMems] = createSignal("");

  // edit-box form
  const [eField, setEField] = createSignal<FormRowId>("description");
  const [eExpanded, setEExpanded] = createSignal<Set<GroupId>>(new Set());
  const [eDesc, setEDesc] = createSignal("");
  const [eCommand, setECommand] = createSignal("");
  const [eHostname, setEHostname] = createSignal("");
  const [eWorkingDir, setEWorkingDir] = createSignal("");
  const [eDataDir, setEDataDir] = createSignal("");
  const [eRamDisk, setERamDisk] = createSignal(false);
  const [eEncrypt, setEEncrypt] = createSignal(false);
  const [eAutoLock, setEAutoLock] = createSignal(true);
  const [eEncryptSnapshots, setEEncryptSnapshots] = createSignal(false);
  const [eRootProtection, setERootProtection] = createSignal(false);
  const [eMode, setEMode] = createSignal<FilesystemMode>("overlay");
  const [eNet, setENet] = createSignal(false);
  const [eNetMode, setENetMode] = createSignal<NetworkMode>("isolated");
  const [eNetBackend, setENetBackend] = createSignal<NetworkBackend>("auto");
  const [eProxy, setEProxy] = createSignal("");
  const [eProxyMode, setEProxyMode] = createSignal<ProxyMode>("off");
  const [eDnsEnabled, setEDnsEnabled] = createSignal(true);
  const [eDnsMode, setEDnsMode] = createSignal<(typeof DNS_MODES)[number]>("any");
  const [eDnsAllow, setEDnsAllow] = createSignal("");
  const [eDnsDeny, setEDnsDeny] = createSignal("");
  const [eDnsServers, setEDnsServers] = createSignal("");
  const [eRules, setERules] = createSignal("");
  const [ePorts, setEPorts] = createSignal("");
  const [eStaticIp, setEStaticIp] = createSignal("");
  const [eStaticMac, setEStaticMac] = createSignal("");
  const [eIncoming, setEIncoming] = createSignal<(typeof INCOMING_MODES)[number]>("deny");
  const [eWayland, setEWayland] = createSignal(true);
  const [eX11, setEX11] = createSignal(true);
  const [eAudio, setEAudio] = createSignal(true);
  const [eGpu, setEGpu] = createSignal(true);
  const [eDbus, setEDbus] = createSignal(true);
  const [eDbusFilter, setEDbusFilter] = createSignal(true);
  const [eDbusAllow, setEDbusAllow] = createSignal("");
  const [eDbusDeny, setEDbusDeny] = createSignal("");
  const [eNestedWayland, setENestedWayland] = createSignal(false);
  const [eClipboard, setEClipboard] = createSignal<ClipboardPolicy>("host");
  const [ePulseOnly, setEPulseOnly] = createSignal(false);
  const [eProtect, setEProtect] = createSignal(false);
  const [eStrict, setEStrict] = createSignal(false);
  const [eSeccomp, setESeccomp] = createSignal(true);
  const [eSeccompMode, setESeccompMode] = createSignal<SeccompMode>("deny");
  const [eDropCaps, setEDropCaps] = createSignal(true);
  const [eConfidential, setEConfidential] = createSignal(false);
  const [eLandlock, setELandlock] = createSignal(false);
  const [eLandlockMode, setELandlockMode] = createSignal<(typeof LANDLOCK_MODES)[number]>("denylist");
  const [eLandlockAllow, setELandlockAllow] = createSignal("");
  const [eLandlockDeny, setELandlockDeny] = createSignal("~/.ssh,~/.gnupg,~/.local/share/keyrings");
  const [eLandlockAccess, setELandlockAccess] = createSignal<LandlockAccess>("full");
  const [eLandlockNet, setELandlockNet] = createSignal(false);
  const [eLandlockConnectPorts, setELandlockConnectPorts] = createSignal("");
  const [eLandlockBindPorts, setELandlockBindPorts] = createSignal("");
  const [eMaskSecrets, setEMaskSecrets] = createSignal(false);
  const [eMaskPaths, setEMaskPaths] = createSignal("");
  const [eAntiFingerprint, setEAntiFingerprint] = createSignal(false);
  const [eFpMachineId, setEFpMachineId] = createSignal(false);
  const [eFpPasswd, setEFpPasswd] = createSignal(false);
  const [eFpMac, setEFpMac] = createSignal(false);
  const [eFpIp, setEFpIp] = createSignal(false);
  const [ePreset, setEPreset] = createSignal("none");
  const [eTrigInit, setETrigInit] = createSignal("");
  const [eTrigStart, setETrigStart] = createSignal("");
  const [eTrigStop, setETrigStop] = createSignal("");
  const [eTrigExit, setETrigExit] = createSignal("");
  const [eTrigRecovery, setETrigRecovery] = createSignal("");
  const [eTrigTimeout, setETrigTimeout] = createSignal("10000");
  const [eProgramForce, setEProgramForce] = createSignal("");
  const [eProgramStart, setEProgramStart] = createSignal("");
  const [eCmdlineRules, setECmdlineRules] = createSignal("");
  const [ePrivileged, setEPrivileged] = createSignal(false);
  const [ePrivUid, setEPrivUid] = createSignal("");
  const [ePrivGid, setEPrivGid] = createSignal("");
  const [eIsolationBackend, setEIsolationBackend] = createSignal<IsolationBackend>("namespace");
  const [eVmCpus, setEVmCpus] = createSignal("2");
  const [eVmMemory, setEVmMemory] = createSignal("1024");
  const [eVmDisk, setEVmDisk] = createSignal("2048");
  const [eVmKernel, setEVmKernel] = createSignal("");
  const [eAudit, setEAudit] = createSignal(true);
  const [eTrace, setETrace] = createSignal(false);
  const [eMem, setEMem] = createSignal("");
  const [ePids, setEPids] = createSignal("");
  const [eCpu, setECpu] = createSignal("");
  const [eProcessMem, setEProcessMem] = createSignal("");
  const [eMemoryHigh, setEMemoryHigh] = createSignal("");
  const [eSwapMax, setESwapMax] = createSignal("");
  const [eCpuWeight, setECpuWeight] = createSignal("");
  const [eIoWeight, setEIoWeight] = createSignal("");
  const [eIoMax, setEIoMax] = createSignal("");
  const [eCpusetCpus, setECpusetCpus] = createSignal("");
  const [eCpusetMems, setECpusetMems] = createSignal("");

  // files preview (files tab)
  const [changes, setChanges] = createSignal<ChangeEntry[]>([]);
  const [changesTotal, setChangesTotal] = createSignal(0);
  const [changesScroll, setChangesScroll] = createSignal(0);
  const [filesMode, setFilesMode] = createSignal<"table" | "graph">("table");
  const [fileActivities, setFileActivities] = createSignal<FileActivity[]>([]);
  const [fileAuditAvailable, setFileAuditAvailable] = createSignal(false);
  const [fileTraceEnabled, setFileTraceEnabled] = createSignal(false);

  // network preview (net tab)
  const [connections, setConnections] = createSignal<ConnectionEntry[]>([]);
  const [tracedConnections, setTracedConnections] = createSignal<ConnectionEntry[]>([]);
  const [netRunning, setNetRunning] = createSignal(false);
  const [netScroll, setNetScroll] = createSignal(0);
  const [netMode, setNetMode] = createSignal<"table" | "graph">("table");

  // run-command form
  const [runCommand, setRunCommand] = createSignal("");

  // search modal (Ctrl+F)
  const [searchMode, setSearchMode] = createSignal<"boxes" | "new" | "edit">("boxes");
  const [searchQuery, setSearchQuery] = createSignal("");
  const [searchIndex, setSearchIndex] = createSignal(0);

  // snapshots modal
  const [snapshots, setSnapshots] = createSignal<SnapshotInfo[]>([]);
  const [snapIndex, setSnapIndex] = createSignal(0);
  const [snapContainer, setSnapContainer] = createSignal<ContainerStatus | null>(null);
  const [snapFiles, setSnapFiles] = createSignal<SnapshotFileEntry[]>([]);
  const [snapFileIndex, setSnapFileIndex] = createSignal(0);
  const [snapFileSelected, setSnapFileSelected] = createSignal<Set<string>>(new Set());
  const [snapFilePassword, setSnapFilePassword] = createSignal<string | undefined>(undefined);
  const [snapFileTotal, setSnapFileTotal] = createSignal(0);

  // password prompt modal
  const [passwordTitle, setPasswordTitle] = createSignal("Password");
  const [passwordHint, setPasswordHint] = createSignal("");
  const [passwordValue, setPasswordValue] = createSignal("");
  let passwordResolver: ((value: string | null) => void) | null = null;
  let passwordReturnView: View = "main";

  // built-in PTY terminal
  const [termVersion, setTermVersion] = createSignal(0);
  const [termExited, setTermExited] = createSignal(false);
  const [termExitText, setTermExitText] = createSignal("");
  let terminalScreen: TerminalScreen | null = null;
  let ptyStream: PtyStream | null = null;
  let terminalBoxName = "";
  let terminalCols = 80;
  let terminalRows = 24;
  const terminalSnapshot = createMemo<TermSnapshot | null>(() => {
    termVersion();
    if (!terminalScreen) return null;
    return terminalScreen.snapshot(theme.text, theme.bg, theme.accent);
  });

  const newVisibleRows = createMemo(() => visibleFormRows(NEW_TREE, fExpanded()));
  const editVisibleRows = createMemo(() => visibleFormRows(EDIT_TREE, eExpanded()));

  function setFGroupOpen(gid: GroupId, open: boolean) {
    setFExpanded((prev) => {
      const next = new Set(prev);
      if (open) next.add(gid);
      else next.delete(gid);
      return next;
    });
  }
  function toggleFGroup(gid: GroupId) {
    setFExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(gid)) next.delete(gid);
      else next.add(gid);
      return next;
    });
  }
  function setEGroupOpen(gid: GroupId, open: boolean) {
    setEExpanded((prev) => {
      const next = new Set(prev);
      if (open) next.add(gid);
      else next.delete(gid);
      return next;
    });
  }
  function toggleEGroup(gid: GroupId) {
    setEExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(gid)) next.delete(gid);
      else next.add(gid);
      return next;
    });
  }

  function newGroupSummary(gid: GroupId): string {
    switch (gid) {
      case "network": {
        const bits: string[] = [fNetMode()];
        if (fNetMode() !== "isolated") {
          bits.push(fNetBackend());
          if (fDnsEnabled()) bits.push(`dns:${fDnsMode()}`);
          const ruleCount = fRules().split(";").filter((x) => x.trim()).length;
          if (ruleCount) bits.push(`rules:${ruleCount}`);
          const portCount = fPorts().split(",").filter((x) => x.trim()).length;
          if (portCount) bits.push(`ports:${portCount}`);
          if (fStaticIp().trim() || fStaticMac().trim()) bits.push("static");
        }
        if (fProxy().trim()) bits.push(`proxy:${fProxyMode()}`);
        return bits.join(" · ");
      }
      case "gui": {
        const list = [
          fWayland() ? "wayland" : null,
          fX11() ? "x11" : null,
          fAudio() ? "audio" : null,
          fGpu() ? "gpu" : null,
          fDbus() ? "dbus" : null,
        ].filter(Boolean);
        return list.length ? list.join(" + ") : "off";
      }
      case "protect":
        return `portal:${fProtect() ? "on" : "off"} nested:${fNestedWayland() ? "on" : "off"} clip:${fClipboard()} ${fPulseOnly() ? "pulse" : "full"} dbus:${fDbusFilter() ? "filter" : "full"}${fDbusAllow().trim() ? " +allow" : ""}${fDbusDeny().trim() ? " +deny" : ""}`;
      case "hardening":
        return `seccomp:${fSeccomp() ? fSeccompMode() : "off"}${fDropCaps() ? "" : " · caps:keep"}${fConfidential() ? " · conf" : ""} · landlock:${fLandlock() ? `${fLandlockMode()}${fLandlockNet() ? "+net" : ""}` : "off"} · ${fStrict() ? "strict" : "compat"}`;
      case "privacy": {
        const fp = [fFpMachineId() ? "id" : null, fFpPasswd() ? "passwd" : null, fFpMac() ? "mac" : null, fFpIp() ? "ip" : null].filter(Boolean);
        return [fMaskSecrets() ? "secrets" : null, fMaskPaths().trim() ? `paths:${splitCsvList(fMaskPaths()).length}` : null, fAntiFingerprint() ? `fp(${fp.join("/") || "on"})` : null].filter(Boolean).join(" · ") || "off";
      }
      case "triggers": {
        const parts = [
          splitCmdList(fTrigInit()).length ? `init:${splitCmdList(fTrigInit()).length}` : null,
          splitCmdList(fTrigStart()).length ? `start:${splitCmdList(fTrigStart()).length}` : null,
          splitCmdList(fTrigStop()).length ? `stop:${splitCmdList(fTrigStop()).length}` : null,
          splitCmdList(fTrigExit()).length ? `exit:${splitCmdList(fTrigExit()).length}` : null,
          splitCmdList(fTrigRecovery()).length ? `recovery:${splitCmdList(fTrigRecovery()).length}` : null,
        ].filter(Boolean);
        if (fTrigTimeout().trim() && fTrigTimeout().trim() !== "10000") parts.push(`timeout:${fTrigTimeout().trim()}ms`);
        return parts.length ? parts.join(" · ") : "off";
      }
      case "programs": {
        const parts = [
          splitCmdList(fProgramForce()).length ? `force:${splitCmdList(fProgramForce()).length}` : null,
          splitCmdList(fProgramStart()).length ? `start:${splitCmdList(fProgramStart()).length}` : null,
          fCmdlineRules().split(/\r?\n/).filter((x) => x.trim()).length ? `cmdline:${fCmdlineRules().split(/\r?\n/).filter((x) => x.trim()).length}` : null,
        ].filter(Boolean);
        return parts.length ? parts.join(" · ") : "off";
      }
      case "privileged":
        return fPrivileged()
          ? `on${fPrivUid().trim() ? ` · uid ${fPrivUid().trim()}` : ""}${fPrivGid().trim() ? ` · gid ${fPrivGid().trim()}` : ""}`
          : "off";
      case "isolation":
        return fIsolationBackend() === "microvm"
          ? `microvm · ${fVmCpus() || "2"} vCPU · ${fVmMemory() || "1024"} MB`
          : "namespace (shared host kernel)";
      case "audit":
        return [fAudit() ? "audit" : null, fTrace() ? "trace" : null].filter(Boolean).join(" · ") || "off";
      case "limits":
        return formatLimitsSummary({
          memory: fMem(), pids: fPids(), cpu: fCpu(), processMemory: fProcessMem(), memoryHigh: fMemoryHigh(),
          swapMax: fSwapMax(), cpuWeight: fCpuWeight(), ioWeight: fIoWeight(), ioMax: fIoMax(),
          cpusetCpus: fCpusetCpus(), cpusetMems: fCpusetMems(),
        });
    }
  }

  function editGroupSummary(gid: GroupId): string {
    switch (gid) {
      case "network": {
        const bits: string[] = [eNetMode()];
        if (eNetMode() !== "isolated") {
          bits.push(eNetBackend());
          if (eDnsEnabled()) bits.push(`dns:${eDnsMode()}`);
          const ruleCount = eRules().split(";").filter((x) => x.trim()).length;
          if (ruleCount) bits.push(`rules:${ruleCount}`);
          const portCount = ePorts().split(",").filter((x) => x.trim()).length;
          if (portCount) bits.push(`ports:${portCount}`);
          if (eStaticIp().trim() || eStaticMac().trim()) bits.push("static");
        }
        if (eProxy().trim()) bits.push(`proxy:${eProxyMode()}`);
        return bits.join(" · ");
      }
      case "gui": {
        const list = [
          eWayland() ? "wayland" : null,
          eX11() ? "x11" : null,
          eAudio() ? "audio" : null,
          eGpu() ? "gpu" : null,
          eDbus() ? "dbus" : null,
        ].filter(Boolean);
        return list.length ? list.join(" + ") : "off";
      }
      case "protect":
        return `portal:${eProtect() ? "on" : "off"} nested:${eNestedWayland() ? "on" : "off"} clip:${eClipboard()} ${ePulseOnly() ? "pulse" : "full"} dbus:${eDbusFilter() ? "filter" : "full"}${eDbusAllow().trim() ? " +allow" : ""}${eDbusDeny().trim() ? " +deny" : ""}`;
      case "hardening":
        return `seccomp:${eSeccomp() ? eSeccompMode() : "off"}${eDropCaps() ? "" : " · caps:keep"}${eConfidential() ? " · conf" : ""} · landlock:${eLandlock() ? `${eLandlockMode()}${eLandlockNet() ? "+net" : ""}` : "off"} · ${eStrict() ? "strict" : "compat"}`;
      case "privacy": {
        const fp = [eFpMachineId() ? "id" : null, eFpPasswd() ? "passwd" : null, eFpMac() ? "mac" : null, eFpIp() ? "ip" : null].filter(Boolean);
        return [eMaskSecrets() ? "secrets" : null, eMaskPaths().trim() ? `paths:${splitCsvList(eMaskPaths()).length}` : null, eAntiFingerprint() ? `fp(${fp.join("/") || "on"})` : null].filter(Boolean).join(" · ") || "off";
      }
      case "triggers": {
        const parts = [
          splitCmdList(eTrigInit()).length ? `init:${splitCmdList(eTrigInit()).length}` : null,
          splitCmdList(eTrigStart()).length ? `start:${splitCmdList(eTrigStart()).length}` : null,
          splitCmdList(eTrigStop()).length ? `stop:${splitCmdList(eTrigStop()).length}` : null,
          splitCmdList(eTrigExit()).length ? `exit:${splitCmdList(eTrigExit()).length}` : null,
          splitCmdList(eTrigRecovery()).length ? `recovery:${splitCmdList(eTrigRecovery()).length}` : null,
        ].filter(Boolean);
        if (eTrigTimeout().trim() && eTrigTimeout().trim() !== "10000") parts.push(`timeout:${eTrigTimeout().trim()}ms`);
        return parts.length ? parts.join(" · ") : "off";
      }
      case "programs": {
        const parts = [
          splitCmdList(eProgramForce()).length ? `force:${splitCmdList(eProgramForce()).length}` : null,
          splitCmdList(eProgramStart()).length ? `start:${splitCmdList(eProgramStart()).length}` : null,
          eCmdlineRules().split(/\r?\n/).filter((x) => x.trim()).length ? `cmdline:${eCmdlineRules().split(/\r?\n/).filter((x) => x.trim()).length}` : null,
        ].filter(Boolean);
        return parts.length ? parts.join(" · ") : "off";
      }
      case "privileged":
        return ePrivileged()
          ? `on${ePrivUid().trim() ? ` · uid ${ePrivUid().trim()}` : ""}${ePrivGid().trim() ? ` · gid ${ePrivGid().trim()}` : ""}`
          : "off";
      case "isolation":
        return eIsolationBackend() === "microvm"
          ? `microvm · ${eVmCpus() || "2"} vCPU · ${eVmMemory() || "1024"} MB`
          : "namespace (shared host kernel)";
      case "audit":
        return [eAudit() ? "audit" : null, eTrace() ? "trace" : null].filter(Boolean).join(" · ") || "off";
      case "limits":
        return formatLimitsSummary({
          memory: eMem(), pids: ePids(), cpu: eCpu(), processMemory: eProcessMem(), memoryHigh: eMemoryHigh(),
          swapMax: eSwapMax(), cpuWeight: eCpuWeight(), ioWeight: eIoWeight(), ioMax: eIoMax(),
          cpusetCpus: eCpusetCpus(), cpusetMems: eCpusetMems(),
        });
    }
  }

  function askPassword(title: string, hint: string): Promise<string | null> {
    if (passwordResolver) passwordResolver(null);
    setPasswordTitle(title);
    setPasswordHint(hint);
    setPasswordValue("");
    passwordReturnView = view() === "password" ? "main" : view();
    setView("password");
    return new Promise((resolve) => {
      passwordResolver = resolve;
    });
  }

  function finishPassword(value: string | null) {
    const resolve = passwordResolver;
    passwordResolver = null;
    setPasswordValue("");
    setView(passwordReturnView);
    resolve?.(value);
  }

  let toastTimer: ReturnType<typeof setTimeout> | undefined;
  function showToast(kind: "info" | "error" | "success", text: string) {
    if (kind === "error") setLastError(text);
    setToast({ kind, text });
    if (toastTimer) clearTimeout(toastTimer);
    toastTimer = setTimeout(() => setToast(null), 3500);
  }

  async function copyText(text: string, label: string) {
    if (!text || text.trim().length === 0) {
      showToast("info", "Nothing to copy");
      return;
    }
    const res = await copyToClipboard(text, (t) => renderer.copyToClipboardOSC52(t));
    if (res.ok) {
      showToast("success", `Copied ${label} (${res.method})`);
    } else if (res.fallbackPath) {
      showToast("info", `Clipboard unavailable — saved to ${res.fallbackPath}`);
    } else {
      showToast("error", "Clipboard unavailable");
    }
  }

  function changesAsText(): string {
    return changes()
      .map((c) => `${c.action.padEnd(9)} ${String(c.size).padStart(10)}  ${c.path}`)
      .join("\n");
  }

  function connectionRemote(c: ConnectionEntry): string {
    if (c.state === "DNS") {
      if (!c.remoteHost) return "-";
      return c.remotePort > 0 ? `${c.remoteHost}:${c.remotePort}` : c.remoteHost;
    }
    if (c.protocol === "unix") return c.remoteAddress ? `unix:${c.remoteAddress}` : "-";
    if (c.state === "LISTEN") return "-";
    if (!c.remoteAddress && c.remotePort === 0) return "-";
    if (c.remotePort === 0 && (c.remoteAddress === "0.0.0.0" || c.remoteAddress === "::")) return "-";
    const ip = c.protocol === "tcp6" || c.protocol === "udp6" ? `[${c.remoteAddress}]` : c.remoteAddress;
    const host = c.remoteHost ? `${c.remoteHost} ` : "";
    return `${host}${ip}:${c.remotePort}`;
  }

  function connectionLocal(c: ConnectionEntry): string {
    if (c.protocol === "unix") return c.localAddress ? `unix:${c.localAddress}` : "-";
    if (!c.localAddress) return "-";
    return `${c.localAddress}:${c.localPort}`;
  }

  function connectionsAsText(): string {
    return allConnections()
      .map(
        (c) =>
          `${c.process}(${c.pid})  ${c.protocol}  ${connectionLocal(c)} -> ${connectionRemote(c)}  ${c.state}${c.source === "trace" ? " [trace]" : ""}`,
      )
      .join("\n");
  }

  const HELP_TEXT = `Sandbox — Linux-native isolation manager

Keys:
  ↑/↓ or j/k   select sandbox
  r / Enter    start default command
  c            run custom command in the box
  s            stop running sandbox
  l            view full logs (y copies all)
  S            snapshots & container (create/restore/selective recovery, lock/unlock, backup key)
  t            built-in PTY terminal in the running sandbox (F10 / Ctrl+] detach)
  Tab / Shift+Tab  switch preview tab: log / files / net
  g            toggle table / graph in the files or net tab
  Shift+↑/↓    scroll preview one line (log / files / net; mouse wheel too)
  PgUp/PgDn    scroll preview by page (Home/End jump to top / bottom)
  Shift+C      commit changed files to host (files tab)
  e            edit sandbox settings (Trace true/false, Audit)
  y            copy active tab content (log / files / net)
  n            create new sandbox
  d            delete selected sandbox
  Shift+R      refresh now
  Ctrl+F       search boxes or settings in the current form
  p            preset comparison (y copies table)
  ? / h        this help (y copies help)
  q / Ctrl+C   quit

Mouse: drag to select text (copied on release); Ctrl+Shift+C, Ctrl+C or y copies the selection too.
Esc clears the selection.
`;

  const selectedBox = createMemo(() => {
    const list = boxes();
    if (list.length === 0) return undefined;
    return list[Math.min(selected(), list.length - 1)];
  });

  let eventStream: EventStream | null = null;
  let reconnectTimer: ReturnType<typeof setTimeout> | undefined;
  let disposed = false;
  let lastFilterKey = "";
  let tickResolvers: Array<() => void> = [];

  function desiredEventFilter(): EventFilter {
    const box = selectedBox();
    return { name: box?.config.name, tab: previewTab(), lines: 120, intervalMs: 700 };
  }

  function syncEventFilter(force = false) {
    if (!eventStream) return;
    const filter = desiredEventFilter();
    const key = JSON.stringify(filter);
    if (!force && key === lastFilterKey) return;
    lastFilterKey = key;
    eventStream.setFilter(filter);
  }

  function waitForTick(timeoutMs = 1200): Promise<void> {
    return new Promise((resolve) => {
      let done = false;
      const finish = () => {
        if (done) return;
        done = true;
        resolve();
      };
      tickResolvers.push(finish);
      setTimeout(finish, timeoutMs);
    });
  }

  function applyTick(data: TickEvent) {
    setConnected(true);
    const list = data.boxes ?? [];
    setBoxes(list);
    if (selected() >= list.length) setSelected(Math.max(0, list.length - 1));
    setProcessTrees(data.processes ?? {});
    const p = data.preview;
    const box = list[Math.min(selected(), Math.max(0, list.length - 1))];
    if (p && box && p.name === box.config.name && p.tab === previewTab() && view() === "main" && !p.error) {
      if (p.tab === "log") {
        setLogs(p.content ?? "");
      } else if (p.tab === "files") {
        setChanges(p.changes ?? []);
        setChangesTotal(p.totalSize ?? 0);
        setFileActivities(p.activities ?? []);
        setFileAuditAvailable(Boolean(p.auditAvailable));
        setFileTraceEnabled(Boolean(p.traceEnabled));
      } else if (p.tab === "net") {
        setConnections(p.connections ?? []);
        setTracedConnections(p.traced ?? []);
        setNetRunning(Boolean(p.running));
      }
    }
    const waiters = tickResolvers;
    tickResolvers = [];
    for (const w of waiters) w();
    syncEventFilter();
  }

  function scheduleReconnect() {
    if (disposed || reconnectTimer) return;
    reconnectTimer = setTimeout(() => {
      reconnectTimer = undefined;
      void connectEvents();
    }, 1000);
  }

  async function connectEvents() {
    if (disposed) return;
    try {
      await ensureDaemon();
      const stream = await openEventStream(
        {
          onEvent: (ev) => applyTick(ev),
          onError: () => {
            eventStream = null;
            setConnected(false);
            scheduleReconnect();
          },
        },
        {},
      );
      if (disposed) {
        stream.close();
        return;
      }
      eventStream = stream;
      lastFilterKey = "";
      setConnected(true);
      syncEventFilter(true);
    } catch {
      setConnected(false);
      eventStream = null;
      scheduleReconnect();
    }
  }

  async function refresh(silent = true) {
    if (!eventStream) {
      await new Promise((r) => setTimeout(r, 120));
    }
    if (!eventStream) return;
    const wait = waitForTick(1200);
    syncEventFilter(true);
    await wait;
  }

  async function refreshLogs() {
    const box = selectedBox();
    if (!box) {
      setLogs("");
      return;
    }
    try {
      const res = await rpcCall<LogsResult>("boxes.logs", { name: box.config.name, lines: 400 });
      setLogs(res.content);
      setLogScroll(0);
    } catch {
      setLogs("");
    }
  }

  onMount(async () => {
    // Copy-on-select: releasing the mouse over selected text copies it immediately,
    // so Ctrl+Shift+C works even in terminals that intercept that shortcut themselves.
    const onSelection = (selection: any) => {
      const text: string = selection?.getSelectedText?.() ?? "";
      if (!text.trim()) return;
      const a = selection?.anchor;
      const f = selection?.focus;
      if (a && f && a.x === f.x && a.y === f.y) return;
      void copyText(text, "selection");
    };
    (renderer as any).on?.("selection", onSelection);
    await connectEvents();
    onCleanup(() => {
      disposed = true;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      eventStream?.close();
      eventStream = null;
      if (toastTimer) clearTimeout(toastTimer);
      (renderer as any).off?.("selection", onSelection);
    });
  });

  async function openTerminal() {
    const box = selectedBox();
    if (!box) return;
    if (box.runtime.status !== "running") {
      showToast("info", "Start the sandbox first (r)");
      return;
    }
    const cols = Math.max(20, termWidth() - 6);
    const rows = Math.max(5, termHeight() - 6);
    setBusy(true);
    try {
      const screen = new TerminalScreen(cols, rows, (resp) => ptyStream?.write(resp));
      terminalScreen = screen;
      terminalCols = cols;
      terminalRows = rows;
      terminalBoxName = box.config.name;
      setTermExited(false);
      setTermExitText("");
      const stream = await openPtyStream(box.config.name, { cols, rows }, (ev: PtyEvent) => {
        if (ev.type === "snapshot" || ev.type === "data") {
          if (ev.data) terminalScreen?.feed(ev.data);
          setTermVersion((v) => v + 1);
        } else if (ev.type === "exit") {
          setTermExited(true);
          setTermExitText(`process exited${ev.exitCode != null ? ` (code ${ev.exitCode})` : ""}`);
          setTermVersion((v) => v + 1);
        }
      });
      ptyStream = stream;
      setView("terminal");
      setTermVersion((v) => v + 1);
    } catch (error) {
      terminalScreen = null;
      ptyStream = null;
      showToast("error", error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  }

  function closeTerminal() {
    try {
      ptyStream?.close();
    } catch {
      /* ignore */
    }
    ptyStream = null;
    terminalScreen = null;
    setTermExited(false);
    setTermExitText("");
    setView("main");
    void refresh(false);
  }

  function limitsFromFields(v: {
    memory: string; pids: string; cpu: string; processMemory: string; memoryHigh: string;
    swapMax: string; cpuWeight: string; ioWeight: string; ioMax: string; cpusetCpus: string; cpusetMems: string;
  }): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    const setPos = (value: string, label: string, key: string) => {
      const n = parseLimitField(value, label);
      if (n !== undefined) out[key] = n;
    };
    setPos(v.memory, "Memory MB", "memoryMb");
    setPos(v.pids, "PIDs max", "pidsMax");
    setPos(v.cpu, "CPU %", "cpuPercent");
    setPos(v.processMemory, "Process memory MB", "processMemoryMb");
    setPos(v.memoryHigh, "Memory high MB", "memoryHighMb");
    const swap = parseNonNegField(v.swapMax, "Swap max MB");
    if (swap !== undefined) out.memorySwapMaxMb = swap;
    const cw = parseWeightField(v.cpuWeight, "CPU weight");
    if (cw !== undefined) out.cpuWeight = cw;
    const iw = parseWeightField(v.ioWeight, "IO weight");
    if (iw !== undefined) out.ioWeight = iw;
    if (v.ioMax.trim()) out.ioMax = v.ioMax.trim();
    if (v.cpusetCpus.trim()) out.cpusetCpus = v.cpusetCpus.trim();
    if (v.cpusetMems.trim()) out.cpusetMems = v.cpusetMems.trim();
    return out;
  }

  function resetForm() {
    setField("name");
    setFExpanded(new Set<GroupId>());
    setFName("");
    setFDesc("");
    setFCommand("/bin/sh -c 'echo Sandbox ready; id; pwd; exec sleep 3600'");
    setFHostname("");
    setFWorkingDir("");
    setFDataDir("");
    setFRamDisk(false);
    setFEncrypt(false);
    setFAutoLock(true);
    setFEncryptSnapshots(false);
    setFRootProtection(false);
    setFMode("overlay");
    setFNet(false);
    setFNetMode("isolated");
    setFNetBackend("auto");
    setFProxy("");
    setFProxyMode("off");
    setFDnsEnabled(true);
    setFDnsMode("any");
    setFDnsAllow("");
    setFDnsDeny("");
    setFDnsServers("");
    setFRules("");
    setFPorts("");
    setFStaticIp("");
    setFStaticMac("");
    setFIncoming("deny");
    setFWayland(true);
    setFX11(true);
    setFAudio(true);
    setFGpu(true);
    setFDbus(true);
    setFDbusFilter(true);
    setFDbusAllow("");
    setFDbusDeny("");
    setFNestedWayland(false);
    setFClipboard("host");
    setFPulseOnly(false);
    setFProtect(false);
    setFStrict(false);
    setFSeccomp(true);
    setFSeccompMode("deny");
    setFDropCaps(true);
    setFConfidential(false);
    setFLandlock(false);
    setFLandlockMode("denylist");
    setFLandlockAllow("");
    setFLandlockDeny("~/.ssh,~/.gnupg,~/.local/share/keyrings");
    setFLandlockAccess("full");
    setFLandlockNet(false);
    setFLandlockConnectPorts("");
    setFLandlockBindPorts("");
    setFMaskSecrets(false);
    setFMaskPaths("");
    setFAntiFingerprint(false);
    setFFpMachineId(false);
    setFFpPasswd(false);
    setFFpMac(false);
    setFFpIp(false);
    setFPreset("none");
    setFTrigInit("");
    setFTrigStart("");
    setFTrigStop("");
    setFTrigExit("");
    setFTrigRecovery("");
    setFTrigTimeout("10000");
    setFProgramForce("");
    setFProgramStart("");
    setFCmdlineRules("");
    setFPrivileged(false);
    setFPrivUid("");
    setFPrivGid("");
    setFIsolationBackend("namespace");
    setFVmCpus("2");
    setFVmMemory("1024");
    setFVmDisk("2048");
    setFVmKernel("");
    setFAudit(true);
    setFTrace(false);
    setFMem("");
    setFPids("");
    setFCpu("");
    setFProcessMem("");
    setFMemoryHigh("");
    setFSwapMax("");
    setFCpuWeight("");
    setFIoWeight("");
    setFIoMax("");
    setFCpusetCpus("");
    setFCpusetMems("");
  }

  async function createBox() {
    const name = fName().trim();
    if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$/.test(name)) {
      showToast("error", "Name: [a-zA-Z0-9][a-zA-Z0-9._-]{0,47}");
      return;
    }
    let limitsInput: Record<string, unknown>;
    let rulesInput: NetworkRule[];
    let portsInput: PortForward[];
    let connectPortsInput: number[];
    let bindPortsInput: number[];
    let triggerTimeout: number;
    try {
      parseOptionalId(fPrivUid(), "Privileged UID");
      parseOptionalId(fPrivGid(), "Privileged GID");
      parseVmInt(fVmCpus(), "VM vCPUs", 1, 64, 2);
      parseVmInt(fVmMemory(), "VM memory MB", 128, 262144, 1024);
      parseVmInt(fVmDisk(), "VM disk MB", 256, 1048576, 2048);
      rulesInput = parseRulesField(fRules());
      portsInput = parsePortsField(fPorts());
      connectPortsInput = parsePortListField(fLandlockConnectPorts(), "Landlock connect ports");
      bindPortsInput = parsePortListField(fLandlockBindPorts(), "Landlock bind ports");
      triggerTimeout = parseTriggerTimeoutField(fTrigTimeout());
      limitsInput = limitsFromFields({
        memory: fMem(), pids: fPids(), cpu: fCpu(), processMemory: fProcessMem(), memoryHigh: fMemoryHigh(),
        swapMax: fSwapMax(), cpuWeight: fCpuWeight(), ioWeight: fIoWeight(), ioMax: fIoMax(),
        cpusetCpus: fCpusetCpus(), cpusetMems: fCpusetMems(),
      });
    } catch (error) {
      showToast("error", error instanceof Error ? error.message : String(error));
      return;
    }
    let containerPassword: string | undefined;
    if (fEncrypt()) {
      const pw = await askPassword("Container password", `Encrypt container for "${name}"`);
      if (!pw) return;
      containerPassword = pw;
    }
    setBusy(true);
    try {
      await rpcCall("boxes.create", {
        input: {
          name,
          description: fDesc().trim(),
          command: fCommand().trim() || undefined,
          hostname: fHostname().trim() || undefined,
          workingDir: fWorkingDir().trim() || undefined,
          storagePath: fDataDir().trim() || undefined,
          ramDisk: fRamDisk(),
          encryption: {
            enabled: fEncrypt(),
            autoLock: fAutoLock(),
            encryptSnapshots: fEncryptSnapshots(),
            rootProtection: fRootProtection(),
          },
          containerPassword,
          triggers: {
            init: splitCmdList(fTrigInit()),
            start: splitCmdList(fTrigStart()),
            stop: splitCmdList(fTrigStop()),
            exit: splitCmdList(fTrigExit()),
            recovery: splitCmdList(fTrigRecovery()),
            timeoutMs: triggerTimeout,
          },
          programs: {
            force: splitCmdList(fProgramForce()),
            start: splitCmdList(fProgramStart()),
            commandLine: parseCmdlineRulesField(fCmdlineRules()),
          },
          privileged: {
            enabled: fPrivileged(),
            uid: fPrivUid().trim() ? Number(fPrivUid().trim()) : undefined,
            gid: fPrivGid().trim() ? Number(fPrivGid().trim()) : undefined,
          },
          isolation: {
            backend: fIsolationBackend(),
            microvm: {
              vcpus: parseVmInt(fVmCpus(), "VM vCPUs", 1, 64, 2),
              memoryMb: parseVmInt(fVmMemory(), "VM memory MB", 128, 262144, 1024),
              diskMb: parseVmInt(fVmDisk(), "VM disk MB", 256, 1048576, 2048),
              kernel: fVmKernel().trim() || undefined,
            },
          },
          filesystemMode: fMode(),
          networkEnabled: fNetMode() !== "isolated",
          networkMode: fNetMode(),
          networkBackend: fNetBackend(),
          proxy: fProxy().trim() || undefined,
          proxyMode: fProxy().trim() ? fProxyMode() : "off",
          dns: {
            enabled: fDnsEnabled(),
            mode: fDnsMode(),
            allow: splitCsvList(fDnsAllow()),
            deny: splitCsvList(fDnsDeny()),
            servers: splitCsvList(fDnsServers()),
          },
          rules: rulesInput,
          ports: portsInput,
          staticIp: fStaticIp().trim() || undefined,
          staticMac: fStaticMac().trim() || undefined,
          incoming: fIncoming(),
          gui: {
            enabled: fWayland() || fX11() || fAudio() || fGpu() || fDbus(),
            wayland: fWayland(),
            x11: fX11(),
            audio: fAudio(),
            gpu: fGpu(),
            dbus: fDbus(),
            dbusFilter: fDbusFilter(),
            dbusAllow: splitCsvList(fDbusAllow()),
            dbusDeny: splitCsvList(fDbusDeny()),
            nestedWayland: fNestedWayland(),
            clipboard: fClipboard(),
            audioPolicy: fPulseOnly() ? "pulse" : "full",
            protect: fProtect(),
          },
          security: {
            seccomp: fSeccomp(),
            seccompMode: fSeccompMode(),
            disableUserns: fStrict(),
            dropCaps: fDropCaps(),
            confidential: fConfidential(),
            landlock: {
              enabled: fLandlock(),
              mode: fLandlockMode(),
              allow: splitCsvList(fLandlockAllow()),
              deny: splitCsvList(fLandlockDeny()),
              access: fLandlockAccess(),
              network: {
                enabled: fLandlockNet(),
                connectPorts: connectPortsInput,
                bindPorts: bindPortsInput,
              },
            },
          },
          privacy: {
            maskSecrets: fMaskSecrets(),
            maskPaths: splitCsvList(fMaskPaths()),
            antiFingerprint: fAntiFingerprint(),
            fingerprint: {
              machineId: fFpMachineId(),
              passwd: fFpPasswd(),
              mac: fFpMac(),
              ip: fFpIp(),
            },
          },
          limits: limitsInput,
          audit: fAudit(),
          trace: fTrace(),
        },
      });
      setView("main");
      await refresh(false);
      const list = boxes();
      const idx = list.findIndex((b) => b.config.name === name);
      if (idx >= 0) setSelected(idx);
      showToast("success", `Sandbox "${name}" created`);
    } catch (error) {
      showToast("error", error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  }

  function openEdit() {
    const box = selectedBox();
    if (!box) {
      showToast("info", "Select a sandbox first");
      return;
    }
    const c = box.config;
    setEDesc(c.description ?? "");
    setECommand(c.command);
    setEHostname(c.hostname ?? c.name);
    setEWorkingDir(c.workingDir ?? "");
    setEDataDir(c.storagePath ?? "");
    setERamDisk(c.ramDisk);
    setEEncrypt(Boolean(c.encryption?.enabled));
    setEAutoLock(c.encryption?.autoLock ?? true);
    setEEncryptSnapshots(Boolean(c.encryption?.encryptSnapshots));
    setERootProtection(Boolean(c.encryption?.rootProtection));
    setEMode(c.filesystem.mode);
    setENet(c.network.enabled);
    setENetMode(c.network.mode);
    setENetBackend(c.network.backend ?? "auto");
    setEProxy(c.network.proxy ?? "");
    setEProxyMode(c.network.proxyMode);
    setEDnsEnabled(c.network.dns?.enabled ?? true);
    setEDnsMode(c.network.dns?.mode ?? "any");
    setEDnsAllow(formatCsvList(c.network.dns?.allow));
    setEDnsDeny(formatCsvList(c.network.dns?.deny));
    setEDnsServers(formatCsvList(c.network.dns?.servers));
    setERules(formatRulesField(c.network.rules));
    setEPorts(formatPortsField(c.network.ports));
    setEStaticIp(c.network.staticIp ?? "");
    setEStaticMac(c.network.staticMac ?? "");
    setEIncoming(c.network.incoming === "allow" ? "allow" : "deny");
    setEWayland(c.gui.enabled && c.gui.wayland);
    setEX11(c.gui.enabled && c.gui.x11);
    setEAudio(c.gui.enabled && c.gui.audio);
    setEGpu(c.gui.enabled && c.gui.gpu);
    setEDbus(c.gui.enabled && c.gui.dbus);
    setEDbusFilter(c.gui.dbusFilter ?? true);
    setEDbusAllow(formatCsvList(c.gui.dbusAllow));
    setEDbusDeny(formatCsvList(c.gui.dbusDeny));
    setENestedWayland(Boolean(c.gui.nestedWayland));
    setEClipboard(c.gui.clipboard ?? "host");
    setEPulseOnly(c.gui.audioPolicy === "pulse");
    setEProtect(c.gui.protect);
    setEStrict(c.security.disableUserns);
    setESeccomp(c.security.seccomp);
    setESeccompMode(c.security.seccompMode);
    setEDropCaps(c.security.dropCaps ?? true);
    setEConfidential(Boolean(c.security.confidential));
    setELandlock(c.security.landlock.enabled);
    setELandlockMode(c.security.landlock.mode === "allowlist" ? "allowlist" : "denylist");
    setELandlockAllow(formatCsvList(c.security.landlock.allow));
    setELandlockDeny(formatCsvList(c.security.landlock.deny));
    setELandlockAccess(c.security.landlock.access ?? "full");
    setELandlockNet(Boolean(c.security.landlock.network?.enabled));
    setELandlockConnectPorts(formatCsvList((c.security.landlock.network?.connectPorts ?? []).map(String)));
    setELandlockBindPorts(formatCsvList((c.security.landlock.network?.bindPorts ?? []).map(String)));
    setEMaskSecrets(c.privacy.maskSecrets);
    setEMaskPaths(formatCsvList(c.privacy.maskPaths));
    setEAntiFingerprint(c.privacy.antiFingerprint);
    setEFpMachineId(Boolean(c.privacy.fingerprint?.machineId));
    setEFpPasswd(Boolean(c.privacy.fingerprint?.passwd));
    setEFpMac(Boolean(c.privacy.fingerprint?.mac));
    setEFpIp(Boolean(c.privacy.fingerprint?.ip));
    const resolvedPreset = c.preset ? resolvePresetName(c.preset) : "";
    setEPreset(resolvedPreset && (PRESET_NAMES as readonly string[]).includes(resolvedPreset) ? resolvedPreset : "none");
    setETrigInit(joinCmdList(c.triggers?.init));
    setETrigStart(joinCmdList(c.triggers?.start));
    setETrigStop(joinCmdList(c.triggers?.stop));
    setETrigExit(joinCmdList(c.triggers?.exit));
    setETrigRecovery(joinCmdList(c.triggers?.recovery));
    setETrigTimeout(String(c.triggers?.timeoutMs ?? 10000));
    setEProgramForce(joinCmdList(c.programs?.force));
    setEProgramStart(joinCmdList(c.programs?.start));
    setECmdlineRules(formatCmdlineRules(c.programs?.commandLine));
    setEPrivileged(Boolean(c.privileged?.enabled));
    setEPrivUid(c.privileged?.uid !== undefined ? String(c.privileged.uid) : "");
    setEPrivGid(c.privileged?.gid !== undefined ? String(c.privileged.gid) : "");
    setEIsolationBackend(c.isolation?.backend === "microvm" ? "microvm" : "namespace");
    setEVmCpus(String(c.isolation?.microvm?.vcpus ?? 2));
    setEVmMemory(String(c.isolation?.microvm?.memoryMb ?? 1024));
    setEVmDisk(String(c.isolation?.microvm?.diskMb ?? 2048));
    setEVmKernel(c.isolation?.microvm?.kernel ?? "");
    setEAudit(c.audit ?? true);
    setETrace(c.trace ?? false);
    setEMem(c.limits.memoryMb !== undefined ? String(c.limits.memoryMb) : "");
    setEPids(c.limits.pidsMax !== undefined ? String(c.limits.pidsMax) : "");
    setECpu(c.limits.cpuPercent !== undefined ? String(c.limits.cpuPercent) : "");
    setEProcessMem(c.limits.processMemoryMb !== undefined ? String(c.limits.processMemoryMb) : "");
    setEMemoryHigh(c.limits.memoryHighMb !== undefined ? String(c.limits.memoryHighMb) : "");
    setESwapMax(c.limits.memorySwapMaxMb !== undefined ? String(c.limits.memorySwapMaxMb) : "");
    setECpuWeight(c.limits.cpuWeight !== undefined ? String(c.limits.cpuWeight) : "");
    setEIoWeight(c.limits.ioWeight !== undefined ? String(c.limits.ioWeight) : "");
    setEIoMax(c.limits.ioMax ?? "");
    setECpusetCpus(c.limits.cpusetCpus ?? "");
    setECpusetMems(c.limits.cpusetMems ?? "");
    setEField("description");
    setEExpanded(new Set<GroupId>());
    setView("edit");
  }

  function parseOptionalId(value: string, label: string): number | undefined {
    const v = value.trim();
    if (!v) return undefined;
    if (!/^\d+$/.test(v)) throw new Error(`${label}: non-negative integer or empty`);
    const n = Number(v);
    if (!Number.isSafeInteger(n) || n > 4294967294) throw new Error(`${label}: id out of range`);
    return n;
  }

  function parseVmInt(value: string, label: string, min: number, max: number, fallback: number): number {
    const v = value.trim();
    if (!v) return fallback;
    if (!/^\d+$/.test(v)) throw new Error(`${label}: integer ${min}..${max}`);
    const n = Number(v);
    if (!Number.isSafeInteger(n) || n < min || n > max) throw new Error(`${label}: integer ${min}..${max}`);
    return n;
  }

  function applyPresetToNew(name: string) {
    const preset = PRESETS.find((p) => p.name === name);
    if (!preset) return;
    const patch = preset.patch;
    if (patch.gui) {
      if (patch.gui.enabled === false) {
        setFWayland(false);
        setFX11(false);
        setFAudio(false);
        setFGpu(false);
        setFDbus(false);
      }
      if (patch.gui.wayland !== undefined) setFWayland(patch.gui.wayland);
      if (patch.gui.x11 !== undefined) setFX11(patch.gui.x11);
      if (patch.gui.audio !== undefined) setFAudio(patch.gui.audio);
      if (patch.gui.gpu !== undefined) setFGpu(patch.gui.gpu);
      if (patch.gui.dbus !== undefined) setFDbus(patch.gui.dbus);
      if (patch.gui.dbusFilter !== undefined) setFDbusFilter(patch.gui.dbusFilter);
      if (patch.gui.nestedWayland !== undefined) setFNestedWayland(patch.gui.nestedWayland);
      if (patch.gui.clipboard !== undefined) setFClipboard(patch.gui.clipboard);
      if (patch.gui.audioPolicy !== undefined) setFPulseOnly(patch.gui.audioPolicy === "pulse");
      if (patch.gui.protect !== undefined) setFProtect(patch.gui.protect);
    }
    if (patch.security) {
      if (patch.security.seccomp !== undefined) setFSeccomp(patch.security.seccomp);
      if (patch.security.seccompMode !== undefined) setFSeccompMode(patch.security.seccompMode);
      if (patch.security.disableUserns !== undefined) setFStrict(patch.security.disableUserns);
      if (patch.security.confidential !== undefined) setFConfidential(patch.security.confidential);
      const ll = patch.security.landlock;
      if (ll) {
        if (ll.enabled !== undefined) setFLandlock(ll.enabled);
        if (ll.mode !== undefined) setFLandlockMode(ll.mode);
        if (ll.allow !== undefined) setFLandlockAllow(formatCsvList(ll.allow));
        if (ll.deny !== undefined) setFLandlockDeny(formatCsvList(ll.deny));
        if (ll.access !== undefined) setFLandlockAccess(ll.access);
        if (ll.network) {
          if (ll.network.enabled !== undefined) setFLandlockNet(ll.network.enabled);
          if (ll.network.connectPorts !== undefined) setFLandlockConnectPorts(formatCsvList(ll.network.connectPorts.map(String)));
          if (ll.network.bindPorts !== undefined) setFLandlockBindPorts(formatCsvList(ll.network.bindPorts.map(String)));
        }
      }
    }
    if (patch.privacy) {
      if (patch.privacy.maskSecrets !== undefined) setFMaskSecrets(patch.privacy.maskSecrets);
      if (patch.privacy.maskPaths !== undefined) setFMaskPaths(formatCsvList(patch.privacy.maskPaths));
      const fp = patch.privacy.fingerprint;
      if (patch.privacy.antiFingerprint !== undefined) {
        const v = patch.privacy.antiFingerprint;
        setFAntiFingerprint(v);
        if (!fp) {
          setFFpMachineId(v);
          setFFpPasswd(v);
          setFFpMac(v);
          setFFpIp(v);
        }
      } else if (fp && Object.values(fp).some((v) => v === true)) {
        setFAntiFingerprint(true);
      }
      if (fp) {
        if (fp.machineId !== undefined) setFFpMachineId(fp.machineId);
        if (fp.passwd !== undefined) setFFpPasswd(fp.passwd);
        if (fp.mac !== undefined) setFFpMac(fp.mac);
        if (fp.ip !== undefined) setFFpIp(fp.ip);
      }
    }
    if (patch.network) {
      if (patch.network.mode !== undefined) {
        setFNetMode(patch.network.mode);
        setFNet(patch.network.mode !== "isolated");
      }
      if (patch.network.proxy !== undefined) setFProxy(patch.network.proxy ?? "");
      if (patch.network.proxyMode !== undefined) setFProxyMode(patch.network.proxyMode);
    }
    if (patch.isolation) {
      if (patch.isolation.backend !== undefined) setFIsolationBackend(patch.isolation.backend);
      const vm = patch.isolation.microvm;
      if (vm) {
        if (vm.vcpus !== undefined) setFVmCpus(String(vm.vcpus));
        if (vm.memoryMb !== undefined) setFVmMemory(String(vm.memoryMb));
        if (vm.diskMb !== undefined) setFVmDisk(String(vm.diskMb));
        if (vm.kernel !== undefined) setFVmKernel(vm.kernel ?? "");
      }
    }
    if (patch.filesystem?.mode !== undefined) setFMode(patch.filesystem.mode);
    if (patch.encryption) {
      if (patch.encryption.enabled !== undefined) setFEncrypt(patch.encryption.enabled);
      if (patch.encryption.autoLock !== undefined) setFAutoLock(patch.encryption.autoLock);
      if (patch.encryption.encryptSnapshots !== undefined) setFEncryptSnapshots(patch.encryption.encryptSnapshots);
      if (patch.encryption.rootProtection !== undefined) setFRootProtection(patch.encryption.rootProtection);
    }
    if (patch.audit !== undefined) setFAudit(patch.audit);
    if (patch.trace !== undefined) setFTrace(patch.trace);
  }

  function applyPresetToEdit(name: string) {
    const preset = PRESETS.find((p) => p.name === name);
    if (!preset) return;
    const patch = preset.patch;
    if (patch.gui) {
      if (patch.gui.enabled === false) {
        setEWayland(false);
        setEX11(false);
        setEAudio(false);
        setEGpu(false);
        setEDbus(false);
      }
      if (patch.gui.wayland !== undefined) setEWayland(patch.gui.wayland);
      if (patch.gui.x11 !== undefined) setEX11(patch.gui.x11);
      if (patch.gui.audio !== undefined) setEAudio(patch.gui.audio);
      if (patch.gui.gpu !== undefined) setEGpu(patch.gui.gpu);
      if (patch.gui.dbus !== undefined) setEDbus(patch.gui.dbus);
      if (patch.gui.dbusFilter !== undefined) setEDbusFilter(patch.gui.dbusFilter);
      if (patch.gui.nestedWayland !== undefined) setENestedWayland(patch.gui.nestedWayland);
      if (patch.gui.clipboard !== undefined) setEClipboard(patch.gui.clipboard);
      if (patch.gui.audioPolicy !== undefined) setEPulseOnly(patch.gui.audioPolicy === "pulse");
      if (patch.gui.protect !== undefined) setEProtect(patch.gui.protect);
    }
    if (patch.security) {
      if (patch.security.seccomp !== undefined) setESeccomp(patch.security.seccomp);
      if (patch.security.seccompMode !== undefined) setESeccompMode(patch.security.seccompMode);
      if (patch.security.disableUserns !== undefined) setEStrict(patch.security.disableUserns);
      if (patch.security.confidential !== undefined) setEConfidential(patch.security.confidential);
      const ll = patch.security.landlock;
      if (ll) {
        if (ll.enabled !== undefined) setELandlock(ll.enabled);
        if (ll.mode !== undefined) setELandlockMode(ll.mode);
        if (ll.allow !== undefined) setELandlockAllow(formatCsvList(ll.allow));
        if (ll.deny !== undefined) setELandlockDeny(formatCsvList(ll.deny));
        if (ll.access !== undefined) setELandlockAccess(ll.access);
        if (ll.network) {
          if (ll.network.enabled !== undefined) setELandlockNet(ll.network.enabled);
          if (ll.network.connectPorts !== undefined) setELandlockConnectPorts(formatCsvList(ll.network.connectPorts.map(String)));
          if (ll.network.bindPorts !== undefined) setELandlockBindPorts(formatCsvList(ll.network.bindPorts.map(String)));
        }
      }
    }
    if (patch.privacy) {
      if (patch.privacy.maskSecrets !== undefined) setEMaskSecrets(patch.privacy.maskSecrets);
      if (patch.privacy.maskPaths !== undefined) setEMaskPaths(formatCsvList(patch.privacy.maskPaths));
      const fp = patch.privacy.fingerprint;
      if (patch.privacy.antiFingerprint !== undefined) {
        const v = patch.privacy.antiFingerprint;
        setEAntiFingerprint(v);
        if (!fp) {
          setEFpMachineId(v);
          setEFpPasswd(v);
          setEFpMac(v);
          setEFpIp(v);
        }
      } else if (fp && Object.values(fp).some((v) => v === true)) {
        setEAntiFingerprint(true);
      }
      if (fp) {
        if (fp.machineId !== undefined) setEFpMachineId(fp.machineId);
        if (fp.passwd !== undefined) setEFpPasswd(fp.passwd);
        if (fp.mac !== undefined) setEFpMac(fp.mac);
        if (fp.ip !== undefined) setEFpIp(fp.ip);
      }
    }
    if (patch.network) {
      if (patch.network.mode !== undefined) {
        setENetMode(patch.network.mode);
        setENet(patch.network.mode !== "isolated");
      }
      if (patch.network.proxy !== undefined) setEProxy(patch.network.proxy ?? "");
      if (patch.network.proxyMode !== undefined) setEProxyMode(patch.network.proxyMode);
    }
    if (patch.isolation) {
      if (patch.isolation.backend !== undefined) setEIsolationBackend(patch.isolation.backend);
      const vm = patch.isolation.microvm;
      if (vm) {
        if (vm.vcpus !== undefined) setEVmCpus(String(vm.vcpus));
        if (vm.memoryMb !== undefined) setEVmMemory(String(vm.memoryMb));
        if (vm.diskMb !== undefined) setEVmDisk(String(vm.diskMb));
        if (vm.kernel !== undefined) setEVmKernel(vm.kernel ?? "");
      }
    }
    if (patch.filesystem?.mode !== undefined) setEMode(patch.filesystem.mode);
    if (patch.encryption) {
      if (patch.encryption.enabled !== undefined) setEEncrypt(patch.encryption.enabled);
      if (patch.encryption.autoLock !== undefined) setEAutoLock(patch.encryption.autoLock);
      if (patch.encryption.encryptSnapshots !== undefined) setEEncryptSnapshots(patch.encryption.encryptSnapshots);
      if (patch.encryption.rootProtection !== undefined) setERootProtection(patch.encryption.rootProtection);
    }
    if (patch.audit !== undefined) setEAudit(patch.audit);
    if (patch.trace !== undefined) setETrace(patch.trace);
  }

  function parseLimitField(value: string, label: string): number | undefined {
    const v = value.trim();
    if (v === "" || v === "0") return undefined;
    if (!/^\d+$/.test(v) || Number(v) <= 0) throw new Error(`${label}: positive integer or empty`);
    return Number(v);
  }

  async function saveEdit() {
    const box = selectedBox();
    if (!box) return;
    let containerPassword: string | undefined;
    if (eEncrypt() && !box.config.encryption.enabled) {
      const pw = await askPassword("Container password", `Encrypt container for "${box.config.name}"`);
      if (!pw) return;
      containerPassword = pw;
    }
    setBusy(true);
    try {
      const privUid = parseOptionalId(ePrivUid(), "Privileged UID");
      const privGid = parseOptionalId(ePrivGid(), "Privileged GID");
      const vmCpus = parseVmInt(eVmCpus(), "VM vCPUs", 1, 64, 2);
      const vmMemory = parseVmInt(eVmMemory(), "VM memory MB", 128, 262144, 1024);
      const vmDisk = parseVmInt(eVmDisk(), "VM disk MB", 256, 1048576, 2048);
      const rulesInput = parseRulesField(eRules());
      const portsInput = parsePortsField(ePorts());
      const connectPortsInput = parsePortListField(eLandlockConnectPorts(), "Landlock connect ports");
      const bindPortsInput = parsePortListField(eLandlockBindPorts(), "Landlock bind ports");
      const triggerTimeout = parseTriggerTimeoutField(eTrigTimeout());
      const limitsInput = limitsFromFields({
        memory: eMem(), pids: ePids(), cpu: eCpu(), processMemory: eProcessMem(), memoryHigh: eMemoryHigh(),
        swapMax: eSwapMax(), cpuWeight: eCpuWeight(), ioWeight: eIoWeight(), ioMax: eIoMax(),
        cpusetCpus: eCpusetCpus(), cpusetMems: eCpusetMems(),
      });
      const gui: GuiConfig = {
        ...box.config.gui,
        enabled: eWayland() || eX11() || eAudio() || eGpu() || eDbus(),
        wayland: eWayland(),
        x11: eX11(),
        audio: eAudio(),
        gpu: eGpu(),
        dbus: eDbus(),
        dbusFilter: eDbusFilter(),
        dbusAllow: splitCsvList(eDbusAllow()),
        dbusDeny: splitCsvList(eDbusDeny()),
        nestedWayland: eNestedWayland(),
        clipboard: eClipboard(),
        audioPolicy: ePulseOnly() ? "pulse" : "full",
        protect: eProtect(),
      };
      const proxy = eProxy().trim();
      const patch = {
        description: eDesc().trim(),
        command: eCommand().trim() || box.config.command,
        hostname: eHostname().trim() || box.config.name,
        workingDir: eWorkingDir().trim() || undefined,
        storagePath: eDataDir().trim() || undefined,
        ramDisk: eRamDisk(),
        encryption: {
          ...box.config.encryption,
          enabled: eEncrypt(),
          autoLock: eAutoLock(),
          encryptSnapshots: eEncryptSnapshots(),
          rootProtection: eRootProtection(),
        },
        filesystem: { ...box.config.filesystem, mode: eMode() },
        network: {
          ...box.config.network,
          enabled: eNetMode() !== "isolated",
          mode: eNetMode(),
          backend: eNetBackend(),
          proxy: proxy || undefined,
          proxyMode: proxy ? eProxyMode() : "off",
          dns: {
            enabled: eDnsEnabled(),
            mode: eDnsMode(),
            allow: splitCsvList(eDnsAllow()),
            deny: splitCsvList(eDnsDeny()),
            servers: splitCsvList(eDnsServers()),
          },
          rules: rulesInput,
          ports: portsInput,
          staticIp: eStaticIp().trim() || undefined,
          staticMac: eStaticMac().trim() || undefined,
          incoming: eIncoming(),
        },
        gui,
        security: {
          ...box.config.security,
          seccomp: eSeccomp(),
          seccompMode: eSeccompMode(),
          disableUserns: eStrict(),
          dropCaps: eDropCaps(),
          confidential: eConfidential(),
          landlock: {
            enabled: eLandlock(),
            mode: eLandlockMode(),
            allow: splitCsvList(eLandlockAllow()),
            deny: splitCsvList(eLandlockDeny()),
            access: eLandlockAccess(),
            network: {
              enabled: eLandlockNet(),
              connectPorts: connectPortsInput,
              bindPorts: bindPortsInput,
            },
          },
        },
        privacy: {
          ...box.config.privacy,
          maskSecrets: eMaskSecrets(),
          maskPaths: splitCsvList(eMaskPaths()),
          antiFingerprint: eAntiFingerprint(),
          fingerprint: {
            machineId: eFpMachineId(),
            passwd: eFpPasswd(),
            mac: eFpMac(),
            ip: eFpIp(),
          },
        },
        triggers: {
          init: splitCmdList(eTrigInit()),
          start: splitCmdList(eTrigStart()),
          stop: splitCmdList(eTrigStop()),
          exit: splitCmdList(eTrigExit()),
          recovery: splitCmdList(eTrigRecovery()),
          timeoutMs: triggerTimeout,
        },
        programs: {
          force: splitCmdList(eProgramForce()),
          start: splitCmdList(eProgramStart()),
          commandLine: parseCmdlineRulesField(eCmdlineRules()),
        },
        privileged: { enabled: ePrivileged(), uid: privUid, gid: privGid },
        isolation: {
          backend: eIsolationBackend(),
          microvm: {
            vcpus: vmCpus,
            memoryMb: vmMemory,
            diskMb: vmDisk,
            kernel: eVmKernel().trim() || undefined,
          },
        },
        audit: eAudit(),
        trace: eTrace(),
        limits: limitsInput,
      };
      const updated = await rpcCall<BoxConfig>("boxes.update", { name: box.config.name, patch });
      if (updated?.encryption?.enabled && containerPassword) {
        const st = await rpcCall<ContainerStatus>("boxes.container", { name: box.config.name });
        if (!st.initialized) {
          await rpcCall("boxes.containerInit", { name: box.config.name, password: containerPassword });
        }
      }
      setView("main");
      await refresh(false);
      showToast(
        "success",
        box.runtime.status === "running" ? "Saved — restart box (s, r) to apply" : "Settings saved",
      );
    } catch (error) {
      showToast("error", error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  }

  async function startSelected(commandOverride?: string) {
    const box = selectedBox();
    if (!box) return;
    let password: string | undefined;
    if (box.config.encryption.enabled) {
      try {
        const st = await rpcCall<ContainerStatus>("boxes.container", { name: box.config.name });
        setSnapContainer(st);
        if (!st.initialized) {
          showToast("error", "Container not initialized: sandbox container " + box.config.name + " init");
          return;
        }
        if (st.locked || !st.keyLoaded) {
          const pw = await askPassword("Unlock container", `Box: ${box.config.name}`);
          if (!pw) return;
          password = pw;
        }
      } catch (error) {
        showToast("error", error instanceof Error ? error.message : String(error));
        return;
      }
    }
    setBusy(true);
    try {
      await rpcCall("boxes.start", { name: box.config.name, command: commandOverride, password });
      setView("main");
      await refresh(false);
      showToast("success", `Started "${box.config.name}"`);
    } catch (error) {
      showToast("error", error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  }

  async function runSelectedCommand(command: string) {
    const box = selectedBox();
    if (!box) return;
    setBusy(true);
    try {
      const res = await rpcCall<{ mode: "started" | "spawned"; pid?: number }>("boxes.spawn", {
        name: box.config.name,
        command,
      });
      setView("main");
      await refresh(false);
      showToast("success", res.mode === "spawned" ? `Started in "${box.config.name}"` : `Started "${box.config.name}"`);
      setTimeout(() => void refresh(), 600);
    } catch (error) {
      showToast("error", error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  }

  function switchPreviewTab(tab: PreviewTab) {
    setPreviewTab(tab);
    if (tab === "log") setPreviewLogScroll(0);
    else if (tab === "files") setChangesScroll(0);
    else setNetScroll(0);
    syncEventFilter(true);
  }

  function cyclePreviewTab(dir: 1 | -1 = 1) {
    const idx = PREVIEW_TABS.indexOf(previewTab());
    switchPreviewTab(PREVIEW_TABS[(idx + dir + PREVIEW_TABS.length) % PREVIEW_TABS.length]);
  }

  function refreshActivePreview() {
    const box = selectedBox();
    if (!box) return;
    if (previewTab() === "log") {
      setLogScroll(0);
      setPreviewLogScroll(0);
    } else if (previewTab() === "files") {
      setChangesScroll(0);
    } else {
      setNetScroll(0);
    }
    syncEventFilter(true);
  }

  function scrollPreviewBy(delta: number) {
    const tab = previewTab();
    if (tab === "log") {
      setPreviewLogScroll((s) => Math.max(0, Math.min(logScrollMax(), s - delta)));
    } else if (tab === "files") {
      setChangesScroll((s) => Math.max(0, Math.min(filesScrollMax(), s + delta)));
    } else {
      setNetScroll((s) => Math.max(0, Math.min(netScrollMax(), s + delta)));
    }
  }

  function scrollPreviewPage(dir: -1 | 1) {
    const tab = previewTab();
    if (tab === "log") {
      const page = logViewHeight();
      setPreviewLogScroll((s) => Math.max(0, Math.min(logScrollMax(), s - dir * page)));
    } else if (tab === "files") {
      const page = filesViewHeight();
      setChangesScroll((s) => Math.max(0, Math.min(filesScrollMax(), s + dir * page)));
    } else {
      const page = netViewHeight();
      setNetScroll((s) => Math.max(0, Math.min(netScrollMax(), s + dir * page)));
    }
  }

  function scrollPreviewTo(pos: "top" | "bottom") {
    const tab = previewTab();
    if (tab === "log") {
      setPreviewLogScroll(pos === "top" ? logScrollMax() : 0);
    } else if (tab === "files") {
      setChangesScroll(pos === "top" ? 0 : filesScrollMax());
    } else {
      setNetScroll(pos === "top" ? 0 : netScrollMax());
    }
  }

  function fileActivitiesAsText(): string {
    return fileActivities()
      .map((a) => {
        const chain = a.chain.length > 0 ? a.chain.join(" → ") : a.process;
        return `${chain} (${a.pid}) --${a.action}--> ${a.path}${a.oldPath ? ` (from ${a.oldPath})` : ""} [${a.source}]`;
      })
      .join("\n");
  }

  async function commitAllChanges() {
    const box = selectedBox();
    if (!box) return;
    setBusy(true);
    try {
      const res = await rpcCall<CommitResult>("boxes.commit", { name: box.config.name });
      await refresh(false);
      if (res.errors.length > 0) {
        showToast("error", `Committed ${res.committed}, deleted ${res.deleted}, errors: ${res.errors[0]}`);
      } else {
        showToast("success", `Committed ${res.committed} file(s) to host, deleted ${res.deleted}`);
      }
    } catch (error) {
      showToast("error", error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  }

  async function stopSelected() {
    const box = selectedBox();
    if (!box) return;
    setBusy(true);
    try {
      await rpcCall("boxes.stop", { name: box.config.name });
      await refresh(false);
      showToast("info", `Stopped "${box.config.name}"`);
    } catch (error) {
      showToast("error", error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  }

  async function deleteSelected() {
    const box = selectedBox();
    if (!box) return;
    setBusy(true);
    try {
      await rpcCall("boxes.delete", { name: box.config.name, purge: true });
      setView("main");
      await refresh(false);
      showToast("info", `Deleted "${box.config.name}"`);
    } catch (error) {
      showToast("error", error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  }

  const selectedSnapshot = createMemo(() => {
    const list = snapshots();
    if (list.length === 0) return undefined;
    return list[Math.min(snapIndex(), list.length - 1)];
  });

  async function refreshSnapshots(silent = true): Promise<void> {
    const box = selectedBox();
    if (!box) return;
    const name = box.config.name;
    try {
      const [list, container] = await Promise.all([
        rpcCall<SnapshotInfo[]>("snapshots.list", { name }),
        rpcCall<ContainerStatus>("boxes.container", { name }),
      ]);
      if (selectedBox()?.config.name !== name) return;
      setSnapshots(list);
      setSnapContainer(container);
      if (snapIndex() >= list.length) setSnapIndex(Math.max(0, list.length - 1));
    } catch (error) {
      if (!silent) showToast("error", error instanceof Error ? error.message : String(error));
    }
  }

  async function openSnapshots() {
    const box = selectedBox();
    if (!box) return;
    setSnapIndex(0);
    setSnapFileSelected(new Set<string>());
    setSnapFilePassword(undefined);
    setView("snapshots");
    await refreshSnapshots();
  }

  function snapshotNeedsPassword(snap: SnapshotInfo): boolean {
    if (!snap.encrypted) return false;
    const st = snapContainer();
    if (snap.keyMode === "container" && st && st.keyLoaded && !st.locked) return false;
    return true;
  }

  async function ensureContainerUnlockedUI(): Promise<boolean> {
    const box = selectedBox();
    if (!box) return false;
    if (!box.config.encryption.enabled) return true;
    const name = box.config.name;
    let st: ContainerStatus;
    try {
      st = await rpcCall<ContainerStatus>("boxes.container", { name });
      setSnapContainer(st);
    } catch (error) {
      showToast("error", error instanceof Error ? error.message : String(error));
      return false;
    }
    if (!st.initialized) {
      showToast("error", "Container not initialized: sandbox container " + name + " init");
      return false;
    }
    if (!st.locked && st.keyLoaded) return true;
    const pw = await askPassword("Unlock container", `Box: ${name}`);
    if (!pw) return false;
    setBusy(true);
    try {
      const res = await rpcCall<ContainerStatus>("boxes.containerUnlock", { name, password: pw });
      setSnapContainer(res);
      showToast("success", `Container unlocked for "${name}"`);
      return true;
    } catch (error) {
      showToast("error", error instanceof Error ? error.message : String(error));
      return false;
    } finally {
      setBusy(false);
    }
  }

  async function createSnapshotUI(kind: "full" | "incremental" | "native" | "encrypted") {
    const box = selectedBox();
    if (!box) return;
    const name = box.config.name;
    if (box.config.encryption.enabled && !(await ensureContainerUnlockedUI())) return;
    const encrypt = kind === "encrypted" ? true : kind === "native" ? false : box.config.encryption.encryptSnapshots;
    let password: string | undefined;
    if (encrypt) {
      const st = snapContainer() ?? (await rpcCall<ContainerStatus>("boxes.container", { name }));
      if (!(st.initialized && !st.locked && st.keyLoaded)) {
        const pw = await askPassword(
          "Snapshot password",
          kind === "encrypted" ? `Encrypt snapshot for ${name}` : `Box ${name} encrypts snapshots by default`,
        );
        if (!pw) return;
        password = pw;
      }
    }
    setBusy(true);
    try {
      const res = await rpcCall<SnapshotInfo>("snapshots.create", {
        name,
        incremental: kind === "incremental",
        native: kind === "native",
        encrypt,
        password,
      });
      await refreshSnapshots();
      showToast(
        "success",
        `Created ${res.kind ?? "full"} snapshot ${res.id}${res.encrypted ? " (encrypted)" : ""}`,
      );
    } catch (error) {
      showToast("error", error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  }

  async function restoreSnapshotUI() {
    const box = selectedBox();
    const snap = selectedSnapshot();
    if (!box || !snap) return;
    const name = box.config.name;
    if (!(await ensureContainerUnlockedUI())) return;
    let password: string | undefined;
    if (snapshotNeedsPassword(snap)) {
      const pw = await askPassword("Snapshot password", `Decrypt snapshot ${snap.id}`);
      if (!pw) return;
      password = pw;
    }
    setBusy(true);
    try {
      await rpcCall("snapshots.restore", { name, id: snap.id, password });
      await refreshSnapshots();
      await refresh(false);
      showToast("success", `Restored snapshot ${snap.id}`);
    } catch (error) {
      showToast("error", error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  }

  async function openSnapshotFilesUI() {
    const box = selectedBox();
    const snap = selectedSnapshot();
    if (!box || !snap) return;
    const name = box.config.name;
    let password: string | undefined;
    if (snapshotNeedsPassword(snap)) {
      const pw = await askPassword("Snapshot password", `Open snapshot ${snap.id}`);
      if (!pw) return;
      password = pw;
    }
    setBusy(true);
    try {
      const files = await rpcCall<SnapshotFileEntry[]>("snapshots.listFiles", { name, id: snap.id, password });
      setSnapFiles(files);
      setSnapFileSelected(new Set<string>());
      setSnapFileIndex(0);
      setSnapFilePassword(password);
      setSnapFileTotal(files.length);
      setView("snapshot-files");
    } catch (error) {
      showToast("error", error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  }

  async function restoreSelectedSnapshotFilesUI() {
    const box = selectedBox();
    const snap = selectedSnapshot();
    if (!box || !snap) return;
    const name = box.config.name;
    const paths = [...snapFileSelected()];
    if (paths.length === 0) {
      showToast("info", "Select files with Space first");
      return;
    }
    if (!(await ensureContainerUnlockedUI())) return;
    let password = snapFilePassword();
    if (snap.encrypted && snapshotNeedsPassword(snap) && !password) {
      const pw = await askPassword("Snapshot password", `Decrypt snapshot ${snap.id}`);
      if (!pw) return;
      password = pw;
    }
    setBusy(true);
    try {
      await rpcCall("snapshots.restore", { name, id: snap.id, paths, password });
      setView("snapshots");
      await refreshSnapshots();
      await refresh(false);
      showToast("success", `Recovered ${paths.length} path(s) from ${snap.id}`);
    } catch (error) {
      showToast("error", error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  }

  async function deleteSnapshotUI() {
    const box = selectedBox();
    const snap = selectedSnapshot();
    if (!box || !snap) return;
    setBusy(true);
    try {
      await rpcCall("snapshots.delete", { name: box.config.name, id: snap.id });
      await refreshSnapshots();
      showToast("info", `Deleted snapshot ${snap.id}`);
    } catch (error) {
      showToast("error", error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  }

  async function containerUnlockUI() {
    const box = selectedBox();
    if (!box) return;
    const name = box.config.name;
    const pw = await askPassword("Unlock container", `Box: ${name}`);
    if (!pw) return;
    setBusy(true);
    try {
      const res = await rpcCall<ContainerStatus>("boxes.containerUnlock", { name, password: pw });
      setSnapContainer(res);
      showToast("success", `Container unlocked for "${name}"`);
    } catch (error) {
      showToast("error", error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  }

  async function containerLockUI() {
    const box = selectedBox();
    if (!box) return;
    const name = box.config.name;
    const st = snapContainer();
    if (st?.initialized && st.locked) {
      showToast("info", "Container is already locked");
      return;
    }
    let password: string | undefined;
    if (!st?.keyLoaded) {
      const pw = await askPassword("Lock container", `Confirm password for ${name}`);
      if (!pw) return;
      password = pw;
    }
    setBusy(true);
    try {
      const res = await rpcCall<ContainerStatus>("boxes.containerLock", { name, password });
      setSnapContainer(res);
      showToast("success", `Container locked for "${name}" (upper encrypted)`);
    } catch (error) {
      showToast("error", error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  }

  async function containerBackupUI() {
    const box = selectedBox();
    if (!box) return;
    const name = box.config.name;
    const pw = await askPassword("Backup master key", `Confirm container password for ${name}`);
    if (!pw) return;
    setBusy(true);
    try {
      const res = await rpcCall<{ path: string; masterKey: string; createdAt: string }>("boxes.containerBackup", {
        name,
        password: pw,
      });
      await refreshSnapshots();
      showToast("success", `Master-key backup saved: ${res.path}`);
    } catch (error) {
      showToast("error", error instanceof Error ? error.message : String(error));
    } finally {
      setBusy(false);
    }
  }

  function snapshotsAsText(): string {
    const box = selectedBox();
    const lines: string[] = [];
    if (box) lines.push(`snapshots for ${box.config.name}`);
    const st = snapContainer();
    if (st) {
      lines.push(
        `container: ${st.initialized ? (st.locked ? "locked" : "unlocked") : "not initialized"} · auto-lock ${st.autoLock ? "on" : "off"} · encrypt snapshots ${st.encryptSnapshots ? "on" : "off"}${st.hasBackup ? " · backup present" : ""}`,
      );
    }
    for (const snap of snapshots()) {
      lines.push(
        `${snap.id}  ${snap.kind ?? "full"}${snap.encrypted ? `  encrypted:${snap.keyMode ?? "password"}` : ""}${snap.parent ? `  parent=${snap.parent}` : ""}  ${formatBytes(snap.size)}  ${snap.createdAt}`,
      );
    }
    return lines.join("\n");
  }

  function currentTextField(): { get: () => string; set: (v: string) => void } | undefined {
    switch (field()) {
      case "name":
        return { get: fName, set: setFName };
      case "description":
        return { get: fDesc, set: setFDesc };
      case "command":
        return { get: fCommand, set: setFCommand };
      case "dataDir":
        return { get: fDataDir, set: setFDataDir };
      case "proxy":
        return { get: fProxy, set: setFProxy };
      case "triggerInit":
        return { get: fTrigInit, set: setFTrigInit };
      case "triggerStart":
        return { get: fTrigStart, set: setFTrigStart };
      case "triggerStop":
        return { get: fTrigStop, set: setFTrigStop };
      case "triggerExit":
        return { get: fTrigExit, set: setFTrigExit };
      case "triggerRecovery":
        return { get: fTrigRecovery, set: setFTrigRecovery };
      case "programForce":
        return { get: fProgramForce, set: setFProgramForce };
      case "programStart":
        return { get: fProgramStart, set: setFProgramStart };
      case "cmdlineRules":
        return { get: fCmdlineRules, set: setFCmdlineRules };
      case "privUid":
        return { get: fPrivUid, set: setFPrivUid };
      case "privGid":
        return { get: fPrivGid, set: setFPrivGid };
      case "vmCpus":
        return { get: fVmCpus, set: setFVmCpus };
      case "vmMemory":
        return { get: fVmMemory, set: setFVmMemory };
      case "vmDisk":
        return { get: fVmDisk, set: setFVmDisk };
      case "vmKernel":
        return { get: fVmKernel, set: setFVmKernel };
      case "hostname":
        return { get: fHostname, set: setFHostname };
      case "workingDir":
        return { get: fWorkingDir, set: setFWorkingDir };
      case "dnsAllow":
        return { get: fDnsAllow, set: setFDnsAllow };
      case "dnsDeny":
        return { get: fDnsDeny, set: setFDnsDeny };
      case "dnsServers":
        return { get: fDnsServers, set: setFDnsServers };
      case "rules":
        return { get: fRules, set: setFRules };
      case "ports":
        return { get: fPorts, set: setFPorts };
      case "staticIp":
        return { get: fStaticIp, set: setFStaticIp };
      case "staticMac":
        return { get: fStaticMac, set: setFStaticMac };
      case "dbusAllow":
        return { get: fDbusAllow, set: setFDbusAllow };
      case "dbusDeny":
        return { get: fDbusDeny, set: setFDbusDeny };
      case "landlockAllow":
        return { get: fLandlockAllow, set: setFLandlockAllow };
      case "landlockDeny":
        return { get: fLandlockDeny, set: setFLandlockDeny };
      case "landlockConnectPorts":
        return { get: fLandlockConnectPorts, set: setFLandlockConnectPorts };
      case "landlockBindPorts":
        return { get: fLandlockBindPorts, set: setFLandlockBindPorts };
      case "maskPaths":
        return { get: fMaskPaths, set: setFMaskPaths };
      case "triggerTimeout":
        return { get: fTrigTimeout, set: setFTrigTimeout };
      case "memory":
        return { get: fMem, set: setFMem };
      case "pids":
        return { get: fPids, set: setFPids };
      case "cpu":
        return { get: fCpu, set: setFCpu };
      case "processMemory":
        return { get: fProcessMem, set: setFProcessMem };
      case "memoryHigh":
        return { get: fMemoryHigh, set: setFMemoryHigh };
      case "swapMax":
        return { get: fSwapMax, set: setFSwapMax };
      case "cpuWeight":
        return { get: fCpuWeight, set: setFCpuWeight };
      case "ioWeight":
        return { get: fIoWeight, set: setFIoWeight };
      case "ioMax":
        return { get: fIoMax, set: setFIoMax };
      case "cpusetCpus":
        return { get: fCpusetCpus, set: setFCpusetCpus };
      case "cpusetMems":
        return { get: fCpusetMems, set: setFCpusetMems };
      default:
        return undefined;
    }
  }

  function cycleField(dir: 1 | -1) {
    const rows = newVisibleRows();
    if (rows.length === 0) return;
    const idx = rows.findIndex((r) => r.id === field());
    const next = (idx < 0 ? 0 : idx + dir + rows.length) % rows.length;
    setField(rows[next].id);
  }

  function currentEditTextField(): { get: () => string; set: (v: string) => void } | undefined {
    switch (eField()) {
      case "description":
        return { get: eDesc, set: setEDesc };
      case "command":
        return { get: eCommand, set: setECommand };
      case "hostname":
        return { get: eHostname, set: setEHostname };
      case "dataDir":
        return { get: eDataDir, set: setEDataDir };
      case "proxy":
        return { get: eProxy, set: setEProxy };
      case "memory":
        return { get: eMem, set: setEMem };
      case "pids":
        return { get: ePids, set: setEPids };
      case "cpu":
        return { get: eCpu, set: setECpu };
      case "triggerInit":
        return { get: eTrigInit, set: setETrigInit };
      case "triggerStart":
        return { get: eTrigStart, set: setETrigStart };
      case "triggerStop":
        return { get: eTrigStop, set: setETrigStop };
      case "triggerExit":
        return { get: eTrigExit, set: setETrigExit };
      case "triggerRecovery":
        return { get: eTrigRecovery, set: setETrigRecovery };
      case "programForce":
        return { get: eProgramForce, set: setEProgramForce };
      case "programStart":
        return { get: eProgramStart, set: setEProgramStart };
      case "cmdlineRules":
        return { get: eCmdlineRules, set: setECmdlineRules };
      case "privUid":
        return { get: ePrivUid, set: setEPrivUid };
      case "privGid":
        return { get: ePrivGid, set: setEPrivGid };
      case "vmCpus":
        return { get: eVmCpus, set: setEVmCpus };
      case "vmMemory":
        return { get: eVmMemory, set: setEVmMemory };
      case "vmDisk":
        return { get: eVmDisk, set: setEVmDisk };
      case "vmKernel":
        return { get: eVmKernel, set: setEVmKernel };
      case "workingDir":
        return { get: eWorkingDir, set: setEWorkingDir };
      case "dnsAllow":
        return { get: eDnsAllow, set: setEDnsAllow };
      case "dnsDeny":
        return { get: eDnsDeny, set: setEDnsDeny };
      case "dnsServers":
        return { get: eDnsServers, set: setEDnsServers };
      case "rules":
        return { get: eRules, set: setERules };
      case "ports":
        return { get: ePorts, set: setEPorts };
      case "staticIp":
        return { get: eStaticIp, set: setEStaticIp };
      case "staticMac":
        return { get: eStaticMac, set: setEStaticMac };
      case "dbusAllow":
        return { get: eDbusAllow, set: setEDbusAllow };
      case "dbusDeny":
        return { get: eDbusDeny, set: setEDbusDeny };
      case "landlockAllow":
        return { get: eLandlockAllow, set: setELandlockAllow };
      case "landlockDeny":
        return { get: eLandlockDeny, set: setELandlockDeny };
      case "landlockConnectPorts":
        return { get: eLandlockConnectPorts, set: setELandlockConnectPorts };
      case "landlockBindPorts":
        return { get: eLandlockBindPorts, set: setELandlockBindPorts };
      case "maskPaths":
        return { get: eMaskPaths, set: setEMaskPaths };
      case "triggerTimeout":
        return { get: eTrigTimeout, set: setETrigTimeout };
      case "processMemory":
        return { get: eProcessMem, set: setEProcessMem };
      case "memoryHigh":
        return { get: eMemoryHigh, set: setEMemoryHigh };
      case "swapMax":
        return { get: eSwapMax, set: setESwapMax };
      case "cpuWeight":
        return { get: eCpuWeight, set: setECpuWeight };
      case "ioWeight":
        return { get: eIoWeight, set: setEIoWeight };
      case "ioMax":
        return { get: eIoMax, set: setEIoMax };
      case "cpusetCpus":
        return { get: eCpusetCpus, set: setECpusetCpus };
      case "cpusetMems":
        return { get: eCpusetMems, set: setECpusetMems };
      default:
        return undefined;
    }
  }

  function cycleEditField(dir: 1 | -1) {
    const rows = editVisibleRows();
    if (rows.length === 0) return;
    const idx = rows.findIndex((r) => r.id === eField());
    const next = (idx < 0 ? 0 : idx + dir + rows.length) % rows.length;
    setEField(rows[next].id);
  }

  usePaste((event) => {
    const raw = new TextDecoder().decode(event.bytes);
    if (view() === "terminal") {
      ptyStream?.write(raw);
      return;
    }
    const text = raw.replace(/\r?\n/g, " ");
    if (view() === "search") {
      setSearchQuery((q) => q + text);
      setSearchIndex(0);
      return;
    }
    if (view() === "password") {
      setPasswordValue(passwordValue() + text);
    } else if (view() === "new") {
      const tf = currentTextField();
      if (tf) tf.set(tf.get() + text);
    } else if (view() === "edit") {
      const tf = currentEditTextField();
      if (tf) tf.set(tf.get() + text);
    } else if (view() === "run") {
      setRunCommand(runCommand() + text);
    }
  });

  useKeyboard((key) => {
    if (key.eventType === "release") return;
    const name = key.name;

    if (view() === "terminal") {
      if ((key.ctrl && name === "]") || name === "f10") {
        key.preventDefault?.();
        key.stopPropagation?.();
        closeTerminal();
        return;
      }
      const seq = terminalKeySequence(key);
      if (seq) ptyStream?.write(seq);
      return;
    }

    // Copy selected text (mouse drag) with Ctrl+C / Ctrl+Shift+C / Super+C / Ctrl+Insert.
    const isCopyCombo =
      (key.ctrl && name === "c") ||
      (key.ctrl && key.shift && name === "c") ||
      (key.super && name === "c") ||
      (key.ctrl && name === "insert");
    if (isCopyCombo) {
      const selection = renderer.getSelection();
      const selected = selection?.getSelectedText?.() ?? "";
      if (selected.trim().length > 0) {
        key.preventDefault?.();
        key.stopPropagation?.();
        void copyText(selected, "selection");
        return;
      }
      // Ctrl+Shift+C with no selection should never quit the app.
      if (key.ctrl && (key.shift || name === "insert")) {
        key.preventDefault?.();
        return;
      }
    }

    if (view() === "password") {
      if (name === "escape") {
        key.preventDefault?.();
        finishPassword(null);
        return;
      }
      if (name === "return" || name === "enter") {
        key.preventDefault?.();
        finishPassword(passwordValue());
        return;
      }
      if (name === "backspace") {
        setPasswordValue((v) => v.slice(0, -1));
        return;
      }
      if (!key.ctrl && !key.meta && key.sequence && key.sequence.length === 1 && key.sequence.charCodeAt(0) >= 32) {
        setPasswordValue((v) => v + key.sequence);
        return;
      }
      return;
    }

    if (view() === "search") {
      if (name === "escape") {
        closeSearch();
        return;
      }
      if (name === "backspace") {
        setSearchQuery((q) => q.slice(0, -1));
        setSearchIndex(0);
        return;
      }
      if (name === "up") {
        setSearchIndex((i) => Math.max(0, i - 1));
        return;
      }
      if (name === "down") {
        setSearchIndex((i) => Math.min(Math.max(0, searchResults().length - 1), i + 1));
        return;
      }
      if (name === "return" || name === "enter") {
        applySearchSelection();
        return;
      }
      if (!key.ctrl && !key.meta && (name === "space" || name === " " || key.sequence === " " || (key.sequence && key.sequence.length === 1 && key.sequence.charCodeAt(0) >= 32))) {
        setSearchQuery((q) => q + (name === "space" || name === " " || key.sequence === " " ? " " : key.sequence));
        setSearchIndex(0);
        return;
      }
      return;
    }

    if (name === "escape") {
      if (renderer.getSelection()) {
        renderer.clearSelection();
        return;
      }
      if (view() === "snapshot-files") {
        setView("snapshots");
        return;
      }
      if (view() === "snapshots") {
        setView("main");
        return;
      }
      if (view() !== "main") {
        setView("main");
      }
      return;
    }

    if (view() === "presets") {
      if (name === "y") {
        void copyText(PRESET_COMPARISON_TEXT, "presets");
        return;
      }
      if (name === "return" || name === "enter" || name === "?" || name === "q" || name === "escape") setView("main");
      return;
    }

    if (view() === "help") {
      if (name === "y") {
        void copyText(HELP_TEXT, "help");
        return;
      }
      if (name === "return" || name === "enter" || name === "?" || name === "q" || name === "escape") setView("main");
      return;
    }

    if (view() === "confirm-delete") {
      if (name === "y") void deleteSelected();
      else if (name === "n" || name === "escape") setView("main");
      return;
    }

    if (view() === "snapshots") {
      const list = snapshots();
      if (name === "up" || name === "k") {
        setSnapIndex((i) => Math.max(0, i - 1));
        return;
      }
      if (name === "down" || name === "j") {
        setSnapIndex((i) => Math.min(Math.max(0, list.length - 1), i + 1));
        return;
      }
      if (name === "c") {
        void createSnapshotUI("full");
        return;
      }
      if (name === "i") {
        void createSnapshotUI("incremental");
        return;
      }
      if (name === "n") {
        void createSnapshotUI("native");
        return;
      }
      if (name === "x") {
        void createSnapshotUI("encrypted");
        return;
      }
      if (name === "r") {
        void restoreSnapshotUI();
        return;
      }
      if (name === "v" || name === "return" || name === "enter") {
        void openSnapshotFilesUI();
        return;
      }
      if (name === "d") {
        void deleteSnapshotUI();
        return;
      }
      if (name === "u") {
        void containerUnlockUI();
        return;
      }
      if (name === "l") {
        void containerLockUI();
        return;
      }
      if (name === "b") {
        void containerBackupUI();
        return;
      }
      if (name === "y") {
        void copyText(snapshotsAsText(), "snapshots");
        return;
      }
      return;
    }

    if (view() === "snapshot-files") {
      const files = snapFiles();
      if (name === "up" || name === "k") {
        setSnapFileIndex((i) => Math.max(0, i - 1));
        return;
      }
      if (name === "down" || name === "j") {
        setSnapFileIndex((i) => Math.min(Math.max(0, files.length - 1), i + 1));
        return;
      }
      if (name === "pageup") {
        setSnapFileIndex((i) => Math.max(0, i - 10));
        return;
      }
      if (name === "pagedown") {
        setSnapFileIndex((i) => Math.min(Math.max(0, files.length - 1), i + 10));
        return;
      }
      if (name === "home") {
        setSnapFileIndex(0);
        return;
      }
      if (name === "end") {
        setSnapFileIndex(Math.max(0, files.length - 1));
        return;
      }
      if (name === "space") {
        const file = files[Math.min(snapFileIndex(), Math.max(0, files.length - 1))];
        if (file) {
          setSnapFileSelected((prev) => {
            const next = new Set(prev);
            if (next.has(file.path)) next.delete(file.path);
            else next.add(file.path);
            return next;
          });
        }
        return;
      }
      if (name === "a") {
        setSnapFileSelected((prev) => {
          if (prev.size === files.length) return new Set<string>();
          return new Set(files.map((f) => f.path));
        });
        return;
      }
      if (name === "return" || name === "enter") {
        void restoreSelectedSnapshotFilesUI();
        return;
      }
      if (name === "y") {
        void copyText([...snapFileSelected()].join("\n"), "selected paths");
        return;
      }
      return;
    }

    if (view() === "logs") {
      if (name === "y") {
        void copyText(logs(), "logs");
        return;
      }
      if (name === "up" || name === "k") setLogScroll((s) => s + 1);
      else if (name === "down" || name === "j") setLogScroll((s) => Math.max(0, s - 1));
      else if (name === "q" || name === "return" || name === "enter") setView("main");
      return;
    }

    if (view() === "edit") {
      if (key.ctrl && name === "s") {
        void saveEdit();
        return;
      }
      if (key.ctrl && name === "f") {
        openSearch("edit");
        return;
      }
      if (name === "tab" || name === "down") {
        cycleEditField(1);
        return;
      }
      if (name === "up") {
        cycleEditField(-1);
        return;
      }
      if (isGroupKey(eField())) {
        const gid = groupIdFromKey(eField() as GroupKey);
        if (name === "left") {
          setEGroupOpen(gid, false);
          return;
        }
        if (name === "right") {
          setEGroupOpen(gid, true);
          return;
        }
        if (name === "space" || name === "return" || name === "enter") {
          toggleEGroup(gid);
          return;
        }
        return;
      }
      if (name === "left" || name === "right" || name === "space") {
        switch (eField()) {
          case "ramDisk":
            setERamDisk(!eRamDisk());
            return;
          case "encrypt":
            setEEncrypt(!eEncrypt());
            return;
          case "autoLock":
            setEAutoLock(!eAutoLock());
            return;
          case "encryptSnapshots":
            setEEncryptSnapshots(!eEncryptSnapshots());
            return;
          case "rootProtection":
            setERootProtection(!eRootProtection());
            return;
          case "preset": {
            const idx = (PRESET_NAMES as readonly string[]).indexOf(ePreset());
            const delta = name === "left" ? -1 : 1;
            const next = PRESET_NAMES[(idx + delta + PRESET_NAMES.length) % PRESET_NAMES.length];
            setEPreset(next);
            if (next !== "none") applyPresetToEdit(next);
            return;
          }
          case "privileged":
            setEPrivileged(!ePrivileged());
            return;
          case "isolationBackend": {
            const idx = ISOLATION_BACKENDS.indexOf(eIsolationBackend());
            const delta = name === "left" ? -1 : 1;
            setEIsolationBackend(ISOLATION_BACKENDS[(idx + delta + ISOLATION_BACKENDS.length) % ISOLATION_BACKENDS.length]);
            return;
          }
          case "filesystem": {
            const idx = FS_MODES.indexOf(eMode());
            const delta = name === "left" ? -1 : 1;
            setEMode(FS_MODES[(idx + delta + FS_MODES.length) % FS_MODES.length]);
            return;
          }
          case "network":
            if (eNetMode() === "isolated") {
              setENetMode("managed");
              setENet(true);
            } else {
              setENetMode("isolated");
              setENet(false);
            }
            return;
          case "netMode": {
            const idx = NET_MODES.indexOf(eNetMode());
            const delta = name === "left" ? -1 : 1;
            const next = NET_MODES[(idx + delta + NET_MODES.length) % NET_MODES.length];
            setENetMode(next);
            setENet(next !== "isolated");
            return;
          }
          case "netBackend": {
            const idx = NET_BACKENDS.indexOf(eNetBackend());
            const delta = name === "left" ? -1 : 1;
            setENetBackend(NET_BACKENDS[(idx + delta + NET_BACKENDS.length) % NET_BACKENDS.length]);
            return;
          }
          case "proxyMode": {
            const idx = PROXY_MODES.indexOf(eProxyMode());
            const delta = name === "left" ? -1 : 1;
            setEProxyMode(PROXY_MODES[(idx + delta + PROXY_MODES.length) % PROXY_MODES.length]);
            return;
          }
          case "dnsEnabled":
            setEDnsEnabled(!eDnsEnabled());
            return;
          case "dnsMode": {
            const idx = DNS_MODES.indexOf(eDnsMode());
            const delta = name === "left" ? -1 : 1;
            setEDnsMode(DNS_MODES[(idx + delta + DNS_MODES.length) % DNS_MODES.length]);
            return;
          }
          case "incoming": {
            const idx = INCOMING_MODES.indexOf(eIncoming());
            const delta = name === "left" ? -1 : 1;
            setEIncoming(INCOMING_MODES[(idx + delta + INCOMING_MODES.length) % INCOMING_MODES.length]);
            return;
          }
          case "wayland":
            setEWayland(!eWayland());
            return;
          case "x11":
            setEX11(!eX11());
            return;
          case "audio":
            setEAudio(!eAudio());
            return;
          case "gpu":
            setEGpu(!eGpu());
            return;
          case "dbus":
            setEDbus(!eDbus());
            return;
          case "dbusFilter":
            setEDbusFilter(!eDbusFilter());
            return;
          case "nestedWayland":
            setENestedWayland(!eNestedWayland());
            return;
          case "clipboard": {
            const idx = CLIPBOARD_POLICIES.indexOf(eClipboard());
            const delta = name === "left" ? -1 : 1;
            setEClipboard(CLIPBOARD_POLICIES[(idx + delta + CLIPBOARD_POLICIES.length) % CLIPBOARD_POLICIES.length]);
            return;
          }
          case "pulseOnly":
            setEPulseOnly(!ePulseOnly());
            return;
          case "protect": {
            const next = !eProtect();
            setEProtect(next);
            if (next) {
              setENestedWayland(true);
              setEDbusFilter(true);
              setEPulseOnly(true);
              setEClipboard("private");
              setEX11(false);
            }
            return;
          }
          case "security":
            setEStrict(!eStrict());
            return;
          case "seccomp":
            setESeccomp(!eSeccomp());
            return;
          case "seccompMode": {
            const idx = SECCOMP_MODES.indexOf(eSeccompMode());
            const delta = name === "left" ? -1 : 1;
            setESeccompMode(SECCOMP_MODES[(idx + delta + SECCOMP_MODES.length) % SECCOMP_MODES.length]);
            return;
          }
          case "dropCaps":
            setEDropCaps(!eDropCaps());
            return;
          case "confidential":
            setEConfidential(!eConfidential());
            return;
          case "landlock":
            setELandlock(!eLandlock());
            return;
          case "landlockMode": {
            const idx = LANDLOCK_MODES.indexOf(eLandlockMode());
            const delta = name === "left" ? -1 : 1;
            setELandlockMode(LANDLOCK_MODES[(idx + delta + LANDLOCK_MODES.length) % LANDLOCK_MODES.length]);
            return;
          }
          case "landlockAccess": {
            const idx = LANDLOCK_ACCESS_LEVELS.indexOf(eLandlockAccess());
            const delta = name === "left" ? -1 : 1;
            setELandlockAccess(LANDLOCK_ACCESS_LEVELS[(idx + delta + LANDLOCK_ACCESS_LEVELS.length) % LANDLOCK_ACCESS_LEVELS.length]);
            return;
          }
          case "landlockNet":
            setELandlockNet(!eLandlockNet());
            return;
          case "maskSecrets":
            setEMaskSecrets(!eMaskSecrets());
            return;
          case "antiFingerprint": {
            const next = !eAntiFingerprint();
            setEAntiFingerprint(next);
            setEFpMachineId(next);
            setEFpPasswd(next);
            setEFpMac(next);
            setEFpIp(next);
            return;
          }
          case "fpMachineId": {
            const next = !eFpMachineId();
            setEFpMachineId(next);
            if (next) setEAntiFingerprint(true);
            return;
          }
          case "fpPasswd": {
            const next = !eFpPasswd();
            setEFpPasswd(next);
            if (next) setEAntiFingerprint(true);
            return;
          }
          case "fpMac": {
            const next = !eFpMac();
            setEFpMac(next);
            if (next) setEAntiFingerprint(true);
            return;
          }
          case "fpIp": {
            const next = !eFpIp();
            setEFpIp(next);
            if (next) setEAntiFingerprint(true);
            return;
          }
          case "audit":
            setEAudit(!eAudit());
            return;
          case "trace":
            setETrace(!eTrace());
            return;
        }
      }
      if (name === "return" || name === "enter") {
        if ((EDIT_TOGGLES as readonly string[]).includes(eField())) {
          cycleEditField(1);
        } else {
          void saveEdit();
        }
        return;
      }
      const tf = currentEditTextField();
      if (tf) {
        if (name === "backspace") {
          tf.set(tf.get().slice(0, -1));
          return;
        }
        if (!key.ctrl && !key.meta && (name === "space" || name === " " || key.sequence === " " || (key.sequence && key.sequence.length === 1 && key.sequence.charCodeAt(0) >= 32))) {
          const ch = name === "space" ? " " : key.sequence;
          if (
            (eField() === "memory" || eField() === "pids" || eField() === "cpu" || eField() === "privUid" || eField() === "privGid" || eField() === "vmCpus" || eField() === "vmMemory" || eField() === "vmDisk") &&
            !/[0-9]/.test(ch)
          )
            return;
          tf.set(tf.get() + ch);
          return;
        }
      }
      return;
    }

    if (view() === "new") {
      if (key.ctrl && name === "f") {
        openSearch("new");
        return;
      }
      if (name === "tab" || name === "down") {
        cycleField(1);
        return;
      }
      if (name === "up") {
        cycleField(-1);
        return;
      }
      if (isGroupKey(field())) {
        const gid = groupIdFromKey(field() as GroupKey);
        if (name === "left") {
          setFGroupOpen(gid, false);
          return;
        }
        if (name === "right") {
          setFGroupOpen(gid, true);
          return;
        }
        if (name === "space" || name === "return" || name === "enter") {
          toggleFGroup(gid);
          return;
        }
        return;
      }
      if (name === "left" || name === "right" || name === "space") {
        switch (field()) {
          case "ramDisk":
            setFRamDisk(!fRamDisk());
            return;
          case "encrypt":
            setFEncrypt(!fEncrypt());
            return;
          case "autoLock":
            setFAutoLock(!fAutoLock());
            return;
          case "encryptSnapshots":
            setFEncryptSnapshots(!fEncryptSnapshots());
            return;
          case "rootProtection":
            setFRootProtection(!fRootProtection());
            return;
          case "preset": {
            const idx = (PRESET_NAMES as readonly string[]).indexOf(fPreset());
            const delta = name === "left" ? -1 : 1;
            const next = PRESET_NAMES[(idx + delta + PRESET_NAMES.length) % PRESET_NAMES.length];
            setFPreset(next);
            if (next !== "none") applyPresetToNew(next);
            return;
          }
          case "privileged":
            setFPrivileged(!fPrivileged());
            return;
          case "isolationBackend": {
            const idx = ISOLATION_BACKENDS.indexOf(fIsolationBackend());
            const delta = name === "left" ? -1 : 1;
            setFIsolationBackend(ISOLATION_BACKENDS[(idx + delta + ISOLATION_BACKENDS.length) % ISOLATION_BACKENDS.length]);
            return;
          }
          case "filesystem": {
            const idx = FS_MODES.indexOf(fMode());
            const delta = name === "left" ? -1 : 1;
            setFMode(FS_MODES[(idx + delta + FS_MODES.length) % FS_MODES.length]);
            return;
          }
          case "network":
            if (fNetMode() === "isolated") {
              setFNetMode("managed");
              setFNet(true);
            } else {
              setFNetMode("isolated");
              setFNet(false);
            }
            return;
          case "netMode": {
            const idx = NET_MODES.indexOf(fNetMode());
            const delta = name === "left" ? -1 : 1;
            const next = NET_MODES[(idx + delta + NET_MODES.length) % NET_MODES.length];
            setFNetMode(next);
            setFNet(next !== "isolated");
            return;
          }
          case "netBackend": {
            const idx = NET_BACKENDS.indexOf(fNetBackend());
            const delta = name === "left" ? -1 : 1;
            setFNetBackend(NET_BACKENDS[(idx + delta + NET_BACKENDS.length) % NET_BACKENDS.length]);
            return;
          }
          case "proxyMode": {
            const idx = PROXY_MODES.indexOf(fProxyMode());
            const delta = name === "left" ? -1 : 1;
            setFProxyMode(PROXY_MODES[(idx + delta + PROXY_MODES.length) % PROXY_MODES.length]);
            return;
          }
          case "dnsEnabled":
            setFDnsEnabled(!fDnsEnabled());
            return;
          case "dnsMode": {
            const idx = DNS_MODES.indexOf(fDnsMode());
            const delta = name === "left" ? -1 : 1;
            setFDnsMode(DNS_MODES[(idx + delta + DNS_MODES.length) % DNS_MODES.length]);
            return;
          }
          case "incoming": {
            const idx = INCOMING_MODES.indexOf(fIncoming());
            const delta = name === "left" ? -1 : 1;
            setFIncoming(INCOMING_MODES[(idx + delta + INCOMING_MODES.length) % INCOMING_MODES.length]);
            return;
          }
          case "wayland":
            setFWayland(!fWayland());
            return;
          case "x11":
            setFX11(!fX11());
            return;
          case "audio":
            setFAudio(!fAudio());
            return;
          case "gpu":
            setFGpu(!fGpu());
            return;
          case "dbus":
            setFDbus(!fDbus());
            return;
          case "dbusFilter":
            setFDbusFilter(!fDbusFilter());
            return;
          case "nestedWayland":
            setFNestedWayland(!fNestedWayland());
            return;
          case "clipboard": {
            const idx = CLIPBOARD_POLICIES.indexOf(fClipboard());
            const delta = name === "left" ? -1 : 1;
            setFClipboard(CLIPBOARD_POLICIES[(idx + delta + CLIPBOARD_POLICIES.length) % CLIPBOARD_POLICIES.length]);
            return;
          }
          case "pulseOnly":
            setFPulseOnly(!fPulseOnly());
            return;
          case "protect": {
            const next = !fProtect();
            setFProtect(next);
            if (next) {
              setFNestedWayland(true);
              setFDbusFilter(true);
              setFPulseOnly(true);
              setFClipboard("private");
              setFX11(false);
            }
            return;
          }
          case "seccomp":
            setFSeccomp(!fSeccomp());
            return;
          case "security":
            setFStrict(!fStrict());
            return;
          case "seccompMode": {
            const idx = SECCOMP_MODES.indexOf(fSeccompMode());
            const delta = name === "left" ? -1 : 1;
            setFSeccompMode(SECCOMP_MODES[(idx + delta + SECCOMP_MODES.length) % SECCOMP_MODES.length]);
            return;
          }
          case "dropCaps":
            setFDropCaps(!fDropCaps());
            return;
          case "confidential":
            setFConfidential(!fConfidential());
            return;
          case "landlock":
            setFLandlock(!fLandlock());
            return;
          case "landlockMode": {
            const idx = LANDLOCK_MODES.indexOf(fLandlockMode());
            const delta = name === "left" ? -1 : 1;
            setFLandlockMode(LANDLOCK_MODES[(idx + delta + LANDLOCK_MODES.length) % LANDLOCK_MODES.length]);
            return;
          }
          case "landlockAccess": {
            const idx = LANDLOCK_ACCESS_LEVELS.indexOf(fLandlockAccess());
            const delta = name === "left" ? -1 : 1;
            setFLandlockAccess(LANDLOCK_ACCESS_LEVELS[(idx + delta + LANDLOCK_ACCESS_LEVELS.length) % LANDLOCK_ACCESS_LEVELS.length]);
            return;
          }
          case "landlockNet":
            setFLandlockNet(!fLandlockNet());
            return;
          case "maskSecrets":
            setFMaskSecrets(!fMaskSecrets());
            return;
          case "antiFingerprint": {
            const next = !fAntiFingerprint();
            setFAntiFingerprint(next);
            setFFpMachineId(next);
            setFFpPasswd(next);
            setFFpMac(next);
            setFFpIp(next);
            return;
          }
          case "fpMachineId": {
            const next = !fFpMachineId();
            setFFpMachineId(next);
            if (next) setFAntiFingerprint(true);
            return;
          }
          case "fpPasswd": {
            const next = !fFpPasswd();
            setFFpPasswd(next);
            if (next) setFAntiFingerprint(true);
            return;
          }
          case "fpMac": {
            const next = !fFpMac();
            setFFpMac(next);
            if (next) setFAntiFingerprint(true);
            return;
          }
          case "fpIp": {
            const next = !fFpIp();
            setFFpIp(next);
            if (next) setFAntiFingerprint(true);
            return;
          }
          case "audit":
            setFAudit(!fAudit());
            return;
          case "trace":
            setFTrace(!fTrace());
            return;
        }
      }
      if (name === "return" || name === "enter") {
        if ((NEW_TOGGLES as readonly string[]).includes(field())) {
          cycleField(1);
        } else {
          void createBox();
        }
        return;
      }
      const tf = currentTextField();
      if (tf) {
        if (name === "backspace") {
          tf.set(tf.get().slice(0, -1));
          return;
        }
        if (!key.ctrl && !key.meta && (name === "space" || name === " " || key.sequence === " " || (key.sequence && key.sequence.length === 1 && key.sequence.charCodeAt(0) >= 32))) {
          const ch = name === "space" ? " " : key.sequence;
          if (
            (field() === "privUid" || field() === "privGid" || field() === "vmCpus" || field() === "vmMemory" || field() === "vmDisk") &&
            !/[0-9]/.test(ch)
          )
            return;
          tf.set(tf.get() + ch);
          return;
        }
      }
      return;
    }

    if (view() === "run") {
      if (name === "backspace") {
        setRunCommand(runCommand().slice(0, -1));
        return;
      }
      if (name === "return" || name === "enter") {
        const cmd = runCommand().trim();
        if (cmd) void runSelectedCommand(cmd);
        return;
      }
      if (!key.ctrl && !key.meta && (name === "space" || name === " " || key.sequence === " " || (key.sequence && key.sequence.length === 1 && key.sequence.charCodeAt(0) >= 32))) {
        setRunCommand(runCommand() + (name === "space" || name === " " || key.sequence === " " ? " " : key.sequence));
      }
      return;
    }

    // main view
    if (key.ctrl && name === "f") {
      openSearch("boxes");
      return;
    }
    if (name === "q" || (key.ctrl && name === "c")) {
      process.exit(0);
    }
    if (name === "tab") {
      cyclePreviewTab(key.shift ? -1 : 1);
      return;
    }
    if (name === "p") {
      setView("presets");
      return;
    }
    if (name === "?" || name === "h") {
      setView("help");
      return;
    }
    if (name === "n") {
      resetForm();
      setView("new");
      return;
    }
    if (name === "r" && key.shift) {
      void refresh(false);
      return;
    }
    if ((name === "up" || name === "down") && key.shift) {
      scrollPreviewBy(name === "up" ? -1 : 1);
      return;
    }
    const list = boxes();
    if (list.length === 0) return;
    if (name === "up" || name === "k") {
      setSelected((i) => Math.max(0, i - 1));
      refreshActivePreview();
      return;
    }
    if (name === "down" || name === "j") {
      setSelected((i) => Math.min(list.length - 1, i + 1));
      refreshActivePreview();
      return;
    }
    if (name === "return" || name === "enter" || name === "r") {
      const box = selectedBox();
      if (box) {
        if (box.runtime.status === "running") {
          refreshActivePreview();
          showToast("info", `"${box.config.name}" is already running`);
        } else {
          void startSelected();
        }
      }
      return;
    }
    if (name === "s" && key.shift) {
      void openSnapshots();
      return;
    }
    if (name === "s") {
      void stopSelected();
      return;
    }
    if (name === "g" && previewTab() !== "log") {
      if (previewTab() === "files") {
        setFilesMode((m) => (m === "table" ? "graph" : "table"));
        setChangesScroll(0);
      } else {
        setNetMode((m) => (m === "table" ? "graph" : "table"));
        setNetScroll(0);
      }
      return;
    }
    if (name === "pageup" || name === "pagedown" || name === "home" || name === "end") {
      if (name === "pageup") scrollPreviewPage(-1);
      else if (name === "pagedown") scrollPreviewPage(1);
      else if (name === "home") scrollPreviewTo("top");
      else scrollPreviewTo("bottom");
      return;
    }
    if (name === "c" && key.shift && previewTab() === "files") {
      void commitAllChanges();
      return;
    }
    if (name === "c") {
      const box = selectedBox();
      setRunCommand(box?.config.command ?? "");
      setView("run");
      return;
    }
    if (name === "l") {
      void refreshLogs();
      setView("logs");
      return;
    }
    if (name === "t") {
      void openTerminal();
      return;
    }
    if (name === "y") {
      if (previewTab() === "files") {
        void copyText(filesMode() === "graph" || fileTraceEnabled() ? fileActivitiesAsText() : changesAsText(), "file list");
        return;
      }
      if (previewTab() === "net") {
        void copyText(connectionsAsText(), "connections");
        return;
      }
      const box = selectedBox();
      const parts: string[] = [];
      const log = logs().trim();
      if (log.length > 0) parts.push(log);
      const err = lastError().trim();
      if (err.length > 0 && !log.includes(err)) parts.push(`--- last error ---\n${err}`);
      if (parts.length === 0) {
        const t = toast();
        if (t) void copyText(t.text, "message");
        else showToast("info", "Nothing to copy");
      } else {
        void copyText(parts.join("\n\n"), box ? `"${box.config.name}" log` : "log");
      }
      return;
    }
    if (name === "e") {
      openEdit();
      return;
    }
    if (name === "d") {
      setView("confirm-delete");
      return;
    }
  });

  const termWidth = () => dimensions().width;
  const termHeight = () => dimensions().height;
  const presetComparisonLines = () => {
    const modalW = Math.max(64, Math.min(termWidth() - 6, 104));
    const inner = modalW - 6;
    const nameW = Math.max(16, ...PRESETS.map((p) => p.name.length));
    const labelW = Math.max(20, ...PRESETS.map((p) => p.label.length));
    const cols = PRESET_TRAIT_COLUMNS.map((c) => Math.max(c.short.length, 5));
    const yesNo = (v: boolean) => (v ? "YES" : "NO");
    const lines: string[] = [];
    lines.push("Box preset comparison");
    lines.push("");
    const header =
      "  " +
      "Preset".padEnd(nameW) +
      "  " +
      "Label".padEnd(labelW) +
      "  " +
      PRESET_TRAIT_COLUMNS.map((c, i) => c.short.padEnd(cols[i])).join("  ");
    lines.push(header);
    lines.push("  " + "─".repeat(Math.max(10, header.length - 2)));
    for (const p of PRESETS) {
      lines.push(
        "  " +
          p.name.padEnd(nameW) +
          "  " +
          p.label.padEnd(labelW) +
          "  " +
          PRESET_TRAIT_COLUMNS.map((c, i) => yesNo(Boolean(p.traits[c.key])).padEnd(cols[i])).join("  "),
      );
    }
    lines.push("");
    lines.push("SECURITY=strict hardening · DATA=mask/anti-fp · COMPAT=full GUI · VIRTUAL=microVM");
    lines.push("ENCRYPTED=container · CONFID=encrypted vault");
    lines.push("");
    lines.push("Presets:");
    for (const p of PRESETS) {
      lines.push(`  ${p.name} — ${p.label}${p.requiresPassword ? " [password]" : ""}`);
      lines.push(`    ${p.description}`);
    }
    lines.push("");
    lines.push("Apply: sandbox create <name> --preset <preset> | sandbox update <name> --preset <preset>");
    return lines.map((l) => truncate(l, inner));
  };
  const formMaxRows = () => Math.max(8, termHeight() - 8);
  const editFormView = () => {
    const rows = editVisibleRows();
    const h = formMaxRows();
    const idx = Math.max(0, rows.findIndex((r) => r.id === eField()));
    const start = Math.max(0, Math.min(idx - Math.floor(h / 2), Math.max(0, rows.length - h)));
    return { start, rows: rows.slice(start, start + h), total: rows.length };
  };
  const newFormView = () => {
    const rows = newVisibleRows();
    const h = formMaxRows();
    const idx = Math.max(0, rows.findIndex((r) => r.id === field()));
    const start = Math.max(0, Math.min(idx - Math.floor(h / 2), Math.max(0, rows.length - h)));
    return { start, rows: rows.slice(start, start + h), total: rows.length };
  };
  createEffect(() => {
    const w = termWidth();
    const h = termHeight();
    if (view() !== "terminal") return;
    const cols = Math.max(20, w - 6);
    const rows = Math.max(5, h - 6);
    if (cols === terminalCols && rows === terminalRows) return;
    terminalCols = cols;
    terminalRows = rows;
    terminalScreen?.resize(cols, rows);
    ptyStream?.resize(cols, rows);
    setTermVersion((v) => v + 1);
  });
  const previewInnerWidth = () => Math.max(20, termWidth() - SIDEBAR_WIDTH - 10);
  const allConnections = createMemo(() => [...connections(), ...tracedConnections()]);
  const previewActivities = createMemo(() => [...fileActivities()].sort((a, b) => b.ts - a.ts));
  const netGraph = createMemo(() =>
    buildConnectionGraph(allConnections(), Math.max(40, previewInnerWidth()), Math.max(6, previewRows())),
  );
  const fileGraph = createMemo(() =>
    buildFileGraph(fileActivities(), Math.max(40, previewInnerWidth()), Math.max(6, previewRows())),
  );

  const filesTotal = () =>
    filesMode() === "graph"
      ? fileGraph().lines.length
      : fileTraceEnabled()
        ? previewActivities().length
        : changes().length;
  const filesViewHeight = () => Math.max(1, previewRows());
  const filesScrollMax = () => Math.max(0, filesTotal() - filesViewHeight());
  const filesScrollClamped = () => Math.min(changesScroll(), filesScrollMax());

  const netTotal = () => (netMode() === "graph" ? netGraph().lines.length : allConnections().length);
  const netViewHeight = () => Math.max(1, previewRows() - (netMode() === "graph" ? 0 : 1));
  const netScrollMax = () => Math.max(0, netTotal() - netViewHeight());
  const netScrollClamped = () => Math.min(netScroll(), netScrollMax());

  const previewRange = (total: number, height: number, scroll: number) => {
    if (total <= height) return "";
    const top = Math.min(scroll, Math.max(0, total - height));
    return ` ${top + 1}-${Math.min(top + height, total)}/${total}`;
  };

  const fileActionColor = (action: string) =>
    action === "delete" || action === "rmdir" || action === "deleted"
      ? theme.error
      : action === "read" || action === "exec"
        ? theme.info
        : action === "create" || action === "added"
          ? theme.success
          : theme.warning;

  const logAllLines = () => {
    const raw = logs().trim().length > 0 ? logs().replace(/\n$/, "") : "";
    return raw ? raw.split("\n") : [];
  };
  const logTotal = () => logAllLines().length;
  const logViewHeight = () => Math.max(1, previewRows());
  const logScrollMax = () => Math.max(0, logTotal() - logViewHeight());
  const logScrollClamped = () => Math.min(previewLogScroll(), logScrollMax());
  const logWindow = () => {
    const all = logAllLines();
    const h = logViewHeight();
    const off = logScrollClamped();
    const end = Math.max(0, all.length - off);
    const start = Math.max(0, end - h);
    return { lines: all.slice(start, end), start, end, total: all.length };
  };
  const logPreviewLines = () => logWindow().lines;

  const previewNetWidths = () => {
    const w = Math.max(36, previewInnerWidth());
    const remaining = Math.max(16, w - 16 - 5 - 13 - 3);
    const localW = Math.max(8, Math.floor(remaining * 0.42));
    const remoteW = Math.max(8, remaining - localW);
    return { localW, remoteW };
  };
  const previewNetHeader = () => {
    const { localW, remoteW } = previewNetWidths();
    return `${"PROCESS".padEnd(16)} ${"PROTO".padEnd(5)} ${"LOCAL".padEnd(localW)} ${"REMOTE".padEnd(remoteW)} ${"STATE".padEnd(13)}`;
  };
  const previewNetRow = (c: ConnectionEntry) => {
    const { localW, remoteW } = previewNetWidths();
    const state = `${c.state}${c.source === "trace" ? " ~" : ""}`;
    return `${truncate(`${c.process}(${c.pid})`, 16).padEnd(16)} ${c.protocol.padEnd(5)} ${truncate(connectionLocal(c), localW).padEnd(localW)} ${truncate(connectionRemote(c), remoteW).padEnd(remoteW)} ${state}`;
  };

  const previewBottomTitle = () => {
    if (previewTab() === "log") {
      const w = logWindow();
      const range = previewRange(w.total, logViewHeight(), w.start);
      return ` ${w.total > 0 ? `${w.total} lines${range}` : "last 120 lines"} · l full `;
    }
    if (previewTab() === "files") {
      const count = filesMode() === "graph" || fileTraceEnabled() ? fileActivities().length : changes().length;
      const range = previewRange(filesTotal(), filesViewHeight(), filesScrollClamped());
      const mode = filesMode();
      return ` ${count} ${fileTraceEnabled() ? "activities" : "changes"}${range} · ${mode} · g ${mode === "graph" ? "table" : "graph"}${mode === "table" ? " · Shift+C commit" : ""} `;
    }
    const live = connections().length;
    const tr = tracedConnections().length;
    const range = previewRange(netTotal(), netViewHeight(), netScrollClamped());
    const mode = netMode();
    return ` ${live} live${tr > 0 ? ` + ${tr} trace` : ""}${range} · ${mode} · g ${mode === "graph" ? "table" : "graph"} `;
  };

  const previewHint = () => {
    if (previewTab() === "log") return "Tab switch · Shift+↑↓/PgUp/PgDn scroll · l full";
    if (previewTab() === "files") {
      return `Tab switch · g ${filesMode() === "graph" ? "table" : "graph"} · Shift+↑↓/PgUp/PgDn · Shift+C commit`;
    }
    return `Tab switch · g ${netMode() === "graph" ? "table" : "graph"} · Shift+↑↓/PgUp/PgDn`;
  };

  const snapVisibleRows = () => Math.max(3, termHeight() - 13);
  const snapWindow = () => {
    const list = snapshots();
    const h = snapVisibleRows();
    const idx = Math.min(snapIndex(), Math.max(0, list.length - 1));
    const start = Math.max(0, Math.min(idx - Math.floor(h / 2), Math.max(0, list.length - h)));
    return { start, lines: list.slice(start, start + h) };
  };
  const snapFileVisibleRows = () => Math.max(3, termHeight() - 13);
  const snapFileWindow = () => {
    const list = snapFiles();
    const h = snapFileVisibleRows();
    const idx = Math.min(snapFileIndex(), Math.max(0, list.length - 1));
    const start = Math.max(0, Math.min(idx - Math.floor(h / 2), Math.max(0, list.length - h)));
    return { start, lines: list.slice(start, start + h) };
  };

  function searchFieldValue(field: AllFormField, mode: "new" | "edit"): string {
    const isNew = mode === "new";
    const b = (v: boolean) => (v ? "true" : "false");
    const pick = <T,>(a: () => T, e: () => T) => (isNew ? a() : e());
    switch (field) {
      case "name": return isNew ? fName() : "";
      case "description": return pick(fDesc, eDesc);
      case "command": return pick(fCommand, eCommand);
      case "hostname": return pick(fHostname, eHostname);
      case "workingDir": return pick(fWorkingDir, eWorkingDir);
      case "dataDir": return pick(fDataDir, eDataDir);
      case "ramDisk": return b(pick(fRamDisk, eRamDisk));
      case "encrypt": return b(pick(fEncrypt, eEncrypt));
      case "autoLock": return b(pick(fAutoLock, eAutoLock));
      case "encryptSnapshots": return b(pick(fEncryptSnapshots, eEncryptSnapshots));
      case "rootProtection": return b(pick(fRootProtection, eRootProtection));
      case "filesystem": return pick(fMode, eMode);
      case "preset": return pick(fPreset, ePreset);
      case "network": return b(pick(fNet, eNet));
      case "netMode": return pick(fNetMode, eNetMode);
      case "netBackend": return pick(fNetBackend, eNetBackend);
      case "proxy": return pick(fProxy, eProxy);
      case "proxyMode": return pick(fProxyMode, eProxyMode);
      case "dnsEnabled": return b(pick(fDnsEnabled, eDnsEnabled));
      case "dnsMode": return pick(fDnsMode, eDnsMode);
      case "dnsAllow": return pick(fDnsAllow, eDnsAllow);
      case "dnsDeny": return pick(fDnsDeny, eDnsDeny);
      case "dnsServers": return pick(fDnsServers, eDnsServers);
      case "rules": return pick(fRules, eRules);
      case "ports": return pick(fPorts, ePorts);
      case "staticIp": return pick(fStaticIp, eStaticIp);
      case "staticMac": return pick(fStaticMac, eStaticMac);
      case "incoming": return pick(fIncoming, eIncoming);
      case "wayland": return b(pick(fWayland, eWayland));
      case "x11": return b(pick(fX11, eX11));
      case "audio": return b(pick(fAudio, eAudio));
      case "gpu": return b(pick(fGpu, eGpu));
      case "dbus": return b(pick(fDbus, eDbus));
      case "protect": return b(pick(fProtect, eProtect));
      case "dbusFilter": return b(pick(fDbusFilter, eDbusFilter));
      case "dbusAllow": return pick(fDbusAllow, eDbusAllow);
      case "dbusDeny": return pick(fDbusDeny, eDbusDeny);
      case "nestedWayland": return b(pick(fNestedWayland, eNestedWayland));
      case "clipboard": return pick(fClipboard, eClipboard);
      case "pulseOnly": return b(pick(fPulseOnly, ePulseOnly));
      case "security": return (pick(fStrict, eStrict) ? "strict" : "compat");
      case "seccomp": return b(pick(fSeccomp, eSeccomp));
      case "seccompMode": return pick(fSeccompMode, eSeccompMode);
      case "dropCaps": return b(pick(fDropCaps, eDropCaps));
      case "confidential": return b(pick(fConfidential, eConfidential));
      case "landlock": return b(pick(fLandlock, eLandlock));
      case "landlockMode": return pick(fLandlockMode, eLandlockMode);
      case "landlockAllow": return pick(fLandlockAllow, eLandlockAllow);
      case "landlockDeny": return pick(fLandlockDeny, eLandlockDeny);
      case "landlockAccess": return pick(fLandlockAccess, eLandlockAccess);
      case "landlockNet": return b(pick(fLandlockNet, eLandlockNet));
      case "landlockConnectPorts": return pick(fLandlockConnectPorts, eLandlockConnectPorts);
      case "landlockBindPorts": return pick(fLandlockBindPorts, eLandlockBindPorts);
      case "maskSecrets": return b(pick(fMaskSecrets, eMaskSecrets));
      case "maskPaths": return pick(fMaskPaths, eMaskPaths);
      case "antiFingerprint": return b(pick(fAntiFingerprint, eAntiFingerprint));
      case "fpMachineId": return b(pick(fFpMachineId, eFpMachineId));
      case "fpPasswd": return b(pick(fFpPasswd, eFpPasswd));
      case "fpMac": return b(pick(fFpMac, eFpMac));
      case "fpIp": return b(pick(fFpIp, eFpIp));
      case "triggerInit": return pick(fTrigInit, eTrigInit);
      case "triggerStart": return pick(fTrigStart, eTrigStart);
      case "triggerStop": return pick(fTrigStop, eTrigStop);
      case "triggerExit": return pick(fTrigExit, eTrigExit);
      case "triggerRecovery": return pick(fTrigRecovery, eTrigRecovery);
      case "triggerTimeout": return pick(fTrigTimeout, eTrigTimeout);
      case "programForce": return pick(fProgramForce, eProgramForce);
      case "programStart": return pick(fProgramStart, eProgramStart);
      case "cmdlineRules": return pick(fCmdlineRules, eCmdlineRules);
      case "privileged": return b(pick(fPrivileged, ePrivileged));
      case "privUid": return pick(fPrivUid, ePrivUid);
      case "privGid": return pick(fPrivGid, ePrivGid);
      case "isolationBackend": return pick(fIsolationBackend, eIsolationBackend);
      case "vmCpus": return pick(fVmCpus, eVmCpus);
      case "vmMemory": return pick(fVmMemory, eVmMemory);
      case "vmDisk": return pick(fVmDisk, eVmDisk);
      case "vmKernel": return pick(fVmKernel, eVmKernel);
      case "audit": return b(pick(fAudit, eAudit));
      case "trace": return b(pick(fTrace, eTrace));
      case "memory": return pick(fMem, eMem);
      case "pids": return pick(fPids, ePids);
      case "cpu": return pick(fCpu, eCpu);
      case "processMemory": return pick(fProcessMem, eProcessMem);
      case "memoryHigh": return pick(fMemoryHigh, eMemoryHigh);
      case "swapMax": return pick(fSwapMax, eSwapMax);
      case "cpuWeight": return pick(fCpuWeight, eCpuWeight);
      case "ioWeight": return pick(fIoWeight, eIoWeight);
      case "ioMax": return pick(fIoMax, eIoMax);
      case "cpusetCpus": return pick(fCpusetCpus, eCpusetCpus);
      case "cpusetMems": return pick(fCpusetMems, eCpusetMems);
    }
  }

  const searchResults = createMemo(() => {
    const q = searchQuery().trim().toLowerCase();
    if (searchMode() === "boxes") {
      return boxes()
        .map((box, index) => ({
          kind: "box" as const,
          index,
          box,
          text: `${box.config.name} ${box.config.description ?? ""} ${box.runtime.status} ${JSON.stringify(box.config)}`.toLowerCase(),
        }))
        .filter((r) => !q || r.text.includes(q));
    }
    const mode = searchMode() === "new" ? "new" : "edit";
    const tree = mode === "new" ? NEW_TREE : EDIT_TREE;
    return allFormFields(tree)
      .map((f) => ({
        kind: "field" as const,
        field: f,
        label: FIELD_LABELS[f.id] ?? f.id,
        value: searchFieldValue(f.id, mode),
        path: f.groups.map((g) => GROUP_LABELS[g]).join(" › "),
      }))
      .filter((r) => !q || `${r.label} ${r.path} ${r.value}`.toLowerCase().includes(q));
  });

  function openSearch(mode: "boxes" | "new" | "edit") {
    setSearchMode(mode);
    setSearchQuery("");
    setSearchIndex(0);
    setView("search");
  }

  function closeSearch() {
    setView(searchMode() === "boxes" ? "main" : (searchMode() as View));
  }

  function applySearchSelection() {
    const results = searchResults();
    if (results.length === 0) return;
    const res = results[Math.min(searchIndex(), results.length - 1)];
    if (res.kind === "box") {
      setSelected(res.index);
      setView("main");
      refreshActivePreview();
      return;
    }
    if (searchMode() === "new") {
      setFExpanded((prev) => {
        const next = new Set(prev);
        for (const g of res.field.groups) next.add(g);
        return next;
      });
      setField(res.field.id);
      setView("new");
    } else {
      setEExpanded((prev) => {
        const next = new Set(prev);
        for (const g of res.field.groups) next.add(g);
        return next;
      });
      setEField(res.field.id);
      setView("edit");
    }
  }

  function renderNewRow(row: VisibleFormRow) {
    const indent = row.depth * 2;
    if (isGroupKey(row.id)) {
      const gid = groupIdFromKey(row.id);
      return (
        <GroupRow
          label={GROUP_LABELS[gid]}
          focused={field() === row.id}
          expanded={fExpanded().has(gid)}
          summary={newGroupSummary(gid)}
          indent={indent}
        />
      );
    }
    switch (row.id) {
      case "name":
        return <FormTextRow indent={indent} label="Name" value={fName()} focused={field() === "name"} placeholder="my-sandbox" />;
      case "description":
        return <FormTextRow indent={indent} label="Description" value={fDesc()} focused={field() === "description"} placeholder="optional" />;
      case "command":
        return <FormTextRow indent={indent} label="Command" value={fCommand()} focused={field() === "command"} placeholder="default shell command" />;
      case "dataDir":
        return (
          <FormTextRow
            indent={indent}
            label="Data dir"
            value={fDataDir()}
            focused={field() === "dataDir"}
            placeholder="default (~/.local/share/sandbox/boxes/<name>)"
          />
        );
      case "ramDisk":
        return <ToggleRow indent={indent} label="RAM disk" focused={field() === "ramDisk"} on={fRamDisk()} note="tmpfs data path (/dev/shm)" />;
      case "encrypt":
        return <ToggleRow indent={indent} label="Encrypt" focused={field() === "encrypt"} on={fEncrypt()} note="encrypted container (asks password)" />;
      case "rootProtection":
        return <ToggleRow indent={indent} label="Root protect" focused={field() === "rootProtection"} on={fRootProtection()} note="FUSE upper; plaintext only in private tmpfs" />;
      case "preset":
        return (
          <ChoiceRow
            indent={indent}
            label="Preset"
            value={fPreset()}
            focused={field() === "preset"}
            note={truncate(PRESETS.find((p) => p.name === fPreset())?.description ?? "manual settings", 34)}
          />
        );
      case "filesystem":
        return (
          <box flexDirection="row" gap={1} paddingLeft={indent}>
            <text fg={theme.dim}>{field() === "filesystem" ? "▸" : " "} {"Filesystem".padEnd(12)}</text>
            <text fg={field() === "filesystem" ? theme.accent : theme.text}>‹ {fMode()} ›</text>
            <text fg={theme.dim}>
              {fMode() === "overlay" ? "persistent copy-on-write" : fMode() === "ephemeral" ? "writes vanish" : "read-only host"}
            </text>
          </box>
        );
      case "network":
        return <ToggleRow indent={indent} label="Network" focused={field() === "network"} on={fNet()} note="isolated netns when false" />;
      case "netMode":
        return (
          <ChoiceRow
            indent={indent}
            label="Net mode"
            value={fNetMode()}
            focused={field() === "netMode"}
            note={fNetMode() === "managed" ? "netns + nftables" : fNetMode() === "host" ? "shared host netns" : "no network"}
          />
        );
      case "netBackend":
        return (
          <ChoiceRow
            indent={indent}
            label="Net backend"
            value={fNetBackend()}
            focused={field() === "netBackend"}
            note={fNetBackend() === "auto" ? "pasta → slirp4netns" : fNetBackend() === "veth" ? "privileged helper + bridge" : fNetBackend()}
          />
        );
      case "proxy":
        return <FormTextRow indent={indent} label="Proxy" value={fProxy()} focused={field() === "proxy"} placeholder="socks5://127.0.0.1:9050" />;
      case "proxyMode":
        return (
          <ChoiceRow
            indent={indent}
            label="Proxy mode"
            value={fProxyMode()}
            focused={field() === "proxyMode"}
            note={fProxyMode() === "transparent" || fProxyMode() === "both" ? "redirects TCP/UDP (managed)" : "env vars only"}
          />
        );
      case "wayland":
        return <ToggleRow indent={indent} label="Wayland" focused={field() === "wayland"} on={fWayland()} note="wayland socket" />;
      case "x11":
        return <ToggleRow indent={indent} label="X11" focused={field() === "x11"} on={fX11()} note="weakens isolation" />;
      case "audio":
        return <ToggleRow indent={indent} label="Audio" focused={field() === "audio"} on={fAudio()} note="pipewire / pulse" />;
      case "gpu":
        return <ToggleRow indent={indent} label="GPU" focused={field() === "gpu"} on={fGpu()} note="/dev/dri/renderD*" />;
      case "dbus":
        return <ToggleRow indent={indent} label="D-Bus" focused={field() === "dbus"} on={fDbus()} note="session bus socket" />;
      case "protect":
        return (
          <ToggleRow
            indent={indent}
            label="Portal deny"
            focused={field() === "protect"}
            on={fProtect()}
            note="preset: nested · clip · pulse · dbus · X11 off"
          />
        );
      case "dbusFilter":
        return <ToggleRow indent={indent} label="D-Bus filter" focused={field() === "dbusFilter"} on={fDbusFilter()} note="allow-list proxy; blocks secrets" />;
      case "nestedWayland":
        return <ToggleRow indent={indent} label="Nested WL" focused={field() === "nestedWayland"} on={fNestedWayland()} note="private compositor; no screencopy/data-control" />;
      case "clipboard":
        return (
          <ChoiceRow
            indent={indent}
            label="Clipboard"
            value={fClipboard()}
            focused={field() === "clipboard"}
            note={fClipboard() === "host" ? "shared with host" : fClipboard() === "private" ? "in-sandbox only" : "disabled"}
          />
        );
      case "pulseOnly":
        return <ToggleRow indent={indent} label="Pulse only" focused={field() === "pulseOnly"} on={fPulseOnly()} note="no PipeWire (PulseAudio only)" />;
      case "security":
        return (
          <ToggleRow
            indent={indent}
            label="Strict"
            focused={field() === "security"}
            on={fStrict()}
            onText="strict"
            offText="compat"
            note={fStrict() ? "no nested userns; breaks Chromium" : "browser sandbox works"}
          />
        );
      case "seccomp":
        return <ToggleRow indent={indent} label="Seccomp" focused={field() === "seccomp"} on={fSeccomp()} note="syscall filter" />;
      case "confidential":
        return <ToggleRow indent={indent} label="Confidential" focused={field() === "confidential"} on={fConfidential()} note="dumpable=0 + private supervisor (same-UID host)" />;
      case "seccompMode":
        return (
          <ChoiceRow
            indent={indent}
            label="Seccomp mode"
            value={fSeccompMode()}
            focused={field() === "seccompMode"}
            note={fSeccompMode() === "allowlist" ? "allow-list only (untrusted)" : "deny-list (compat)"}
          />
        );
      case "landlock":
        return <ToggleRow indent={indent} label="Landlock" focused={field() === "landlock"} on={fLandlock()} note="deny ~/.ssh, ~/.gnupg, keyrings" />;
      case "maskSecrets":
        return <ToggleRow indent={indent} label="Mask secrets" focused={field() === "maskSecrets"} on={fMaskSecrets()} note="~/.ssh · ~/.gnupg · keyrings" />;
      case "antiFingerprint":
        return <ToggleRow indent={indent} label="Anti-fingerprint" focused={field() === "antiFingerprint"} on={fAntiFingerprint()} note="machine-id · passwd · MAC/IP" />;
      case "triggerInit":
        return <FormTextRow indent={indent} label="Init cmd" value={fTrigInit()} focused={field() === "triggerInit"} placeholder="host shell command (cmd1 ;; cmd2)" />;
      case "triggerStart":
        return <FormTextRow indent={indent} label="Start cmd" value={fTrigStart()} focused={field() === "triggerStart"} placeholder="host shell command (cmd1 ;; cmd2)" />;
      case "triggerStop":
        return <FormTextRow indent={indent} label="Stop cmd" value={fTrigStop()} focused={field() === "triggerStop"} placeholder="host shell command (cmd1 ;; cmd2)" />;
      case "triggerExit":
        return <FormTextRow indent={indent} label="Exit cmd" value={fTrigExit()} focused={field() === "triggerExit"} placeholder="host shell command (cmd1 ;; cmd2)" />;
      case "triggerRecovery":
        return <FormTextRow indent={indent} label="Recovery" value={fTrigRecovery()} focused={field() === "triggerRecovery"} placeholder="host shell command (cmd1 ;; cmd2)" />;
      case "programForce":
        return <FormTextRow indent={indent} label="Force cmds" value={fProgramForce()} focused={field() === "programForce"} placeholder="firefox ;; code (patterns)" />;
      case "programStart":
        return <FormTextRow indent={indent} label="Start cmds" value={fProgramStart()} focused={field() === "programStart"} placeholder="firefox ;; xterm (in box)" />;
      case "cmdlineRules":
        return <FormTextRow indent={indent} label="Cmdline rules" value={fCmdlineRules()} focused={field() === "cmdlineRules"} placeholder="exe=echo;action=add;args=--x (one per line)" />;
      case "privileged":
        return <ToggleRow indent={indent} label="Enabled" focused={field() === "privileged"} on={fPrivileged()} note="helper relays for ports <1024 / privileged mode" />;
      case "privUid":
        return <FormTextRow indent={indent} label="UID" value={fPrivUid()} focused={field() === "privUid"} placeholder="default (in-sandbox uid)" />;
      case "privGid":
        return <FormTextRow indent={indent} label="GID" value={fPrivGid()} focused={field() === "privGid"} placeholder="default (in-sandbox gid)" />;
      case "isolationBackend":
        return (
          <ChoiceRow
            indent={indent}
            label="Backend"
            value={fIsolationBackend()}
            focused={field() === "isolationBackend"}
            note={fIsolationBackend() === "microvm" ? "KVM microVM: separate guest kernel" : "namespaces (shared host kernel)"}
          />
        );
      case "vmCpus":
        return <FormTextRow indent={indent} label="vCPUs" value={fVmCpus()} focused={field() === "vmCpus"} placeholder="2" />;
      case "vmMemory":
        return <FormTextRow indent={indent} label="Memory MB" value={fVmMemory()} focused={field() === "vmMemory"} placeholder="1024" />;
      case "vmDisk":
        return <FormTextRow indent={indent} label="Disk MB" value={fVmDisk()} focused={field() === "vmDisk"} placeholder="2048" />;
      case "vmKernel":
        return <FormTextRow indent={indent} label="Kernel" value={fVmKernel()} focused={field() === "vmKernel"} placeholder="auto (/usr/lib/modules/.../vmlinuz)" />;
      case "audit":
        return <ToggleRow indent={indent} label="Audit" focused={field() === "audit"} on={fAudit()} note="write-only LD_PRELOAD shim" />;
      case "trace":
        return <ToggleRow indent={indent} label="Trace" focused={field() === "trace"} on={fTrace()} note="reads/sockets/dns/exec → files & net" />;
      case "hostname":
        return <FormTextRow indent={indent} label="Hostname" value={fHostname()} focused={field() === "hostname"} placeholder="box name" />;
      case "workingDir":
        return <FormTextRow indent={indent} label="Work dir" value={fWorkingDir()} focused={field() === "workingDir"} placeholder="default ($HOME)" />;
      case "autoLock":
        return <ToggleRow indent={indent} label="Auto-lock" focused={field() === "autoLock"} on={fAutoLock()} note="lock encrypted container on stop/exit" />;
      case "encryptSnapshots":
        return <ToggleRow indent={indent} label="Encrypt snaps" focused={field() === "encryptSnapshots"} on={fEncryptSnapshots()} note="encrypt snapshots by default" />;
      case "dnsEnabled":
        return <ToggleRow indent={indent} label="DNS enabled" focused={field() === "dnsEnabled"} on={fDnsEnabled()} note="per-box DNS resolver in managed netns" />;
      case "dnsMode":
        return (
          <ChoiceRow
            indent={indent}
            label="DNS mode"
            value={fDnsMode()}
            focused={field() === "dnsMode"}
            note={fDnsMode() === "any" ? "allow all (except deny)" : fDnsMode() === "allow" ? "allow-list only; deny wins" : "deny-list"}
          />
        );
      case "dnsAllow":
        return <FormTextRow indent={indent} label="DNS allow" value={fDnsAllow()} focused={field() === "dnsAllow"} placeholder="example.com, *.example.org" />;
      case "dnsDeny":
        return <FormTextRow indent={indent} label="DNS deny" value={fDnsDeny()} focused={field() === "dnsDeny"} placeholder="ads.example.com, *.tracker.net" />;
      case "dnsServers":
        return <FormTextRow indent={indent} label="DNS servers" value={fDnsServers()} focused={field() === "dnsServers"} placeholder="1.1.1.1, 9.9.9.9" />;
      case "rules":
        return <FormTextRow indent={indent} label="Rules" value={fRules()} focused={field() === "rules"} placeholder="allow 0.0.0.0/0 443 tcp; deny 10.0.0.0/8" />;
      case "ports":
        return <FormTextRow indent={indent} label="Ports" value={fPorts()} focused={field() === "ports"} placeholder="8080:80, 5353:53/udp" />;
      case "staticIp":
        return <FormTextRow indent={indent} label="Static IP" value={fStaticIp()} focused={field() === "staticIp"} placeholder="10.0.2.55/24" />;
      case "staticMac":
        return <FormTextRow indent={indent} label="Static MAC" value={fStaticMac()} focused={field() === "staticMac"} placeholder="02:42:0a:00:02:37" />;
      case "incoming":
        return (
          <ChoiceRow
            indent={indent}
            label="Incoming"
            value={fIncoming()}
            focused={field() === "incoming"}
            note={fIncoming() === "deny" ? "deny except published ports" : "allow all incoming"}
          />
        );
      case "dbusAllow":
        return <FormTextRow indent={indent} label="D-Bus allow" value={fDbusAllow()} focused={field() === "dbusAllow"} placeholder="org.example.App, org.freedesktop.portal.*" />;
      case "dbusDeny":
        return <FormTextRow indent={indent} label="D-Bus deny" value={fDbusDeny()} focused={field() === "dbusDeny"} placeholder="org.example.Bad" />;
      case "dropCaps":
        return <ToggleRow indent={indent} label="Drop caps" focused={field() === "dropCaps"} on={fDropCaps()} note="cap-drop ALL; off weakens isolation" />;
      case "landlockMode":
        return (
          <ChoiceRow
            indent={indent}
            label="LL mode"
            value={fLandlockMode()}
            focused={field() === "landlockMode"}
            note={fLandlockMode() === "denylist" ? "allow all except deny paths" : "only allow paths allowed"}
          />
        );
      case "landlockAllow":
        return <FormTextRow indent={indent} label="LL allow" value={fLandlockAllow()} focused={field() === "landlockAllow"} placeholder="/usr, /etc, ~/work" />;
      case "landlockDeny":
        return <FormTextRow indent={indent} label="LL deny" value={fLandlockDeny()} focused={field() === "landlockDeny"} placeholder="~/.ssh, ~/.gnupg" />;
      case "landlockAccess":
        return (
          <ChoiceRow
            indent={indent}
            label="LL access"
            value={fLandlockAccess()}
            focused={field() === "landlockAccess"}
            note="access level for allowlist paths"
          />
        );
      case "landlockNet":
        return <ToggleRow indent={indent} label="LL net" focused={field() === "landlockNet"} on={fLandlockNet()} note="restrict TCP connect/bind ports" />;
      case "landlockConnectPorts":
        return <FormTextRow indent={indent} label="Conn ports" value={fLandlockConnectPorts()} focused={field() === "landlockConnectPorts"} placeholder="443, 80" />;
      case "landlockBindPorts":
        return <FormTextRow indent={indent} label="Bind ports" value={fLandlockBindPorts()} focused={field() === "landlockBindPorts"} placeholder="8080" />;
      case "maskPaths":
        return <FormTextRow indent={indent} label="Mask paths" value={fMaskPaths()} focused={field() === "maskPaths"} placeholder="~/.aws, ~/.kube" />;
      case "fpMachineId":
        return <ToggleRow indent={indent} label="FP machine-id" focused={field() === "fpMachineId"} on={fFpMachineId()} note="spoof /etc/machine-id" />;
      case "fpPasswd":
        return <ToggleRow indent={indent} label="FP passwd" focused={field() === "fpPasswd"} on={fFpPasswd()} note="minimal /etc/passwd, /etc/group" />;
      case "fpMac":
        return <ToggleRow indent={indent} label="FP MAC" focused={field() === "fpMac"} on={fFpMac()} note="spoof MAC in managed netns" />;
      case "fpIp":
        return <ToggleRow indent={indent} label="FP IP" focused={field() === "fpIp"} on={fFpIp()} note="spoof IP in managed netns" />;
      case "triggerTimeout":
        return <FormTextRow indent={indent} label="Timeout ms" value={fTrigTimeout()} focused={field() === "triggerTimeout"} placeholder="10000" />;
      case "memory":
        return <FormTextRow indent={indent} label="Memory MB" value={fMem()} focused={field() === "memory"} placeholder="unlimited" />;
      case "pids":
        return <FormTextRow indent={indent} label="PIDs max" value={fPids()} focused={field() === "pids"} placeholder="unlimited" />;
      case "cpu":
        return <FormTextRow indent={indent} label="CPU %" value={fCpu()} focused={field() === "cpu"} placeholder="unlimited" />;
      case "processMemory":
        return <FormTextRow indent={indent} label="Proc mem MB" value={fProcessMem()} focused={field() === "processMemory"} placeholder="unlimited" />;
      case "memoryHigh":
        return <FormTextRow indent={indent} label="Mem high MB" value={fMemoryHigh()} focused={field() === "memoryHigh"} placeholder="unlimited" />;
      case "swapMax":
        return <FormTextRow indent={indent} label="Swap max MB" value={fSwapMax()} focused={field() === "swapMax"} placeholder="0 = no swap" />;
      case "cpuWeight":
        return <FormTextRow indent={indent} label="CPU weight" value={fCpuWeight()} focused={field() === "cpuWeight"} placeholder="1..10000" />;
      case "ioWeight":
        return <FormTextRow indent={indent} label="IO weight" value={fIoWeight()} focused={field() === "ioWeight"} placeholder="1..10000" />;
      case "ioMax":
        return <FormTextRow indent={indent} label="IO max" value={fIoMax()} focused={field() === "ioMax"} placeholder="8:0 rbps=1048576 wbps=524288" />;
      case "cpusetCpus":
        return <FormTextRow indent={indent} label="CPUs" value={fCpusetCpus()} focused={field() === "cpusetCpus"} placeholder="0-3" />;
      case "cpusetMems":
        return <FormTextRow indent={indent} label="Mems" value={fCpusetMems()} focused={field() === "cpusetMems"} placeholder="0" />;
      default:
        return null;
    }
  }

  function renderEditRow(row: VisibleFormRow) {
    const indent = row.depth * 2;
    if (isGroupKey(row.id)) {
      const gid = groupIdFromKey(row.id);
      return (
        <GroupRow
          label={GROUP_LABELS[gid]}
          focused={eField() === row.id}
          expanded={eExpanded().has(gid)}
          summary={editGroupSummary(gid)}
          indent={indent}
        />
      );
    }
    switch (row.id) {
      case "description":
        return <FormTextRow indent={indent} label="Description" value={eDesc()} focused={eField() === "description"} placeholder="optional" />;
      case "command":
        return <FormTextRow indent={indent} label="Command" value={eCommand()} focused={eField() === "command"} placeholder="default command" />;
      case "hostname":
        return <FormTextRow indent={indent} label="Hostname" value={eHostname()} focused={eField() === "hostname"} placeholder="box name" />;
      case "dataDir":
        return (
          <FormTextRow
            indent={indent}
            label="Data dir"
            value={eDataDir()}
            focused={eField() === "dataDir"}
            placeholder={selectedBox()?.paths.root ?? "default path"}
          />
        );
      case "ramDisk":
        return <ToggleRow indent={indent} label="RAM disk" focused={eField() === "ramDisk"} on={eRamDisk()} note="tmpfs data path (/dev/shm)" />;
      case "preset":
        return (
          <ChoiceRow
            indent={indent}
            label="Preset"
            value={ePreset()}
            focused={eField() === "preset"}
            note={truncate(PRESETS.find((p) => p.name === ePreset())?.description ?? "manual settings", 34)}
          />
        );
      case "filesystem":
        return (
          <box flexDirection="row" gap={1} paddingLeft={indent}>
            <text fg={theme.dim}>{eField() === "filesystem" ? "▸" : " "} {"Filesystem".padEnd(12)}</text>
            <text fg={eField() === "filesystem" ? theme.accent : theme.text}>‹ {eMode()} ›</text>
            <text fg={theme.dim}>
              {eMode() === "overlay" ? "persistent copy-on-write" : eMode() === "ephemeral" ? "writes vanish" : "read-only host"}
            </text>
          </box>
        );
      case "network":
        return <ToggleRow indent={indent} label="Network" focused={eField() === "network"} on={eNet()} note="isolated netns when false" />;
      case "netMode":
        return (
          <ChoiceRow
            indent={indent}
            label="Net mode"
            value={eNetMode()}
            focused={eField() === "netMode"}
            note={eNetMode() === "managed" ? "netns + nftables" : eNetMode() === "host" ? "shared host netns" : "no network"}
          />
        );
      case "netBackend":
        return (
          <ChoiceRow
            indent={indent}
            label="Net backend"
            value={eNetBackend()}
            focused={eField() === "netBackend"}
            note={eNetBackend() === "auto" ? "pasta → slirp4netns" : eNetBackend() === "veth" ? "privileged helper + bridge" : eNetBackend()}
          />
        );
      case "proxy":
        return <FormTextRow indent={indent} label="Proxy" value={eProxy()} focused={eField() === "proxy"} placeholder="socks5://127.0.0.1:9050" />;
      case "proxyMode":
        return (
          <ChoiceRow
            indent={indent}
            label="Proxy mode"
            value={eProxyMode()}
            focused={eField() === "proxyMode"}
            note={eProxyMode() === "transparent" || eProxyMode() === "both" ? "redirects TCP/UDP (managed)" : "env vars only"}
          />
        );
      case "wayland":
        return <ToggleRow indent={indent} label="Wayland" focused={eField() === "wayland"} on={eWayland()} note="wayland socket" />;
      case "x11":
        return <ToggleRow indent={indent} label="X11" focused={eField() === "x11"} on={eX11()} note="weakens isolation" />;
      case "audio":
        return <ToggleRow indent={indent} label="Audio" focused={eField() === "audio"} on={eAudio()} note="pipewire / pulse" />;
      case "gpu":
        return <ToggleRow indent={indent} label="GPU" focused={eField() === "gpu"} on={eGpu()} note="/dev/dri/renderD*" />;
      case "dbus":
        return <ToggleRow indent={indent} label="D-Bus" focused={eField() === "dbus"} on={eDbus()} note="session bus socket" />;
      case "protect":
        return (
          <ToggleRow
            indent={indent}
            label="Portal deny"
            focused={eField() === "protect"}
            on={eProtect()}
            note="preset: nested · clip · pulse · dbus · X11 off"
          />
        );
      case "dbusFilter":
        return <ToggleRow indent={indent} label="D-Bus filter" focused={eField() === "dbusFilter"} on={eDbusFilter()} note="allow-list proxy; blocks secrets" />;
      case "nestedWayland":
        return <ToggleRow indent={indent} label="Nested WL" focused={eField() === "nestedWayland"} on={eNestedWayland()} note="private compositor; no screencopy/data-control" />;
      case "clipboard":
        return (
          <ChoiceRow
            indent={indent}
            label="Clipboard"
            value={eClipboard()}
            focused={eField() === "clipboard"}
            note={eClipboard() === "host" ? "shared with host" : eClipboard() === "private" ? "in-sandbox only" : "disabled"}
          />
        );
      case "pulseOnly":
        return <ToggleRow indent={indent} label="Pulse only" focused={eField() === "pulseOnly"} on={ePulseOnly()} note="no PipeWire (PulseAudio only)" />;
      case "security":
        return (
          <ToggleRow
            indent={indent}
            label="Strict"
            focused={eField() === "security"}
            on={eStrict()}
            onText="strict"
            offText="compat"
            note={eStrict() ? "no nested userns; breaks Chromium" : "browser sandbox works"}
          />
        );
      case "seccomp":
        return <ToggleRow indent={indent} label="Seccomp" focused={eField() === "seccomp"} on={eSeccomp()} note="syscall filter" />;
      case "confidential":
        return <ToggleRow indent={indent} label="Confidential" focused={eField() === "confidential"} on={eConfidential()} note="dumpable=0 + private supervisor (same-UID host)" />;
      case "seccompMode":
        return (
          <ChoiceRow
            indent={indent}
            label="Seccomp mode"
            value={eSeccompMode()}
            focused={eField() === "seccompMode"}
            note={eSeccompMode() === "allowlist" ? "allow-list only (untrusted)" : "deny-list (compat)"}
          />
        );
      case "landlock":
        return <ToggleRow indent={indent} label="Landlock" focused={eField() === "landlock"} on={eLandlock()} note="deny ~/.ssh, ~/.gnupg, keyrings" />;
      case "maskSecrets":
        return <ToggleRow indent={indent} label="Mask secrets" focused={eField() === "maskSecrets"} on={eMaskSecrets()} note="~/.ssh · ~/.gnupg · keyrings" />;
      case "antiFingerprint":
        return <ToggleRow indent={indent} label="Anti-fingerprint" focused={eField() === "antiFingerprint"} on={eAntiFingerprint()} note="machine-id · passwd · MAC/IP" />;
      case "triggerInit":
        return <FormTextRow indent={indent} label="Init cmd" value={eTrigInit()} focused={eField() === "triggerInit"} placeholder="host shell command (cmd1 ;; cmd2)" />;
      case "triggerStart":
        return <FormTextRow indent={indent} label="Start cmd" value={eTrigStart()} focused={eField() === "triggerStart"} placeholder="host shell command (cmd1 ;; cmd2)" />;
      case "triggerStop":
        return <FormTextRow indent={indent} label="Stop cmd" value={eTrigStop()} focused={eField() === "triggerStop"} placeholder="host shell command (cmd1 ;; cmd2)" />;
      case "triggerExit":
        return <FormTextRow indent={indent} label="Exit cmd" value={eTrigExit()} focused={eField() === "triggerExit"} placeholder="host shell command (cmd1 ;; cmd2)" />;
      case "triggerRecovery":
        return <FormTextRow indent={indent} label="Recovery" value={eTrigRecovery()} focused={eField() === "triggerRecovery"} placeholder="host shell command (cmd1 ;; cmd2)" />;
      case "programForce":
        return <FormTextRow indent={indent} label="Force cmds" value={eProgramForce()} focused={eField() === "programForce"} placeholder="firefox ;; code (patterns)" />;
      case "programStart":
        return <FormTextRow indent={indent} label="Start cmds" value={eProgramStart()} focused={eField() === "programStart"} placeholder="firefox ;; xterm (in box)" />;
      case "cmdlineRules":
        return <FormTextRow indent={indent} label="Cmdline rules" value={eCmdlineRules()} focused={eField() === "cmdlineRules"} placeholder="exe=echo;action=add;args=--x (one per line)" />;
      case "privileged":
        return <ToggleRow indent={indent} label="Enabled" focused={eField() === "privileged"} on={ePrivileged()} note="helper relays for ports <1024 / privileged mode" />;
      case "privUid":
        return <FormTextRow indent={indent} label="UID" value={ePrivUid()} focused={eField() === "privUid"} placeholder="default (in-sandbox uid)" />;
      case "privGid":
        return <FormTextRow indent={indent} label="GID" value={ePrivGid()} focused={eField() === "privGid"} placeholder="default (in-sandbox gid)" />;
      case "isolationBackend":
        return (
          <ChoiceRow
            indent={indent}
            label="Backend"
            value={eIsolationBackend()}
            focused={eField() === "isolationBackend"}
            note={eIsolationBackend() === "microvm" ? "KVM microVM: separate guest kernel" : "namespaces (shared host kernel)"}
          />
        );
      case "vmCpus":
        return <FormTextRow indent={indent} label="vCPUs" value={eVmCpus()} focused={eField() === "vmCpus"} placeholder="2" />;
      case "vmMemory":
        return <FormTextRow indent={indent} label="Memory MB" value={eVmMemory()} focused={eField() === "vmMemory"} placeholder="1024" />;
      case "vmDisk":
        return <FormTextRow indent={indent} label="Disk MB" value={eVmDisk()} focused={eField() === "vmDisk"} placeholder="2048" />;
      case "vmKernel":
        return <FormTextRow indent={indent} label="Kernel" value={eVmKernel()} focused={eField() === "vmKernel"} placeholder="auto (/usr/lib/modules/.../vmlinuz)" />;
      case "audit":
        return <ToggleRow indent={indent} label="Audit" focused={eField() === "audit"} on={eAudit()} note="write-only LD_PRELOAD shim" />;
      case "trace":
        return <ToggleRow indent={indent} label="Trace" focused={eField() === "trace"} on={eTrace()} note="reads/sockets/dns/exec → files & net" />;
      case "memory":
        return <FormTextRow indent={indent} label="Memory MB" value={eMem()} focused={eField() === "memory"} placeholder="unlimited" />;
      case "pids":
        return <FormTextRow indent={indent} label="PIDs max" value={ePids()} focused={eField() === "pids"} placeholder="unlimited" />;
      case "cpu":
        return <FormTextRow indent={indent} label="CPU %" value={eCpu()} focused={eField() === "cpu"} placeholder="unlimited" />;
      case "workingDir":
        return <FormTextRow indent={indent} label="Work dir" value={eWorkingDir()} focused={eField() === "workingDir"} placeholder="default ($HOME)" />;
      case "encrypt":
        return <ToggleRow indent={indent} label="Encrypt" focused={eField() === "encrypt"} on={eEncrypt()} note="encrypted container (asks password when enabling)" />;
      case "autoLock":
        return <ToggleRow indent={indent} label="Auto-lock" focused={eField() === "autoLock"} on={eAutoLock()} note="lock encrypted container on stop/exit" />;
      case "encryptSnapshots":
        return <ToggleRow indent={indent} label="Encrypt snaps" focused={eField() === "encryptSnapshots"} on={eEncryptSnapshots()} note="encrypt snapshots by default" />;
      case "rootProtection":
        return <ToggleRow indent={indent} label="Root protect" focused={eField() === "rootProtection"} on={eRootProtection()} note="FUSE upper; plaintext only in private tmpfs (immutable after init)" />;
      case "dnsEnabled":
        return <ToggleRow indent={indent} label="DNS enabled" focused={eField() === "dnsEnabled"} on={eDnsEnabled()} note="per-box DNS resolver in managed netns" />;
      case "dnsMode":
        return (
          <ChoiceRow
            indent={indent}
            label="DNS mode"
            value={eDnsMode()}
            focused={eField() === "dnsMode"}
            note={eDnsMode() === "any" ? "allow all (except deny)" : eDnsMode() === "allow" ? "allow-list only; deny wins" : "deny-list"}
          />
        );
      case "dnsAllow":
        return <FormTextRow indent={indent} label="DNS allow" value={eDnsAllow()} focused={eField() === "dnsAllow"} placeholder="example.com, *.example.org" />;
      case "dnsDeny":
        return <FormTextRow indent={indent} label="DNS deny" value={eDnsDeny()} focused={eField() === "dnsDeny"} placeholder="ads.example.com, *.tracker.net" />;
      case "dnsServers":
        return <FormTextRow indent={indent} label="DNS servers" value={eDnsServers()} focused={eField() === "dnsServers"} placeholder="1.1.1.1, 9.9.9.9" />;
      case "rules":
        return <FormTextRow indent={indent} label="Rules" value={eRules()} focused={eField() === "rules"} placeholder="allow 0.0.0.0/0 443 tcp; deny 10.0.0.0/8" />;
      case "ports":
        return <FormTextRow indent={indent} label="Ports" value={ePorts()} focused={eField() === "ports"} placeholder="8080:80, 5353:53/udp" />;
      case "staticIp":
        return <FormTextRow indent={indent} label="Static IP" value={eStaticIp()} focused={eField() === "staticIp"} placeholder="10.0.2.55/24" />;
      case "staticMac":
        return <FormTextRow indent={indent} label="Static MAC" value={eStaticMac()} focused={eField() === "staticMac"} placeholder="02:42:0a:00:02:37" />;
      case "incoming":
        return (
          <ChoiceRow
            indent={indent}
            label="Incoming"
            value={eIncoming()}
            focused={eField() === "incoming"}
            note={eIncoming() === "deny" ? "deny except published ports" : "allow all incoming"}
          />
        );
      case "dbusAllow":
        return <FormTextRow indent={indent} label="D-Bus allow" value={eDbusAllow()} focused={eField() === "dbusAllow"} placeholder="org.example.App, org.freedesktop.portal.*" />;
      case "dbusDeny":
        return <FormTextRow indent={indent} label="D-Bus deny" value={eDbusDeny()} focused={eField() === "dbusDeny"} placeholder="org.example.Bad" />;
      case "dropCaps":
        return <ToggleRow indent={indent} label="Drop caps" focused={eField() === "dropCaps"} on={eDropCaps()} note="cap-drop ALL; off weakens isolation" />;
      case "landlockMode":
        return (
          <ChoiceRow
            indent={indent}
            label="LL mode"
            value={eLandlockMode()}
            focused={eField() === "landlockMode"}
            note={eLandlockMode() === "denylist" ? "allow all except deny paths" : "only allow paths allowed"}
          />
        );
      case "landlockAllow":
        return <FormTextRow indent={indent} label="LL allow" value={eLandlockAllow()} focused={eField() === "landlockAllow"} placeholder="/usr, /etc, ~/work" />;
      case "landlockDeny":
        return <FormTextRow indent={indent} label="LL deny" value={eLandlockDeny()} focused={eField() === "landlockDeny"} placeholder="~/.ssh, ~/.gnupg" />;
      case "landlockAccess":
        return (
          <ChoiceRow
            indent={indent}
            label="LL access"
            value={eLandlockAccess()}
            focused={eField() === "landlockAccess"}
            note="access level for allowlist paths"
          />
        );
      case "landlockNet":
        return <ToggleRow indent={indent} label="LL net" focused={eField() === "landlockNet"} on={eLandlockNet()} note="restrict TCP connect/bind ports" />;
      case "landlockConnectPorts":
        return <FormTextRow indent={indent} label="Conn ports" value={eLandlockConnectPorts()} focused={eField() === "landlockConnectPorts"} placeholder="443, 80" />;
      case "landlockBindPorts":
        return <FormTextRow indent={indent} label="Bind ports" value={eLandlockBindPorts()} focused={eField() === "landlockBindPorts"} placeholder="8080" />;
      case "maskPaths":
        return <FormTextRow indent={indent} label="Mask paths" value={eMaskPaths()} focused={eField() === "maskPaths"} placeholder="~/.aws, ~/.kube" />;
      case "fpMachineId":
        return <ToggleRow indent={indent} label="FP machine-id" focused={eField() === "fpMachineId"} on={eFpMachineId()} note="spoof /etc/machine-id" />;
      case "fpPasswd":
        return <ToggleRow indent={indent} label="FP passwd" focused={eField() === "fpPasswd"} on={eFpPasswd()} note="minimal /etc/passwd, /etc/group" />;
      case "fpMac":
        return <ToggleRow indent={indent} label="FP MAC" focused={eField() === "fpMac"} on={eFpMac()} note="spoof MAC in managed netns" />;
      case "fpIp":
        return <ToggleRow indent={indent} label="FP IP" focused={eField() === "fpIp"} on={eFpIp()} note="spoof IP in managed netns" />;
      case "triggerTimeout":
        return <FormTextRow indent={indent} label="Timeout ms" value={eTrigTimeout()} focused={eField() === "triggerTimeout"} placeholder="10000" />;
      case "processMemory":
        return <FormTextRow indent={indent} label="Proc mem MB" value={eProcessMem()} focused={eField() === "processMemory"} placeholder="unlimited" />;
      case "memoryHigh":
        return <FormTextRow indent={indent} label="Mem high MB" value={eMemoryHigh()} focused={eField() === "memoryHigh"} placeholder="unlimited" />;
      case "swapMax":
        return <FormTextRow indent={indent} label="Swap max MB" value={eSwapMax()} focused={eField() === "swapMax"} placeholder="0 = no swap" />;
      case "cpuWeight":
        return <FormTextRow indent={indent} label="CPU weight" value={eCpuWeight()} focused={eField() === "cpuWeight"} placeholder="1..10000" />;
      case "ioWeight":
        return <FormTextRow indent={indent} label="IO weight" value={eIoWeight()} focused={eField() === "ioWeight"} placeholder="1..10000" />;
      case "ioMax":
        return <FormTextRow indent={indent} label="IO max" value={eIoMax()} focused={eField() === "ioMax"} placeholder="8:0 rbps=1048576 wbps=524288" />;
      case "cpusetCpus":
        return <FormTextRow indent={indent} label="CPUs" value={eCpusetCpus()} focused={eField() === "cpusetCpus"} placeholder="0-3" />;
      case "cpusetMems":
        return <FormTextRow indent={indent} label="Mems" value={eCpusetMems()} focused={eField() === "cpusetMems"} placeholder="0" />;
      default:
        return null;
    }
  }

  const searchVisibleRows = () => Math.max(5, termHeight() - 14);
  const searchWindow = () => {
    const list = searchResults();
    const h = searchVisibleRows();
    const idx = Math.min(searchIndex(), Math.max(0, list.length - 1));
    const start = Math.max(0, Math.min(idx - Math.floor(h / 2), Math.max(0, list.length - h)));
    return { start, lines: list.slice(start, start + h) };
  };

  let previewBodyEl: { height: number } | undefined;
  const syncPreviewRows = () => {
    const h = Math.max(1, Math.floor(previewBodyEl?.height ?? 8));
    if (h !== previewRows()) setPreviewRows(h);
  };

  return (
    <box flexDirection="column" width="100%" height="100%" backgroundColor={theme.bg}>
      {/* Header — top bar */}
      <box
        flexDirection="row"
        justifyContent="space-between"
        alignItems="center"
        height={3}
        paddingLeft={2}
        paddingRight={2}
        border={["bottom"]}
        borderColor={theme.border}
        backgroundColor={theme.panel}
      >
        <box flexDirection="row" gap={1} alignItems="center">
          <text fg={theme.accent}>
            <strong>◆ Sandbox</strong>
          </text>
          <text fg={theme.dim}>│</text>
          <text fg={theme.muted}>Linux isolation manager</text>
        </box>
        <box flexDirection="row" gap={2} alignItems="center">
          <text fg={connected() ? theme.success : theme.error}>{connected() ? "● daemon connected" : "○ daemon offline"}</text>
          <text fg={theme.dim}>v0.1.0</text>
        </box>
      </box>

      {/* Body */}
      <box flexDirection="row" flexGrow={1} minHeight={0}>
        {/* Sidebar */}
        <box
          flexDirection="column"
          width={SIDEBAR_WIDTH}
          border={["right"]}
          borderColor={theme.border}
          backgroundColor={theme.panel}
        >
          <box flexDirection="row" justifyContent="space-between" paddingLeft={2} paddingRight={2} paddingTop={1}>
            <text fg={theme.muted}>
              <strong>SANDBOXES</strong>
            </text>
            <text fg={theme.dim}>{boxes().length}</text>
          </box>
          <box flexDirection="column" paddingTop={1} flexGrow={1} minHeight={0} overflow="hidden">
            <Show
              when={boxes().length > 0}
              fallback={
                <box flexDirection="column" paddingLeft={2} paddingRight={2} paddingTop={1} gap={1}>
                  <text fg={theme.dim}>No sandboxes yet</text>
                  <text fg={theme.muted}>Press n to create your first box</text>
                </box>
              }
            >
              <For each={boxes()}>
                {(box, index) => {
                  const active = () => index() === selected() && view() === "main";
                  const status = () => box.runtime.status;
                  return (
                    <box
                      flexDirection="column"
                      paddingLeft={2}
                      paddingRight={2}
                      paddingTop={0}
                      paddingBottom={1}
                      backgroundColor={active() ? theme.panelAlt : theme.panel}
                    >
                      <box flexDirection="row" gap={1} alignItems="center">
                        <text fg={active() ? theme.accent : theme.dim}>{active() ? "▌" : " "}</text>
                        <text fg={statusColor(status())}>{statusDot(status())}</text>
                        <text fg={active() ? theme.textBright : theme.text}>
                          <strong>{truncate(box.config.name, 18)}</strong>
                        </text>
                        <text fg={theme.dim}> {box.config.filesystem.mode === "overlay" ? "fs" : box.config.filesystem.mode === "ephemeral" ? "tmp" : "ro"}</text>
                        <text fg={box.config.network.enabled ? theme.info : theme.dim}> {box.config.network.enabled ? "net" : "off"}</text>
                      </box>
                      <box flexDirection="row" paddingLeft={2}>
                        <text fg={theme.dim}>
                          {status()}
                          {box.runtime.pid ? ` · pid ${box.runtime.pid}` : ""}
                        </text>
                      </box>
                      <Show when={status() === "running" && (processTrees()[box.config.name]?.length ?? 0) > 0}>
                        <box flexDirection="column" paddingLeft={2}>
                          <For each={flattenProcessTree(processTrees()[box.config.name] ?? [], SIDEBAR_WIDTH - 7)}>
                            {(row) => (
                              <box flexDirection="row" gap={1}>
                                <text fg={theme.dim}>{row.prefix}</text>
                                <text fg={active() ? theme.text : theme.muted}>{row.name}</text>
                                <text fg={theme.dim}>uid {row.uid}</text>
                              </box>
                            )}
                          </For>
                        </box>
                      </Show>
                    </box>
                  );
                }}
              </For>
            </Show>
          </box>
          <box
            flexDirection="row"
            gap={1}
            paddingLeft={2}
            paddingRight={2}
            paddingTop={1}
            paddingBottom={1}
            border={["top"]}
            borderColor={theme.border}
          >
            <text fg={theme.accent}>+</text>
            <text fg={theme.muted}>n new sandbox</text>
          </box>
        </box>

        {/* Detail */}
        <box flexDirection="column" flexGrow={1} padding={2} gap={1} minHeight={0}>
          <Show
            when={selectedBox()}
            fallback={
              <box flexDirection="column" flexGrow={1} alignItems="center" justifyContent="center" gap={1}>
                <text fg={theme.accent}>
                  <strong>Welcome to Sandbox</strong>
                </text>
                <text fg={theme.muted}>Isolate processes with namespaces, overlayfs and network control.</text>
                <box flexDirection="row" gap={2} paddingTop={1}>
                  <box flexDirection="row" gap={1}>
                    <text fg={theme.accent}>n</text>
                    <text fg={theme.text}>create sandbox</text>
                  </box>
                  <box flexDirection="row" gap={1}>
                    <text fg={theme.accent}>p</text>
                    <text fg={theme.text}>presets</text>
                  </box>
                  <box flexDirection="row" gap={1}>
                    <text fg={theme.accent}>?</text>
                    <text fg={theme.text}>help</text>
                  </box>
                  <box flexDirection="row" gap={1}>
                    <text fg={theme.accent}>q</text>
                    <text fg={theme.text}>quit</text>
                  </box>
                </box>
              </box>
            }
          >
            {(box) => (
              <>
                {/* Title row */}
                <box flexDirection="row" justifyContent="space-between" alignItems="center" flexShrink={0}>
                  <box flexDirection="row" gap={2} alignItems="center">
                    <text fg={theme.textBright}>
                      <strong>{box().config.name}</strong>
                    </text>
                    <text fg={statusColor(box().runtime.status)}>
                      {statusDot(box().runtime.status)} {box().runtime.status}
                    </text>
                    <Show when={box().runtime.pid}>
                      <text fg={theme.dim}>pid {box().runtime.pid}</text>
                    </Show>
                  </box>
                  <box flexDirection="row" gap={1}>
                    <Show when={box().runtime.status !== "running"}>
                      <text fg={theme.success}>[r] start</text>
                    </Show>
                    <Show when={box().runtime.status === "running"}>
                      <text fg={theme.warning}>[s] stop</text>
                    </Show>
                    <text fg={theme.info}>[c] run cmd</text>
                    <box onMouseDown={() => void openTerminal()}>
                      <text fg={theme.info}>[t] term</text>
                    </box>
                    <box onMouseDown={() => openEdit()}>
                      <text fg={theme.muted}>[e] edit</text>
                    </box>
                    <text fg={theme.muted}>[l] logs</text>
                    <text fg={theme.error}>[d] delete</text>
                  </box>
                </box>
                <Show when={box().config.description}>
                  <text fg={theme.muted} flexShrink={0}>
                    {box().config.description}
                  </text>
                </Show>

                {/* Config cards */}
                <box flexDirection="row" gap={1} flexGrow={0} flexShrink={0}>
                  <box
                    flexDirection="column"
                    flexGrow={1}
                    flexBasis={0}
                    border
                    borderStyle="rounded"
                    borderColor={theme.border}
                    backgroundColor={theme.panel}
                    paddingLeft={2}
                    paddingRight={2}
                    paddingTop={0}
                    paddingBottom={1}
                    title=" Isolation "
                    titleColor={theme.accent}
                  >
                    <box flexDirection="row" gap={2}>
                      <text fg={theme.dim}>filesystem</text>
                      <text fg={box().config.filesystem.mode === "readonly" ? theme.warning : theme.text}>
                        {box().config.filesystem.mode}
                      </text>
                    </box>
                    <box flexDirection="row" gap={2}>
                      <text fg={theme.dim}>backend</text>
                      <text fg={box().config.isolation?.backend === "microvm" ? theme.success : theme.text}>
                        {truncate(
                          box().config.isolation?.backend === "microvm"
                            ? `microvm (${box().config.isolation.microvm.vcpus} vCPU · ${box().config.isolation.microvm.memoryMb} MB)`
                            : "namespace (shared kernel)",
                          30,
                        )}
                      </text>
                    </box>
                    <Show when={box().config.ramDisk || box().config.encryption.enabled}>
                      <box flexDirection="row" gap={2}>
                        <text fg={theme.dim}>storage</text>
                        <text fg={theme.muted}>
                          {truncate(
                            [
                              box().config.ramDisk ? "RAM disk (tmpfs)" : "disk",
                              box().config.encryption.enabled
                                ? `encrypted${box().config.encryption.autoLock ? " + auto-lock" : ""}${box().config.encryption.encryptSnapshots ? " + snapshots" : ""}`
                                : null,
                            ]
                              .filter(Boolean)
                              .join(" · "),
                            28,
                          )}
                        </text>
                      </box>
                    </Show>
                    <box flexDirection="row" gap={2}>
                      <text fg={theme.dim}>network</text>
                      <text
                        fg={
                          box().config.network.mode === "isolated"
                            ? theme.warning
                            : box().config.network.mode === "managed"
                              ? theme.success
                              : theme.info
                        }
                      >
                        {box().config.isolation?.backend === "microvm"
                          ? box().config.network.mode === "isolated"
                            ? "isolated (no NIC)"
                            : `user-net (NAT · ${box().config.network.ports.length}p)`
                          : box().config.network.mode === "managed"
                            ? `managed (${box().runtime.netBackend ?? "netns"}+nft)`
                            : box().config.network.mode === "host"
                              ? "host (shared netns)"
                              : "isolated (private)"}
                      </text>
                    </box>
                    <Show when={box().config.network.mode === "managed" && box().config.isolation?.backend !== "microvm"}>
                      <box flexDirection="row" gap={2}>
                        <text fg={theme.dim}>net policy</text>
                        <text fg={theme.muted}>
                          {truncate(
                            `dns ${box().config.network.dns.enabled ? box().config.network.dns.mode : "off"} · ${box().config.network.rules.length}r · ${box().config.network.ports.length}p`,
                            24,
                          )}
                        </text>
                      </box>
                    </Show>
                    <box flexDirection="row" gap={2}>
                      <text fg={theme.dim}>hostname</text>
                      <text fg={theme.text}>{truncate(box().config.hostname ?? box().config.name, 28)}</text>
                    </box>
                    <box flexDirection="row" gap={2}>
                      <text fg={theme.dim}>proxy</text>
                      <text fg={box().config.network.proxy ? theme.text : theme.dim}>
                        {box().config.network.proxy
                          ? truncate(`${box().config.network.proxy} (${box().config.network.proxyMode})`, 27)
                          : "none"}
                      </text>
                    </box>
                    <box flexDirection="row" gap={2}>
                      <text fg={theme.dim}>overlay</text>
                      <text fg={theme.muted}>{truncate(box().config.filesystem.overlayPaths.join(", "), 52)}</text>
                    </box>
                    <box flexDirection="row" gap={2}>
                      <text fg={theme.dim}>gui</text>
                      <text fg={box().config.gui.enabled ? theme.success : theme.dim}>
                        {box().config.gui.enabled
                          ? [
                              box().config.gui.wayland ? "wayland" : null,
                              box().config.gui.x11 ? "x11" : null,
                              box().config.gui.audio ? "audio" : null,
                              box().config.gui.gpu ? "gpu" : null,
                              box().config.gui.dbus ? "dbus" : null,
                            ]
                              .filter(Boolean)
                              .join(" + ") || "on"
                          : "off"}
                      </text>
                    </box>
                    <Show
                      when={
                        box().config.gui.protect ||
                        box().config.gui.dbusFilter ||
                        box().config.gui.nestedWayland ||
                        box().config.gui.clipboard !== "host" ||
                        box().config.gui.audioPolicy === "pulse"
                      }
                    >
                      <box flexDirection="row" gap={2}>
                        <text fg={theme.dim}>desktop</text>
                        <text fg={theme.muted}>
                          {truncate(
                            [
                              box().config.gui.protect ? "protect" : null,
                              box().config.gui.dbusFilter ? "dbus-filter" : null,
                              box().config.gui.nestedWayland || box().config.gui.clipboard !== "host" ? "nested-wl" : null,
                              box().config.gui.clipboard !== "host" ? `clip:${box().config.gui.clipboard}` : null,
                              box().config.gui.audioPolicy === "pulse" ? "pulse-only" : null,
                            ]
                              .filter(Boolean)
                              .join(" · "),
                            28,
                          )}
                        </text>
                      </box>
                    </Show>
                    <box flexDirection="row" gap={2}>
                      <text fg={theme.dim}>security</text>
                      <text fg={theme.muted}>
                        {truncate(
                          [
                            box().config.security.seccomp
                              ? box().config.security.seccompMode === "allowlist"
                                ? "seccomp:allowlist"
                                : "seccomp:deny"
                              : "no-seccomp",
                            box().config.security.landlock.enabled ? "landlock" : null,
                            box().config.security.disableUserns ? "no-userns" : null,
                          ]
                            .filter(Boolean)
                            .join(" + "),
                          27,
                        )}
                      </text>
                    </box>
                    <Show
                      when={
                        box().config.privacy.maskSecrets ||
                        box().config.privacy.maskPaths.length > 0 ||
                        box().config.privacy.fingerprint.machineId ||
                        box().config.privacy.fingerprint.passwd ||
                        box().config.privacy.fingerprint.mac ||
                        box().config.privacy.fingerprint.ip
                      }
                    >
                      <box flexDirection="row" gap={2}>
                        <text fg={theme.dim}>privacy</text>
                        <text fg={theme.muted}>
                          {truncate(
                            [
                              box().config.privacy.maskSecrets || box().config.privacy.maskPaths.length > 0 ? "mask" : null,
                              box().config.privacy.fingerprint.machineId ? "machine-id" : null,
                              box().config.privacy.fingerprint.passwd ? "passwd" : null,
                              box().config.privacy.fingerprint.mac ? "mac" : null,
                              box().config.privacy.fingerprint.ip ? "ip" : null,
                            ]
                              .filter(Boolean)
                              .join(" · "),
                            27,
                          )}
                        </text>
                      </box>
                    </Show>
                    <Show
                      when={
                        box().config.limits.memoryMb ||
                        box().config.limits.processMemoryMb ||
                        box().config.limits.pidsMax ||
                        box().config.limits.cpuPercent ||
                        box().config.limits.cpusetCpus ||
                        box().config.limits.ioMax ||
                        box().config.limits.cpuWeight ||
                        box().config.limits.ioWeight
                      }
                    >
                      <box flexDirection="row" gap={2}>
                        <text fg={theme.dim}>limits</text>
                        <text fg={theme.muted}>
                          {truncate(
                            [
                              box().config.limits.memoryMb ? `${box().config.limits.memoryMb}MB` : null,
                              box().config.limits.processMemoryMb ? `${box().config.limits.processMemoryMb}MB/proc` : null,
                              box().config.limits.pidsMax ? `${box().config.limits.pidsMax} pids` : null,
                              box().config.limits.cpuPercent ? `${box().config.limits.cpuPercent}% cpu` : null,
                              box().config.limits.cpusetCpus ? `cpus ${box().config.limits.cpusetCpus}` : null,
                              box().config.limits.ioMax ? "io.max" : null,
                            ]
                              .filter(Boolean)
                              .join(" · "),
                            27,
                          )}
                        </text>
                      </box>
                    </Show>
                  </box>

                  <box
                    flexDirection="column"
                    flexGrow={1}
                    flexBasis={0}
                    border
                    borderStyle="rounded"
                    borderColor={theme.border}
                    backgroundColor={theme.panel}
                    paddingLeft={2}
                    paddingRight={2}
                    paddingTop={0}
                    paddingBottom={1}
                    title=" Runtime "
                    titleColor={theme.accent}
                  >
                    <box flexDirection="row" gap={2}>
                      <text fg={theme.dim}>command</text>
                      <text fg={theme.text}>{truncate(box().runtime.command ?? box().config.command, 50)}</text>
                    </box>
                    <box flexDirection="row" gap={2}>
                      <text fg={theme.dim}>started</text>
                      <text fg={theme.muted}>{box().runtime.startedAt?.replace("T", " ").slice(0, 19) ?? "—"}</text>
                    </box>
                    <box flexDirection="row" gap={2}>
                      <text fg={theme.dim}>exit code</text>
                      <text fg={box().runtime.exitCode === 0 ? theme.success : box().runtime.exitCode != null ? theme.error : theme.dim}>
                        {box().runtime.exitCode != null ? String(box().runtime.exitCode) : "—"}
                      </text>
                    </box>
                    <box flexDirection="row" gap={2}>
                      <text fg={theme.dim}>log file</text>
                      <text fg={theme.muted}>{truncate(box().paths.log.replace(process.env.HOME ?? "", "~"), 50)}</text>
                    </box>
                  </box>
                </box>
                <box flexDirection="row" gap={2} flexShrink={0}>
                  <text fg={theme.dim}>data path</text>
                  <text fg={theme.muted}>
                    {box().config.ramDisk ? "[RAM disk] " : ""}
                    {box().paths.root}
                  </text>
                </box>

                {/* Preview panel: log / files / net tabs */}
                <box
                  flexDirection="column"
                  flexGrow={1}
                  flexShrink={1}
                  minHeight={0}
                  border
                  borderStyle="rounded"
                  borderColor={theme.border}
                  backgroundColor={theme.panel}
                  paddingLeft={2}
                  paddingRight={2}
                  paddingTop={0}
                  paddingBottom={0}
                  title=" Activity "
                  titleColor={theme.accent}
                  bottomTitle={previewBottomTitle()}
                  bottomTitleAlignment="right"
                  onMouseScroll={(event) => {
                    const dir = event.scroll?.direction;
                    if (dir !== "up" && dir !== "down") return;
                    const step = Math.max(1, Math.round(event.scroll?.delta ?? 1));
                    scrollPreviewBy(dir === "up" ? -step : step);
                  }}
                >
                  <box flexDirection="row" gap={1} alignItems="center" flexShrink={0}>
                    <For each={PREVIEW_TABS}>
                      {(tab) => (
                        <box
                          paddingLeft={1}
                          paddingRight={1}
                          backgroundColor={previewTab() === tab ? theme.accent : theme.panelAlt}
                          onMouseDown={() => switchPreviewTab(tab)}
                        >
                          <text fg={previewTab() === tab ? theme.bg : theme.muted}>
                            <strong>{tab}</strong>
                          </text>
                        </box>
                      )}
                    </For>
                    <text fg={theme.dim}>{previewHint()}</text>
                  </box>
                  <box
                    ref={(el) => {
                      previewBodyEl = el;
                      syncPreviewRows();
                    }}
                    onSizeChange={syncPreviewRows}
                    flexDirection="column"
                    flexGrow={1}
                    minHeight={0}
                    overflow="hidden"
                  >
                    <Show when={previewTab() === "log"}>
                      <Show
                        when={logPreviewLines().length > 0}
                        fallback={<text fg={theme.dim}>No output yet — press r to start the sandbox</text>}
                      >
                        <For each={logPreviewLines()}>
                          {(line) => (
                            <text fg={line.startsWith("===") ? theme.accent : line.includes("error") || line.includes("denied") ? theme.error : theme.muted}>
                              {truncate(line, previewInnerWidth())}
                            </text>
                          )}
                        </For>
                      </Show>
                    </Show>
                    <Show when={previewTab() === "files"}>
                      <Show
                        when={filesMode() === "graph"}
                        fallback={
                          <Show
                            when={fileTraceEnabled() ? previewActivities().length > 0 : changes().length > 0}
                            fallback={
                              <text fg={theme.dim}>
                                {fileTraceEnabled() ? "No file activity recorded yet." : "No changes in the overlay yet."}
                              </text>
                            }
                          >
                            <Show
                              when={fileTraceEnabled()}
                              fallback={
                                <For each={changes().slice(filesScrollClamped(), filesScrollClamped() + filesViewHeight())}>
                                  {(c) => (
                                    <box flexDirection="row" gap={1}>
                                      <text fg={fileActionColor(c.action)}>{c.action.padEnd(8)}</text>
                                      <text fg={theme.text}>
                                        {truncate(c.path.replace(process.env.HOME ?? "", "~"), Math.max(16, previewInnerWidth() - 19))}
                                      </text>
                                      <text fg={theme.dim}>{c.action === "deleted" ? "" : formatBytes(c.size)}</text>
                                    </box>
                                  )}
                                </For>
                              }
                            >
                              <For each={previewActivities().slice(filesScrollClamped(), filesScrollClamped() + filesViewHeight())}>
                                {(a) => (
                                  <box flexDirection="row" gap={1}>
                                    <text fg={fileActionColor(a.action)}>{a.action.padEnd(8)}</text>
                                    <text fg={theme.dim}>
                                      {truncate(a.chain.length > 0 ? a.chain.join(" → ") : a.process, 22).padEnd(22)}
                                    </text>
                                    <text fg={theme.text}>
                                      {truncate(a.path.replace(process.env.HOME ?? "", "~"), Math.max(16, previewInnerWidth() - 32))}
                                    </text>
                                  </box>
                                )}
                              </For>
                            </Show>
                          </Show>
                        }
                      >
                        <Show
                          when={fileActivities().length > 0}
                          fallback={<text fg={theme.dim}>No file activity recorded yet.</text>}
                        >
                          <Show
                            when={fileGraph().lines.length > 0}
                            fallback={<text fg={theme.dim}>Graph does not fit the panel — press g for table view.</text>}
                          >
                            <For each={fileGraph().lines.slice(filesScrollClamped(), filesScrollClamped() + filesViewHeight())}>
                              {(line) => <text fg={theme.text}>{truncate(line, previewInnerWidth())}</text>}
                            </For>
                          </Show>
                        </Show>
                      </Show>
                    </Show>
                    <Show when={previewTab() === "net"}>
                      <Show
                        when={allConnections().length > 0}
                        fallback={
                          <text fg={theme.dim}>
                            {netRunning()
                              ? "No active connections."
                              : "Sandbox is not running — start it (r) or enable Trace (e) to record connections."}
                          </text>
                        }
                      >
                        <Show
                          when={netMode() === "graph"}
                          fallback={
                            <box flexDirection="column" flexGrow={1} minHeight={0}>
                              <text fg={theme.muted}>
                                <strong>{previewNetHeader()}</strong>
                              </text>
                              <For each={allConnections().slice(netScrollClamped(), netScrollClamped() + netViewHeight())}>
                                {(c) => (
                                  <text
                                    fg={
                                      c.state === "LISTEN"
                                        ? theme.info
                                        : c.state === "ESTABLISHED"
                                          ? theme.text
                                          : c.source === "trace"
                                            ? theme.info
                                            : theme.muted
                                    }
                                  >
                                    {previewNetRow(c)}
                                  </text>
                                )}
                              </For>
                            </box>
                          }
                        >
                          <Show
                            when={netGraph().lines.length > 0}
                            fallback={<text fg={theme.dim}>Graph does not fit the panel — press g for table view.</text>}
                          >
                            <For each={netGraph().lines.slice(netScrollClamped(), netScrollClamped() + netViewHeight())}>
                              {(line) => <text fg={theme.text}>{truncate(line, previewInnerWidth())}</text>}
                            </For>
                          </Show>
                        </Show>
                      </Show>
                    </Show>
                  </box>
                </box>
              </>
            )}
          </Show>
        </box>
      </box>

      {/* Footer */}
      <box
        flexDirection="row"
        justifyContent="space-between"
        height={1}
        paddingLeft={2}
        paddingRight={2}
        backgroundColor={theme.panel}
      >
        <box flexDirection="row" gap={1}>
          <Show when={view() === "main"}>
            <box flexDirection="row" gap={1}>
              <text fg={theme.accent}>↑↓</text>
              <text fg={theme.dim}>select</text>
            </box>
            <box flexDirection="row" gap={1} onMouseDown={() => openEdit()}>
              <text fg={theme.accent}>e</text>
              <text fg={theme.dim}>edit</text>
            </box>
            <box flexDirection="row" gap={1}>
              <text fg={theme.accent}>r</text>
              <text fg={theme.dim}>start</text>
            </box>
            <box flexDirection="row" gap={1}>
              <text fg={theme.accent}>s</text>
              <text fg={theme.dim}>stop</text>
            </box>
            <box flexDirection="row" gap={1}>
              <text fg={theme.accent}>c</text>
              <text fg={theme.dim}>cmd</text>
            </box>
            <box flexDirection="row" gap={1}>
              <text fg={theme.accent}>Tab</text>
              <text fg={theme.dim}>panel</text>
            </box>
            <box flexDirection="row" gap={1}>
              <text fg={theme.accent}>l</text>
              <text fg={theme.dim}>logs</text>
            </box>
            <box flexDirection="row" gap={1} onMouseDown={() => void openSnapshots()}>
              <text fg={theme.accent}>S</text>
              <text fg={theme.dim}>snaps</text>
            </box>
            <box flexDirection="row" gap={1}>
              <text fg={theme.accent}>y</text>
              <text fg={theme.dim}>copy</text>
            </box>
            <box flexDirection="row" gap={1}>
              <text fg={theme.accent}>n</text>
              <text fg={theme.dim}>new</text>
            </box>
            <box flexDirection="row" gap={1} onMouseDown={() => setView("presets")}>
              <text fg={theme.accent}>p</text>
              <text fg={theme.dim}>presets</text>
            </box>
            <box flexDirection="row" gap={1}>
              <text fg={theme.accent}>d</text>
              <text fg={theme.dim}>del</text>
            </box>
            <box flexDirection="row" gap={1}>
              <text fg={theme.accent}>?</text>
              <text fg={theme.dim}>help</text>
            </box>
            <box flexDirection="row" gap={1}>
              <text fg={theme.accent}>q</text>
              <text fg={theme.dim}>quit</text>
            </box>
          </Show>
          <Show when={view() !== "main"}>
            <box flexDirection="row" gap={1}>
              <text fg={theme.accent}>Esc</text>
              <text fg={theme.dim}>back</text>
            </box>
          </Show>
        </box>
        <Show when={toast()}>
          {(t) => (
            <text fg={t().kind === "error" ? theme.error : t().kind === "success" ? theme.success : theme.info}>
              {t().text}
            </text>
          )}
        </Show>
      </box>

      {/* Modals */}
      <Show when={view() === "edit"}>
        <box
          position="absolute"
          left={Math.max(2, Math.floor((termWidth() - 78) / 2))}
          top={Math.max(0, Math.floor((termHeight() - Math.min(termHeight(), Math.min(editVisibleRows().length, formMaxRows()) + 4)) / 2))}
          width={78}
          flexDirection="column"
          border
          borderStyle="rounded"
          borderColor={theme.borderFocus}
          backgroundColor={theme.panel}
          paddingLeft={2}
          paddingRight={2}
          paddingTop={0}
          paddingBottom={0}
          title={` Edit Sandbox — ${selectedBox()?.config.name ?? ""} `}
          titleColor={theme.accent}
          gap={0}
        >
          <text fg={theme.muted}>
            {`Tab/↑↓ move · Enter/→ group · ←→ toggle · Ctrl+S save · Esc${editFormView().total > formMaxRows() ? ` · ${editFormView().start + 1}-${editFormView().start + editFormView().rows.length}/${editFormView().total}` : ""}`}
          </text>
          <box flexDirection="column" gap={0}>
            <For each={editFormView().rows}>{(row) => renderEditRow(row)}</For>
          </box>
          <box flexDirection="row" gap={2} justifyContent="space-between">
            <text fg={theme.dim}>Apply on next start · data path moves when stopped</text>
            <text fg={busy() ? theme.dim : theme.accent}>
              <strong>{busy() ? "Saving…" : "Enter / Ctrl+S save"}</strong>
            </text>
          </box>
        </box>
      </Show>

      <Show when={view() === "new"}>
        <box
          position="absolute"
          left={Math.max(2, Math.floor((termWidth() - 78) / 2))}
          top={Math.max(0, Math.floor((termHeight() - Math.min(termHeight(), Math.min(newVisibleRows().length, formMaxRows()) + 4)) / 2))}
          width={78}
          flexDirection="column"
          border
          borderStyle="rounded"
          borderColor={theme.borderFocus}
          backgroundColor={theme.panel}
          paddingLeft={2}
          paddingRight={2}
          paddingTop={0}
          paddingBottom={0}
          title=" New Sandbox "
          titleColor={theme.accent}
          gap={0}
        >
          <text fg={theme.muted}>
            {`Tab/↑↓ move · Enter/→ group · ←→ toggle · Enter create · Esc${newFormView().total > formMaxRows() ? ` · ${newFormView().start + 1}-${newFormView().start + newFormView().rows.length}/${newFormView().total}` : ""}`}
          </text>
          <box flexDirection="column" gap={0}>
            <For each={newFormView().rows}>{(row) => renderNewRow(row)}</For>
          </box>
          <box flexDirection="row" gap={2} justifyContent="flex-end">
            <text fg={theme.dim}>Esc cancel</text>
            <text fg={busy() ? theme.dim : theme.accent}>
              <strong>{busy() ? "Creating…" : "Enter create"}</strong>
            </text>
          </box>
        </box>
      </Show>

      <Show when={view() === "run"}>
        <box
          position="absolute"
          left={Math.max(2, Math.floor((termWidth() - 72) / 2))}
          top={Math.max(2, Math.floor(termHeight() / 2) - 4)}
          width={72}
          flexDirection="column"
          border
          borderStyle="rounded"
          borderColor={theme.borderFocus}
          backgroundColor={theme.panel}
          paddingLeft={2}
          paddingRight={2}
          paddingTop={1}
          paddingBottom={1}
          title=" Run Command in Sandbox "
          titleColor={theme.accent}
          gap={1}
        >
          <text fg={theme.muted}>
            {selectedBox() ? `Box: ${selectedBox()?.config.name ?? ""}` : "No sandbox selected"}
          </text>
          <box flexDirection="row" gap={1}>
            <text fg={theme.accent}>$</text>
            <text fg={theme.text}>{runCommand()}</text>
            <text fg={theme.accent}>▌</text>
          </box>
          <text fg={theme.dim}>Enter run · Esc cancel</text>
        </box>
      </Show>

      <Show when={view() === "confirm-delete"}>
        <box
          position="absolute"
          left={Math.max(2, Math.floor((termWidth() - 58) / 2))}
          top={Math.max(2, Math.floor(termHeight() / 2) - 3)}
          width={58}
          flexDirection="column"
          border
          borderStyle="rounded"
          borderColor={theme.error}
          backgroundColor={theme.panel}
          paddingLeft={2}
          paddingRight={2}
          paddingTop={1}
          paddingBottom={1}
          title=" Delete Sandbox "
          titleColor={theme.error}
          gap={1}
        >
          <text fg={theme.text}>
            Delete <strong>{selectedBox()?.config.name}</strong> and its overlay data?
          </text>
          <text fg={theme.muted}>This removes all files written inside the sandbox.</text>
          <box flexDirection="row" gap={2}>
            <text fg={theme.error}>
              <strong>[y]</strong> delete
            </text>
            <text fg={theme.muted}>
              <strong>[n]</strong> cancel
            </text>
          </box>
        </box>
      </Show>

      <Show when={view() === "logs"}>
        <box
          position="absolute"
          left={4}
          right={4}
          top={3}
          bottom={3}
          flexDirection="column"
          border
          borderStyle="rounded"
          borderColor={theme.borderFocus}
          backgroundColor={theme.bg}
          paddingLeft={2}
          paddingRight={2}
          paddingTop={1}
          paddingBottom={1}
          title={` Logs — ${selectedBox()?.config.name ?? ""} `}
          titleColor={theme.accent}
          onMouseScroll={(event) => {
            const dir = event.scroll?.direction;
            if (dir === "up") setLogScroll((s) => s + 1);
            else if (dir === "down") setLogScroll((s) => Math.max(0, s - 1));
          }}
        >
          <box flexDirection="column" flexGrow={1} minHeight={0}>
            <For each={logs().split("\n").slice(0, Math.max(1, termHeight() - 10 - logScroll())).slice(-Math.max(1, termHeight() - 10))}>
              {(line) => <text fg={line.startsWith("===") ? theme.accent : theme.text}>{truncate(line, termWidth() - 14)}</text>}
            </For>
          </box>
          <text fg={theme.dim}>↑↓ scroll · y copy all · Esc/q close · {logs().split("\n").length} lines</text>
        </box>
      </Show>

      <Show when={view() === "presets"}>
        <box
          position="absolute"
          left={Math.max(2, Math.floor((termWidth() - Math.max(64, Math.min(termWidth() - 6, 104))) / 2))}
          top={Math.max(1, Math.floor((termHeight() - (presetComparisonLines().length + 4)) / 2))}
          width={Math.max(64, Math.min(termWidth() - 6, 104))}
          flexDirection="column"
          border
          borderStyle="rounded"
          borderColor={theme.borderFocus}
          backgroundColor={theme.panel}
          paddingLeft={2}
          paddingRight={2}
          paddingTop={1}
          paddingBottom={1}
          title=" Presets — comparison "
          titleColor={theme.accent}
          gap={0}
        >
          <For each={presetComparisonLines()}>{(line) => <text fg={line.startsWith("Box preset") ? theme.accent : line.startsWith("Presets:") ? theme.textBright : theme.text}>{line}</text>}</For>
          <text fg={theme.dim}>Esc / q close · y copy comparison</text>
        </box>
      </Show>

      <Show when={view() === "help"}>
        <box
          position="absolute"
          left={Math.max(2, Math.floor((termWidth() - 72) / 2))}
          top={Math.max(1, Math.floor((termHeight() - 20) / 2))}
          width={72}
          flexDirection="column"
          border
          borderStyle="rounded"
          borderColor={theme.borderFocus}
          backgroundColor={theme.panel}
          paddingLeft={2}
          paddingRight={2}
          paddingTop={1}
          paddingBottom={1}
          title=" Help "
          titleColor={theme.accent}
          gap={1}
        >
          <text fg={theme.accent}>
            <strong>Sandbox</strong> — Linux-native isolation manager
          </text>
          <text fg={theme.muted}>Every box runs in its own namespaces (user, pid, ipc, uts, net, mount).</text>
          <text fg={theme.muted}>Writes are captured in an overlayfs upper directory per box.</text>
          <text fg={theme.muted}>Network is disabled by default; enable it per box in the create form.</text>
          <box flexDirection="column" paddingTop={1} gap={0}>
            <text fg={theme.text}>↑/↓ or j/k   select sandbox</text>
            <text fg={theme.text}>r / Enter    start default command</text>
            <text fg={theme.text}>c            run custom command in the box</text>
            <text fg={theme.text}>s            stop running sandbox</text>
            <text fg={theme.text}>l            view full logs</text>
            <text fg={theme.text}>S            snapshots / container (unlock, lock, backup key)</text>
            <text fg={theme.text}>t            PTY terminal inside running sandbox (F10 / Ctrl+] detach)</text>
            <text fg={theme.text}>Tab          switch preview panel tab (log / files / net)</text>
            <text fg={theme.text}>g            toggle table / graph (files / net tab)</text>
            <text fg={theme.text}>Shift+↑↓/PgUp/PgDn scroll preview (all tabs; wheel too)</text>
            <text fg={theme.text}>Shift+C      commit changed files to host (files tab)</text>
            <text fg={theme.text}>e            edit sandbox settings</text>
            <text fg={theme.text}>y            copy active tab (log / files / net) or selection</text>
            <text fg={theme.text}>n            create new sandbox</text>
            <text fg={theme.text}>d            delete selected sandbox</text>
            <text fg={theme.text}>Shift+R      refresh now</text>
            <text fg={theme.text}>Ctrl+F       search boxes / settings</text>
            <text fg={theme.text}>p            preset comparison</text>
            <text fg={theme.text}>? / h        this help</text>
            <text fg={theme.text}>q / Ctrl+C   quit</text>
          </box>
          <text fg={theme.dim}>Esc / Enter close · y copy help</text>
        </box>
      </Show>

      <Show when={view() === "search"}>
        <box
          position="absolute"
          left={Math.max(2, Math.floor((termWidth() - 78) / 2))}
          top={Math.max(1, Math.floor((termHeight() - Math.min(termHeight(), searchResults().length + 8)) / 2))}
          width={78}
          flexDirection="column"
          border
          borderStyle="rounded"
          borderColor={theme.borderFocus}
          backgroundColor={theme.panel}
          paddingLeft={2}
          paddingRight={2}
          paddingTop={1}
          paddingBottom={1}
          title={` Search — ${
            searchMode() === "boxes" ? "Sandboxes" : searchMode() === "new" ? "New Sandbox settings" : "Edit Sandbox settings"
          } `}
          titleColor={theme.accent}
          gap={1}
        >
          <box flexDirection="row" gap={1}>
            <text fg={theme.accent}>›</text>
            <text fg={theme.textBright}>{searchQuery()}</text>
            <text fg={theme.accent}>▌</text>
          </box>
          <box flexDirection="column" flexGrow={1} minHeight={0} overflow="hidden" gap={0}>
            <Show
              when={searchResults().length > 0}
              fallback={<text fg={theme.dim}>No matches — type a box name or a setting (e.g. network, clipboard, trigger)</text>}
            >
              <For each={searchWindow().lines}>
                {(res, i) => {
                  const actual = () => searchWindow().start + i();
                  const active = () => actual() === searchIndex();
                  return (
                    <box flexDirection="row" gap={1} backgroundColor={active() ? theme.panelAlt : undefined}>
                      <text fg={active() ? theme.accent : theme.dim}>{active() ? "▸" : " "}</text>
                      <Show
                        when={res.kind === "box"}
                        fallback={
                          <>
                            <text fg={theme.dim}>
                              {truncate(res.kind === "field" ? `${res.path ? `${res.path} › ` : ""}` : "", 26).padEnd(26)}
                            </text>
                            <text fg={active() ? theme.textBright : theme.text}>
                              {truncate(res.kind === "field" ? res.label : "", 16).padEnd(16)}
                            </text>
                            <text fg={theme.muted}>{truncate(res.kind === "field" ? res.value : "", 24)}</text>
                          </>
                        }
                      >
                        {res.kind === "box" ? (
                          <>
                            <text fg={active() ? theme.textBright : theme.text}>{truncate(res.box.config.name, 20).padEnd(20)}</text>
                            <text fg={statusColor(res.box.runtime.status)}>{res.box.runtime.status.padEnd(8)}</text>
                            <text fg={theme.muted}>
                              {truncate(res.box.config.description || res.box.config.network.mode, 36)}
                            </text>
                          </>
                        ) : null}
                      </Show>
                    </box>
                  );
                }}
              </For>
            </Show>
          </box>
          <text fg={theme.dim}>
            ↑↓ select · Enter open · Esc cancel · {searchResults().length} result(s)
          </text>
        </box>
      </Show>

      <Show when={view() === "terminal"}>
        <box
          position="absolute"
          left={0}
          right={0}
          top={0}
          bottom={0}
          flexDirection="column"
          backgroundColor={theme.bg}
          paddingLeft={2}
          paddingRight={2}
          paddingTop={1}
          paddingBottom={1}
          gap={0}
        >
          <box flexDirection="row" justifyContent="space-between" height={1} flexShrink={0}>
            <box flexDirection="row" gap={2}>
              <text fg={theme.accent}>
                <strong>Terminal — {terminalBoxName}</strong>
              </text>
              <text fg={theme.dim}>PTY shell inside sandbox</text>
            </box>
            <text fg={termExited() ? theme.warning : theme.success}>
              {termExited() ? termExitText() || "exited" : "● live"}
            </text>
          </box>
          <box flexDirection="column" flexGrow={1} minHeight={0} overflow="hidden">
            <For each={terminalSnapshot()?.rows ?? []}>
              {(row) => (
                <box flexDirection="row" height={1} flexShrink={0}>
                  <For each={row.spans}>
                    {(span) => (
                      <text fg={span.fg} bg={span.bg}>
                        {span.bold ? <strong>{span.text}</strong> : span.text}
                      </text>
                    )}
                  </For>
                </box>
              )}
            </For>
          </box>
          <text fg={theme.dim} flexShrink={0}>
            F10 / Ctrl+] detach · keys, Ctrl+C and paste go to the sandbox shell
          </text>
        </box>
      </Show>

      <Show when={view() === "snapshots"}>
        <box
          position="absolute"
          left={4}
          right={4}
          top={3}
          bottom={3}
          flexDirection="column"
          border
          borderStyle="rounded"
          borderColor={theme.borderFocus}
          backgroundColor={theme.bg}
          paddingLeft={2}
          paddingRight={2}
          paddingTop={1}
          paddingBottom={1}
          title={` Snapshots — ${selectedBox()?.config.name ?? ""} `}
          titleColor={theme.accent}
          gap={0}
        >
          <Show when={snapContainer()} fallback={<text fg={theme.dim}>Loading container status…</text>}>
            {(st) => (
              <box flexDirection="row" gap={2} flexShrink={0}>
                <box flexDirection="row" gap={1}>
                  <text fg={theme.muted}>container:</text>
                  <text
                    fg={
                      st().enabled
                        ? st().initialized
                          ? st().locked
                            ? theme.warning
                            : theme.success
                          : theme.warning
                        : theme.dim
                    }
                  >
                    {st().enabled
                      ? st().initialized
                        ? st().locked
                          ? "locked"
                          : "unlocked"
                        : "not initialized"
                      : "disabled"}
                  </text>
                </box>
                <Show when={st().enabled}>
                  <text fg={theme.dim}>auto-lock {st().autoLock ? "on" : "off"}</text>
                  <text fg={theme.dim}>enc snapshots {st().encryptSnapshots ? "on" : "off"}</text>
                  <Show when={st().keyLoaded}>
                    <text fg={theme.success}>key loaded</text>
                  </Show>
                  <Show when={st().hasBackup}>
                    <text fg={theme.info}>backup ✓</text>
                  </Show>
                </Show>
                <text fg={theme.dim}>RAM disk {selectedBox()?.config.ramDisk ? "on" : "off"}</text>
              </box>
            )}
          </Show>
          <Show when={selectedBox()?.runtime.status === "running"}>
            <text fg={theme.warning}>Box is running — stop it (Esc, then s) before creating or restoring snapshots.</text>
          </Show>
          <box flexDirection="column" flexGrow={1} minHeight={0} overflow="hidden" paddingTop={1}>
            <Show
              when={snapshots().length > 0}
              fallback={
                <text fg={theme.dim}>No snapshots yet — press c to create one (i incremental, n native, x encrypted).</text>
              }
            >
              <text fg={theme.muted}>
                <strong>{`  ${"ID".padEnd(20)} ${"KIND".padEnd(11)} ${"ENC".padEnd(14)} ${"SIZE".padEnd(10)} CREATED`}</strong>
              </text>
              <For each={snapWindow().lines}>
                {(snap, i) => {
                  const actual = () => snapWindow().start + i();
                  const active = () => actual() === snapIndex();
                  return (
                    <box flexDirection="row" gap={1} backgroundColor={active() ? theme.panelAlt : undefined}>
                      <text fg={active() ? theme.accent : theme.dim}>{active() ? "▸" : " "}</text>
                      <text fg={active() ? theme.textBright : theme.text}>{truncate(snap.id, 20).padEnd(20)}</text>
                      <text fg={theme.info}>{truncate(snap.kind ?? "full", 11).padEnd(11)}</text>
                      <text fg={snap.encrypted ? theme.warning : theme.dim}>
                        {truncate(snap.encrypted ? `enc:${snap.keyMode ?? "pw"}` : "plain", 14).padEnd(14)}
                      </text>
                      <text fg={theme.muted}>{formatBytes(snap.size).padEnd(10)}</text>
                      <text fg={theme.dim}>
                        {snap.createdAt.replace("T", " ").slice(0, 19)}
                        {snap.parent ? `  parent=${snap.parent}` : ""}
                      </text>
                    </box>
                  );
                }}
              </For>
            </Show>
          </box>
          <text fg={theme.dim}>↑↓ select · c full · i incr · n native · x encrypted · r restore · v/Enter files · d delete</text>
          <text fg={theme.dim}>u unlock · l lock · b backup key · y copy · Esc close</text>
        </box>
      </Show>

      <Show when={view() === "snapshot-files"}>
        <box
          position="absolute"
          left={4}
          right={4}
          top={3}
          bottom={3}
          flexDirection="column"
          border
          borderStyle="rounded"
          borderColor={theme.borderFocus}
          backgroundColor={theme.bg}
          paddingLeft={2}
          paddingRight={2}
          paddingTop={1}
          paddingBottom={1}
          title={` Snapshot files — ${selectedSnapshot()?.id ?? ""} `}
          titleColor={theme.accent}
          gap={0}
        >
          <box flexDirection="row" gap={2} flexShrink={0}>
            <text fg={theme.muted}>box: {selectedBox()?.config.name}</text>
            <text fg={theme.info}>
              selected {snapFileSelected().size}/{snapFiles().length}
            </text>
            <Show when={selectedSnapshot()?.encrypted}>
              <text fg={theme.warning}>encrypted</text>
            </Show>
          </box>
          <box flexDirection="column" flexGrow={1} minHeight={0} overflow="hidden" paddingTop={1}>
            <Show when={snapFiles().length > 0} fallback={<text fg={theme.dim}>Snapshot is empty.</text>}>
              <For each={snapFileWindow().lines}>
                {(file, i) => {
                  const actual = () => snapFileWindow().start + i();
                  const active = () => actual() === snapFileIndex();
                  const checked = () => snapFileSelected().has(file.path);
                  return (
                    <box flexDirection="row" gap={1} backgroundColor={active() ? theme.panelAlt : undefined}>
                      <text fg={active() ? theme.accent : theme.dim}>{active() ? "▸" : " "}</text>
                      <text fg={checked() ? theme.success : theme.dim}>{checked() ? "[x]" : "[ ]"}</text>
                      <text
                        fg={file.type === "dir" ? theme.info : file.type === "symlink" ? theme.warning : theme.muted}
                      >
                        {file.type === "dir" ? "d" : file.type === "symlink" ? "l" : file.type === "file" ? "-" : "?"}
                      </text>
                      <text fg={theme.dim}>
                        {file.type === "file" ? formatBytes(file.size).padStart(10) : " ".repeat(10)}
                      </text>
                      <text fg={active() ? theme.textBright : theme.text}>
                        {truncate(file.path, Math.max(20, termWidth() - 28))}
                      </text>
                    </box>
                  );
                }}
              </For>
            </Show>
          </box>
          <text fg={theme.dim}>
            ↑↓/PgUp/PgDn move · Space toggle · a all/none · Enter restore selected · y copy paths · Esc back
          </text>
        </box>
      </Show>

      <Show when={view() === "password"}>
        <box
          position="absolute"
          left={Math.max(2, Math.floor((termWidth() - 64) / 2))}
          top={Math.max(2, Math.floor(termHeight() / 2) - 4)}
          width={64}
          flexDirection="column"
          border
          borderStyle="rounded"
          borderColor={theme.borderFocus}
          backgroundColor={theme.panel}
          paddingLeft={2}
          paddingRight={2}
          paddingTop={1}
          paddingBottom={1}
          title={` ${passwordTitle()} `}
          titleColor={theme.accent}
          gap={1}
        >
          <Show when={passwordHint()}>
            <text fg={theme.muted}>{passwordHint()}</text>
          </Show>
          <box flexDirection="row" gap={1}>
            <text fg={theme.accent}>›</text>
            <text fg={theme.textBright}>{"•".repeat(passwordValue().length)}</text>
            <text fg={theme.accent}>▌</text>
          </box>
          <text fg={theme.dim}>Enter confirm · Esc cancel</text>
        </box>
      </Show>
    </box>
  );
}

function GroupRow(props: {
  label: string;
  focused: boolean;
  expanded: boolean;
  summary: string;
  indent?: number;
}) {
  return (
    <box flexDirection="row" gap={1} paddingLeft={props.indent ?? 0}>
      <text fg={props.focused ? theme.accent : theme.dim}>{props.focused ? "›" : " "}</text>
      <text fg={theme.info}>{props.expanded ? "▾" : "▸"}</text>
      <text fg={props.focused ? theme.accent : theme.text}>
        <strong>{props.label.padEnd(12)}</strong>
      </text>
      <text fg={theme.dim}>{truncate(props.summary, 54)}</text>
    </box>
  );
}

function ToggleRow(props: {
  label: string;
  focused: boolean;
  on: boolean;
  onText?: string;
  offText?: string;
  note?: string;
  indent?: number;
}) {
  return (
    <box flexDirection="row" gap={1} paddingLeft={props.indent ?? 0}>
      <text fg={theme.dim}>
        {props.focused ? "▸" : " "} {props.label.padEnd(12)}
      </text>
      <text fg={props.focused ? theme.accent : props.on ? theme.success : theme.warning}>
        {props.on ? (props.onText ?? "true") : (props.offText ?? "false")}
      </text>
      <Show when={props.note}>
        <text fg={theme.dim}>{props.note}</text>
      </Show>
    </box>
  );
}

function ChoiceRow(props: { label: string; value: string; focused: boolean; note?: string; indent?: number }) {
  return (
    <box flexDirection="row" gap={1} paddingLeft={props.indent ?? 0}>
      <text fg={theme.dim}>
        {props.focused ? "▸" : " "} {props.label.padEnd(12)}
      </text>
      <text fg={props.focused ? theme.accent : theme.text}>‹ {props.value} ›</text>
      <Show when={props.note}>
        <text fg={theme.dim}>{props.note}</text>
      </Show>
    </box>
  );
}

function FormTextRow(props: { label: string; value: string; focused: boolean; placeholder?: string; indent?: number }) {
  const isPlaceholder = () => props.value.length === 0;
  return (
    <box flexDirection="row" gap={1} paddingLeft={props.indent ?? 0}>
      <text fg={theme.dim}>
        {props.focused ? "▸" : " "} {props.label.padEnd(12)}
      </text>
      <Show
        when={!isPlaceholder() || props.focused}
        fallback={<text fg={theme.dim}>{props.placeholder ?? ""}</text>}
      >
        <box flexDirection="row">
          <text fg={isPlaceholder() ? theme.dim : props.focused ? theme.textBright : theme.text}>
            {props.value}
          </text>
          <Show when={props.focused}>
            <text fg={theme.accent}>▌</text>
          </Show>
        </box>
      </Show>
    </box>
  );
}
