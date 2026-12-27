import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { createEffect, createMemo, createSignal, For, onCleanup, onMount, Show } from "solid-js";
import { useKeyboard, usePaste, useRenderer, useTerminalDimensions } from "@opentui/solid";
import { ensureDaemon, isDaemonAlive, openEventStream, openPtyStream, rpcCall, type EventStream, type PtyStream } from "@sandbox/client";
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
  WineConfig,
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
  SpoofingConfig,
  TickEvent,
} from "@sandbox/shared";
import { theme, statusColor, statusDot } from "./theme";
import { copyToClipboard } from "./clipboard";
import {
  PRESET_NAMES,
  PRESET_TRAIT_COLUMNS,
  PRESETS,
  SPOOFING_OS_PRESET_IDS,
  SPOOFING_HARDWARE_PRESET_IDS,
  SPOOFING_BROWSER_PROFILE_IDS,
  defaultCommand,
  mergeSpoofingConfig,
  normalizeSpoofingConfig,
  resolvePresetName,
  resolveSpoofingOsPreset,
  resolveSpoofingHardwarePreset,
  resolveSpoofingBrowserProfile,
} from "@sandbox/shared";
import { buildConnectionGraph, buildFileGraph } from "./graph";
import { TerminalScreen, type TermSnapshot } from "./terminal";
import { computeCompat, type CompatInfo, type CompatSnapshot } from "./compat";

type View =
  | "main"
  | "new"
  | "edit"
  | "logs"
  | "run"
  | "help"
  | "presets"
  | "confirm-delete"
  | "confirm-restart"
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
const ISOLATION_BACKENDS: IsolationBackend[] = ["namespace", "microvm", "wine"];
const DNS_MODES = ["any", "allow", "deny"] as const;
const LANDLOCK_MODES = ["denylist", "allowlist"] as const;
const LANDLOCK_ACCESS_LEVELS: LandlockAccess[] = ["read", "write", "full"];
const INCOMING_MODES = ["deny", "allow"] as const;
const SPOOF_PROFILES = ["generic-desktop", "generic-laptop"] as const;
const SPOOF_CONSISTENCY = ["strict", "best-effort"] as const;
const SPOOF_GROUP_KEYS = [
  "cpu", "memory", "dmi", "disks", "gpu", "network", "monitors", "input",
  "audio", "usb", "pci", "os", "browser", "sensors", "tcp", "antiVm",
] as const;
const TRISTATE_CHOICES = ["auto", "yes", "no"] as const;
const SPOOF_OS_PRESET_CHOICES = ["auto", ...SPOOFING_OS_PRESET_IDS] as const;
const SPOOF_HARDWARE_PRESET_CHOICES = ["auto", ...SPOOFING_HARDWARE_PRESET_IDS] as const;
const SPOOF_BROWSER_PROFILE_CHOICES = ["auto", ...SPOOFING_BROWSER_PROFILE_IDS] as const;
const SPOOF_BROWSER_FAIL_MODE_CHOICES = ["fail-closed", "fail-open"] as const;
const SPOOF_OS_IDENTITY_SIGNAL_IDS = [
  "sp_os_sysname",
  "sp_os_release",
  "sp_os_version",
  "sp_os_osName",
  "sp_os_osVersion",
  "sp_os_osId",
  "sp_os_desktop",
] as const;

type SpoofFieldKind = "toggle" | "text" | "number" | "choice" | "tristate";
interface SpoofFieldSpec {
  id: string;
  label: string;
  group: string;
  field: string;
  kind: SpoofFieldKind;
  choices?: readonly string[];
  placeholder?: string;
  note?: string;
}

const SPOOF_FIELD_SPECS = [
  // CPU
  { id: "sp_cpu_enabled", label: "CPU enabled", group: "cpu", field: "enabled", kind: "toggle", note: "spoof /proc/cpuinfo, sysfs topology/cache/freq, CPUID" },
  { id: "sp_cpu_brand", label: "CPU brand", group: "cpu", field: "brand", kind: "text", placeholder: "auto (from seed)" },
  { id: "sp_cpu_vendor", label: "CPU vendor", group: "cpu", field: "vendor", kind: "choice", choices: ["auto", "GenuineIntel", "AuthenticAMD"] },
  { id: "sp_cpu_cores", label: "CPU cores", group: "cpu", field: "cores", kind: "number", placeholder: "auto" },
  { id: "sp_cpu_threads", label: "CPU threads", group: "cpu", field: "threads", kind: "number", placeholder: "auto" },
  { id: "sp_cpu_mhz", label: "CPU MHz", group: "cpu", field: "mhz", kind: "number", placeholder: "auto" },
  { id: "sp_cpu_rdtsc", label: "RDTSC spoof", group: "cpu", field: "rdtsc", kind: "toggle", note: "PR_SET_TSC + SIGSEGV-эмуляция RDTSC/RDTSCP (динамические бинарники; частота/смещение из seed)" },
  // Memory
  { id: "sp_memory_enabled", label: "Memory enabled", group: "memory", field: "enabled", kind: "toggle", note: "meminfo, sysfs memory/node, SMBIOS Type 16/17" },
  { id: "sp_memory_totalMb", label: "Memory total MB", group: "memory", field: "totalMb", kind: "number", placeholder: "auto" },
  { id: "sp_memory_type", label: "Memory type", group: "memory", field: "type", kind: "choice", choices: ["auto", "DDR3", "DDR4", "DDR5"] },
  { id: "sp_memory_speedMhz", label: "Memory speed MHz", group: "memory", field: "speedMhz", kind: "number", placeholder: "auto" },
  { id: "sp_memory_modules", label: "Memory modules", group: "memory", field: "modules", kind: "number", placeholder: "auto" },
  { id: "sp_memory_manufacturer", label: "Memory vendor", group: "memory", field: "manufacturer", kind: "text", placeholder: "auto" },
  { id: "sp_memory_partNumber", label: "Memory part", group: "memory", field: "partNumber", kind: "text", placeholder: "auto" },
  { id: "sp_memory_serial", label: "Memory serial", group: "memory", field: "serial", kind: "text", placeholder: "auto" },
  { id: "sp_memory_formFactor", label: "Memory form", group: "memory", field: "formFactor", kind: "choice", choices: ["auto", "DIMM", "SODIMM"] },
  // DMI
  { id: "sp_dmi_enabled", label: "DMI enabled", group: "dmi", field: "enabled", kind: "toggle", note: "sysfs DMI + SMBIOS tables (dmidecode)" },
  { id: "sp_dmi_sysVendor", label: "DMI system vendor", group: "dmi", field: "sysVendor", kind: "text", placeholder: "auto" },
  { id: "sp_dmi_product", label: "DMI product", group: "dmi", field: "product", kind: "text", placeholder: "auto" },
  { id: "sp_dmi_serial", label: "DMI system serial", group: "dmi", field: "serial", kind: "text", placeholder: "auto" },
  { id: "sp_dmi_uuid", label: "DMI UUID", group: "dmi", field: "uuid", kind: "text", placeholder: "auto (UUID)" },
  { id: "sp_dmi_boardVendor", label: "DMI board vendor", group: "dmi", field: "boardVendor", kind: "text", placeholder: "auto" },
  { id: "sp_dmi_boardName", label: "DMI board name", group: "dmi", field: "boardName", kind: "text", placeholder: "auto" },
  { id: "sp_dmi_boardSerial", label: "DMI board serial", group: "dmi", field: "boardSerial", kind: "text", placeholder: "auto" },
  { id: "sp_dmi_chassisType", label: "DMI chassis type", group: "dmi", field: "chassisType", kind: "number", placeholder: "auto (3 desktop / 10 laptop)" },
  { id: "sp_dmi_biosVendor", label: "DMI BIOS vendor", group: "dmi", field: "biosVendor", kind: "text", placeholder: "auto" },
  { id: "sp_dmi_biosVersion", label: "DMI BIOS version", group: "dmi", field: "biosVersion", kind: "text", placeholder: "auto" },
  { id: "sp_dmi_biosDate", label: "DMI BIOS date", group: "dmi", field: "biosDate", kind: "text", placeholder: "auto (MM/DD/YYYY)" },
  // Disks
  { id: "sp_disks_enabled", label: "Disks enabled", group: "disks", field: "enabled", kind: "toggle", note: "/sys/block, by-id/uuid/label, mounts, df, SG_IO block" },
  { id: "sp_disks_model", label: "Disk model", group: "disks", field: "model", kind: "text", placeholder: "auto" },
  { id: "sp_disks_serial", label: "Disk serial", group: "disks", field: "serial", kind: "text", placeholder: "auto" },
  { id: "sp_disks_wwn", label: "Disk WWN", group: "disks", field: "wwn", kind: "text", placeholder: "auto" },
  { id: "sp_disks_sizeGb", label: "Disk size GB", group: "disks", field: "sizeGb", kind: "number", placeholder: "auto" },
  { id: "sp_disks_rotational", label: "Disk rotational", group: "disks", field: "rotational", kind: "tristate" },
  { id: "sp_disks_volumeUuid", label: "Disk volume UUID", group: "disks", field: "volumeUuid", kind: "text", placeholder: "auto (UUID)" },
  { id: "sp_disks_volumeLabel", label: "Disk label", group: "disks", field: "volumeLabel", kind: "text", placeholder: "auto" },
  // GPU
  { id: "sp_gpu_enabled", label: "GPU enabled", group: "gpu", field: "enabled", kind: "toggle", note: "fake PCI/DRM; /dev/dri is not passed" },
  { id: "sp_gpu_mode", label: "GPU mode", group: "gpu", field: "mode", kind: "choice", choices: ["virtual", "none"] },
  { id: "sp_gpu_model", label: "GPU model", group: "gpu", field: "model", kind: "text", placeholder: "auto" },
  { id: "sp_gpu_vendorId", label: "GPU vendor ID", group: "gpu", field: "vendorId", kind: "text", placeholder: "auto (4 hex)" },
  { id: "sp_gpu_deviceId", label: "GPU device ID", group: "gpu", field: "deviceId", kind: "text", placeholder: "auto (4 hex)" },
  { id: "sp_gpu_vramMb", label: "GPU VRAM MB", group: "gpu", field: "vramMb", kind: "number", placeholder: "auto" },
  // Network
  { id: "sp_network_enabled", label: "Net enabled", group: "network", field: "enabled", kind: "toggle", note: "fake /sys/class/net + getifaddrs/ioctl; MAC из seed (microVM), managed netns iface/MTU (namespace)" },
  { id: "sp_network_iface", label: "Net iface", group: "network", field: "iface", kind: "text", placeholder: "auto (eth0/tap0)" },
  { id: "sp_network_type", label: "Net link type", group: "network", field: "type", kind: "choice", choices: ["ethernet", "wifi"] },
  { id: "sp_network_speedMb", label: "Net speed Mbps", group: "network", field: "speedMb", kind: "number", placeholder: "auto" },
  { id: "sp_network_mtu", label: "Net MTU", group: "network", field: "mtu", kind: "number", placeholder: "auto" },
  // Monitors
  { id: "sp_monitors_enabled", label: "Monitors enabled", group: "monitors", field: "enabled", kind: "toggle", note: "nested Wayland wl_output; X11 disabled" },
  { id: "sp_monitors_make", label: "Monitor make", group: "monitors", field: "make", kind: "text", placeholder: "auto" },
  { id: "sp_monitors_model", label: "Monitor model", group: "monitors", field: "model", kind: "text", placeholder: "auto" },
  { id: "sp_monitors_serial", label: "Monitor serial", group: "monitors", field: "serial", kind: "text", placeholder: "auto" },
  { id: "sp_monitors_width", label: "Monitor width px", group: "monitors", field: "width", kind: "number", placeholder: "auto" },
  { id: "sp_monitors_height", label: "Monitor height px", group: "monitors", field: "height", kind: "number", placeholder: "auto" },
  { id: "sp_monitors_refresh", label: "Monitor Hz", group: "monitors", field: "refresh", kind: "number", placeholder: "auto" },
  { id: "sp_monitors_scale", label: "Monitor scale", group: "monitors", field: "scale", kind: "number", placeholder: "auto (1)" },
  { id: "sp_monitors_widthMm", label: "Monitor width mm", group: "monitors", field: "widthMm", kind: "number", placeholder: "auto" },
  { id: "sp_monitors_heightMm", label: "Monitor height mm", group: "monitors", field: "heightMm", kind: "number", placeholder: "auto" },
  // Input
  { id: "sp_input_enabled", label: "Input enabled", group: "input", field: "enabled", kind: "toggle", note: "/proc/bus/input/devices + /sys/class/input" },
  { id: "sp_input_keyboard", label: "Input keyboard", group: "input", field: "keyboard", kind: "text", placeholder: "auto" },
  { id: "sp_input_mouse", label: "Input mouse", group: "input", field: "mouse", kind: "text", placeholder: "auto" },
  // Audio
  { id: "sp_audio_enabled", label: "Audio enabled", group: "audio", field: "enabled", kind: "toggle", note: "/proc/asound + /sys/class/sound (PA/PW names — PLAN)" },
  { id: "sp_audio_card", label: "Audio card", group: "audio", field: "card", kind: "text", placeholder: "auto" },
  // USB / PCI
  { id: "sp_usb_enabled", label: "USB enabled", group: "usb", field: "enabled", kind: "toggle", note: "fake /sys/bus/usb/devices" },
  { id: "sp_pci_enabled", label: "PCI enabled", group: "pci", field: "enabled", kind: "toggle", note: "fake /sys/bus/pci/devices + /proc/bus/pci/devices" },
  // OS
  { id: "sp_os_enabled", label: "OS enabled", group: "os", field: "enabled", kind: "toggle", note: "uname, /proc/version, os-release, uptime, boot_id, TZ/LANG" },
  { id: "sp_os_preset", label: "OS preset", group: "os", field: "preset", kind: "choice", choices: SPOOF_OS_PRESET_CHOICES, note: "auto = из seed; выбор заполняет поля ОС" },
  { id: "sp_os_sysname", label: "OS sysname", group: "os", field: "sysname", kind: "text", placeholder: "Linux" },
  { id: "sp_os_release", label: "OS release", group: "os", field: "release", kind: "text", placeholder: "auto (kernel release)" },
  { id: "sp_os_version", label: "OS version", group: "os", field: "version", kind: "text", placeholder: "auto (kernel version)" },
  { id: "sp_os_osName", label: "OS name", group: "os", field: "osName", kind: "text", placeholder: "auto" },
  { id: "sp_os_osVersion", label: "OS distro version", group: "os", field: "osVersion", kind: "text", placeholder: "auto" },
  { id: "sp_os_osId", label: "OS ID", group: "os", field: "osId", kind: "text", placeholder: "auto (ubuntu/debian/fedora)" },
  { id: "sp_os_timezone", label: "OS timezone", group: "os", field: "timezone", kind: "text", placeholder: "UTC" },
  { id: "sp_os_locale", label: "OS locale", group: "os", field: "locale", kind: "text", placeholder: "C.UTF-8" },
  { id: "sp_os_desktop", label: "OS desktop", group: "os", field: "desktop", kind: "text", placeholder: "GNOME" },
  // Browser / TLS / HTTP2 / UA / JS
  { id: "sp_browser_enabled", label: "Browser/TLS enabled", group: "browser", field: "enabled", kind: "toggle", note: "per-box TLS MITM + uTLS ClientHello (JA3/JA4) + HTTP/2 + UA/Client Hints + JS" },
  { id: "sp_browser_profile", label: "Browser/TLS profile", group: "browser", field: "profile", kind: "choice", choices: SPOOF_BROWSER_PROFILE_CHOICES, note: "auto = совместимый с OS preset; движок один, профили — данные" },
  { id: "sp_browser_bypass", label: "TLS bypass hosts", group: "browser", field: "bypass", kind: "text", placeholder: "pinned.example.com, *.mtls.local" },
  { id: "sp_browser_failMode", label: "TLS fail mode", group: "browser", field: "failMode", kind: "choice", choices: SPOOF_BROWSER_FAIL_MODE_CHOICES, note: "fail-open = raw relay при ошибке upstream; fail-closed = блокировать" },
  { id: "sp_browser_blockQuic", label: "Block QUIC", group: "browser", field: "blockQuic", kind: "toggle", note: "блокировать UDP/443 (HTTP/3) → fallback на TCP/TLS" },
  { id: "sp_browser_jsPatch", label: "JS patch", group: "browser", field: "jsPatch", kind: "toggle", note: "navigator/screen/WebGL extension для Chromium/Helium/Firefox" },
  // Sensors
  { id: "sp_sensors_enabled", label: "Sensors enabled", group: "sensors", field: "enabled", kind: "toggle", note: "hwmon/thermal/power_supply; UPower hidden in D-Bus filter" },
  { id: "sp_sensors_battery", label: "Battery", group: "sensors", field: "battery", kind: "tristate", note: "auto = profile default" },
  { id: "sp_sensors_model", label: "Battery model", group: "sensors", field: "model", kind: "text", placeholder: "auto" },
  { id: "sp_sensors_serial", label: "Battery serial", group: "sensors", field: "serial", kind: "text", placeholder: "auto" },
  { id: "sp_sensors_capacity", label: "Battery capacity mWh", group: "sensors", field: "capacity", kind: "number", placeholder: "auto" },
  // TCP
  { id: "sp_tcp_enabled", label: "TCP enabled", group: "tcp", field: "enabled", kind: "toggle", note: "managed netns sysctl + nft MSS clamp" },
  { id: "sp_tcp_profile", label: "TCP profile", group: "tcp", field: "profile", kind: "choice", choices: ["linux", "windows", "macos"] },
  { id: "sp_tcp_ttl", label: "TCP TTL", group: "tcp", field: "ttl", kind: "number", placeholder: "auto (profile)" },
  { id: "sp_tcp_mss", label: "TCP MSS", group: "tcp", field: "mss", kind: "number", placeholder: "auto (profile)" },
  { id: "sp_tcp_timestamps", label: "TCP timestamps", group: "tcp", field: "timestamps", kind: "tristate" },
  { id: "sp_tcp_sack", label: "TCP SACK", group: "tcp", field: "sack", kind: "tristate" },
  // Anti-VM
  { id: "sp_antiVm_enabled", label: "AntiVM enabled", group: "antiVm", field: "enabled", kind: "toggle", note: "anti-VM признаки" },
  { id: "sp_antiVm_hideHypervisor", label: "AntiVM hide hypervisor", group: "antiVm", field: "hideHypervisor", kind: "toggle", note: "скрыть hypervisor bit/KVM leaf (microVM: QEMU CPU + tsc clocksource; namespace: CPUID shim)" },
  { id: "sp_antiVm_smbios", label: "AntiVM SMBIOS", group: "antiVm", field: "smbios", kind: "toggle", note: "microVM: fake DMI/SMBIOS-таблицы в госте (нужна группа DMI)" },
  { id: "sp_antiVm_diskSerial", label: "AntiVM disk serial", group: "antiVm", field: "diskSerial", kind: "toggle", note: "microVM: serial virtio-blk" },
] as const satisfies readonly SpoofFieldSpec[];

type SpoofFieldId = (typeof SPOOF_FIELD_SPECS)[number]["id"];
const SPOOF_FIELD_IDS: SpoofFieldId[] = SPOOF_FIELD_SPECS.map((spec) => spec.id);
const SPOOF_GROUP_ENABLED_IDS: SpoofFieldId[] = SPOOF_GROUP_KEYS.map((g) => `sp_${g}_enabled` as SpoofFieldId);
const SPOOF_SPEC_BY_ID = new Map<string, SpoofFieldSpec>(SPOOF_FIELD_SPECS.map((spec) => [spec.id, spec]));

function spoofSpecById(id: string): SpoofFieldSpec | undefined {
  return SPOOF_SPEC_BY_ID.get(id);
}

function spoofDefaultValue(spec: SpoofFieldSpec): string | boolean {
  if (spec.kind === "toggle") {
    return spec.id === "sp_antiVm_diskSerial" || spec.id === "sp_browser_blockQuic" || spec.id === "sp_browser_jsPatch";
  }
  if (spec.kind === "choice") return spec.choices?.[0] ?? "";
  if (spec.kind === "tristate") return "auto";
  return "";
}

type SpoofSignal = [() => string | boolean, (v: string | boolean) => void];

function createSpoofSignals(): Map<SpoofFieldId, SpoofSignal> {
  const map = new Map<SpoofFieldId, SpoofSignal>();
  for (const spec of SPOOF_FIELD_SPECS) {
    const [get, set] = createSignal<string | boolean>(spoofDefaultValue(spec));
    map.set(spec.id, [get, set]);
  }
  return map;
}

function setAllSpoofGroups(map: Map<SpoofFieldId, SpoofSignal>, on: boolean): void {
  for (const id of SPOOF_GROUP_ENABLED_IDS) {
    const pair = map.get(id);
    pair?.[1](on);
  }
}

function loadSpoofSignals(map: Map<SpoofFieldId, SpoofSignal>, sp: SpoofingConfig | undefined): void {
  for (const spec of SPOOF_FIELD_SPECS) {
    const pair = map.get(spec.id);
    if (!pair) continue;
    const grp = (sp as unknown as Record<string, Record<string, unknown>> | undefined)?.[spec.group] ?? {};
    let value: string | boolean = spoofDefaultValue(spec);
    if (spec.field === "enabled") {
      value = Boolean(grp.enabled);
    } else if (spec.kind === "toggle") {
      const raw = grp[spec.field];
      value = raw === undefined ? Boolean(spoofDefaultValue(spec)) : Boolean(raw);
    } else if (spec.kind === "tristate") {
      const raw = grp[spec.field];
      value = raw === true ? "yes" : raw === false ? "no" : "auto";
    } else if (spec.kind === "choice") {
      const raw = grp[spec.field];
      if (raw === undefined || raw === null || raw === "") {
        value = (spec.choices as readonly string[] | undefined)?.includes("auto") ? "auto" : spoofDefaultValue(spec);
      } else {
        value = String(raw);
      }
    } else {
      const raw = grp[spec.field];
      value = raw === undefined || raw === null ? "" : String(raw);
    }
    pair[1](value);
  }
}

function buildSpoofingFromSignals(
  get: (id: SpoofFieldId) => string | boolean,
  enabled: boolean,
  profile: string,
  consistency: string,
  hardwarePreset: string,
  random: boolean,
  seed: string,
  jsonText: string,
): SpoofingConfig {
  const raw: Record<string, unknown> = {
    enabled,
    profile: profile === "generic-laptop" ? "generic-laptop" : "generic-desktop",
    consistency: consistency === "best-effort" ? "best-effort" : "strict",
    hardwarePreset: resolveSpoofingHardwarePreset(hardwarePreset)?.id,
    random,
    seed: seed.trim(),
  };
  for (const g of SPOOF_GROUP_KEYS) {
    raw[g] = { enabled: Boolean(get(`sp_${g}_enabled` as SpoofFieldId)) };
  }
  for (const spec of SPOOF_FIELD_SPECS) {
    if (spec.field === "enabled") continue;
    const value = get(spec.id);
    const grp = raw[spec.group] as Record<string, unknown>;
    if (spec.kind === "toggle") {
      grp[spec.field] = Boolean(value);
    } else if (spec.kind === "tristate") {
      const v = String(value);
      if (v === "yes") grp[spec.field] = true;
      else if (v === "no") grp[spec.field] = false;
    } else if (spec.kind === "number") {
      const text = String(value).trim();
      if (text !== "") {
        const n = Number(text);
        if (!Number.isFinite(n)) throw new Error(`${spec.label}: expected a number`);
        grp[spec.field] = n;
      }
    } else if (spec.kind === "choice") {
      const v = String(value);
      if (v !== "" && !((spec.choices as readonly string[] | undefined)?.includes("auto") && v === "auto")) grp[spec.field] = v;
    } else if (spec.group === "browser" && spec.field === "bypass") {
      grp.bypass = String(value)
        .split(/[\s,]+/)
        .map((v) => v.trim())
        .filter(Boolean);
    } else {
      const text = String(value).trim();
      if (text !== "") grp[spec.field] = text;
    }
  }
  let cfg = normalizeSpoofingConfig(raw as unknown as Parameters<typeof normalizeSpoofingConfig>[0]);
  const rawJson = jsonText.trim();
  if (rawJson) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(rawJson);
    } catch (error) {
      throw new Error(`Spoofing JSON: ${error instanceof Error ? error.message : String(error)}`);
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) throw new Error("Spoofing JSON must be an object");
    cfg = mergeSpoofingConfig(cfg, parsed as Parameters<typeof mergeSpoofingConfig>[1]);
  }
  return cfg;
}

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
  "spoofEnabled", "spoofProfile", "spoofHardwarePreset", "spoofRandom", "spoofConsistency", "spoofSeed", "spoofJson",
  "triggerInit", "triggerStart", "triggerStop", "triggerExit", "triggerRecovery", "triggerTimeout",
  "programForce", "programStart", "cmdlineRules", "privileged", "privUid", "privGid", "privPkg",
  "userEnabled", "userName", "userHome",
  "isolationBackend", "vmCpus", "vmMemory", "vmDisk", "vmKernel", "vmImageMode",
  "wineVersion", "wineArch", "wineHideHostFs", "wineVd", "wineDrives", "wineEsync", "wineFsync",
  "audit", "trace",
  "memory", "pids", "cpu", "processMemory", "memoryHigh", "swapMax",
  "cpuWeight", "ioWeight", "ioMax", "cpusetCpus", "cpusetMems",
] as const;
type FormField = (typeof FORM_FIELDS)[number] | SpoofFieldId;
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
  "spoofEnabled", "spoofProfile", "spoofHardwarePreset", "spoofRandom", "spoofConsistency", "spoofSeed", "spoofJson",
  "triggerInit", "triggerStart", "triggerStop", "triggerExit", "triggerRecovery", "triggerTimeout",
  "programForce", "programStart", "cmdlineRules", "privileged", "privUid", "privGid", "privPkg",
  "userEnabled", "userName", "userHome",
  "isolationBackend", "vmCpus", "vmMemory", "vmDisk", "vmKernel", "vmImageMode",
  "wineVersion", "wineArch", "wineHideHostFs", "wineVd", "wineDrives", "wineEsync", "wineFsync",
  "audit", "trace",
  "memory", "pids", "cpu", "processMemory", "memoryHigh", "swapMax",
  "cpuWeight", "ioWeight", "ioMax", "cpusetCpus", "cpusetMems",
] as const;
type EditField = (typeof EDIT_FIELDS)[number] | SpoofFieldId;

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

function truncateLeft(s: string, max: number): string {
  if (s.length <= max) return s;
  if (max <= 1) return s.slice(-Math.max(0, max));
  return "…" + s.slice(-(max - 1));
}

const RUN_HISTORY_LIMIT = 50;

interface RunCommandHint {
  cmd: string;
  desc: string;
  kind: "history" | "hint";
}

const RUN_COMMAND_HINTS: ReadonlyArray<{ cmd: string; desc: string }> = [
  { cmd: "helium-browser", desc: "запустить Helium (нативный sandbox, если настроено)" },
  { cmd: "helium-browser --no-sandbox", desc: "запустить Helium без внутреннего sandbox" },
  { cmd: "fastfetch", desc: "информация о системе" },
  { cmd: "bash", desc: "интерактивный shell" },
  { cmd: "sh", desc: "минимальный shell" },
  { cmd: "ls -la", desc: "список файлов и прав" },
  { cmd: "pwd", desc: "текущий каталог" },
  { cmd: "id", desc: "пользователь и группы" },
  { cmd: "cat /etc/os-release", desc: "версия ОС внутри песочницы" },
  { cmd: "df -h", desc: "свободное место на дисках" },
  { cmd: "ip addr", desc: "сетевые интерфейсы" },
  { cmd: "ps aux", desc: "процессы в песочнице" },
  { cmd: "htop", desc: "монитор процессов (если установлен)" },
  { cmd: "python3", desc: "Python REPL" },
  { cmd: "git status", desc: "статус git-репозитория" },
  { cmd: "curl -sI https://example.com", desc: "проверить сетевой доступ" },
  { cmd: "nano file.txt", desc: "редактор nano" },
  { cmd: "vim file.txt", desc: "редактор vim" },
];

function tuiRunHistoryPath(): string {
  const portable = process.env.SANDBOX_HOME?.trim();
  if (portable) {
    const expanded = portable === "~" || portable.startsWith("~/") ? path.join(os.homedir(), portable.slice(1)) : portable;
    return path.join(path.resolve(expanded), "config", "tui-run-history.json");
  }
  const base = process.env.XDG_CONFIG_HOME
    ? path.join(process.env.XDG_CONFIG_HOME, "sandbox")
    : path.join(os.homedir(), ".config", "sandbox");
  return path.join(base, "tui-run-history.json");
}

function loadRunHistory(): string[] {
  try {
    const file = tuiRunHistoryPath();
    if (!existsSync(file)) return [];
    const raw = JSON.parse(readFileSync(file, "utf8"));
    if (!Array.isArray(raw)) return [];
    return raw
      .filter((v): v is string => typeof v === "string" && v.trim().length > 0)
      .map((v) => v.trim())
      .slice(0, RUN_HISTORY_LIMIT);
  } catch {
    return [];
  }
}

function saveRunHistory(entries: string[]): void {
  try {
    const file = tuiRunHistoryPath();
    mkdirSync(path.dirname(file), { recursive: true });
    writeFileSync(file, JSON.stringify(entries.slice(0, RUN_HISTORY_LIMIT), null, 2) + "\n", { mode: 0o600 });
  } catch {
    /* history persistence is best-effort */
  }
}

const FORM_LABEL_WIDTH = 22;

function formModalWidthFor(termW: number): number {
  return Math.max(40, termW - 4);
}

function formInnerWidthFor(termW: number): number {
  return Math.max(24, formModalWidthFor(termW) - 6);
}

const EDIT_TOGGLES = [
  "ramDisk", "encrypt", "autoLock", "encryptSnapshots", "rootProtection", "filesystem", "preset",
  "network", "netMode", "netBackend", "proxyMode", "dnsEnabled", "dnsMode", "incoming",
  "wayland", "x11", "audio", "gpu", "dbus", "dbusFilter", "nestedWayland", "clipboard", "pulseOnly", "protect",
  "security", "seccomp", "seccompMode", "dropCaps", "confidential",
  "landlock", "landlockMode", "landlockAccess", "landlockNet",
  "maskSecrets", "antiFingerprint", "fpMachineId", "fpPasswd", "fpMac", "fpIp",
  "spoofEnabled", "spoofProfile", "spoofHardwarePreset", "spoofRandom", "spoofConsistency",
  "privileged", "privPkg", "userEnabled", "isolationBackend", "audit", "trace",
  "wineHideHostFs", "wineEsync", "wineFsync",
] as const;
const NEW_TOGGLES = [
  "ramDisk", "encrypt", "autoLock", "encryptSnapshots", "rootProtection", "filesystem", "preset",
  "network", "netMode", "netBackend", "proxyMode", "dnsEnabled", "dnsMode", "incoming",
  "wayland", "x11", "audio", "gpu", "dbus", "dbusFilter", "nestedWayland", "clipboard", "pulseOnly", "protect",
  "security", "seccomp", "seccompMode", "dropCaps", "confidential",
  "landlock", "landlockMode", "landlockAccess", "landlockNet",
  "maskSecrets", "antiFingerprint", "fpMachineId", "fpPasswd", "fpMac", "fpIp",
  "spoofEnabled", "spoofProfile", "spoofHardwarePreset", "spoofRandom", "spoofConsistency",
  "privileged", "privPkg", "userEnabled", "isolationBackend", "audit", "trace",
  "wineHideHostFs", "wineEsync", "wineFsync",
] as const;

type SpoofSubgroupId = `spoofing:${(typeof SPOOF_GROUP_KEYS)[number]}`;
type NestedGroupId =
  | "network:mode" | "network:dns" | "network:rules"
  | "hardening:strict" | "hardening:seccomp" | "hardening:landlock"
  | "privacy:mask" | "privacy:fingerprint"
  | SpoofSubgroupId;
type GroupId =
  | "network" | "gui" | "protect" | "hardening" | "privacy" | "spoofing"
  | "triggers" | "programs" | "privileged" | "user" | "isolation" | "microvm" | "wine" | "audit" | "limits"
  | NestedGroupId;
type GroupKey = `group:${GroupId}`;
type AllFormField = FormField | EditField;
type FormNode = AllFormField | GroupKey;
type FormRowId = AllFormField | GroupKey;
interface VisibleFormRow {
  id: FormRowId;
  depth: number;
}

const SPOOF_SUBGROUP_IDS: SpoofSubgroupId[] = SPOOF_GROUP_KEYS.map((g) => `spoofing:${g}` as SpoofSubgroupId);
const SPOOF_SUBGROUP_LABELS: Record<SpoofSubgroupId, string> = {
  "spoofing:cpu": "CPU",
  "spoofing:memory": "Memory",
  "spoofing:dmi": "DMI",
  "spoofing:disks": "Disks",
  "spoofing:gpu": "GPU",
  "spoofing:network": "Network",
  "spoofing:monitors": "Monitors",
  "spoofing:input": "Input",
  "spoofing:audio": "Audio",
  "spoofing:usb": "USB",
  "spoofing:pci": "PCI",
  "spoofing:os": "OS",
  "spoofing:browser": "Browser/TLS",
  "spoofing:sensors": "Sensors",
  "spoofing:tcp": "TCP",
  "spoofing:antiVm": "AntiVM",
};
const SPOOF_SUBGROUP_CHILDREN = Object.fromEntries(
  SPOOF_GROUP_KEYS.map((g) => {
    const gid = `spoofing:${g}`;
    const children: FormNode[] = [
      `sp_${g}_enabled` as SpoofFieldId,
      ...SPOOF_FIELD_SPECS.filter((spec) => spec.group === g && spec.field !== "enabled").map((spec) => spec.id as SpoofFieldId),
    ];
    return [gid, children];
  }),
) as Record<SpoofSubgroupId, FormNode[]>;

const GROUP_LABELS: Record<GroupId, string> = {
  network: "Network",
  "network:mode": "Mode & proxy",
  "network:dns": "DNS",
  "network:rules": "Rules & ports",
  gui: "Desktop",
  protect: "Protect",
  hardening: "Hardening",
  "hardening:strict": "Strict / conf",
  "hardening:seccomp": "Seccomp / caps",
  "hardening:landlock": "Landlock",
  privacy: "Privacy",
  "privacy:mask": "Masking",
  "privacy:fingerprint": "Fingerprint",
  spoofing: "Spoofing",
  ...SPOOF_SUBGROUP_LABELS,
  triggers: "Triggers",
  programs: "Programs",
  privileged: "Privileged",
  user: "User",
  isolation: "Isolation",
  microvm: "MicroVM",
  wine: "Wine (WinVM)",
  audit: "Audit",
  limits: "Limits",
};

const GROUP_CHILDREN = {
  network: ["group:network:mode", "group:network:dns", "group:network:rules"],
  "network:mode": ["network", "netMode", "netBackend", "proxy", "proxyMode"],
  "network:dns": ["dnsEnabled", "dnsMode", "dnsAllow", "dnsDeny", "dnsServers"],
  "network:rules": ["rules", "ports", "staticIp", "staticMac", "incoming"],
  gui: ["wayland", "x11", "audio", "gpu", "dbus"],
  protect: ["protect", "dbusFilter", "dbusAllow", "dbusDeny", "nestedWayland", "clipboard", "pulseOnly"],
  hardening: ["group:hardening:strict", "group:hardening:seccomp", "group:hardening:landlock"],
  "hardening:strict": ["security", "confidential"],
  "hardening:seccomp": ["seccomp", "seccompMode", "dropCaps"],
  "hardening:landlock": [
    "landlock", "landlockMode", "landlockAllow", "landlockDeny", "landlockAccess",
    "landlockNet", "landlockConnectPorts", "landlockBindPorts",
  ],
  privacy: ["group:privacy:mask", "group:privacy:fingerprint"],
  "privacy:mask": ["maskSecrets", "maskPaths"],
  "privacy:fingerprint": ["antiFingerprint", "fpMachineId", "fpPasswd", "fpMac", "fpIp"],
  spoofing: [
    "spoofEnabled", "spoofProfile", "spoofHardwarePreset", "spoofRandom", "spoofConsistency", "spoofSeed",
    ...SPOOF_SUBGROUP_IDS.map((gid) => `group:${gid}` as GroupKey),
    "spoofJson",
  ],
  ...SPOOF_SUBGROUP_CHILDREN,
  triggers: ["triggerInit", "triggerStart", "triggerStop", "triggerExit", "triggerRecovery", "triggerTimeout"],
  programs: ["programForce", "programStart", "cmdlineRules"],
  privileged: ["privileged", "privUid", "privGid", "privPkg"],
  user: ["userEnabled", "userName", "userHome"],
  isolation: ["vmCpus", "vmMemory", "vmDisk", "vmKernel", "vmImageMode"],
  microvm: ["vmCpus", "vmMemory", "vmDisk", "vmKernel", "vmImageMode"],
  wine: ["wineVersion", "wineArch", "wineHideHostFs", "wineVd", "wineDrives", "wineEsync", "wineFsync"],
  audit: ["audit", "trace"],
  limits: [
    "memory", "pids", "cpu", "processMemory", "memoryHigh", "swapMax",
    "cpuWeight", "ioWeight", "ioMax", "cpusetCpus", "cpusetMems",
  ],
} as Record<GroupId, FormNode[]>;

const NEW_TREE: FormNode[] = [
  "name", "description", "command", "hostname", "workingDir", "dataDir", "ramDisk",
  "encrypt", "autoLock", "encryptSnapshots", "rootProtection", "filesystem", "preset", "isolationBackend",
  "group:network", "group:gui", "group:protect", "group:hardening", "group:privacy", "group:spoofing",
  "group:triggers", "group:programs", "group:privileged", "group:user", "group:limits", "group:audit",
];

const EDIT_TREE: FormNode[] = [
  "description", "command", "hostname", "workingDir", "dataDir", "ramDisk",
  "encrypt", "autoLock", "encryptSnapshots", "rootProtection", "filesystem", "preset", "isolationBackend",
  "group:network", "group:gui", "group:protect", "group:hardening", "group:privacy", "group:spoofing",
  "group:triggers", "group:programs", "group:privileged", "group:user", "group:limits", "group:audit",
];

const MICROVM_TREE_FIELDS: FormNode[] = [
  "name", "description", "command", "hostname", "workingDir", "dataDir", "ramDisk",
  "filesystem", "preset", "isolationBackend", "group:microvm", "group:network", "group:hardening", "group:privacy",
  "group:spoofing", "group:triggers", "group:programs", "group:privileged", "group:user", "group:limits", "group:audit",
];

const WINE_TREE_FIELDS: FormNode[] = [
  "name", "description", "command", "hostname", "workingDir", "dataDir", "ramDisk",
  "filesystem", "preset", "isolationBackend", "group:wine", "group:network", "group:gui", "group:protect",
  "group:hardening", "group:privacy", "group:spoofing", "group:triggers", "group:programs", "group:privileged",
  "group:user", "group:limits", "group:audit",
];

function isolationBackendLabel(value: string): string {
  return value === "microvm" ? "MicroVM (KVM)" : value === "wine" ? "Wine (WinVM)" : "Namespace (seccomp)";
}

function formTreeFor(mode: "new" | "edit", backend: string): FormNode[] {
  if (backend === "microvm") {
    return mode === "new" ? MICROVM_TREE_FIELDS : MICROVM_TREE_FIELDS.filter((f) => f !== "name");
  }
  if (backend === "wine") {
    return mode === "new" ? WINE_TREE_FIELDS : WINE_TREE_FIELDS.filter((f) => f !== "name");
  }
  return mode === "new" ? NEW_TREE : EDIT_TREE;
}

function childrenFor(gid: GroupId, backend: string): FormNode[] {
  if (backend === "microvm") {
    switch (gid) {
      case "network":
        return GROUP_CHILDREN.network;
      case "privacy:fingerprint":
        return ["antiFingerprint", "fpMachineId", "fpPasswd", "fpMac", "fpIp"];
      case "spoofing":
        return GROUP_CHILDREN.spoofing;
      case "spoofing:antiVm":
        return ["sp_antiVm_enabled", "sp_antiVm_hideHypervisor", "sp_antiVm_smbios", "sp_antiVm_diskSerial"];
      case "spoofing:network":
        return ["sp_network_enabled", "sp_network_iface", "sp_network_type", "sp_network_speedMb", "sp_network_mtu"];
      case "programs":
        return ["programForce", "programStart", "cmdlineRules"];
      case "privileged":
        return ["privUid", "privGid"];
      case "limits":
        return ["memory", "pids", "cpu", "processMemory", "memoryHigh", "swapMax", "cpuWeight", "ioWeight", "ioMax", "cpusetCpus", "cpusetMems"];
      default:
        return GROUP_CHILDREN[gid] ?? [];
    }
  }
  if (gid === "spoofing:antiVm") return ["sp_antiVm_enabled", "sp_antiVm_hideHypervisor"];
  return GROUP_CHILDREN[gid] ?? [];
}

function isGroupKey(id: string): id is GroupKey {
  return id.startsWith("group:");
}

function groupIdFromKey(key: GroupKey): GroupId {
  return key.slice(6) as GroupId;
}

function visibleFormRows(tree: FormNode[], expanded: Set<GroupId>, backend = "namespace"): VisibleFormRow[] {
  const out: VisibleFormRow[] = [];
  const walk = (nodes: FormNode[], depth: number) => {
    for (const node of nodes) {
      out.push({ id: node, depth });
      if (isGroupKey(node)) {
        const gid = groupIdFromKey(node);
        if (expanded.has(gid)) walk(childrenFor(gid, backend), depth + 1);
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

function allFormFields(tree: FormNode[], backend = "namespace"): SearchableField[] {
  const out: SearchableField[] = [];
  const walk = (nodes: FormNode[], depth: number, groups: GroupId[]) => {
    for (const node of nodes) {
      if (isGroupKey(node)) {
        const gid = groupIdFromKey(node);
        walk(childrenFor(gid, backend), depth + 1, [...groups, gid]);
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
  spoofEnabled: "Spoofing",
  spoofProfile: "Spoof profile",
  spoofHardwarePreset: "Spoof hardware preset",
  spoofRandom: "Spoof random per start",
  spoofConsistency: "Spoof consistency",
  spoofSeed: "Spoof seed",
  spoofJson: "Spoof overrides JSON",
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
  privPkg: "Package install",
  userEnabled: "User isolation",
  userName: "Username",
  userHome: "Home",
  isolationBackend: "Execution mode",
  vmCpus: "VM vCPUs",
  vmMemory: "VM memory MB",
  vmDisk: "VM disk MB",
  vmKernel: "VM kernel",
  vmImageMode: "VM image mode",
  wineVersion: "Wine Windows version",
  wineArch: "Wine prefix arch",
  wineHideHostFs: "Wine hide host fs",
  wineVd: "Wine virtual desktop",
  wineDrives: "Wine DOS drives",
  wineEsync: "Wine esync",
  wineFsync: "Wine fsync",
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

function parseWineDrivesField(value: string): Array<{ letter: string; path: string }> {
  const out: Array<{ letter: string; path: string }> = [];
  for (const part of value.split(/[;,\n]/)) {
    const entry = part.trim();
    if (!entry) continue;
    const eq = entry.indexOf("=");
    if (eq <= 0) continue;
    const letter = entry.slice(0, eq).trim().toUpperCase().replace(/:$/, "");
    const dir = entry.slice(eq + 1).trim();
    if (!/^[A-Z]$/.test(letter) || !dir.startsWith("/") || dir.includes("..")) continue;
    if (out.some((d) => d.letter === letter)) continue;
    out.push({ letter, path: dir });
  }
  return out;
}

function formatWineDrivesField(drives: Array<{ letter: string; path: string }> | undefined): string {
  return (drives ?? []).map((d) => `${d.letter}=${d.path}`).join(";");
}

function splitCsvList(value: string): string[] {  return value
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

function formatLimitsSummary(v: Record<string, string>, opts?: { omitProcessMemory?: boolean }): string {
  const parts = [
    v.memory?.trim() ? `mem:${v.memory.trim()}MB` : null,
    !opts?.omitProcessMemory && v.processMemory?.trim() ? `proc:${v.processMemory.trim()}MB` : null,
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
  const [fCommand, setFCommand] = createSignal(defaultCommand());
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
  const [fSpoofEnabled, setFSpoofEnabled] = createSignal(false);
  const [fSpoofProfile, setFSpoofProfile] = createSignal<(typeof SPOOF_PROFILES)[number]>("generic-desktop");
  const [fSpoofHardwarePreset, setFSpoofHardwarePreset] = createSignal("auto");
  const [fSpoofRandom, setFSpoofRandom] = createSignal(false);
  const [fSpoofConsistency, setFSpoofConsistency] = createSignal<(typeof SPOOF_CONSISTENCY)[number]>("strict");
  const [fSpoofSeed, setFSpoofSeed] = createSignal("");
  const [fSpoofJson, setFSpoofJson] = createSignal("");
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
  const [fPrivPkg, setFPrivPkg] = createSignal(false);
  const [fUserEnabled, setFUserEnabled] = createSignal(true);
  const [fUserName, setFUserName] = createSignal("sandbox");
  const [fUserHome, setFUserHome] = createSignal("");
  const [fIsolationBackend, setFIsolationBackend] = createSignal<IsolationBackend>("namespace");
  const [fVmCpus, setFVmCpus] = createSignal("2");
  const [fVmMemory, setFVmMemory] = createSignal("1024");
  const [fVmDisk, setFVmDisk] = createSignal("2048");
  const [fVmKernel, setFVmKernel] = createSignal("");
  const [fVmImageMode, setFVmImageMode] = createSignal<"raw" | "layered">("raw");
  const [fWineVersion, setFWineVersion] = createSignal<WineConfig["windowsVersion"]>("win10");
  const [fWineArch, setFWineArch] = createSignal<WineConfig["arch"]>("win64");
  const [fWineHideHostFs, setFWineHideHostFs] = createSignal(true);
  const [fWineVd, setFWineVd] = createSignal("");
  const [fWineDrives, setFWineDrives] = createSignal("");
  const [fWineEsync, setFWineEsync] = createSignal(true);
  const [fWineFsync, setFWineFsync] = createSignal(true);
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
  const [eSpoofEnabled, setESpoofEnabled] = createSignal(false);
  const [eSpoofProfile, setESpoofProfile] = createSignal<(typeof SPOOF_PROFILES)[number]>("generic-desktop");
  const [eSpoofHardwarePreset, setESpoofHardwarePreset] = createSignal("auto");
  const [eSpoofRandom, setESpoofRandom] = createSignal(false);
  const [eSpoofConsistency, setESpoofConsistency] = createSignal<(typeof SPOOF_CONSISTENCY)[number]>("strict");
  const [eSpoofSeed, setESpoofSeed] = createSignal("");
  const [eSpoofJson, setESpoofJson] = createSignal("");
  const spoofNewSignals = createSpoofSignals();
  const spoofEditSignals = createSpoofSignals();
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
  const [ePrivPkg, setEPrivPkg] = createSignal(false);
  const [eUserEnabled, setEUserEnabled] = createSignal(false);
  const [eUserName, setEUserName] = createSignal("sandbox");
  const [eUserHome, setEUserHome] = createSignal("");
  const [eIsolationBackend, setEIsolationBackend] = createSignal<IsolationBackend>("namespace");
  const [eVmCpus, setEVmCpus] = createSignal("2");
  const [eVmMemory, setEVmMemory] = createSignal("1024");
  const [eVmDisk, setEVmDisk] = createSignal("2048");
  const [eVmKernel, setEVmKernel] = createSignal("");
  const [eVmImageMode, setEVmImageMode] = createSignal<"raw" | "layered">("raw");
  const [eWineVersion, setEWineVersion] = createSignal<WineConfig["windowsVersion"]>("win10");
  const [eWineArch, setEWineArch] = createSignal<WineConfig["arch"]>("win64");
  const [eWineHideHostFs, setEWineHideHostFs] = createSignal(true);
  const [eWineVd, setEWineVd] = createSignal("");
  const [eWineDrives, setEWineDrives] = createSignal("");
  const [eWineEsync, setEWineEsync] = createSignal(true);
  const [eWineFsync, setEWineFsync] = createSignal(true);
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
  const [runHistory, setRunHistory] = createSignal<string[]>(loadRunHistory());
  const [runSelected, setRunSelected] = createSignal(-1);
  const [runDraft, setRunDraft] = createSignal("");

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

  const newVisibleRows = createMemo(() => {
    const backend = fIsolationBackend();
    return visibleFormRows(formTreeFor("new", backend), fExpanded(), backend);
  });
  const editVisibleRows = createMemo(() => {
    const backend = eIsolationBackend();
    return visibleFormRows(formTreeFor("edit", backend), eExpanded(), backend);
  });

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

  function nestedGroupSummary(gid: GroupId, isEdit: boolean): string {
    const pick = <T,>(n: () => T, e: () => T): T => (isEdit ? e() : n());
    const g = String(gid);
    if (g.startsWith("spoofing:")) {
      const key = g.slice("spoofing:".length);
      const enabledId = `sp_${key}_enabled` as SpoofFieldId;
      if (!Boolean(spoofGet(enabledId, isEdit))) return "off";
      if (pick(fIsolationBackend, eIsolationBackend) === "microvm") {
        if (key === "network") return "on · fake net + MAC/IP";
        if (key === "antiVm") return "on · disk serial + hypervisor/SMBIOS";
      }
      if (key === "os") {
        const preset = resolveSpoofingOsPreset(String(spoofGet("sp_os_preset" as SpoofFieldId, isEdit)));
        if (preset) return `on · ${preset.label}`;
      }
      const specs = SPOOF_FIELD_SPECS.filter((spec) => spec.group === key && spec.field !== "enabled");
      let overrides = 0;
      for (const spec of specs) {
        const val = spoofGet(spec.id as SpoofFieldId, isEdit);
        if (spec.kind === "tristate") {
          if (String(val) !== "auto") overrides++;
        } else if (spec.kind === "choice") {
          if (String(val) !== (spec.choices?.[0] ?? "")) overrides++;
        } else if (spec.kind === "number" || spec.kind === "text") {
          if (String(val).trim() !== "") overrides++;
        } else if (spec.kind === "toggle") {
          if (Boolean(val) !== spoofDefaultValue(spec)) overrides++;
        }
      }
      return overrides > 0 ? `on · ${overrides} override${overrides === 1 ? "" : "s"}` : "on · auto";
    }
    switch (gid) {
      case "network:mode": {
        const mode = pick(fNetMode, eNetMode);
        const backend = pick(fNetBackend, eNetBackend);
        const proxy = pick(fProxy, eProxy).trim();
        const proxyMode = pick(fProxyMode, eProxyMode);
        const bits: string[] = [mode];
        if (mode === "managed") bits.push(backend);
        if (proxy) bits.push(`proxy:${proxyMode}`);
        return bits.join(" · ");
      }
      case "network:dns": {
        const enabled = pick(fDnsEnabled, eDnsEnabled);
        const mode = pick(fDnsMode, eDnsMode);
        const allow = splitCsvList(pick(fDnsAllow, eDnsAllow)).length;
        const deny = splitCsvList(pick(fDnsDeny, eDnsDeny)).length;
        const servers = splitCsvList(pick(fDnsServers, eDnsServers)).length;
        return `dns:${enabled ? mode : "off"}${allow ? ` · allow:${allow}` : ""}${deny ? ` · deny:${deny}` : ""}${servers ? ` · srv:${servers}` : ""}`;
      }
      case "network:rules": {
        const rules = pick(fRules, eRules).split(";").filter((x) => x.trim()).length;
        const ports = pick(fPorts, ePorts).split(",").filter((x) => x.trim()).length;
        const incoming = pick(fIncoming, eIncoming);
        const bits = [`rules:${rules}`, `ports:${ports}`, incoming];
        if (pick(fStaticIp, eStaticIp).trim() || pick(fStaticMac, eStaticMac).trim()) bits.push("static");
        return bits.join(" · ");
      }
      case "hardening:strict":
        return `${pick(fStrict, eStrict) ? "strict" : "compat"} · conf:${pick(fConfidential, eConfidential) ? "on" : "off"}`;
      case "hardening:seccomp":
        return `seccomp:${pick(fSeccomp, eSeccomp) ? pick(fSeccompMode, eSeccompMode) : "off"} · caps:${pick(fDropCaps, eDropCaps) ? "drop" : "keep"}`;
      case "hardening:landlock": {
        if (!pick(fLandlock, eLandlock)) return "off";
        const allow = splitCsvList(pick(fLandlockAllow, eLandlockAllow)).length;
        const deny = splitCsvList(pick(fLandlockDeny, eLandlockDeny)).length;
        return `${pick(fLandlockMode, eLandlockMode)}${pick(fLandlockNet, eLandlockNet) ? "+net" : ""}${allow ? ` · allow:${allow}` : ""}${deny ? ` · deny:${deny}` : ""}`;
      }
      case "privacy:mask": {
        const secrets = pick(fMaskSecrets, eMaskSecrets);
        const paths = splitCsvList(pick(fMaskPaths, eMaskPaths)).length;
        return `${secrets ? "secrets" : "no-secrets"}${paths ? ` · paths:${paths}` : ""}`;
      }
      case "privacy:fingerprint": {
        const fp = [
          pick(fFpMachineId, eFpMachineId) ? "id" : null,
          pick(fFpPasswd, eFpPasswd) ? "passwd" : null,
          pick(fFpMac, eFpMac) ? "mac" : null,
          pick(fFpIp, eFpIp) ? "ip" : null,
        ].filter(Boolean);
        return pick(fAntiFingerprint, eAntiFingerprint) ? `fp(${fp.join("/") || "on"})` : "off";
      }
      default:
        return "";
    }
  }

  function newGroupSummary(gid: GroupId): string {
    switch (gid) {
      case "network": {
        if (fIsolationBackend() === "microvm") {
          const bits: string[] = [fNetMode()];
          if (fProxy().trim()) bits.push(`proxy:${fProxyMode()}`);
          const portCount = fPorts().split(",").filter((x) => x.trim()).length;
          if (portCount) bits.push(`ports:${portCount}`);
          if (fStaticMac().trim()) bits.push("mac");
          return bits.join(" · ");
        }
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
      case "spoofing": {
        const osPreset = resolveSpoofingOsPreset(String(spoofGet("sp_os_preset" as SpoofFieldId, false)));
        const hwPreset = resolveSpoofingHardwarePreset(fSpoofHardwarePreset());
        return fSpoofEnabled()
          ? `${fSpoofProfile()} · ${fSpoofConsistency()} · groups:${SPOOF_GROUP_ENABLED_IDS.filter((id) => Boolean(spoofGet(id, false))).length}${hwPreset ? ` · hw:${hwPreset.id}` : ""}${fSpoofRandom() ? " · random" : ""}${osPreset ? ` · os:${osPreset.id}` : ""}`
          : "off";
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
        if (fIsolationBackend() === "microvm") {
          const ids = [fPrivUid().trim() ? `uid ${fPrivUid().trim()}` : null, fPrivGid().trim() ? `gid ${fPrivGid().trim()}` : null].filter(Boolean);
          return ids.length ? ids.join(" · ") : "default (root)";
        }
        if (fPrivPkg()) return `package install · uid ${fPrivUid().trim() || "0"} · gid ${fPrivGid().trim() || "0"}`;
        return fPrivileged()
          ? `on${fPrivUid().trim() ? ` · uid ${fPrivUid().trim()}` : ""}${fPrivGid().trim() ? ` · gid ${fPrivGid().trim()}` : ""}`
          : "off";
      case "user":
        if (!fUserEnabled()) return "off";
        return `${fUserName().trim() || "sandbox"} @ ${fUserHome().trim() || `/home/${fUserName().trim() || "sandbox"}`}`;
      case "isolation":
        return fIsolationBackend() === "microvm"
          ? `microvm · ${fVmCpus() || "2"} vCPU · ${fVmMemory() || "1024"} MB`
          : fIsolationBackend() === "wine"
            ? `wine · ${fWineVersion()} · per-box prefix`
            : "namespace (shared host kernel)";
      case "microvm":
        return `${fVmCpus() || "2"} vCPU · ${fVmMemory() || "1024"} MB · ${fVmDisk() || "2048"} MB`;
      case "wine":
        return `${fWineVersion()} · ${fWineArch()}${fWineHideHostFs() ? " · no-Z:" : ""}${fWineVd().trim() ? ` · vd ${fWineVd().trim()}` : ""}${parseWineDrivesField(fWineDrives()).length ? ` · drives:${parseWineDrivesField(fWineDrives()).length}` : ""}${fWineEsync() || fWineFsync() ? " · sync" : ""}`;
      case "audit":
        return [fAudit() ? "audit" : null, fTrace() ? "trace" : null].filter(Boolean).join(" · ") || "off";
      case "limits":
        return formatLimitsSummary({
          memory: fMem(), pids: fPids(), cpu: fCpu(), processMemory: fProcessMem(), memoryHigh: fMemoryHigh(),
          swapMax: fSwapMax(), cpuWeight: fCpuWeight(), ioWeight: fIoWeight(), ioMax: fIoMax(),
          cpusetCpus: fCpusetCpus(), cpusetMems: fCpusetMems(),
        });
      default:
        return nestedGroupSummary(gid, false);
    }
  }

  function editGroupSummary(gid: GroupId): string {
    switch (gid) {
      case "network": {
        if (eIsolationBackend() === "microvm") {
          const bits: string[] = [eNetMode()];
          if (eProxy().trim()) bits.push(`proxy:${eProxyMode()}`);
          const portCount = ePorts().split(",").filter((x) => x.trim()).length;
          if (portCount) bits.push(`ports:${portCount}`);
          if (eStaticMac().trim()) bits.push("mac");
          return bits.join(" · ");
        }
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
      case "spoofing": {
        const osPreset = resolveSpoofingOsPreset(String(spoofGet("sp_os_preset" as SpoofFieldId, true)));
        const hwPreset = resolveSpoofingHardwarePreset(eSpoofHardwarePreset());
        return eSpoofEnabled()
          ? `${eSpoofProfile()} · ${eSpoofConsistency()} · groups:${SPOOF_GROUP_ENABLED_IDS.filter((id) => Boolean(spoofGet(id, true))).length}${hwPreset ? ` · hw:${hwPreset.id}` : ""}${eSpoofRandom() ? " · random" : ""}${osPreset ? ` · os:${osPreset.id}` : ""}`
          : "off";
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
        if (eIsolationBackend() === "microvm") {
          const ids = [ePrivUid().trim() ? `uid ${ePrivUid().trim()}` : null, ePrivGid().trim() ? `gid ${ePrivGid().trim()}` : null].filter(Boolean);
          return ids.length ? ids.join(" · ") : "default (root)";
        }
        if (ePrivPkg()) return `package install · uid ${ePrivUid().trim() || "0"} · gid ${ePrivGid().trim() || "0"}`;
        return ePrivileged()
          ? `on${ePrivUid().trim() ? ` · uid ${ePrivUid().trim()}` : ""}${ePrivGid().trim() ? ` · gid ${ePrivGid().trim()}` : ""}`
          : "off";
      case "user":
        if (!eUserEnabled()) return "off";
        return `${eUserName().trim() || "sandbox"} @ ${eUserHome().trim() || `/home/${eUserName().trim() || "sandbox"}`}`;
      case "isolation":
        return eIsolationBackend() === "microvm"
          ? `microvm · ${eVmCpus() || "2"} vCPU · ${eVmMemory() || "1024"} MB`
          : eIsolationBackend() === "wine"
            ? `wine · ${eWineVersion()} · per-box prefix`
            : "namespace (shared host kernel)";
      case "microvm":
        return `${eVmCpus() || "2"} vCPU · ${eVmMemory() || "1024"} MB · ${eVmDisk() || "2048"} MB`;
      case "wine":
        return `${eWineVersion()} · ${eWineArch()}${eWineHideHostFs() ? " · no-Z:" : ""}${eWineVd().trim() ? ` · vd ${eWineVd().trim()}` : ""}${parseWineDrivesField(eWineDrives()).length ? ` · drives:${parseWineDrivesField(eWineDrives()).length}` : ""}${eWineEsync() || eWineFsync() ? " · sync" : ""}`;
      case "audit":
        return [eAudit() ? "audit" : null, eTrace() ? "trace" : null].filter(Boolean).join(" · ") || "off";
      case "limits":
        return formatLimitsSummary({
          memory: eMem(), pids: ePids(), cpu: eCpu(), processMemory: eProcessMem(), memoryHigh: eMemoryHigh(),
          swapMax: eSwapMax(), cpuWeight: eCpuWeight(), ioWeight: eIoWeight(), ioMax: eIoMax(),
          cpusetCpus: eCpusetCpus(), cpusetMems: eCpusetMems(),
        });
      default:
        return nestedGroupSummary(gid, true);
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
  Shift+D      restart daemon (reconnect TUI)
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

  let connectGeneration = 0;
  async function connectEvents() {
    if (disposed) return;
    const gen = ++connectGeneration;
    try {
      await ensureDaemon();
      const stream = await openEventStream(
        {
          onEvent: (ev) => applyTick(ev),
          onError: () => {
            if (eventStream === stream) {
              eventStream = null;
              setConnected(false);
              scheduleReconnect();
            }
          },
        },
        {},
      );
      if (disposed || gen !== connectGeneration) {
        stream.close();
        return;
      }
      // A newer connect is in flight; drop this stream instead of orphaning
      // the previous one without close().
      if (eventStream && eventStream !== stream) {
        try {
          eventStream.close();
        } catch {
          /* ignore */
        }
      }
      eventStream = stream;
      lastFilterKey = "";
      setConnected(true);
      syncEventFilter(true);
    } catch {
      if (gen !== connectGeneration) return;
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
    if (busy() || ptyStream) return;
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
      // Re-entry is blocked by the busy()/ptyStream guard above, so this
      // stream is the only one for the terminal view.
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

  function spoofGet(id: SpoofFieldId, isEdit: boolean): string | boolean {
    const map = isEdit ? spoofEditSignals : spoofNewSignals;
    const pair = map.get(id);
    return pair ? pair[0]() : "";
  }

  function spoofSet(id: SpoofFieldId, value: string | boolean, isEdit: boolean): void {
    const map = isEdit ? spoofEditSignals : spoofNewSignals;
    map.get(id)?.[1](value);
  }

  function applyOsPresetSignals(presetId: string, isEdit: boolean): void {
    const map = isEdit ? spoofEditSignals : spoofNewSignals;
    const preset = resolveSpoofingOsPreset(presetId);
    const set = (id: (typeof SPOOF_OS_IDENTITY_SIGNAL_IDS)[number], value: string) => {
      map.get(id)?.[1](value);
    };
    if (!preset) {
      for (const id of SPOOF_OS_IDENTITY_SIGNAL_IDS) set(id, "");
      return;
    }
    set("sp_os_sysname", preset.sysname);
    set("sp_os_release", preset.release);
    set("sp_os_version", preset.version);
    set("sp_os_osName", preset.osName);
    set("sp_os_osVersion", preset.osVersion);
    set("sp_os_osId", preset.osId);
    set("sp_os_desktop", preset.desktop ?? "");
  }

  function handleSpoofFieldKey(spec: SpoofFieldSpec, name: string, key: any, isEdit: boolean): boolean {
    const val = spoofGet(spec.id as SpoofFieldId, isEdit);
    if (spec.kind === "toggle") {
      if (name === "left" || name === "right" || name === "space") {
        const next = !Boolean(val);
        spoofSet(spec.id as SpoofFieldId, next, isEdit);
        if (next && spec.field === "enabled") {
          if (isEdit) setESpoofEnabled(true);
          else setFSpoofEnabled(true);
        }
        return true;
      }
      if (name === "return" || name === "enter") {
        if (isEdit) cycleEditField(1);
        else cycleField(1);
        return true;
      }
      return false;
    }
    if (spec.kind === "choice" || spec.kind === "tristate") {
      const choices: readonly string[] = spec.kind === "tristate" ? TRISTATE_CHOICES : (spec.choices ?? []);
      if (name === "left" || name === "right" || name === "space") {
        const idx = choices.indexOf(String(val));
        const delta = name === "left" ? -1 : 1;
        const next = choices[(idx + delta + choices.length) % choices.length] ?? choices[0] ?? "";
        spoofSet(spec.id as SpoofFieldId, next, isEdit);
        if (spec.id === "sp_os_preset") applyOsPresetSignals(next, isEdit);
        return true;
      }
      if (name === "return" || name === "enter") {
        if (isEdit) cycleEditField(1);
        else cycleField(1);
        return true;
      }
      return false;
    }
    if (name === "left" || name === "right") return true;
    if (name === "backspace") {
      spoofSet(spec.id as SpoofFieldId, String(val).slice(0, -1), isEdit);
      return true;
    }
    if (
      name === "space" || name === " " || key?.sequence === " " ||
      (key?.sequence && key.sequence.length === 1 && key.sequence.charCodeAt(0) >= 32)
    ) {
      const ch = name === "space" || name === " " || key?.sequence === " " ? " " : String(key?.sequence ?? "");
      if (!ch) return false;
      if (spec.kind === "number" && !/[0-9.\-]/.test(ch)) return true;
      spoofSet(spec.id as SpoofFieldId, String(val) + ch, isEdit);
      return true;
    }
    return false;
  }

  function renderSpoofRow(spec: SpoofFieldSpec, indent: number, isEdit: boolean) {
    const id = spec.id as SpoofFieldId;
    const focused = () => (isEdit ? eField() === id : field() === id);
    const val = () => spoofGet(id, isEdit);
    const compat = () => (isEdit ? editCompat(id) : newCompat(id));
    const microvm = () => (isEdit ? eIsolationBackend() : fIsolationBackend()) === "microvm";
    const label = () => (microvm() && id === "sp_network_enabled" ? "Network MAC" : spec.label);
    const note = () => {
      if (id === "sp_os_preset") {
        const preset = resolveSpoofingOsPreset(String(val()));
        return preset ? `${preset.label} · ${preset.release}` : "auto (seed-based OS)";
      }
      if (id === "sp_browser_profile") {
        const p = resolveSpoofingBrowserProfile(String(val()));
        return p ? `${p.label} · ${p.family} · ${p.platforms.join("/")}` : "auto (совместимый с OS preset профиль)";
      }
      if (id === "sp_antiVm_enabled") return microvm() ? "disk serial + hypervisor/SMBIOS + MAC" : "скрыть hypervisor bit в CPUID";
      if (id === "sp_network_enabled") return microvm() ? "fake net + MAC/IP в госте (MAC из seed для virtio-net)" : spec.note;
      return spec.note;
    };
    if (spec.kind === "toggle") {
      return <ToggleRow indent={indent} label={label()} focused={focused()} on={Boolean(val())} note={note()} compat={compat()} innerWidth={formInnerWidth()} />;
    }
    if (spec.kind === "choice" || spec.kind === "tristate") {
      return <ChoiceRow indent={indent} label={label()} value={String(val())} focused={focused()} note={note()} compat={compat()} innerWidth={formInnerWidth()} />;
    }
    return <FormTextRow indent={indent} label={label()} value={String(val())} focused={focused()} placeholder={spec.placeholder} compat={compat()} innerWidth={formInnerWidth()} />;
  }

  function buildCompatSnapshot(isEdit: boolean): CompatSnapshot {
    const pick = <T,>(n: () => T, e: () => T): T => (isEdit ? e() : n());
    const spoof: Record<string, string | boolean> = {};
    for (const spec of SPOOF_FIELD_SPECS) spoof[spec.id] = spoofGet(spec.id as SpoofFieldId, isEdit);
    return {
      isEdit,
      existingEncryptionEnabled: isEdit ? Boolean(selectedBox()?.config.encryption?.enabled) : false,
      isolationBackend: pick(fIsolationBackend, eIsolationBackend),
      encryptionEnabled: pick(fEncrypt, eEncrypt),
      rootProtection: pick(fRootProtection, eRootProtection),
      autoLock: pick(fAutoLock, eAutoLock),
      encryptSnapshots: pick(fEncryptSnapshots, eEncryptSnapshots),
      wayland: pick(fWayland, eWayland),
      x11: pick(fX11, eX11),
      audio: pick(fAudio, eAudio),
      gpu: pick(fGpu, eGpu),
      dbus: pick(fDbus, eDbus),
      nestedWayland: pick(fNestedWayland, eNestedWayland),
      clipboard: pick(fClipboard, eClipboard),
      pulseOnly: pick(fPulseOnly, ePulseOnly),
      dbusFilter: pick(fDbusFilter, eDbusFilter),
      protect: pick(fProtect, eProtect),
      netMode: pick(fNetMode, eNetMode),
      netBackend: pick(fNetBackend, eNetBackend),
      proxy: pick(fProxy, eProxy),
      proxyMode: pick(fProxyMode, eProxyMode),
      dnsEnabled: pick(fDnsEnabled, eDnsEnabled),
      dnsMode: pick(fDnsMode, eDnsMode),
      dnsAllow: pick(fDnsAllow, eDnsAllow),
      dnsDeny: pick(fDnsDeny, eDnsDeny),
      dnsServers: pick(fDnsServers, eDnsServers),
      rules: pick(fRules, eRules),
      ports: pick(fPorts, ePorts),
      staticIp: pick(fStaticIp, eStaticIp),
      staticMac: pick(fStaticMac, eStaticMac),
      incoming: pick(fIncoming, eIncoming),
      seccomp: pick(fSeccomp, eSeccomp),
      seccompMode: pick(fSeccompMode, eSeccompMode),
      landlock: pick(fLandlock, eLandlock),
      landlockMode: pick(fLandlockMode, eLandlockMode),
      landlockAllow: pick(fLandlockAllow, eLandlockAllow),
      spoofEnabled: pick(fSpoofEnabled, eSpoofEnabled),
      spoof,
      filesystemMode: pick(fMode, eMode),
      packageInstall: pick(fPrivPkg, ePrivPkg),
      antiFingerprint: pick(fAntiFingerprint, eAntiFingerprint),
      fpMachineId: pick(fFpMachineId, eFpMachineId),
      vmMemory: pick(fVmMemory, eVmMemory),
      limitsMemory: pick(fMem, eMem),
    };
  }

  const newCompatMap = createMemo(() => computeCompat(buildCompatSnapshot(false)));
  const editCompatMap = createMemo(() => computeCompat(buildCompatSnapshot(true)));

  function newCompat(id: string): CompatInfo | undefined {
    return newCompatMap().get(id);
  }
  function editCompat(id: string): CompatInfo | undefined {
    return editCompatMap().get(id);
  }

  function applyForcedCompat(map: Map<string, CompatInfo>, isEdit: boolean): void {
    for (const [id, info] of map) {
      if (info.force === undefined) continue;
      if (id.startsWith("sp_")) {
        const fid = id as SpoofFieldId;
        if (spoofGet(fid, isEdit) !== info.force) spoofSet(fid, info.force, isEdit);
        continue;
      }
      const f = info.force;
      const bool = Boolean(f);
      const str = String(f);
      const setB = (get: () => boolean, set: (v: boolean) => void) => {
        if (get() !== bool) set(bool);
      };
      const setS = (get: () => string, set: (v: string) => void) => {
        if (get() !== str) set(str);
      };
      if (isEdit) {
        switch (id) {
          case "isolationBackend": if (eIsolationBackend() !== str) setEIsolationBackend(str as IsolationBackend); break;
          case "encrypt": setB(eEncrypt, setEEncrypt); break;
          case "rootProtection": setB(eRootProtection, setERootProtection); break;
          case "wayland": setB(eWayland, setEWayland); break;
          case "x11": setB(eX11, setEX11); break;
          case "audio": setB(eAudio, setEAudio); break;
          case "gpu": setB(eGpu, setEGpu); break;
          case "dbus": setB(eDbus, setEDbus); break;
          case "nestedWayland": setB(eNestedWayland, setENestedWayland); break;
          case "netMode":
            if (eNetMode() !== str) setENetMode(str as typeof NET_MODES[number]);
            if (eNet() !== (str !== "isolated")) setENet(str !== "isolated");
            break;
          case "netBackend": if (eNetBackend() !== str) setENetBackend(str as typeof NET_BACKENDS[number]); break;
          case "proxyMode": if (eProxyMode() !== str) setEProxyMode(str as typeof PROXY_MODES[number]); break;
          case "dnsEnabled": setB(eDnsEnabled, setEDnsEnabled); break;
          case "dnsMode": if (eDnsMode() !== str) setEDnsMode(str as typeof DNS_MODES[number]); break;
          case "dnsAllow": setS(eDnsAllow, setEDnsAllow); break;
          case "dnsDeny": setS(eDnsDeny, setEDnsDeny); break;
          case "dnsServers": setS(eDnsServers, setEDnsServers); break;
          case "rules": setS(eRules, setERules); break;
          case "ports": setS(ePorts, setEPorts); break;
          case "staticIp": setS(eStaticIp, setEStaticIp); break;
          case "staticMac": setS(eStaticMac, setEStaticMac); break;
          case "incoming": if (eIncoming() !== str) setEIncoming(str as typeof INCOMING_MODES[number]); break;
          case "privPkg": setB(ePrivPkg, setEPrivPkg); break;
          case "userEnabled": setB(eUserEnabled, setEUserEnabled); break;
          case "privUid": setS(ePrivUid, setEPrivUid); break;
          case "privGid": setS(ePrivGid, setEPrivGid); break;
          case "filesystem": if (eMode() !== str) setEMode(str as FilesystemMode); break;
        }
      } else {
        switch (id) {
          case "isolationBackend": if (fIsolationBackend() !== str) setFIsolationBackend(str as IsolationBackend); break;
          case "encrypt": setB(fEncrypt, setFEncrypt); break;
          case "rootProtection": setB(fRootProtection, setFRootProtection); break;
          case "wayland": setB(fWayland, setFWayland); break;
          case "x11": setB(fX11, setFX11); break;
          case "audio": setB(fAudio, setFAudio); break;
          case "gpu": setB(fGpu, setFGpu); break;
          case "dbus": setB(fDbus, setFDbus); break;
          case "nestedWayland": setB(fNestedWayland, setFNestedWayland); break;
          case "netMode":
            if (fNetMode() !== str) setFNetMode(str as typeof NET_MODES[number]);
            if (fNet() !== (str !== "isolated")) setFNet(str !== "isolated");
            break;
          case "netBackend": if (fNetBackend() !== str) setFNetBackend(str as typeof NET_BACKENDS[number]); break;
          case "proxyMode": if (fProxyMode() !== str) setFProxyMode(str as typeof PROXY_MODES[number]); break;
          case "dnsEnabled": setB(fDnsEnabled, setFDnsEnabled); break;
          case "dnsMode": if (fDnsMode() !== str) setFDnsMode(str as typeof DNS_MODES[number]); break;
          case "dnsAllow": setS(fDnsAllow, setFDnsAllow); break;
          case "dnsDeny": setS(fDnsDeny, setFDnsDeny); break;
          case "dnsServers": setS(fDnsServers, setFDnsServers); break;
          case "rules": setS(fRules, setFRules); break;
          case "ports": setS(fPorts, setFPorts); break;
          case "staticIp": setS(fStaticIp, setFStaticIp); break;
          case "staticMac": setS(fStaticMac, setFStaticMac); break;
          case "incoming": if (fIncoming() !== str) setFIncoming(str as typeof INCOMING_MODES[number]); break;
          case "privPkg": setB(fPrivPkg, setFPrivPkg); break;
          case "userEnabled": setB(fUserEnabled, setFUserEnabled); break;
          case "privUid": setS(fPrivUid, setFPrivUid); break;
          case "privGid": setS(fPrivGid, setFPrivGid); break;
          case "filesystem": if (fMode() !== str) setFMode(str as FilesystemMode); break;
        }
      }
    }
  }

  createEffect(() => {
    applyForcedCompat(newCompatMap(), false);
  });
  createEffect(() => {
    applyForcedCompat(editCompatMap(), true);
  });

  function firstCompatError(map: Map<string, CompatInfo>): string | null {
    for (const [id, info] of map) {
      if (info.tone === "error" && info.reason) return info.reason;
    }
    return null;
  }

  function resetForm() {
    setField("name");
    setFExpanded(new Set<GroupId>());
    setFName("");
    setFDesc("");
    setFCommand(defaultCommand());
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
    setFSpoofEnabled(false);
    setFSpoofProfile("generic-desktop");
    setFSpoofHardwarePreset("auto");
    setFSpoofRandom(false);
    setFSpoofConsistency("strict");
    setFSpoofSeed("");
    setFSpoofJson("");
    loadSpoofSignals(spoofNewSignals, undefined);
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
    setFPrivPkg(false);
    setFUserEnabled(true);
    setFUserName("sandbox");
    setFUserHome("");
    setFIsolationBackend("namespace");
    setFVmCpus("2");
    setFVmMemory("1024");
    setFVmDisk("2048");
    setFVmKernel("");
    setFVmImageMode("raw");
    setFWineVersion("win10");
    setFWineArch("win64");
    setFWineHideHostFs(true);
    setFWineVd("");
    setFWineDrives("");
    setFWineEsync(true);
    setFWineFsync(true);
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
    for (let i = 0; i < 3; i++) applyForcedCompat(newCompatMap(), false);
    const compatErr = firstCompatError(newCompatMap());
    if (compatErr) {
      showToast("error", compatErr);
      return;
    }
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
    let userNameInput: string;
    let userHomeInput: string | undefined;
    try {
      parseOptionalId(fPrivUid(), "Privileged UID");
      parseOptionalId(fPrivGid(), "Privileged GID");
      userNameInput = parseUserNameField(fUserName());
      userHomeInput = parseUserHomeField(fUserHome());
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
    const microvm = fIsolationBackend() === "microvm";
    let spoofingInput: SpoofingConfig | undefined;
    try {
      spoofingInput = fSpoofEnabled()
        ? buildSpoofingFromSignals(
            (id) => spoofGet(id, false),
            fSpoofEnabled(),
            fSpoofProfile(),
            fSpoofConsistency(),
            fSpoofHardwarePreset(),
            fSpoofRandom(),
            fSpoofSeed(),
            fSpoofJson(),
          )
        : undefined;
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
            packageInstall: fPrivPkg(),
          },
          user: {
            enabled: fUserEnabled(),
            name: userNameInput,
            home: userHomeInput,
          },
          isolation: {
            backend: fIsolationBackend(),
            microvm: {
              vcpus: parseVmInt(fVmCpus(), "VM vCPUs", 1, 64, 2),
              memoryMb: parseVmInt(fVmMemory(), "VM memory MB", 128, 262144, 1024),
              diskMb: parseVmInt(fVmDisk(), "VM disk MB", 256, 1048576, 2048),
              imageMode: fVmImageMode(),
              kernel: fVmKernel().trim() || undefined,
            },
            wine: {
              windowsVersion: fWineVersion(),
              arch: fWineArch(),
              hideHostFs: fWineHideHostFs(),
              virtualDesktop: fWineVd().trim() || undefined,
              drives: parseWineDrivesField(fWineDrives()),
              esync: fWineEsync(),
              fsync: fWineFsync(),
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
          spoofing: spoofingInput,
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
    setESpoofEnabled(Boolean(c.spoofing?.enabled));
    setESpoofProfile(c.spoofing?.profile === "generic-laptop" ? "generic-laptop" : "generic-desktop");
    setESpoofHardwarePreset(c.spoofing?.hardwarePreset ?? "auto");
    setESpoofRandom(Boolean(c.spoofing?.random));
    setESpoofConsistency(c.spoofing?.consistency === "best-effort" ? "best-effort" : "strict");
    setESpoofSeed(c.spoofing?.seed ?? "");
    setESpoofJson("");
    loadSpoofSignals(spoofEditSignals, c.spoofing);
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
    setEPrivPkg(Boolean(c.privileged?.packageInstall));
    setEUserEnabled(Boolean(c.user?.enabled));
    setEUserName(c.user?.name ?? "sandbox");
    setEUserHome(c.user?.home ?? "");
    setEIsolationBackend(c.isolation?.backend === "microvm" ? "microvm" : c.isolation?.backend === "wine" ? "wine" : "namespace");
    setEVmCpus(String(c.isolation?.microvm?.vcpus ?? 2));
    setEVmMemory(String(c.isolation?.microvm?.memoryMb ?? 1024));
    setEVmDisk(String(c.isolation?.microvm?.diskMb ?? 2048));
    setEVmKernel(c.isolation?.microvm?.kernel ?? "");
    setEVmImageMode(c.isolation?.microvm?.imageMode === "layered" ? "layered" : "raw");
    setEWineVersion(c.isolation?.wine?.windowsVersion ?? "win10");
    setEWineArch(c.isolation?.wine?.arch ?? "win64");
    setEWineHideHostFs(c.isolation?.wine?.hideHostFs !== false);
    setEWineVd(c.isolation?.wine?.virtualDesktop ?? "");
    setEWineDrives(formatWineDrivesField(c.isolation?.wine?.drives));
    setEWineEsync(c.isolation?.wine?.esync === true);
    setEWineFsync(c.isolation?.wine?.fsync === true);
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

  function parseUserNameField(value: string): string {
    const v = value.trim() || "sandbox";
    if (!/^[a-zA-Z_][a-zA-Z0-9_-]{0,31}$/.test(v) || v === "root" || v === "nobody") {
      throw new Error("Username: POSIX login (letters/digits/_/-), not root/nobody");
    }
    return v;
  }

  function parseUserHomeField(value: string): string | undefined {
    const v = value.trim();
    if (!v) return undefined;
    if (!v.startsWith("/home/") || v === "/home/" || v.split("/").includes("..")) {
      throw new Error("Home: path under /home/<dir> without ..");
    }
    return v;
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
      const wine = patch.isolation.wine;
      if (wine) {
        if (wine.windowsVersion !== undefined) setFWineVersion(wine.windowsVersion);
        if (wine.arch !== undefined) setFWineArch(wine.arch);
        if (wine.hideHostFs !== undefined) setFWineHideHostFs(wine.hideHostFs);
        if (wine.virtualDesktop !== undefined) setFWineVd(wine.virtualDesktop ?? "");
        if (wine.esync !== undefined) setFWineEsync(wine.esync);
        if (wine.fsync !== undefined) setFWineFsync(wine.fsync);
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
      const wine = patch.isolation.wine;
      if (wine) {
        if (wine.windowsVersion !== undefined) setEWineVersion(wine.windowsVersion);
        if (wine.arch !== undefined) setEWineArch(wine.arch);
        if (wine.hideHostFs !== undefined) setEWineHideHostFs(wine.hideHostFs);
        if (wine.virtualDesktop !== undefined) setEWineVd(wine.virtualDesktop ?? "");
        if (wine.esync !== undefined) setEWineEsync(wine.esync);
        if (wine.fsync !== undefined) setEWineFsync(wine.fsync);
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
    for (let i = 0; i < 3; i++) applyForcedCompat(editCompatMap(), true);
    const compatErr = firstCompatError(editCompatMap());
    if (compatErr) {
      showToast("error", compatErr);
      return;
    }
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
      const userNameInput = parseUserNameField(eUserName());
      const userHomeInput = parseUserHomeField(eUserHome());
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
      const microvm = eIsolationBackend() === "microvm";
      const spoofingInput = buildSpoofingFromSignals(
        (id) => spoofGet(id, true),
        eSpoofEnabled(),
        eSpoofProfile(),
        eSpoofConsistency(),
        eSpoofHardwarePreset(),
        eSpoofRandom(),
        eSpoofSeed(),
        eSpoofJson(),
      );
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
        spoofing: spoofingInput,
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
        privileged: { enabled: ePrivileged(), uid: privUid, gid: privGid, packageInstall: ePrivPkg() },
        user: { enabled: eUserEnabled(), name: userNameInput, home: userHomeInput },
        isolation: {
          backend: eIsolationBackend(),
          microvm: {
            vcpus: vmCpus,
            memoryMb: vmMemory,
            diskMb: vmDisk,
            imageMode: eVmImageMode(),
            kernel: eVmKernel().trim() || undefined,
          },
          wine: {
            windowsVersion: eWineVersion(),
            arch: eWineArch(),
            hideHostFs: eWineHideHostFs(),
            virtualDesktop: eWineVd().trim() || undefined,
            drives: parseWineDrivesField(eWineDrives()),
            esync: eWineEsync(),
            fsync: eWineFsync(),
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

  function recordRunHistory(command: string) {
    const cmd = command.trim();
    if (!cmd) return;
    const next = [cmd, ...runHistory().filter((c) => c !== cmd)].slice(0, RUN_HISTORY_LIMIT);
    setRunHistory(next);
    saveRunHistory(next);
  }

  function openRunCommand() {
    setRunCommand("");
    setRunSelected(-1);
    setRunDraft("");
    setView("run");
  }

  function selectRunCandidate(index: number) {
    const cands = runCandidates();
    if (index < 0 || index >= cands.length) {
      setRunSelected(-1);
      setRunCommand(runDraft());
      return;
    }
    if (runSelected() < 0) setRunDraft(runCommand());
    setRunSelected(index);
    setRunCommand(cands[index].cmd);
  }

  function completeRunCandidate() {
    const cands = runCandidates();
    if (cands.length === 0) return;
    if (runSelected() < 0) {
      selectRunCandidate(0);
      return;
    }
    const next = (runSelected() + 1) % cands.length;
    setRunSelected(next);
    setRunCommand(cands[next].cmd);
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

  async function restartDaemonUI() {
    setView("main");
    setBusy(true);
    try {
      const running = boxes().filter((b) => b.runtime.status === "running").map((b) => b.config.name);
      for (const name of running) {
        await rpcCall("boxes.stop", { name });
      }
      let oldPid: number | undefined;
      try {
        const pong = await rpcCall<{ pid: number }>("ping", undefined, 1500);
        oldPid = pong?.pid;
      } catch {
        oldPid = undefined;
      }
      if (eventStream) {
        eventStream.close();
        eventStream = null;
      }
      // Invalidate any in-flight connectEvents() so a stale stream cannot
      // overwrite the fresh connection after the daemon restart.
      connectGeneration++;
      setConnected(false);
      if (reconnectTimer) {
        clearTimeout(reconnectTimer);
        reconnectTimer = undefined;
      }
      lastFilterKey = "";
      if (oldPid) {
        try {
          process.kill(oldPid, "SIGTERM");
        } catch {
          /* already stopped */
        }
        const deadline = Date.now() + 5000;
        let alive = true;
        while (Date.now() < deadline) {
          try {
            process.kill(oldPid, 0);
            alive = true;
          } catch {
            alive = false;
          }
          if (!alive) break;
          await Bun.sleep(100);
        }
        if (alive) {
          try {
            process.kill(oldPid, "SIGKILL");
          } catch {
            /* ignore */
          }
          await Bun.sleep(300);
        }
        const sockDeadline = Date.now() + 2500;
        while (Date.now() < sockDeadline) {
          if (!(await isDaemonAlive())) break;
          await Bun.sleep(100);
        }
      }
      await ensureDaemon();
      await connectEvents();
      await refresh(false);
      let newPid: number | undefined;
      try {
        newPid = (await rpcCall<{ pid: number }>("ping", undefined, 1500))?.pid;
      } catch {
        newPid = undefined;
      }
      showToast(
        "success",
        oldPid && newPid
          ? `Daemon restarted: pid ${oldPid} → ${newPid}`
          : "Daemon restarted",
      );
    } catch (error) {
      showToast("error", `Daemon restart failed: ${error instanceof Error ? error.message : String(error)}`);
      try {
        await connectEvents();
      } catch {
        /* scheduleReconnect in connectEvents handles retries */
      }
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

  async function createSnapshotUI(kind: "full" | "incremental" | "native" | "reflink" | "encrypted") {
    const box = selectedBox();
    if (!box) return;
    const name = box.config.name;
    if (kind !== "reflink" && box.config.encryption.enabled && !(await ensureContainerUnlockedUI())) return;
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
        reflink: kind === "reflink",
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
      case "userName":
        return { get: fUserName, set: setFUserName };
      case "userHome":
        return { get: fUserHome, set: setFUserHome };
      case "vmCpus":
        return { get: fVmCpus, set: setFVmCpus };
      case "vmMemory":
        return { get: fVmMemory, set: setFVmMemory };
      case "vmDisk":
        return { get: fVmDisk, set: setFVmDisk };
      case "vmKernel":
        return { get: fVmKernel, set: setFVmKernel };
      case "vmImageMode":
        return { get: fVmImageMode, set: setFVmImageMode };
      case "wineVd":
        return { get: fWineVd, set: setFWineVd };
      case "wineDrives":
        return { get: fWineDrives, set: setFWineDrives };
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
      case "spoofSeed":
        return { get: fSpoofSeed, set: setFSpoofSeed };
      case "spoofJson":
        return { get: fSpoofJson, set: setFSpoofJson };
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
      case "userName":
        return { get: eUserName, set: setEUserName };
      case "userHome":
        return { get: eUserHome, set: setEUserHome };
      case "vmCpus":
        return { get: eVmCpus, set: setEVmCpus };
      case "vmMemory":
        return { get: eVmMemory, set: setEVmMemory };
      case "vmDisk":
        return { get: eVmDisk, set: setEVmDisk };
      case "vmKernel":
        return { get: eVmKernel, set: setEVmKernel };
      case "vmImageMode":
        return { get: eVmImageMode, set: setEVmImageMode };
      case "wineVd":
        return { get: eWineVd, set: setEWineVd };
      case "wineDrives":
        return { get: eWineDrives, set: setEWineDrives };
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
      case "spoofSeed":
        return { get: eSpoofSeed, set: setESpoofSeed };
      case "spoofJson":
        return { get: eSpoofJson, set: setESpoofJson };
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
      setRunSelected(-1);
      setRunDraft("");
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
    // Kitty keyboard protocol reports the shifted letter as "C" — normalize.
    const copyName = name === "c" || (name.length === 1 && name.toLowerCase() === "c")
      ? "c"
      : name.length === 1
        ? name.toLowerCase()
        : name;
    const isCopyCombo =
      (key.ctrl && (copyName === "c" || copyName === "insert")) ||
      (key.super && copyName === "c");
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

    if (view() === "confirm-restart") {
      if (name === "y") void restartDaemonUI();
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
      if (name === "f") {
        void createSnapshotUI("reflink");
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
      {
        const ci = editCompatMap().get(String(eField()));
        if (ci?.locked) {
          if (
            name === "space" || name === "return" || name === "enter" || name === "left" ||
            name === "right" || name === "backspace" ||
            (key.sequence && key.sequence.length === 1 && key.sequence.charCodeAt(0) >= 32)
          ) {
            showToast("info", `Locked: ${ci.reason ?? "incompatible setting"}`);
          }
          return;
        }
      }
      {
        const spSpec = spoofSpecById(String(eField()));
        if (spSpec && handleSpoofFieldKey(spSpec, name, key, true)) return;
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
          case "privPkg":
            setEPrivPkg(!ePrivPkg());
            return;
          case "userEnabled":
            setEUserEnabled(!eUserEnabled());
            return;
          case "isolationBackend": {
            const idx = ISOLATION_BACKENDS.indexOf(eIsolationBackend());
            const delta = name === "left" ? -1 : 1;
            setEIsolationBackend(ISOLATION_BACKENDS[(idx + delta + ISOLATION_BACKENDS.length) % ISOLATION_BACKENDS.length]);
            return;
          }
          case "wineVersion": {
            const choices: WineConfig["windowsVersion"][] = ["win11", "win10", "win8", "win7", "winxp"];
            const idx = choices.indexOf(eWineVersion());
            const delta = name === "left" ? -1 : 1;
            setEWineVersion(choices[(idx + delta + choices.length) % choices.length] ?? "win10");
            return;
          }
          case "wineArch": {
            const choices: WineConfig["arch"][] = ["win64", "win32"];
            const idx = choices.indexOf(eWineArch());
            const delta = name === "left" ? -1 : 1;
            setEWineArch(choices[(idx + delta + choices.length) % choices.length] ?? "win64");
            return;
          }
          case "vmImageMode": {
            const choices: Array<"raw" | "layered"> = ["raw", "layered"];
            const idx = choices.indexOf(eVmImageMode());
            const delta = name === "left" ? -1 : 1;
            setEVmImageMode(choices[(idx + delta + choices.length) % choices.length] ?? "raw");
            return;
          }
          case "filesystem": {
            const idx = FS_MODES.indexOf(eMode());
            const delta = name === "left" ? -1 : 1;
            setEMode(FS_MODES[(idx + delta + FS_MODES.length) % FS_MODES.length]);
            return;
          }
          case "network": {
            const microvm = eIsolationBackend() === "microvm";
            if (eNetMode() === "isolated") {
              setENetMode(microvm ? "host" : "managed");
              setENet(true);
            } else {
              setENetMode("isolated");
              setENet(false);
            }
            return;
          }
          case "netMode": {
            const allowed = editCompatMap().get("netMode")?.allowedValues ?? NET_MODES;
            const choices = NET_MODES.filter((m) => allowed.includes(m));
            const idx = choices.indexOf(eNetMode());
            const delta = name === "left" ? -1 : 1;
            const next = choices[(idx + delta + choices.length) % choices.length] ?? choices[0] ?? "isolated";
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
            const allowed = editCompatMap().get("proxyMode")?.allowedValues ?? PROXY_MODES;
            const choices = PROXY_MODES.filter((m) => allowed.includes(m));
            const idx = choices.indexOf(eProxyMode());
            const delta = name === "left" ? -1 : 1;
            setEProxyMode(choices[(idx + delta + choices.length) % choices.length] ?? choices[0] ?? "off");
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
          case "spoofEnabled": {
            const next = !eSpoofEnabled();
            setESpoofEnabled(next);
            if (next) setAllSpoofGroups(spoofEditSignals, true);
            return;
          }
          case "spoofProfile": {
            const idx = SPOOF_PROFILES.indexOf(eSpoofProfile());
            const delta = name === "left" ? -1 : 1;
            setESpoofProfile(SPOOF_PROFILES[(idx + delta + SPOOF_PROFILES.length) % SPOOF_PROFILES.length]);
            return;
          }
          case "spoofHardwarePreset": {
            const idx = (SPOOF_HARDWARE_PRESET_CHOICES as readonly string[]).indexOf(eSpoofHardwarePreset());
            const delta = name === "left" ? -1 : 1;
            const next = SPOOF_HARDWARE_PRESET_CHOICES[(idx + delta + SPOOF_HARDWARE_PRESET_CHOICES.length) % SPOOF_HARDWARE_PRESET_CHOICES.length];
            setESpoofHardwarePreset(next);
            const hp = resolveSpoofingHardwarePreset(next);
            if (hp) setESpoofProfile(hp.profile);
            return;
          }
          case "spoofRandom":
            setESpoofRandom(!eSpoofRandom());
            return;
          case "spoofConsistency": {
            const idx = SPOOF_CONSISTENCY.indexOf(eSpoofConsistency());
            const delta = name === "left" ? -1 : 1;
            setESpoofConsistency(SPOOF_CONSISTENCY[(idx + delta + SPOOF_CONSISTENCY.length) % SPOOF_CONSISTENCY.length]);
            return;
          }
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
          case "wineHideHostFs":
            setEWineHideHostFs(!eWineHideHostFs());
            return;
          case "wineEsync":
            setEWineEsync(!eWineEsync());
            return;
          case "wineFsync":
            setEWineFsync(!eWineFsync());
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
      {
        const ci = newCompatMap().get(String(field()));
        if (ci?.locked) {
          if (
            name === "space" || name === "return" || name === "enter" || name === "left" ||
            name === "right" || name === "backspace" ||
            (key.sequence && key.sequence.length === 1 && key.sequence.charCodeAt(0) >= 32)
          ) {
            showToast("info", `Locked: ${ci.reason ?? "incompatible setting"}`);
          }
          return;
        }
      }
      {
        const spSpec = spoofSpecById(String(field()));
        if (spSpec && handleSpoofFieldKey(spSpec, name, key, false)) return;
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
          case "privPkg":
            setFPrivPkg(!fPrivPkg());
            return;
          case "userEnabled":
            setFUserEnabled(!fUserEnabled());
            return;
          case "isolationBackend": {
            const idx = ISOLATION_BACKENDS.indexOf(fIsolationBackend());
            const delta = name === "left" ? -1 : 1;
            setFIsolationBackend(ISOLATION_BACKENDS[(idx + delta + ISOLATION_BACKENDS.length) % ISOLATION_BACKENDS.length]);
            return;
          }
          case "wineVersion": {
            const choices: WineConfig["windowsVersion"][] = ["win11", "win10", "win8", "win7", "winxp"];
            const idx = choices.indexOf(fWineVersion());
            const delta = name === "left" ? -1 : 1;
            setFWineVersion(choices[(idx + delta + choices.length) % choices.length] ?? "win10");
            return;
          }
          case "wineArch": {
            const choices: WineConfig["arch"][] = ["win64", "win32"];
            const idx = choices.indexOf(fWineArch());
            const delta = name === "left" ? -1 : 1;
            setFWineArch(choices[(idx + delta + choices.length) % choices.length] ?? "win64");
            return;
          }
          case "vmImageMode": {
            const choices: Array<"raw" | "layered"> = ["raw", "layered"];
            const idx = choices.indexOf(fVmImageMode());
            const delta = name === "left" ? -1 : 1;
            setFVmImageMode(choices[(idx + delta + choices.length) % choices.length] ?? "raw");
            return;
          }
          case "filesystem": {
            const idx = FS_MODES.indexOf(fMode());
            const delta = name === "left" ? -1 : 1;
            setFMode(FS_MODES[(idx + delta + FS_MODES.length) % FS_MODES.length]);
            return;
          }
          case "network": {
            const microvm = fIsolationBackend() === "microvm";
            if (fNetMode() === "isolated") {
              setFNetMode(microvm ? "host" : "managed");
              setFNet(true);
            } else {
              setFNetMode("isolated");
              setFNet(false);
            }
            return;
          }
          case "netMode": {
            const allowed = newCompatMap().get("netMode")?.allowedValues ?? NET_MODES;
            const choices = NET_MODES.filter((m) => allowed.includes(m));
            const idx = choices.indexOf(fNetMode());
            const delta = name === "left" ? -1 : 1;
            const next = choices[(idx + delta + choices.length) % choices.length] ?? choices[0] ?? "isolated";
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
            const allowed = newCompatMap().get("proxyMode")?.allowedValues ?? PROXY_MODES;
            const choices = PROXY_MODES.filter((m) => allowed.includes(m));
            const idx = choices.indexOf(fProxyMode());
            const delta = name === "left" ? -1 : 1;
            setFProxyMode(choices[(idx + delta + choices.length) % choices.length] ?? choices[0] ?? "off");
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
          case "spoofEnabled": {
            const next = !fSpoofEnabled();
            setFSpoofEnabled(next);
            if (next) setAllSpoofGroups(spoofNewSignals, true);
            return;
          }
          case "spoofProfile": {
            const idx = SPOOF_PROFILES.indexOf(fSpoofProfile());
            const delta = name === "left" ? -1 : 1;
            setFSpoofProfile(SPOOF_PROFILES[(idx + delta + SPOOF_PROFILES.length) % SPOOF_PROFILES.length]);
            return;
          }
          case "spoofHardwarePreset": {
            const idx = (SPOOF_HARDWARE_PRESET_CHOICES as readonly string[]).indexOf(fSpoofHardwarePreset());
            const delta = name === "left" ? -1 : 1;
            const next = SPOOF_HARDWARE_PRESET_CHOICES[(idx + delta + SPOOF_HARDWARE_PRESET_CHOICES.length) % SPOOF_HARDWARE_PRESET_CHOICES.length];
            setFSpoofHardwarePreset(next);
            const hp = resolveSpoofingHardwarePreset(next);
            if (hp) setFSpoofProfile(hp.profile);
            return;
          }
          case "spoofRandom":
            setFSpoofRandom(!fSpoofRandom());
            return;
          case "spoofConsistency": {
            const idx = SPOOF_CONSISTENCY.indexOf(fSpoofConsistency());
            const delta = name === "left" ? -1 : 1;
            setFSpoofConsistency(SPOOF_CONSISTENCY[(idx + delta + SPOOF_CONSISTENCY.length) % SPOOF_CONSISTENCY.length]);
            return;
          }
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
          case "wineHideHostFs":
            setFWineHideHostFs(!fWineHideHostFs());
            return;
          case "wineEsync":
            setFWineEsync(!fWineEsync());
            return;
          case "wineFsync":
            setFWineFsync(!fWineFsync());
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
      if (name === "up") {
        const cands = runCandidates();
        if (cands.length > 0) {
          const cur = runSelected();
          selectRunCandidate(cur < 0 ? 0 : Math.min(cands.length - 1, cur + 1));
        }
        return;
      }
      if (name === "down") {
        const cur = runSelected();
        if (cur > 0) selectRunCandidate(cur - 1);
        else if (cur === 0) selectRunCandidate(-1);
        return;
      }
      if (name === "tab") {
        completeRunCandidate();
        return;
      }
      if (name === "backspace") {
        setRunSelected(-1);
        setRunDraft("");
        setRunCommand(runCommand().slice(0, -1));
        return;
      }
      if (name === "return" || name === "enter") {
        const cmd = runCommand().trim();
        if (cmd) {
          recordRunHistory(cmd);
          setRunSelected(-1);
          setRunDraft("");
          void runSelectedCommand(cmd);
        }
        return;
      }
      if (!key.ctrl && !key.meta && (name === "space" || name === " " || key.sequence === " " || (key.sequence && key.sequence.length === 1 && key.sequence.charCodeAt(0) >= 32))) {
        setRunSelected(-1);
        setRunDraft("");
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
    if (name === "d" && key.shift) {
      setView("confirm-restart");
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
      openRunCommand();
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
  const runModalWidth = () => Math.max(56, Math.min(96, termWidth() - 4));
  const runCandidates = createMemo<RunCommandHint[]>(() => {
    const q = runCommand().trim().toLowerCase();
    const history: RunCommandHint[] = runHistory().map((cmd) => ({ cmd, desc: "recent command", kind: "history" as const }));
    const hints: RunCommandHint[] = RUN_COMMAND_HINTS.filter((h) => !history.some((x) => x.cmd === h.cmd)).map(
      (h) => ({ cmd: h.cmd, desc: h.desc, kind: "hint" as const }),
    );
    const all = [...history, ...hints];
    if (!q) return all;
    return all.filter((c) => c.cmd.toLowerCase().includes(q) || c.desc.toLowerCase().includes(q));
  });
  const runVisibleCandidates = createMemo(() =>
    runCandidates().slice(0, Math.max(3, Math.min(8, termHeight() - 15))),
  );
  const runModalTop = () => Math.max(2, Math.floor((termHeight() - (8 + runVisibleCandidates().length)) / 2));
  const formModalWidth = () => formModalWidthFor(termWidth());
  const formInnerWidth = () => formInnerWidthFor(termWidth());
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
  const formMaxRows = () => Math.max(8, termHeight() - 10);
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
    const spSpec = spoofSpecById(String(field));
    if (spSpec) return String(spoofGet(spSpec.id as SpoofFieldId, !isNew));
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
      case "spoofEnabled": return b(pick(fSpoofEnabled, eSpoofEnabled));
      case "spoofProfile": return pick(fSpoofProfile, eSpoofProfile);
      case "spoofHardwarePreset": return pick(fSpoofHardwarePreset, eSpoofHardwarePreset);
      case "spoofRandom": return b(pick(fSpoofRandom, eSpoofRandom));
      case "spoofConsistency": return pick(fSpoofConsistency, eSpoofConsistency);
      case "spoofSeed": return pick(fSpoofSeed, eSpoofSeed);
      case "spoofJson": return pick(fSpoofJson, eSpoofJson);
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
      case "privPkg": return b(pick(fPrivPkg, ePrivPkg));
      case "userEnabled": return b(pick(fUserEnabled, eUserEnabled));
      case "userName": return pick(fUserName, eUserName);
      case "userHome": return pick(fUserHome, eUserHome);
      case "isolationBackend": return pick(fIsolationBackend, eIsolationBackend);
      case "vmCpus": return pick(fVmCpus, eVmCpus);
      case "vmMemory": return pick(fVmMemory, eVmMemory);
      case "vmDisk": return pick(fVmDisk, eVmDisk);
      case "vmKernel": return pick(fVmKernel, eVmKernel);
      case "vmImageMode": return pick(fVmImageMode, eVmImageMode);
      case "wineVersion": return pick(fWineVersion, eWineVersion);
      case "wineArch": return pick(fWineArch, eWineArch);
      case "wineHideHostFs": return b(pick(fWineHideHostFs, eWineHideHostFs));
      case "wineVd": return pick(fWineVd, eWineVd);
      case "wineDrives": return pick(fWineDrives, eWineDrives);
      case "wineEsync": return b(pick(fWineEsync, eWineEsync));
      case "wineFsync": return b(pick(fWineFsync, eWineFsync));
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
      default: return "";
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
    const backend = mode === "new" ? fIsolationBackend() : eIsolationBackend();
    const tree = formTreeFor(mode, backend);
    return allFormFields(tree, backend)
      .map((f) => {
        const sp = spoofSpecById(String(f.id));
        const label =
          sp && backend === "microvm" && f.id === "sp_network_enabled"
            ? "Network MAC"
            : sp?.label ?? FIELD_LABELS[f.id] ?? f.id;
        return {
          kind: "field" as const,
          field: f,
          label,
          value: searchFieldValue(f.id, mode),
          path: f.groups.map((g) => GROUP_LABELS[g]).join(" › "),
        };
      })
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
    {
      const spSpec = spoofSpecById(String(row.id));
      if (spSpec) return renderSpoofRow(spSpec, indent, false);
    }
    switch (row.id) {
      case "name":
        return <FormTextRow indent={indent} label="Name" value={fName()} focused={field() === "name"} compat={newCompat("name")} innerWidth={formInnerWidth()} placeholder="my-sandbox" />;
      case "description":
        return <FormTextRow indent={indent} label="Description" value={fDesc()} focused={field() === "description"} compat={newCompat("description")} innerWidth={formInnerWidth()} placeholder="optional" />;
      case "command":
        return <FormTextRow indent={indent} label="Command" value={fCommand()} focused={field() === "command"} compat={newCompat("command")} innerWidth={formInnerWidth()} placeholder="default shell command" />;
      case "dataDir":
        return (
          <FormTextRow
            indent={indent}
            label="Data dir"
            value={fDataDir()}
            focused={field() === "dataDir"} compat={newCompat("dataDir")} innerWidth={formInnerWidth()}
            placeholder="default (~/.local/share/sandbox/boxes/<name>)"
          />
        );
      case "ramDisk":
        return <ToggleRow indent={indent} label="RAM disk" focused={field() === "ramDisk"} compat={newCompat("ramDisk")} innerWidth={formInnerWidth()} on={fRamDisk()} note="tmpfs data path (/dev/shm)" />;
      case "encrypt":
        return <ToggleRow indent={indent} label="Encrypt" focused={field() === "encrypt"} compat={newCompat("encrypt")} innerWidth={formInnerWidth()} on={fEncrypt()} note="encrypted container (asks password)" />;
      case "rootProtection":
        return <ToggleRow indent={indent} label="Root protect" focused={field() === "rootProtection"} compat={newCompat("rootProtection")} innerWidth={formInnerWidth()} on={fRootProtection()} note="FUSE upper; plaintext only in private tmpfs" />;
      case "preset":
        return (
          <ChoiceRow
            indent={indent}
            label="Preset"
            value={fPreset()}
            focused={field() === "preset"} compat={newCompat("preset")} innerWidth={formInnerWidth()}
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
        return <ToggleRow indent={indent} label="Network" focused={field() === "network"} compat={newCompat("network")} innerWidth={formInnerWidth()} on={fNet()} note={fIsolationBackend() === "microvm" ? "QEMU user-net when on (guest nft/DNS/TLS relay when managed)" : "isolated netns when false"} />;
      case "netMode":
        return (
          <ChoiceRow
            indent={indent}
            label="Net mode"
            value={fNetMode()}
            focused={field() === "netMode"} compat={newCompat("netMode")} innerWidth={formInnerWidth()}
            note={fIsolationBackend() === "microvm" ? (fNetMode() === "isolated" ? "no NIC" : fNetMode() === "managed" ? "QEMU user-net + guest nftables/DNS" : "QEMU user-net (10.0.2.15)") : fNetMode() === "managed" ? "netns + nftables" : fNetMode() === "host" ? "shared host netns" : "no network"}
          />
        );
      case "netBackend":
        return (
          <ChoiceRow
            indent={indent}
            label="Net backend"
            value={fNetBackend()}
            focused={field() === "netBackend"} compat={newCompat("netBackend")} innerWidth={formInnerWidth()}
            note={fNetBackend() === "auto" ? "pasta → slirp4netns" : fNetBackend() === "veth" ? "privileged helper + bridge" : fNetBackend()}
          />
        );
      case "proxy":
        return <FormTextRow indent={indent} label="Proxy" value={fProxy()} focused={field() === "proxy"} compat={newCompat("proxy")} innerWidth={formInnerWidth()} placeholder={fIsolationBackend() === "microvm" ? "socks5://10.0.2.2:9050 (reachable from guest)" : "socks5://127.0.0.1:9050"} />;
      case "proxyMode":
        return (
          <ChoiceRow
            indent={indent}
            label="Proxy mode"
            value={fProxyMode()}
            focused={field() === "proxyMode"} compat={newCompat("proxyMode")} innerWidth={formInnerWidth()}
            note={fProxyMode() === "transparent" || fProxyMode() === "both" ? "redirects TCP/UDP (managed)" : "env vars only"}
          />
        );
      case "wayland":
        return <ToggleRow indent={indent} label="Wayland" focused={field() === "wayland"} compat={newCompat("wayland")} innerWidth={formInnerWidth()} on={fWayland()} note="wayland socket" />;
      case "x11":
        return <ToggleRow indent={indent} label="X11" focused={field() === "x11"} compat={newCompat("x11")} innerWidth={formInnerWidth()} on={fX11()} note="weakens isolation" />;
      case "audio":
        return <ToggleRow indent={indent} label="Audio" focused={field() === "audio"} compat={newCompat("audio")} innerWidth={formInnerWidth()} on={fAudio()} note="pipewire / pulse" />;
      case "gpu":
        return <ToggleRow indent={indent} label="GPU" focused={field() === "gpu"} compat={newCompat("gpu")} innerWidth={formInnerWidth()} on={fGpu()} note="/dev/dri/renderD*" />;
      case "dbus":
        return <ToggleRow indent={indent} label="D-Bus" focused={field() === "dbus"} compat={newCompat("dbus")} innerWidth={formInnerWidth()} on={fDbus()} note="session bus socket" />;
      case "protect":
        return (
          <ToggleRow
            indent={indent}
            label="Portal deny"
            focused={field() === "protect"} compat={newCompat("protect")} innerWidth={formInnerWidth()}
            on={fProtect()}
            note="preset: nested · clip · pulse · dbus · X11 off"
          />
        );
      case "dbusFilter":
        return <ToggleRow indent={indent} label="D-Bus filter" focused={field() === "dbusFilter"} compat={newCompat("dbusFilter")} innerWidth={formInnerWidth()} on={fDbusFilter()} note="allow-list proxy; blocks secrets" />;
      case "nestedWayland":
        return <ToggleRow indent={indent} label="Nested WL" focused={field() === "nestedWayland"} compat={newCompat("nestedWayland")} innerWidth={formInnerWidth()} on={fNestedWayland()} note="private compositor; no screencopy/data-control" />;
      case "clipboard":
        return (
          <ChoiceRow
            indent={indent}
            label="Clipboard"
            value={fClipboard()}
            focused={field() === "clipboard"} compat={newCompat("clipboard")} innerWidth={formInnerWidth()}
            note={fClipboard() === "host" ? "shared with host" : fClipboard() === "private" ? "in-sandbox only" : "disabled"}
          />
        );
      case "pulseOnly":
        return <ToggleRow indent={indent} label="Pulse only" focused={field() === "pulseOnly"} compat={newCompat("pulseOnly")} innerWidth={formInnerWidth()} on={fPulseOnly()} note="no PipeWire (PulseAudio only)" />;
      case "security":
        return (
          <ToggleRow
            indent={indent}
            label="Strict"
            focused={field() === "security"} compat={newCompat("security")} innerWidth={formInnerWidth()}
            on={fStrict()}
            onText="strict"
            offText="compat"
            note={fStrict() ? "no nested userns; breaks Chromium" : "browser sandbox works"}
          />
        );
      case "seccomp":
        return <ToggleRow indent={indent} label="Seccomp" focused={field() === "seccomp"} compat={newCompat("seccomp")} innerWidth={formInnerWidth()} on={fSeccomp()} note="syscall filter" />;
      case "confidential":
        return <ToggleRow indent={indent} label="Confidential" focused={field() === "confidential"} compat={newCompat("confidential")} innerWidth={formInnerWidth()} on={fConfidential()} note="dumpable=0 + private supervisor (same-UID host)" />;
      case "seccompMode":
        return (
          <ChoiceRow
            indent={indent}
            label="Seccomp mode"
            value={fSeccompMode()}
            focused={field() === "seccompMode"} compat={newCompat("seccompMode")} innerWidth={formInnerWidth()}
            note={fSeccompMode() === "allowlist" ? "allow-list only (untrusted)" : "deny-list (compat)"}
          />
        );
      case "landlock":
        return <ToggleRow indent={indent} label="Landlock" focused={field() === "landlock"} compat={newCompat("landlock")} innerWidth={formInnerWidth()} on={fLandlock()} note="deny ~/.ssh, ~/.gnupg, keyrings" />;
      case "maskSecrets":
        return <ToggleRow indent={indent} label="Mask secrets" focused={field() === "maskSecrets"} compat={newCompat("maskSecrets")} innerWidth={formInnerWidth()} on={fMaskSecrets()} note="~/.ssh · ~/.gnupg · keyrings" />;
      case "antiFingerprint":
        return <ToggleRow indent={indent} label="Anti-fingerprint" focused={field() === "antiFingerprint"} compat={newCompat("antiFingerprint")} innerWidth={formInnerWidth()} on={fAntiFingerprint()} note="machine-id · passwd · MAC/IP" />;
      case "spoofEnabled":
        return <ToggleRow indent={indent} label="Spoofing" focused={field() === "spoofEnabled"} compat={newCompat("spoofEnabled")} innerWidth={formInnerWidth()} on={fSpoofEnabled()} note={fIsolationBackend() === "microvm" ? "microVM: DMI/CPU/CPUID/RDTSC/OS/browser/TLS/antiVM в госте" : "virtual hardware profile (sysfs/procfs/DMI/CPUID/RDTSC/TCP)"} />;
      case "spoofProfile":
        return (
          <ChoiceRow
            indent={indent}
            label="Profile"
            value={fSpoofProfile()}
            focused={field() === "spoofProfile"} compat={newCompat("spoofProfile")} innerWidth={formInnerWidth()}
            note={fSpoofProfile() === "generic-laptop" ? "laptop + battery" : "desktop, no battery"}
          />
        );
      case "spoofHardwarePreset":
        return (
          <ChoiceRow
            indent={indent}
            label="Hardware preset"
            value={fSpoofHardwarePreset()}
            focused={field() === "spoofHardwarePreset"} compat={newCompat("spoofHardwarePreset")} innerWidth={formInnerWidth()}
            note={(() => {
              const hp = resolveSpoofingHardwarePreset(fSpoofHardwarePreset());
              return hp ? truncate(`${hp.label} · ${hp.description}`, 44) : "auto (seed-based)";
            })()}
          />
        );
      case "spoofRandom":
        return (
          <ToggleRow
            indent={indent}
            label="Random per start"
            focused={field() === "spoofRandom"} compat={newCompat("spoofRandom")} innerWidth={formInnerWidth()}
            on={fSpoofRandom()}
            note="new seed/hardware each restart"
          />
        );
      case "spoofConsistency":
        return (
          <ChoiceRow
            indent={indent}
            label="Consistency"
            value={fSpoofConsistency()}
            focused={field() === "spoofConsistency"} compat={newCompat("spoofConsistency")} innerWidth={formInnerWidth()}
            note={fSpoofConsistency() === "strict" ? "fail on unsupported combos" : "skip unavailable groups"}
          />
        );
      case "spoofSeed":
        return <FormTextRow indent={indent} label="Seed" value={fSpoofSeed()} focused={field() === "spoofSeed"} compat={newCompat("spoofSeed")} innerWidth={formInnerWidth()} placeholder="auto (empty = random on create)" />;
      case "spoofJson":
        return <FormTextRow indent={indent} label="Overrides" value={fSpoofJson()} focused={field() === "spoofJson"} compat={newCompat("spoofJson")} innerWidth={formInnerWidth()} placeholder='{"cpu":{"brand":"..."},"tcp":{"profile":"windows"}}' />;
      case "triggerInit":
        return <FormTextRow indent={indent} label="Init cmd" value={fTrigInit()} focused={field() === "triggerInit"} compat={newCompat("triggerInit")} innerWidth={formInnerWidth()} placeholder="host shell command (cmd1 ;; cmd2)" />;
      case "triggerStart":
        return <FormTextRow indent={indent} label="Start cmd" value={fTrigStart()} focused={field() === "triggerStart"} compat={newCompat("triggerStart")} innerWidth={formInnerWidth()} placeholder="host shell command (cmd1 ;; cmd2)" />;
      case "triggerStop":
        return <FormTextRow indent={indent} label="Stop cmd" value={fTrigStop()} focused={field() === "triggerStop"} compat={newCompat("triggerStop")} innerWidth={formInnerWidth()} placeholder="host shell command (cmd1 ;; cmd2)" />;
      case "triggerExit":
        return <FormTextRow indent={indent} label="Exit cmd" value={fTrigExit()} focused={field() === "triggerExit"} compat={newCompat("triggerExit")} innerWidth={formInnerWidth()} placeholder="host shell command (cmd1 ;; cmd2)" />;
      case "triggerRecovery":
        return <FormTextRow indent={indent} label="Recovery" value={fTrigRecovery()} focused={field() === "triggerRecovery"} compat={newCompat("triggerRecovery")} innerWidth={formInnerWidth()} placeholder="host shell command (cmd1 ;; cmd2)" />;
      case "programForce":
        return <FormTextRow indent={indent} label="Force cmds" value={fProgramForce()} focused={field() === "programForce"} compat={newCompat("programForce")} innerWidth={formInnerWidth()} placeholder="firefox ;; code (patterns)" />;
      case "programStart":
        return <FormTextRow indent={indent} label="Start cmds" value={fProgramStart()} focused={field() === "programStart"} compat={newCompat("programStart")} innerWidth={formInnerWidth()} placeholder="firefox ;; xterm (in box)" />;
      case "cmdlineRules":
        return <FormTextRow indent={indent} label="Cmdline rules" value={fCmdlineRules()} focused={field() === "cmdlineRules"} compat={newCompat("cmdlineRules")} innerWidth={formInnerWidth()} placeholder="exe=echo;action=add;args=--x (one per line)" />;
      case "privileged":
        return <ToggleRow indent={indent} label="Enabled" focused={field() === "privileged"} compat={newCompat("privileged")} innerWidth={formInnerWidth()} on={fPrivileged()} note="helper relays for ports <1024 / privileged mode" />;
      case "privUid":
        return <FormTextRow indent={indent} label="UID" value={fPrivUid()} focused={field() === "privUid"} compat={newCompat("privUid")} innerWidth={formInnerWidth()} placeholder="default (in-sandbox uid)" />;
      case "privGid":
        return <FormTextRow indent={indent} label="GID" value={fPrivGid()} focused={field() === "privGid"} compat={newCompat("privGid")} innerWidth={formInnerWidth()} placeholder="default (in-sandbox gid)" />;
      case "privPkg":
        return <ToggleRow indent={indent} label="Package install" focused={field() === "privPkg"} compat={newCompat("privPkg")} innerWidth={formInnerWidth()} on={fPrivPkg()} note="root in userns · /usr /etc /var overlay · pacman/sudo" />;
      case "userEnabled":
        return <ToggleRow indent={indent} label="User isolation" focused={field() === "userEnabled"} compat={newCompat("userEnabled")} innerWidth={formInnerWidth()} on={fUserEnabled()} note={fPrivPkg() ? "user console + sudo → root (userns)" : "run as separate user + clean home (subuid host UID)"} />;
      case "userName":
        return <FormTextRow indent={indent} label="Username" value={fUserName()} focused={field() === "userName"} compat={newCompat("userName")} innerWidth={formInnerWidth()} placeholder="sandbox" />;
      case "userHome":
        return <FormTextRow indent={indent} label="Home" value={fUserHome()} focused={field() === "userHome"} compat={newCompat("userHome")} innerWidth={formInnerWidth()} placeholder={`/home/${fUserName().trim() || "sandbox"}`} />;
      case "isolationBackend":
        return (
          <ChoiceRow
            indent={indent}
            label="Mode"
            value={isolationBackendLabel(fIsolationBackend())}
            focused={field() === "isolationBackend"} compat={newCompat("isolationBackend")} innerWidth={formInnerWidth()}
            note={fIsolationBackend() === "microvm" ? "KVM microVM: separate guest kernel · только VM-совместимые настройки" : fIsolationBackend() === "wine" ? "namespace + Wine (WinVM): Windows apps в per-box WINEPREFIX" : "namespace + seccomp: полный набор настроек"}
          />
        );
      case "vmCpus":
        return <FormTextRow indent={indent} label="vCPUs" value={fVmCpus()} focused={field() === "vmCpus"} compat={newCompat("vmCpus")} innerWidth={formInnerWidth()} placeholder="2" />;
      case "vmMemory":
        return <FormTextRow indent={indent} label="Memory MB" value={fVmMemory()} focused={field() === "vmMemory"} compat={newCompat("vmMemory")} innerWidth={formInnerWidth()} placeholder="1024" />;
      case "vmDisk":
        return <FormTextRow indent={indent} label="Disk MB" value={fVmDisk()} focused={field() === "vmDisk"} compat={newCompat("vmDisk")} innerWidth={formInnerWidth()} placeholder="2048" note="only overlay · размер фиксируется при создании root.img" />;
      case "vmKernel":
        return <FormTextRow indent={indent} label="Kernel" value={fVmKernel()} focused={field() === "vmKernel"} compat={newCompat("vmKernel")} innerWidth={formInnerWidth()} placeholder="auto (/usr/lib/modules/.../vmlinuz)" />;
      case "vmImageMode":
        return (
          <ChoiceRow
            indent={indent}
            label="Image mode"
            value={fVmImageMode()}
            focused={field() === "vmImageMode"} compat={newCompat("vmImageMode")} innerWidth={formInnerWidth()}
            note={fVmImageMode() === "layered" ? "base + session overlay: commit, snapshots, LUKS (reflink CoW)" : "single ext4 root.img (legacy)"}
          />
        );
      case "wineVersion":
        return (
          <ChoiceRow
            indent={indent}
            label="Windows version"
            value={fWineVersion()}
            focused={field() === "wineVersion"} compat={newCompat("wineVersion")} innerWidth={formInnerWidth()}
            note={`registry HKCU\\Software\\Wine Version · prefix: per-box WINEPREFIX at /sandbox/wine`}
          />
        );
      case "wineArch":
        return (
          <ChoiceRow
            indent={indent}
            label="Prefix arch"
            value={fWineArch()}
            focused={field() === "wineArch"} compat={newCompat("wineArch")} innerWidth={formInnerWidth()}
            note={fWineArch() === "win32" ? "32-bit prefix (WINEARCH=win32 at init)" : "64-bit prefix (WINEARCH=win64 at init)"}
          />
        );
      case "wineHideHostFs":
        return <ToggleRow indent={indent} label="Hide host fs" focused={field() === "wineHideHostFs"} compat={newCompat("wineHideHostFs")} innerWidth={formInnerWidth()} on={fWineHideHostFs()} note="no Z: drive for Windows apps · prefix (W:) + explicit drives only" />;
      case "wineVd":
        return <FormTextRow indent={indent} label="Virtual desktop" value={fWineVd()} focused={field() === "wineVd"} compat={newCompat("wineVd")} innerWidth={formInnerWidth()} placeholder="1280x800 (empty = native windows)" />;
      case "wineDrives":
        return <FormTextRow indent={indent} label="DOS drives" value={fWineDrives()} focused={field() === "wineDrives"} compat={newCompat("wineDrives")} innerWidth={formInnerWidth()} placeholder="C=/mnt/games;D=/home/user/share" />;
      case "wineEsync":
        return <ToggleRow indent={indent} label="esync" focused={field() === "wineEsync"} compat={newCompat("wineEsync")} innerWidth={formInnerWidth()} on={fWineEsync()} note="eventfd sync primitives (WINEESYNC=1)" />;
      case "wineFsync":
        return <ToggleRow indent={indent} label="fsync" focused={field() === "wineFsync"} compat={newCompat("wineFsync")} innerWidth={formInnerWidth()} on={fWineFsync()} note="futex2 sync primitives (WINEFSYNC=1)" />;
      case "audit":
        return <ToggleRow indent={indent} label="Audit" focused={field() === "audit"} compat={newCompat("audit")} innerWidth={formInnerWidth()} on={fAudit()} note="write-only LD_PRELOAD shim" />;
      case "trace":
        return <ToggleRow indent={indent} label="Trace" focused={field() === "trace"} compat={newCompat("trace")} innerWidth={formInnerWidth()} on={fTrace()} note="reads/sockets/dns/exec → files & net" />;
      case "hostname":
        return <FormTextRow indent={indent} label="Hostname" value={fHostname()} focused={field() === "hostname"} compat={newCompat("hostname")} innerWidth={formInnerWidth()} placeholder="box name" />;
      case "workingDir":
        return <FormTextRow indent={indent} label="Work dir" value={fWorkingDir()} focused={field() === "workingDir"} compat={newCompat("workingDir")} innerWidth={formInnerWidth()} placeholder="default ($HOME)" />;
      case "autoLock":
        return <ToggleRow indent={indent} label="Auto-lock" focused={field() === "autoLock"} compat={newCompat("autoLock")} innerWidth={formInnerWidth()} on={fAutoLock()} note="lock encrypted container on stop/exit" />;
      case "encryptSnapshots":
        return <ToggleRow indent={indent} label="Encrypt snaps" focused={field() === "encryptSnapshots"} compat={newCompat("encryptSnapshots")} innerWidth={formInnerWidth()} on={fEncryptSnapshots()} note="encrypt snapshots by default" />;
      case "dnsEnabled":
        return <ToggleRow indent={indent} label="DNS enabled" focused={field() === "dnsEnabled"} compat={newCompat("dnsEnabled")} innerWidth={formInnerWidth()} on={fDnsEnabled()} note="per-box DNS resolver in managed netns" />;
      case "dnsMode":
        return (
          <ChoiceRow
            indent={indent}
            label="DNS mode"
            value={fDnsMode()}
            focused={field() === "dnsMode"} compat={newCompat("dnsMode")} innerWidth={formInnerWidth()}
            note={fDnsMode() === "any" ? "allow all (except deny)" : fDnsMode() === "allow" ? "allow-list only; deny wins" : "deny-list"}
          />
        );
      case "dnsAllow":
        return <FormTextRow indent={indent} label="DNS allow" value={fDnsAllow()} focused={field() === "dnsAllow"} compat={newCompat("dnsAllow")} innerWidth={formInnerWidth()} placeholder="example.com, *.example.org" />;
      case "dnsDeny":
        return <FormTextRow indent={indent} label="DNS deny" value={fDnsDeny()} focused={field() === "dnsDeny"} compat={newCompat("dnsDeny")} innerWidth={formInnerWidth()} placeholder="ads.example.com, *.tracker.net" />;
      case "dnsServers":
        return <FormTextRow indent={indent} label="DNS servers" value={fDnsServers()} focused={field() === "dnsServers"} compat={newCompat("dnsServers")} innerWidth={formInnerWidth()} placeholder="1.1.1.1, 9.9.9.9" />;
      case "rules":
        return <FormTextRow indent={indent} label="Rules" value={fRules()} focused={field() === "rules"} compat={newCompat("rules")} innerWidth={formInnerWidth()} placeholder="allow 0.0.0.0/0 443 tcp; deny 10.0.0.0/8" />;
      case "ports":
        return <FormTextRow indent={indent} label="Ports" value={fPorts()} focused={field() === "ports"} compat={newCompat("ports")} innerWidth={formInnerWidth()} placeholder="8080:80, 5353:53/udp" />;
      case "staticIp":
        return <FormTextRow indent={indent} label="Static IP" value={fStaticIp()} focused={field() === "staticIp"} compat={newCompat("staticIp")} innerWidth={formInnerWidth()} placeholder="10.0.2.55/24" />;
      case "staticMac":
        return <FormTextRow indent={indent} label="Static MAC" value={fStaticMac()} focused={field() === "staticMac"} compat={newCompat("staticMac")} innerWidth={formInnerWidth()} placeholder="02:42:0a:00:02:37" />;
      case "incoming":
        return (
          <ChoiceRow
            indent={indent}
            label="Incoming"
            value={fIncoming()}
            focused={field() === "incoming"} compat={newCompat("incoming")} innerWidth={formInnerWidth()}
            note={fIncoming() === "deny" ? "deny except published ports" : "allow all incoming"}
          />
        );
      case "dbusAllow":
        return <FormTextRow indent={indent} label="D-Bus allow" value={fDbusAllow()} focused={field() === "dbusAllow"} compat={newCompat("dbusAllow")} innerWidth={formInnerWidth()} placeholder="org.example.App, org.freedesktop.portal.*" />;
      case "dbusDeny":
        return <FormTextRow indent={indent} label="D-Bus deny" value={fDbusDeny()} focused={field() === "dbusDeny"} compat={newCompat("dbusDeny")} innerWidth={formInnerWidth()} placeholder="org.example.Bad" />;
      case "dropCaps":
        return <ToggleRow indent={indent} label="Drop caps" focused={field() === "dropCaps"} compat={newCompat("dropCaps")} innerWidth={formInnerWidth()} on={fDropCaps()} note="cap-drop ALL; off weakens isolation" />;
      case "landlockMode":
        return (
          <ChoiceRow
            indent={indent}
            label="LL mode"
            value={fLandlockMode()}
            focused={field() === "landlockMode"} compat={newCompat("landlockMode")} innerWidth={formInnerWidth()}
            note={fLandlockMode() === "denylist" ? "allow all except deny paths" : "only allow paths allowed"}
          />
        );
      case "landlockAllow":
        return <FormTextRow indent={indent} label="LL allow" value={fLandlockAllow()} focused={field() === "landlockAllow"} compat={newCompat("landlockAllow")} innerWidth={formInnerWidth()} placeholder="/usr, /etc, ~/work" />;
      case "landlockDeny":
        return <FormTextRow indent={indent} label="LL deny" value={fLandlockDeny()} focused={field() === "landlockDeny"} compat={newCompat("landlockDeny")} innerWidth={formInnerWidth()} placeholder="~/.ssh, ~/.gnupg" />;
      case "landlockAccess":
        return (
          <ChoiceRow
            indent={indent}
            label="LL access"
            value={fLandlockAccess()}
            focused={field() === "landlockAccess"} compat={newCompat("landlockAccess")} innerWidth={formInnerWidth()}
            note="access level for allowlist paths"
          />
        );
      case "landlockNet":
        return <ToggleRow indent={indent} label="LL net" focused={field() === "landlockNet"} compat={newCompat("landlockNet")} innerWidth={formInnerWidth()} on={fLandlockNet()} note="restrict TCP connect/bind ports" />;
      case "landlockConnectPorts":
        return <FormTextRow indent={indent} label="Conn ports" value={fLandlockConnectPorts()} focused={field() === "landlockConnectPorts"} compat={newCompat("landlockConnectPorts")} innerWidth={formInnerWidth()} placeholder="443, 80" />;
      case "landlockBindPorts":
        return <FormTextRow indent={indent} label="Bind ports" value={fLandlockBindPorts()} focused={field() === "landlockBindPorts"} compat={newCompat("landlockBindPorts")} innerWidth={formInnerWidth()} placeholder="8080" />;
      case "maskPaths":
        return <FormTextRow indent={indent} label="Mask paths" value={fMaskPaths()} focused={field() === "maskPaths"} compat={newCompat("maskPaths")} innerWidth={formInnerWidth()} placeholder="~/.aws, ~/.kube" />;
      case "fpMachineId":
        return <ToggleRow indent={indent} label="FP machine-id" focused={field() === "fpMachineId"} compat={newCompat("fpMachineId")} innerWidth={formInnerWidth()} on={fFpMachineId()} note="spoof /etc/machine-id" />;
      case "fpPasswd":
        return <ToggleRow indent={indent} label="FP passwd" focused={field() === "fpPasswd"} compat={newCompat("fpPasswd")} innerWidth={formInnerWidth()} on={fFpPasswd()} note="minimal /etc/passwd, /etc/group" />;
      case "fpMac":
        return <ToggleRow indent={indent} label="FP MAC" focused={field() === "fpMac"} compat={newCompat("fpMac")} innerWidth={formInnerWidth()} on={fFpMac()} note="spoof MAC in managed netns" />;
      case "fpIp":
        return <ToggleRow indent={indent} label="FP IP" focused={field() === "fpIp"} compat={newCompat("fpIp")} innerWidth={formInnerWidth()} on={fFpIp()} note="spoof IP in managed netns" />;
      case "triggerTimeout":
        return <FormTextRow indent={indent} label="Timeout ms" value={fTrigTimeout()} focused={field() === "triggerTimeout"} compat={newCompat("triggerTimeout")} innerWidth={formInnerWidth()} placeholder="10000" />;
      case "memory":
        return <FormTextRow indent={indent} label="Memory MB" value={fMem()} focused={field() === "memory"} compat={newCompat("memory")} innerWidth={formInnerWidth()} placeholder="unlimited" />;
      case "pids":
        return <FormTextRow indent={indent} label="PIDs max" value={fPids()} focused={field() === "pids"} compat={newCompat("pids")} innerWidth={formInnerWidth()} placeholder="unlimited" />;
      case "cpu":
        return <FormTextRow indent={indent} label="CPU %" value={fCpu()} focused={field() === "cpu"} compat={newCompat("cpu")} innerWidth={formInnerWidth()} placeholder="unlimited" />;
      case "processMemory":
        return <FormTextRow indent={indent} label="Proc mem MB" value={fProcessMem()} focused={field() === "processMemory"} compat={newCompat("processMemory")} innerWidth={formInnerWidth()} placeholder="unlimited" />;
      case "memoryHigh":
        return <FormTextRow indent={indent} label="Mem high MB" value={fMemoryHigh()} focused={field() === "memoryHigh"} compat={newCompat("memoryHigh")} innerWidth={formInnerWidth()} placeholder="unlimited" />;
      case "swapMax":
        return <FormTextRow indent={indent} label="Swap max MB" value={fSwapMax()} focused={field() === "swapMax"} compat={newCompat("swapMax")} innerWidth={formInnerWidth()} placeholder="0 = no swap" />;
      case "cpuWeight":
        return <FormTextRow indent={indent} label="CPU weight" value={fCpuWeight()} focused={field() === "cpuWeight"} compat={newCompat("cpuWeight")} innerWidth={formInnerWidth()} placeholder="1..10000" />;
      case "ioWeight":
        return <FormTextRow indent={indent} label="IO weight" value={fIoWeight()} focused={field() === "ioWeight"} compat={newCompat("ioWeight")} innerWidth={formInnerWidth()} placeholder="1..10000" />;
      case "ioMax":
        return <FormTextRow indent={indent} label="IO max" value={fIoMax()} focused={field() === "ioMax"} compat={newCompat("ioMax")} innerWidth={formInnerWidth()} placeholder="8:0 rbps=1048576 wbps=524288" />;
      case "cpusetCpus":
        return <FormTextRow indent={indent} label="CPUs" value={fCpusetCpus()} focused={field() === "cpusetCpus"} compat={newCompat("cpusetCpus")} innerWidth={formInnerWidth()} placeholder="0-3" />;
      case "cpusetMems":
        return <FormTextRow indent={indent} label="Mems" value={fCpusetMems()} focused={field() === "cpusetMems"} compat={newCompat("cpusetMems")} innerWidth={formInnerWidth()} placeholder="0" />;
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
    {
      const spSpec = spoofSpecById(String(row.id));
      if (spSpec) return renderSpoofRow(spSpec, indent, true);
    }
    switch (row.id) {
      case "description":
        return <FormTextRow indent={indent} label="Description" value={eDesc()} focused={eField() === "description"} compat={editCompat("description")} innerWidth={formInnerWidth()} placeholder="optional" />;
      case "command":
        return <FormTextRow indent={indent} label="Command" value={eCommand()} focused={eField() === "command"} compat={editCompat("command")} innerWidth={formInnerWidth()} placeholder="default command" />;
      case "hostname":
        return <FormTextRow indent={indent} label="Hostname" value={eHostname()} focused={eField() === "hostname"} compat={editCompat("hostname")} innerWidth={formInnerWidth()} placeholder="box name" />;
      case "dataDir":
        return (
          <FormTextRow
            indent={indent}
            label="Data dir"
            value={eDataDir()}
            focused={eField() === "dataDir"} compat={editCompat("dataDir")} innerWidth={formInnerWidth()}
            placeholder={selectedBox()?.paths.root ?? "default path"}
          />
        );
      case "ramDisk":
        return <ToggleRow indent={indent} label="RAM disk" focused={eField() === "ramDisk"} compat={editCompat("ramDisk")} innerWidth={formInnerWidth()} on={eRamDisk()} note="tmpfs data path (/dev/shm)" />;
      case "preset":
        return (
          <ChoiceRow
            indent={indent}
            label="Preset"
            value={ePreset()}
            focused={eField() === "preset"} compat={editCompat("preset")} innerWidth={formInnerWidth()}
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
        return <ToggleRow indent={indent} label="Network" focused={eField() === "network"} compat={editCompat("network")} innerWidth={formInnerWidth()} on={eNet()} note={eIsolationBackend() === "microvm" ? "QEMU user-net when on (guest nft/DNS/TLS relay when managed)" : "isolated netns when false"} />;
      case "netMode":
        return (
          <ChoiceRow
            indent={indent}
            label="Net mode"
            value={eNetMode()}
            focused={eField() === "netMode"} compat={editCompat("netMode")} innerWidth={formInnerWidth()}
            note={eIsolationBackend() === "microvm" ? (eNetMode() === "isolated" ? "no NIC" : eNetMode() === "managed" ? "QEMU user-net + guest nftables/DNS" : "QEMU user-net (10.0.2.15)") : eNetMode() === "managed" ? "netns + nftables" : eNetMode() === "host" ? "shared host netns" : "no network"}
          />
        );
      case "netBackend":
        return (
          <ChoiceRow
            indent={indent}
            label="Net backend"
            value={eNetBackend()}
            focused={eField() === "netBackend"} compat={editCompat("netBackend")} innerWidth={formInnerWidth()}
            note={eNetBackend() === "auto" ? "pasta → slirp4netns" : eNetBackend() === "veth" ? "privileged helper + bridge" : eNetBackend()}
          />
        );
      case "proxy":
        return <FormTextRow indent={indent} label="Proxy" value={eProxy()} focused={eField() === "proxy"} compat={editCompat("proxy")} innerWidth={formInnerWidth()} placeholder={eIsolationBackend() === "microvm" ? "socks5://10.0.2.2:9050 (reachable from guest)" : "socks5://127.0.0.1:9050"} />;
      case "proxyMode":
        return (
          <ChoiceRow
            indent={indent}
            label="Proxy mode"
            value={eProxyMode()}
            focused={eField() === "proxyMode"} compat={editCompat("proxyMode")} innerWidth={formInnerWidth()}
            note={eProxyMode() === "transparent" || eProxyMode() === "both" ? "redirects TCP/UDP (managed)" : "env vars only"}
          />
        );
      case "wayland":
        return <ToggleRow indent={indent} label="Wayland" focused={eField() === "wayland"} compat={editCompat("wayland")} innerWidth={formInnerWidth()} on={eWayland()} note="wayland socket" />;
      case "x11":
        return <ToggleRow indent={indent} label="X11" focused={eField() === "x11"} compat={editCompat("x11")} innerWidth={formInnerWidth()} on={eX11()} note="weakens isolation" />;
      case "audio":
        return <ToggleRow indent={indent} label="Audio" focused={eField() === "audio"} compat={editCompat("audio")} innerWidth={formInnerWidth()} on={eAudio()} note="pipewire / pulse" />;
      case "gpu":
        return <ToggleRow indent={indent} label="GPU" focused={eField() === "gpu"} compat={editCompat("gpu")} innerWidth={formInnerWidth()} on={eGpu()} note="/dev/dri/renderD*" />;
      case "dbus":
        return <ToggleRow indent={indent} label="D-Bus" focused={eField() === "dbus"} compat={editCompat("dbus")} innerWidth={formInnerWidth()} on={eDbus()} note="session bus socket" />;
      case "protect":
        return (
          <ToggleRow
            indent={indent}
            label="Portal deny"
            focused={eField() === "protect"} compat={editCompat("protect")} innerWidth={formInnerWidth()}
            on={eProtect()}
            note="preset: nested · clip · pulse · dbus · X11 off"
          />
        );
      case "dbusFilter":
        return <ToggleRow indent={indent} label="D-Bus filter" focused={eField() === "dbusFilter"} compat={editCompat("dbusFilter")} innerWidth={formInnerWidth()} on={eDbusFilter()} note="allow-list proxy; blocks secrets" />;
      case "nestedWayland":
        return <ToggleRow indent={indent} label="Nested WL" focused={eField() === "nestedWayland"} compat={editCompat("nestedWayland")} innerWidth={formInnerWidth()} on={eNestedWayland()} note="private compositor; no screencopy/data-control" />;
      case "clipboard":
        return (
          <ChoiceRow
            indent={indent}
            label="Clipboard"
            value={eClipboard()}
            focused={eField() === "clipboard"} compat={editCompat("clipboard")} innerWidth={formInnerWidth()}
            note={eClipboard() === "host" ? "shared with host" : eClipboard() === "private" ? "in-sandbox only" : "disabled"}
          />
        );
      case "pulseOnly":
        return <ToggleRow indent={indent} label="Pulse only" focused={eField() === "pulseOnly"} compat={editCompat("pulseOnly")} innerWidth={formInnerWidth()} on={ePulseOnly()} note="no PipeWire (PulseAudio only)" />;
      case "security":
        return (
          <ToggleRow
            indent={indent}
            label="Strict"
            focused={eField() === "security"} compat={editCompat("security")} innerWidth={formInnerWidth()}
            on={eStrict()}
            onText="strict"
            offText="compat"
            note={eStrict() ? "no nested userns; breaks Chromium" : "browser sandbox works"}
          />
        );
      case "seccomp":
        return <ToggleRow indent={indent} label="Seccomp" focused={eField() === "seccomp"} compat={editCompat("seccomp")} innerWidth={formInnerWidth()} on={eSeccomp()} note="syscall filter" />;
      case "confidential":
        return <ToggleRow indent={indent} label="Confidential" focused={eField() === "confidential"} compat={editCompat("confidential")} innerWidth={formInnerWidth()} on={eConfidential()} note="dumpable=0 + private supervisor (same-UID host)" />;
      case "seccompMode":
        return (
          <ChoiceRow
            indent={indent}
            label="Seccomp mode"
            value={eSeccompMode()}
            focused={eField() === "seccompMode"} compat={editCompat("seccompMode")} innerWidth={formInnerWidth()}
            note={eSeccompMode() === "allowlist" ? "allow-list only (untrusted)" : "deny-list (compat)"}
          />
        );
      case "landlock":
        return <ToggleRow indent={indent} label="Landlock" focused={eField() === "landlock"} compat={editCompat("landlock")} innerWidth={formInnerWidth()} on={eLandlock()} note="deny ~/.ssh, ~/.gnupg, keyrings" />;
      case "maskSecrets":
        return <ToggleRow indent={indent} label="Mask secrets" focused={eField() === "maskSecrets"} compat={editCompat("maskSecrets")} innerWidth={formInnerWidth()} on={eMaskSecrets()} note="~/.ssh · ~/.gnupg · keyrings" />;
      case "antiFingerprint":
        return <ToggleRow indent={indent} label="Anti-fingerprint" focused={eField() === "antiFingerprint"} compat={editCompat("antiFingerprint")} innerWidth={formInnerWidth()} on={eAntiFingerprint()} note="machine-id · passwd · MAC/IP" />;
      case "spoofEnabled":
        return <ToggleRow indent={indent} label="Spoofing" focused={eField() === "spoofEnabled"} compat={editCompat("spoofEnabled")} innerWidth={formInnerWidth()} on={eSpoofEnabled()} note={eIsolationBackend() === "microvm" ? "microVM: DMI/CPU/CPUID/RDTSC/OS/browser/TLS/antiVM в госте" : "virtual hardware profile (sysfs/procfs/DMI/CPUID/RDTSC/TCP)"} />;
      case "spoofProfile":
        return (
          <ChoiceRow
            indent={indent}
            label="Profile"
            value={eSpoofProfile()}
            focused={eField() === "spoofProfile"} compat={editCompat("spoofProfile")} innerWidth={formInnerWidth()}
            note={eSpoofProfile() === "generic-laptop" ? "laptop + battery" : "desktop, no battery"}
          />
        );
      case "spoofHardwarePreset":
        return (
          <ChoiceRow
            indent={indent}
            label="Hardware preset"
            value={eSpoofHardwarePreset()}
            focused={eField() === "spoofHardwarePreset"} compat={editCompat("spoofHardwarePreset")} innerWidth={formInnerWidth()}
            note={(() => {
              const hp = resolveSpoofingHardwarePreset(eSpoofHardwarePreset());
              return hp ? truncate(`${hp.label} · ${hp.description}`, 44) : "auto (seed-based)";
            })()}
          />
        );
      case "spoofRandom":
        return (
          <ToggleRow
            indent={indent}
            label="Random per start"
            focused={eField() === "spoofRandom"} compat={editCompat("spoofRandom")} innerWidth={formInnerWidth()}
            on={eSpoofRandom()}
            note="new seed/hardware each restart"
          />
        );
      case "spoofConsistency":
        return (
          <ChoiceRow
            indent={indent}
            label="Consistency"
            value={eSpoofConsistency()}
            focused={eField() === "spoofConsistency"} compat={editCompat("spoofConsistency")} innerWidth={formInnerWidth()}
            note={eSpoofConsistency() === "strict" ? "fail on unsupported combos" : "skip unavailable groups"}
          />
        );
      case "spoofSeed":
        return <FormTextRow indent={indent} label="Seed" value={eSpoofSeed()} focused={eField() === "spoofSeed"} compat={editCompat("spoofSeed")} innerWidth={formInnerWidth()} placeholder="empty = reseed on save" />;
      case "spoofJson":
        return <FormTextRow indent={indent} label="Overrides" value={eSpoofJson()} focused={eField() === "spoofJson"} compat={editCompat("spoofJson")} innerWidth={formInnerWidth()} placeholder='{"cpu":{"brand":"..."},"tcp":{"profile":"windows"}}' />;
      case "triggerInit":
        return <FormTextRow indent={indent} label="Init cmd" value={eTrigInit()} focused={eField() === "triggerInit"} compat={editCompat("triggerInit")} innerWidth={formInnerWidth()} placeholder="host shell command (cmd1 ;; cmd2)" />;
      case "triggerStart":
        return <FormTextRow indent={indent} label="Start cmd" value={eTrigStart()} focused={eField() === "triggerStart"} compat={editCompat("triggerStart")} innerWidth={formInnerWidth()} placeholder="host shell command (cmd1 ;; cmd2)" />;
      case "triggerStop":
        return <FormTextRow indent={indent} label="Stop cmd" value={eTrigStop()} focused={eField() === "triggerStop"} compat={editCompat("triggerStop")} innerWidth={formInnerWidth()} placeholder="host shell command (cmd1 ;; cmd2)" />;
      case "triggerExit":
        return <FormTextRow indent={indent} label="Exit cmd" value={eTrigExit()} focused={eField() === "triggerExit"} compat={editCompat("triggerExit")} innerWidth={formInnerWidth()} placeholder="host shell command (cmd1 ;; cmd2)" />;
      case "triggerRecovery":
        return <FormTextRow indent={indent} label="Recovery" value={eTrigRecovery()} focused={eField() === "triggerRecovery"} compat={editCompat("triggerRecovery")} innerWidth={formInnerWidth()} placeholder="host shell command (cmd1 ;; cmd2)" />;
      case "programForce":
        return <FormTextRow indent={indent} label="Force cmds" value={eProgramForce()} focused={eField() === "programForce"} compat={editCompat("programForce")} innerWidth={formInnerWidth()} placeholder="firefox ;; code (patterns)" />;
      case "programStart":
        return <FormTextRow indent={indent} label="Start cmds" value={eProgramStart()} focused={eField() === "programStart"} compat={editCompat("programStart")} innerWidth={formInnerWidth()} placeholder="firefox ;; xterm (in box)" />;
      case "cmdlineRules":
        return <FormTextRow indent={indent} label="Cmdline rules" value={eCmdlineRules()} focused={eField() === "cmdlineRules"} compat={editCompat("cmdlineRules")} innerWidth={formInnerWidth()} placeholder="exe=echo;action=add;args=--x (one per line)" />;
      case "privileged":
        return <ToggleRow indent={indent} label="Enabled" focused={eField() === "privileged"} compat={editCompat("privileged")} innerWidth={formInnerWidth()} on={ePrivileged()} note="helper relays for ports <1024 / privileged mode" />;
      case "privUid":
        return <FormTextRow indent={indent} label="UID" value={ePrivUid()} focused={eField() === "privUid"} compat={editCompat("privUid")} innerWidth={formInnerWidth()} placeholder="default (in-sandbox uid)" />;
      case "privGid":
        return <FormTextRow indent={indent} label="GID" value={ePrivGid()} focused={eField() === "privGid"} compat={editCompat("privGid")} innerWidth={formInnerWidth()} placeholder="default (in-sandbox gid)" />;
      case "privPkg":
        return <ToggleRow indent={indent} label="Package install" focused={eField() === "privPkg"} compat={editCompat("privPkg")} innerWidth={formInnerWidth()} on={ePrivPkg()} note="root in userns · /usr /etc /var overlay · pacman/sudo" />;
      case "userEnabled":
        return <ToggleRow indent={indent} label="User isolation" focused={eField() === "userEnabled"} compat={editCompat("userEnabled")} innerWidth={formInnerWidth()} on={eUserEnabled()} note={ePrivPkg() ? "user console + sudo → root (userns)" : "run as separate user + clean home (subuid host UID)"} />;
      case "userName":
        return <FormTextRow indent={indent} label="Username" value={eUserName()} focused={eField() === "userName"} compat={editCompat("userName")} innerWidth={formInnerWidth()} placeholder="sandbox" />;
      case "userHome":
        return <FormTextRow indent={indent} label="Home" value={eUserHome()} focused={eField() === "userHome"} compat={editCompat("userHome")} innerWidth={formInnerWidth()} placeholder={`/home/${eUserName().trim() || "sandbox"}`} />;
      case "isolationBackend":
        return (
          <ChoiceRow
            indent={indent}
            label="Mode"
            value={isolationBackendLabel(eIsolationBackend())}
            focused={eField() === "isolationBackend"} compat={editCompat("isolationBackend")} innerWidth={formInnerWidth()}
            note={eIsolationBackend() === "microvm" ? "KVM microVM: separate guest kernel · только VM-совместимые настройки" : eIsolationBackend() === "wine" ? "namespace + Wine (WinVM): Windows apps в per-box WINEPREFIX" : "namespace + seccomp: полный набор настроек"}
          />
        );
      case "vmCpus":
        return <FormTextRow indent={indent} label="vCPUs" value={eVmCpus()} focused={eField() === "vmCpus"} compat={editCompat("vmCpus")} innerWidth={formInnerWidth()} placeholder="2" />;
      case "vmMemory":
        return <FormTextRow indent={indent} label="Memory MB" value={eVmMemory()} focused={eField() === "vmMemory"} compat={editCompat("vmMemory")} innerWidth={formInnerWidth()} placeholder="1024" />;
      case "vmDisk":
        return <FormTextRow indent={indent} label="Disk MB" value={eVmDisk()} focused={eField() === "vmDisk"} compat={editCompat("vmDisk")} innerWidth={formInnerWidth()} placeholder="2048" note="only overlay · размер фиксируется при создании root.img" />;
      case "vmKernel":
        return <FormTextRow indent={indent} label="Kernel" value={eVmKernel()} focused={eField() === "vmKernel"} compat={editCompat("vmKernel")} innerWidth={formInnerWidth()} placeholder="auto (/usr/lib/modules/.../vmlinuz)" />;
      case "vmImageMode":
        return (
          <ChoiceRow
            indent={indent}
            label="Image mode"
            value={eVmImageMode()}
            focused={eField() === "vmImageMode"} compat={editCompat("vmImageMode")} innerWidth={formInnerWidth()}
            note={eVmImageMode() === "layered" ? "base + session overlay: commit, snapshots, LUKS (reflink CoW)" : "single ext4 root.img (legacy)"}
          />
        );
      case "wineVersion":
        return (
          <ChoiceRow
            indent={indent}
            label="Windows version"
            value={eWineVersion()}
            focused={eField() === "wineVersion"} compat={editCompat("wineVersion")} innerWidth={formInnerWidth()}
            note={`registry HKCU\\Software\\Wine Version · prefix: per-box WINEPREFIX at /sandbox/wine`}
          />
        );
      case "wineArch":
        return (
          <ChoiceRow
            indent={indent}
            label="Prefix arch"
            value={eWineArch()}
            focused={eField() === "wineArch"} compat={editCompat("wineArch")} innerWidth={formInnerWidth()}
            note={eWineArch() === "win32" ? "32-bit prefix (WINEARCH=win32 at init)" : "64-bit prefix (WINEARCH=win64 at init)"}
          />
        );
      case "wineHideHostFs":
        return <ToggleRow indent={indent} label="Hide host fs" focused={eField() === "wineHideHostFs"} compat={editCompat("wineHideHostFs")} innerWidth={formInnerWidth()} on={eWineHideHostFs()} note="no Z: drive for Windows apps · prefix (W:) + explicit drives only" />;
      case "wineVd":
        return <FormTextRow indent={indent} label="Virtual desktop" value={eWineVd()} focused={eField() === "wineVd"} compat={editCompat("wineVd")} innerWidth={formInnerWidth()} placeholder="1280x800 (empty = native windows)" />;
      case "wineDrives":
        return <FormTextRow indent={indent} label="DOS drives" value={eWineDrives()} focused={eField() === "wineDrives"} compat={editCompat("wineDrives")} innerWidth={formInnerWidth()} placeholder="C=/mnt/games;D=/home/user/share" />;
      case "wineEsync":
        return <ToggleRow indent={indent} label="esync" focused={eField() === "wineEsync"} compat={editCompat("wineEsync")} innerWidth={formInnerWidth()} on={eWineEsync()} note="eventfd sync primitives (WINEESYNC=1)" />;
      case "wineFsync":
        return <ToggleRow indent={indent} label="fsync" focused={eField() === "wineFsync"} compat={editCompat("wineFsync")} innerWidth={formInnerWidth()} on={eWineFsync()} note="futex2 sync primitives (WINEFSYNC=1)" />;
      case "audit":
        return <ToggleRow indent={indent} label="Audit" focused={eField() === "audit"} compat={editCompat("audit")} innerWidth={formInnerWidth()} on={eAudit()} note="write-only LD_PRELOAD shim" />;
      case "trace":
        return <ToggleRow indent={indent} label="Trace" focused={eField() === "trace"} compat={editCompat("trace")} innerWidth={formInnerWidth()} on={eTrace()} note="reads/sockets/dns/exec → files & net" />;
      case "memory":
        return <FormTextRow indent={indent} label="Memory MB" value={eMem()} focused={eField() === "memory"} compat={editCompat("memory")} innerWidth={formInnerWidth()} placeholder="unlimited" />;
      case "pids":
        return <FormTextRow indent={indent} label="PIDs max" value={ePids()} focused={eField() === "pids"} compat={editCompat("pids")} innerWidth={formInnerWidth()} placeholder="unlimited" />;
      case "cpu":
        return <FormTextRow indent={indent} label="CPU %" value={eCpu()} focused={eField() === "cpu"} compat={editCompat("cpu")} innerWidth={formInnerWidth()} placeholder="unlimited" />;
      case "workingDir":
        return <FormTextRow indent={indent} label="Work dir" value={eWorkingDir()} focused={eField() === "workingDir"} compat={editCompat("workingDir")} innerWidth={formInnerWidth()} placeholder="default ($HOME)" />;
      case "encrypt":
        return <ToggleRow indent={indent} label="Encrypt" focused={eField() === "encrypt"} compat={editCompat("encrypt")} innerWidth={formInnerWidth()} on={eEncrypt()} note="encrypted container (asks password when enabling)" />;
      case "autoLock":
        return <ToggleRow indent={indent} label="Auto-lock" focused={eField() === "autoLock"} compat={editCompat("autoLock")} innerWidth={formInnerWidth()} on={eAutoLock()} note="lock encrypted container on stop/exit" />;
      case "encryptSnapshots":
        return <ToggleRow indent={indent} label="Encrypt snaps" focused={eField() === "encryptSnapshots"} compat={editCompat("encryptSnapshots")} innerWidth={formInnerWidth()} on={eEncryptSnapshots()} note="encrypt snapshots by default" />;
      case "rootProtection":
        return <ToggleRow indent={indent} label="Root protect" focused={eField() === "rootProtection"} compat={editCompat("rootProtection")} innerWidth={formInnerWidth()} on={eRootProtection()} note="FUSE upper; plaintext only in private tmpfs (immutable after init)" />;
      case "dnsEnabled":
        return <ToggleRow indent={indent} label="DNS enabled" focused={eField() === "dnsEnabled"} compat={editCompat("dnsEnabled")} innerWidth={formInnerWidth()} on={eDnsEnabled()} note="per-box DNS resolver in managed netns" />;
      case "dnsMode":
        return (
          <ChoiceRow
            indent={indent}
            label="DNS mode"
            value={eDnsMode()}
            focused={eField() === "dnsMode"} compat={editCompat("dnsMode")} innerWidth={formInnerWidth()}
            note={eDnsMode() === "any" ? "allow all (except deny)" : eDnsMode() === "allow" ? "allow-list only; deny wins" : "deny-list"}
          />
        );
      case "dnsAllow":
        return <FormTextRow indent={indent} label="DNS allow" value={eDnsAllow()} focused={eField() === "dnsAllow"} compat={editCompat("dnsAllow")} innerWidth={formInnerWidth()} placeholder="example.com, *.example.org" />;
      case "dnsDeny":
        return <FormTextRow indent={indent} label="DNS deny" value={eDnsDeny()} focused={eField() === "dnsDeny"} compat={editCompat("dnsDeny")} innerWidth={formInnerWidth()} placeholder="ads.example.com, *.tracker.net" />;
      case "dnsServers":
        return <FormTextRow indent={indent} label="DNS servers" value={eDnsServers()} focused={eField() === "dnsServers"} compat={editCompat("dnsServers")} innerWidth={formInnerWidth()} placeholder="1.1.1.1, 9.9.9.9" />;
      case "rules":
        return <FormTextRow indent={indent} label="Rules" value={eRules()} focused={eField() === "rules"} compat={editCompat("rules")} innerWidth={formInnerWidth()} placeholder="allow 0.0.0.0/0 443 tcp; deny 10.0.0.0/8" />;
      case "ports":
        return <FormTextRow indent={indent} label="Ports" value={ePorts()} focused={eField() === "ports"} compat={editCompat("ports")} innerWidth={formInnerWidth()} placeholder="8080:80, 5353:53/udp" />;
      case "staticIp":
        return <FormTextRow indent={indent} label="Static IP" value={eStaticIp()} focused={eField() === "staticIp"} compat={editCompat("staticIp")} innerWidth={formInnerWidth()} placeholder="10.0.2.55/24" />;
      case "staticMac":
        return <FormTextRow indent={indent} label="Static MAC" value={eStaticMac()} focused={eField() === "staticMac"} compat={editCompat("staticMac")} innerWidth={formInnerWidth()} placeholder="02:42:0a:00:02:37" />;
      case "incoming":
        return (
          <ChoiceRow
            indent={indent}
            label="Incoming"
            value={eIncoming()}
            focused={eField() === "incoming"} compat={editCompat("incoming")} innerWidth={formInnerWidth()}
            note={eIncoming() === "deny" ? "deny except published ports" : "allow all incoming"}
          />
        );
      case "dbusAllow":
        return <FormTextRow indent={indent} label="D-Bus allow" value={eDbusAllow()} focused={eField() === "dbusAllow"} compat={editCompat("dbusAllow")} innerWidth={formInnerWidth()} placeholder="org.example.App, org.freedesktop.portal.*" />;
      case "dbusDeny":
        return <FormTextRow indent={indent} label="D-Bus deny" value={eDbusDeny()} focused={eField() === "dbusDeny"} compat={editCompat("dbusDeny")} innerWidth={formInnerWidth()} placeholder="org.example.Bad" />;
      case "dropCaps":
        return <ToggleRow indent={indent} label="Drop caps" focused={eField() === "dropCaps"} compat={editCompat("dropCaps")} innerWidth={formInnerWidth()} on={eDropCaps()} note="cap-drop ALL; off weakens isolation" />;
      case "landlockMode":
        return (
          <ChoiceRow
            indent={indent}
            label="LL mode"
            value={eLandlockMode()}
            focused={eField() === "landlockMode"} compat={editCompat("landlockMode")} innerWidth={formInnerWidth()}
            note={eLandlockMode() === "denylist" ? "allow all except deny paths" : "only allow paths allowed"}
          />
        );
      case "landlockAllow":
        return <FormTextRow indent={indent} label="LL allow" value={eLandlockAllow()} focused={eField() === "landlockAllow"} compat={editCompat("landlockAllow")} innerWidth={formInnerWidth()} placeholder="/usr, /etc, ~/work" />;
      case "landlockDeny":
        return <FormTextRow indent={indent} label="LL deny" value={eLandlockDeny()} focused={eField() === "landlockDeny"} compat={editCompat("landlockDeny")} innerWidth={formInnerWidth()} placeholder="~/.ssh, ~/.gnupg" />;
      case "landlockAccess":
        return (
          <ChoiceRow
            indent={indent}
            label="LL access"
            value={eLandlockAccess()}
            focused={eField() === "landlockAccess"} compat={editCompat("landlockAccess")} innerWidth={formInnerWidth()}
            note="access level for allowlist paths"
          />
        );
      case "landlockNet":
        return <ToggleRow indent={indent} label="LL net" focused={eField() === "landlockNet"} compat={editCompat("landlockNet")} innerWidth={formInnerWidth()} on={eLandlockNet()} note="restrict TCP connect/bind ports" />;
      case "landlockConnectPorts":
        return <FormTextRow indent={indent} label="Conn ports" value={eLandlockConnectPorts()} focused={eField() === "landlockConnectPorts"} compat={editCompat("landlockConnectPorts")} innerWidth={formInnerWidth()} placeholder="443, 80" />;
      case "landlockBindPorts":
        return <FormTextRow indent={indent} label="Bind ports" value={eLandlockBindPorts()} focused={eField() === "landlockBindPorts"} compat={editCompat("landlockBindPorts")} innerWidth={formInnerWidth()} placeholder="8080" />;
      case "maskPaths":
        return <FormTextRow indent={indent} label="Mask paths" value={eMaskPaths()} focused={eField() === "maskPaths"} compat={editCompat("maskPaths")} innerWidth={formInnerWidth()} placeholder="~/.aws, ~/.kube" />;
      case "fpMachineId":
        return <ToggleRow indent={indent} label="FP machine-id" focused={eField() === "fpMachineId"} compat={editCompat("fpMachineId")} innerWidth={formInnerWidth()} on={eFpMachineId()} note="spoof /etc/machine-id" />;
      case "fpPasswd":
        return <ToggleRow indent={indent} label="FP passwd" focused={eField() === "fpPasswd"} compat={editCompat("fpPasswd")} innerWidth={formInnerWidth()} on={eFpPasswd()} note="minimal /etc/passwd, /etc/group" />;
      case "fpMac":
        return <ToggleRow indent={indent} label="FP MAC" focused={eField() === "fpMac"} compat={editCompat("fpMac")} innerWidth={formInnerWidth()} on={eFpMac()} note="spoof MAC in managed netns" />;
      case "fpIp":
        return <ToggleRow indent={indent} label="FP IP" focused={eField() === "fpIp"} compat={editCompat("fpIp")} innerWidth={formInnerWidth()} on={eFpIp()} note="spoof IP in managed netns" />;
      case "triggerTimeout":
        return <FormTextRow indent={indent} label="Timeout ms" value={eTrigTimeout()} focused={eField() === "triggerTimeout"} compat={editCompat("triggerTimeout")} innerWidth={formInnerWidth()} placeholder="10000" />;
      case "processMemory":
        return <FormTextRow indent={indent} label="Proc mem MB" value={eProcessMem()} focused={eField() === "processMemory"} compat={editCompat("processMemory")} innerWidth={formInnerWidth()} placeholder="unlimited" />;
      case "memoryHigh":
        return <FormTextRow indent={indent} label="Mem high MB" value={eMemoryHigh()} focused={eField() === "memoryHigh"} compat={editCompat("memoryHigh")} innerWidth={formInnerWidth()} placeholder="unlimited" />;
      case "swapMax":
        return <FormTextRow indent={indent} label="Swap max MB" value={eSwapMax()} focused={eField() === "swapMax"} compat={editCompat("swapMax")} innerWidth={formInnerWidth()} placeholder="0 = no swap" />;
      case "cpuWeight":
        return <FormTextRow indent={indent} label="CPU weight" value={eCpuWeight()} focused={eField() === "cpuWeight"} compat={editCompat("cpuWeight")} innerWidth={formInnerWidth()} placeholder="1..10000" />;
      case "ioWeight":
        return <FormTextRow indent={indent} label="IO weight" value={eIoWeight()} focused={eField() === "ioWeight"} compat={editCompat("ioWeight")} innerWidth={formInnerWidth()} placeholder="1..10000" />;
      case "ioMax":
        return <FormTextRow indent={indent} label="IO max" value={eIoMax()} focused={eField() === "ioMax"} compat={editCompat("ioMax")} innerWidth={formInnerWidth()} placeholder="8:0 rbps=1048576 wbps=524288" />;
      case "cpusetCpus":
        return <FormTextRow indent={indent} label="CPUs" value={eCpusetCpus()} focused={eField() === "cpusetCpus"} compat={editCompat("cpusetCpus")} innerWidth={formInnerWidth()} placeholder="0-3" />;
      case "cpusetMems":
        return <FormTextRow indent={indent} label="Mems" value={eCpusetMems()} focused={eField() === "cpusetMems"} compat={editCompat("cpusetMems")} innerWidth={formInnerWidth()} placeholder="0" />;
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
                      <text fg={theme.dim}>user</text>
                      <text fg={box().config.user?.enabled ? theme.text : theme.dim}>
                        {box().config.user?.enabled
                          ? truncate(`${box().config.user.name} @ ${box().config.user.home ?? `/home/${box().config.user.name}`}`, 40)
                          : "host user"}
                      </text>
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
                      <text fg={theme.muted}>
                        {truncate(
                          box().config.user?.enabled
                            ? box().config.user.home ?? `/home/${box().config.user.name}`
                            : box().config.filesystem.overlayPaths.join(", "),
                          52,
                        )}
                      </text>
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
          left={Math.max(1, Math.floor((termWidth() - formModalWidth()) / 2))}
          top={Math.max(1, Math.floor((termHeight() - Math.min(termHeight() - 2, Math.min(editVisibleRows().length, formMaxRows()) + 5)) / 2))}
          width={formModalWidth()}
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
            {truncate(`Tab/↑↓ move · Enter/→ group · ←→ toggle · Ctrl+S save · Esc${editFormView().total > formMaxRows() ? ` · ${editFormView().start + 1}-${editFormView().start + editFormView().rows.length}/${editFormView().total}` : ""}`, formInnerWidthFor(termWidth()))}
          </text>
          <text
            fg={
              toast()?.kind === "error"
                ? theme.error
                : toast()?.kind === "success"
                  ? theme.success
                  : toast()
                    ? theme.info
                    : compatNoteColor(editCompat(String(eField())))
            }
          >
            {truncate(
              toast()?.text ??
                (editCompat(String(eField()))?.reason
                  ? `${compatMarker(editCompat(String(eField())))}${editCompat(String(eField()))?.reason}`
                  : " "),
              formInnerWidth(),
            )}
          </text>
          <box flexDirection="column" gap={0} overflow="hidden">
            <For each={editFormView().rows}>{(row) => renderEditRow(row)}</For>
          </box>
          <box flexDirection="row" gap={2} justifyContent="space-between">
            <text fg={theme.dim}>{truncate("Apply on next start · data path moves when stopped", Math.max(12, formInnerWidthFor(termWidth()) - 26))}</text>
            <text fg={busy() ? theme.dim : theme.accent}>
              <strong>{busy() ? "Saving…" : "Enter / Ctrl+S save"}</strong>
            </text>
          </box>
        </box>
      </Show>

      <Show when={view() === "new"}>
        <box
          position="absolute"
          left={Math.max(1, Math.floor((termWidth() - formModalWidth()) / 2))}
          top={Math.max(1, Math.floor((termHeight() - Math.min(termHeight() - 2, Math.min(newVisibleRows().length, formMaxRows()) + 5)) / 2))}
          width={formModalWidth()}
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
            {truncate(`Tab/↑↓ move · Enter/→ group · ←→ toggle · Enter create · Esc${newFormView().total > formMaxRows() ? ` · ${newFormView().start + 1}-${newFormView().start + newFormView().rows.length}/${newFormView().total}` : ""}`, formInnerWidthFor(termWidth()))}
          </text>
          <text
            fg={
              toast()?.kind === "error"
                ? theme.error
                : toast()?.kind === "success"
                  ? theme.success
                  : toast()
                    ? theme.info
                    : compatNoteColor(newCompat(String(field())))
            }
          >
            {truncate(
              toast()?.text ??
                (newCompat(String(field()))?.reason
                  ? `${compatMarker(newCompat(String(field())))}${newCompat(String(field()))?.reason}`
                  : " "),
              formInnerWidth(),
            )}
          </text>
          <box flexDirection="column" gap={0} overflow="hidden">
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
          left={Math.max(2, Math.floor((termWidth() - runModalWidth()) / 2))}
          top={runModalTop()}
          width={runModalWidth()}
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
            {truncate(
              `${selectedBox() ? `Box: ${selectedBox()?.config.name ?? ""}` : "No sandbox selected"} · Enter run · Tab complete · ↑↓ history/hints · Esc cancel`,
              Math.max(20, runModalWidth() - 6),
            )}
          </text>
          <box flexDirection="row" gap={1}>
            <text fg={theme.accent}>$</text>
            <text fg={theme.text}>{runCommand()}</text>
            <text fg={theme.accent}>▌</text>
          </box>
          <Show
            when={runVisibleCandidates().length > 0}
            fallback={<text fg={theme.dim}>Нет совпадений · Enter — выполнить введённую команду</text>}
          >
            <box flexDirection="column" gap={0}>
              <For each={runVisibleCandidates()}>
                {(cand, i) => (
                  <box flexDirection="row" gap={1}>
                    <text fg={i() === runSelected() ? theme.accent : theme.dim}>{i() === runSelected() ? "▸" : " "}</text>
                    <text fg={i() === runSelected() ? theme.accent : cand.kind === "history" ? theme.text : theme.muted}>
                      {truncate(cand.cmd, Math.max(16, runModalWidth() - 38))}
                    </text>
                    <text fg={theme.dim}>{truncate(cand.desc, 28)}</text>
                  </box>
                )}
              </For>
            </box>
          </Show>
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

      <Show when={view() === "confirm-restart"}>
        <box
          position="absolute"
          left={Math.max(2, Math.floor((termWidth() - 62) / 2))}
          top={Math.max(2, Math.floor(termHeight() / 2) - 3)}
          width={62}
          flexDirection="column"
          border
          borderStyle="rounded"
          borderColor={theme.borderFocus}
          backgroundColor={theme.panel}
          paddingLeft={2}
          paddingRight={2}
          paddingTop={1}
          paddingBottom={1}
          title=" Restart Daemon "
          titleColor={theme.accent}
          gap={1}
        >
          <text fg={theme.text}>
            Restart <strong>sandboxd</strong> and reconnect TUI?
          </text>
          <text fg={theme.muted}>
            {(() => {
              const n = boxes().filter((b) => b.runtime.status === "running").length;
              return n > 0 ? `${n} running sandbox(es) will be stopped first.` : "No running sandboxes.";
            })()}
          </text>
          <text fg={theme.dim}>Logs and overlay data are kept.</text>
          <box flexDirection="row" gap={2}>
            <text fg={theme.accent}>
              <strong>[y]</strong> restart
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
            <For each={(() => {
              const all = logs().split("\n");
              const height = Math.max(1, termHeight() - 10);
              const off = Math.min(logScroll(), Math.max(0, all.length - height));
              return all.slice(0, Math.max(0, all.length - off)).slice(-height);
            })()}>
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
            <text fg={theme.text}>Shift+D      restart daemon (reconnect TUI)</text>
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
                <text fg={theme.dim}>No snapshots yet — press c to create one (i incremental, n native, f reflink CoW, x encrypted).</text>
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
      <text fg={theme.dim}>{truncate(props.summary, 64)}</text>
    </box>
  );
}

function compatMarker(compat?: CompatInfo): string {
  if (!compat) return "";
  if (compat.tone === "error") return "✗ ";
  if (compat.tone === "warning") return "⚠ ";
  if (compat.locked) return compat.force !== undefined ? "↳ " : "⊘ ";
  if (compat.tone === "forced") return "↳ ";
  if (compat.tone === "info") return "ℹ ";
  return "";
}

function compatNote(note: string | undefined, compat?: CompatInfo): string | undefined {
  if (!compat?.reason) return note;
  const suffix = `${compatMarker(compat)}${compat.reason}`;
  return note ? `${note} · ${suffix}` : suffix;
}

function compatLabelColor(focused: boolean, compat?: CompatInfo): string {
  if (compat?.tone === "error") return theme.error;
  if (compat?.tone === "warning") return theme.warning;
  if (compat?.locked) return focused ? theme.warning : theme.dim;
  if (compat?.tone === "forced") return theme.info;
  return focused ? theme.accent : theme.dim;
}

function compatValueColor(compat: CompatInfo | undefined, focused: boolean, normal: string): string {
  if (compat?.tone === "error") return theme.error;
  if (compat?.tone === "warning") return theme.warning;
  if (compat?.locked || compat?.force !== undefined) {
    if (focused) return compat?.force !== undefined ? theme.info : theme.warning;
    return compat?.force !== undefined ? theme.info : theme.dim;
  }
  return focused ? theme.accent : normal;
}

function compatNoteColor(compat?: CompatInfo): string {
  if (compat?.tone === "error") return theme.error;
  if (compat?.tone === "warning") return theme.warning;
  if (compat?.locked) return theme.dim;
  if (compat?.tone === "forced") return theme.info;
  return theme.dim;
}

function ToggleRow(props: {
  label: string;
  focused: boolean;
  on: boolean;
  onText?: string;
  offText?: string;
  note?: string;
  indent?: number;
  compat?: CompatInfo;
  innerWidth?: number;
}) {
  const inner = () => props.innerWidth ?? 100;
  const label = () => truncate(props.label, FORM_LABEL_WIDTH).padEnd(FORM_LABEL_WIDTH);
  const valueText = () => (props.on ? (props.onText ?? "true") : (props.offText ?? "false"));
  const note = () => {
    const full = compatNote(props.note, props.compat);
    if (!full) return "";
    const max = Math.max(6, inner() - (props.indent ?? 0) - FORM_LABEL_WIDTH - valueText().length - 6);
    return truncate(full, max);
  };
  return (
    <box flexDirection="row" gap={1} paddingLeft={props.indent ?? 0}>
      <text fg={compatLabelColor(props.focused, props.compat)}>
        {props.focused ? "▸" : " "} {label()}
      </text>
      <text fg={compatValueColor(props.compat, props.focused, props.on ? theme.success : theme.warning)}>
        {valueText()}
      </text>
      <Show when={note()}>
        <text fg={compatNoteColor(props.compat)}>{note()}</text>
      </Show>
    </box>
  );
}

function ChoiceRow(props: { label: string; value: string; focused: boolean; note?: string; indent?: number; compat?: CompatInfo; innerWidth?: number }) {
  const inner = () => props.innerWidth ?? 100;
  const label = () => truncate(props.label, FORM_LABEL_WIDTH).padEnd(FORM_LABEL_WIDTH);
  const valueText = () => `‹ ${truncate(props.value, 24)} ›`;
  const note = () => {
    const full = compatNote(props.note, props.compat);
    if (!full) return "";
    const max = Math.max(6, inner() - (props.indent ?? 0) - FORM_LABEL_WIDTH - valueText().length - 6);
    return truncate(full, max);
  };
  return (
    <box flexDirection="row" gap={1} paddingLeft={props.indent ?? 0}>
      <text fg={compatLabelColor(props.focused, props.compat)}>
        {props.focused ? "▸" : " "} {label()}
      </text>
      <text fg={compatValueColor(props.compat, props.focused, theme.text)}>{valueText()}</text>
      <Show when={note()}>
        <text fg={compatNoteColor(props.compat)}>{note()}</text>
      </Show>
    </box>
  );
}

function FormTextRow(props: { label: string; value: string; focused: boolean; placeholder?: string; note?: string; indent?: number; compat?: CompatInfo; innerWidth?: number }) {
  const inner = () => props.innerWidth ?? 100;
  const label = () => truncate(props.label, FORM_LABEL_WIDTH).padEnd(FORM_LABEL_WIDTH);
  const isPlaceholder = () => props.value.length === 0;
  const maxValue = () => Math.max(8, inner() - (props.indent ?? 0) - FORM_LABEL_WIDTH - 5);
  const displayValue = () => {
    if (isPlaceholder()) return truncate(props.placeholder ?? "", maxValue());
    return props.focused ? truncateLeft(props.value, maxValue()) : truncate(props.value, maxValue());
  };
  const note = () => {
    const full = compatNote(props.note, props.compat);
    if (!full) return "";
    const used = isPlaceholder() && props.focused ? 0 : displayValue().length;
    const max = Math.max(6, inner() - (props.indent ?? 0) - FORM_LABEL_WIDTH - used - 6);
    return truncate(full, max);
  };
  return (
    <box flexDirection="row" gap={1} paddingLeft={props.indent ?? 0}>
      <text fg={compatLabelColor(props.focused, props.compat)}>
        {props.focused ? "▸" : " "} {label()}
      </text>
      <Show
        when={!isPlaceholder() || props.focused}
        fallback={<text fg={theme.dim}>{displayValue()}</text>}
      >
        <box flexDirection="row">
          <text
            fg={
              isPlaceholder()
                ? theme.dim
                : compatValueColor(props.compat, props.focused, theme.text)
            }
          >
            {displayValue()}
          </text>
          <Show when={props.focused}>
            <text fg={props.compat?.locked ? theme.warning : theme.accent}>▌</text>
          </Show>
        </box>
      </Show>
      <Show when={note()}>
        <text fg={compatNoteColor(props.compat)}>{note()}</text>
      </Show>
    </box>
  );
}
