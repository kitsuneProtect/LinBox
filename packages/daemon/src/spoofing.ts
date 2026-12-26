import { createHash } from "node:crypto";
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import type { BoxConfig, SpoofingConfig, SpoofingTcpProfile } from "@sandbox/shared";
import {
  resolveSpoofingBrowserProfile,
  resolveSpoofingHardwarePreset,
  resolveSpoofingOsPreset,
  spoofingBrowserProfileForOs,
} from "@sandbox/shared";
import { boxPaths } from "./paths";
import { deriveNetworkIdentity } from "./netns";

export interface SpoofMount {
  source: string;
  target: string;
  /** resolved real target path (symlinks resolved, as required by bwrap) */
  realTarget: string;
}

export interface SpoofCpuModel {
  vendor: "GenuineIntel" | "AuthenticAMD";
  brand: string;
  cores: number;
  threads: number;
  mhz: number;
  family: number;
  model: number;
  stepping: number;
  cacheL2Kb: number;
  cacheL3Kb: number;
  flags: string[];
}

export interface SpoofModel {
  seed: string;
  profile: string;
  cpu: SpoofCpuModel;
  memory: {
    totalMb: number;
    swapMb: number;
    type: string;
    speedMhz: number;
    modules: number;
    manufacturer: string;
    partNumber: string;
    serial: string;
    formFactor: "DIMM" | "SODIMM";
  };
  dmi: {
    sysVendor: string;
    product: string;
    version: string;
    serial: string;
    uuid: string;
    sku: string;
    family: string;
    boardVendor: string;
    boardName: string;
    boardVersion: string;
    boardSerial: string;
    chassisVendor: string;
    chassisType: number;
    chassisSerial: string;
    biosVendor: string;
    biosVersion: string;
    biosDate: string;
    assetTag: string;
  };
  disk: {
    name: string;
    part: string;
    nvme: boolean;
    model: string;
    serial: string;
    wwn: string;
    vendor: string;
    sizeGb: number;
    sectors: number;
    rotational: boolean;
    uuid: string;
    label: string;
    partUuid: string;
  };
  gpu: {
    mode: "none" | "virtual";
    model: string;
    vendorId: string;
    deviceId: string;
    vramMb: number;
    pciAddress: string;
  };
  pci: Array<{
    address: string;
    vendorId: string;
    deviceId: string;
    classId: string;
    subsystemVendorId: string;
    subsystemDeviceId: string;
    revision: number;
    driver: string;
  }>;
  usb: Array<{
    bus: number;
    dev: number;
    idVendor: string;
    idProduct: string;
    manufacturer: string;
    product: string;
    serial: string;
  }>;
  network: {
    applicable: boolean;
    iface: string;
    type: "ethernet" | "wifi";
    speedMb: number;
    mtu: number;
    mac: string;
    ip: string;
    ipWithPrefix: string;
    gateway: string;
  };
  monitor: {
    make: string;
    model: string;
    serial: string;
    widthMm: number;
    heightMm: number;
    width: number;
    height: number;
    refresh: number;
    scale: number;
  };
  input: { keyboard: string; mouse: string };
  audio: { card: string; cardId: string; sink: string; source: string; driver: string };
  os: {
    sysname: string;
    release: string;
    version: string;
    osName: string;
    osVersion: string;
    osId: string;
    osCodename: string;
    osVersionId?: string;
    osIdLike?: string;
    homeUrl: string;
    supportUrl?: string;
    bugReportUrl?: string;
    privacyUrl?: string;
    build: string;
    procPrefix: string;
    fsType: string;
    timezone: string;
    locale: string;
    desktop: string;
    bootId: string;
    uptimeSec: number;
  };
  sensors: {
    batteryPresent: boolean;
    batteryModel: string;
    batterySerial: string;
    batteryManufacturer: string;
    batteryCapacity: number;
    batteryPercent: number;
    batteryStatus: string;
    acOnline: boolean;
    tempC: number;
  };
  tcp: {
    profile: SpoofingTcpProfile;
    ttl: number;
    mss: number;
    timestamps: boolean;
    sack: boolean;
    windowScaling: boolean;
    ecn: number;
    /** SO_RCVBUF applied on managed-relay upstream sockets (KB) */
    windowKb: number;
  };
}

export interface SpoofPaths {
  root: string;
  model: SpoofModel;
  mounts: SpoofMount[];
  files: Record<string, string>;
}

const HEX = "0123456789abcdef";

function digest(seed: string, label: string): Buffer {
  return createHash("sha256").update(`sandbox-spoof-v1:${seed}:${label}`).digest();
}

function hex(seed: string, label: string, bytes: number): string {
  return digest(seed, label).subarray(0, bytes).toString("hex");
}

function pick<T>(seed: string, label: string, values: readonly T[]): T {
  const b = digest(seed, label);
  return values[b.readUInt32BE(0) % values.length];
}

function range(seed: string, label: string, min: number, max: number): number {
  const b = digest(seed, label);
  return min + (b.readUInt32BE(0) % Math.max(1, max - min + 1));
}

function uuidFrom(seed: string, label: string): string {
  const h = hex(seed, label, 16).split("");
  h[12] = "4";
  h[16] = HEX[(parseInt(h[16], 16) & 0x3) | 0x8];
  const s = h.join("");
  return `${s.slice(0, 8)}-${s.slice(8, 12)}-${s.slice(12, 16)}-${s.slice(16, 20)}-${s.slice(20, 32)}`;
}

function serialFrom(seed: string, label: string, len = 10): string {
  const alphabet = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ";
  const bytes = digest(seed, label);
  let out = "";
  for (let i = 0; i < len; i++) out += alphabet[bytes[i % bytes.length] % alphabet.length];
  return out;
}

function macFrom(seed: string, label: string): string {
  const b = digest(seed, label);
  const bytes = [0x02, 0x42, 0x0a, 0x00, b[0], b[1]];
  return bytes.map((v) => v.toString(16).padStart(2, "0")).join(":");
}

export function effectiveSpoofSeed(config: BoxConfig): string {
  const raw = config.spoofing?.seed?.trim();
  if (raw) return raw;
  return createHash("sha256").update(`sandbox-spoof-fallback:${config.name}`).digest("hex").slice(0, 32);
}

const CPU_CATALOG: ReadonlyArray<{
  vendor: "GenuineIntel" | "AuthenticAMD";
  brand: string;
  family: number;
  model: number;
  stepping: number;
  mhz: number;
  l2Kb: number;
  l3Kb: number;
}> = [
  { vendor: "GenuineIntel", brand: "Intel(R) Core(TM) i5-10400 CPU @ 2.90GHz", family: 6, model: 165, stepping: 3, mhz: 2904, l2Kb: 256, l3Kb: 12288 },
  { vendor: "GenuineIntel", brand: "Intel(R) Core(TM) i7-10700 CPU @ 2.90GHz", family: 6, model: 165, stepping: 5, mhz: 2904, l2Kb: 256, l3Kb: 16384 },
  { vendor: "GenuineIntel", brand: "Intel(R) Core(TM) i5-12400 CPU @ 2.50GHz", family: 6, model: 151, stepping: 5, mhz: 2500, l2Kb: 1280, l3Kb: 18432 },
  { vendor: "GenuineIntel", brand: "Intel(R) Core(TM) i7-12700 CPU @ 2.10GHz", family: 6, model: 151, stepping: 2, mhz: 2100, l2Kb: 1280, l3Kb: 25600 },
  { vendor: "AuthenticAMD", brand: "AMD Ryzen 5 5600 6-Core Processor", family: 25, model: 33, stepping: 0, mhz: 3500, l2Kb: 512, l3Kb: 32768 },
  { vendor: "AuthenticAMD", brand: "AMD Ryzen 7 5800X 8-Core Processor", family: 25, model: 33, stepping: 0, mhz: 3800, l2Kb: 512, l3Kb: 32768 },
  { vendor: "AuthenticAMD", brand: "AMD Ryzen 5 7600 6-Core Processor", family: 25, model: 97, stepping: 2, mhz: 3800, l2Kb: 1024, l3Kb: 32768 },
];

const CPU_CATALOG_EXTRA: typeof CPU_CATALOG = [
  { vendor: "GenuineIntel", brand: "Intel(R) Core(TM) i3-10100 CPU @ 3.60GHz", family: 6, model: 165, stepping: 3, mhz: 3600, l2Kb: 256, l3Kb: 6144 },
  { vendor: "GenuineIntel", brand: "Intel(R) Core(TM) i5-1240P", family: 6, model: 154, stepping: 3, mhz: 1700, l2Kb: 1280, l3Kb: 12288 },
  { vendor: "GenuineIntel", brand: "Intel(R) Core(TM) i7-1260P", family: 6, model: 154, stepping: 3, mhz: 2100, l2Kb: 1280, l3Kb: 18432 },
  { vendor: "GenuineIntel", brand: "Intel(R) Core(TM) i7-1355U", family: 6, model: 186, stepping: 3, mhz: 1700, l2Kb: 2048, l3Kb: 12288 },
  { vendor: "GenuineIntel", brand: "Intel(R) Core(TM) i7-1165G7 @ 2.80GHz", family: 6, model: 140, stepping: 1, mhz: 2800, l2Kb: 1280, l3Kb: 12288 },
  { vendor: "GenuineIntel", brand: "Intel(R) Core(TM) i7-13700K", family: 6, model: 183, stepping: 1, mhz: 3400, l2Kb: 2048, l3Kb: 30720 },
  { vendor: "GenuineIntel", brand: "Intel(R) Core(TM) i9-13900K", family: 6, model: 183, stepping: 1, mhz: 3000, l2Kb: 2048, l3Kb: 36864 },
  { vendor: "AuthenticAMD", brand: "AMD Ryzen 3 3200G with Radeon Vega Graphics", family: 23, model: 24, stepping: 1, mhz: 3600, l2Kb: 512, l3Kb: 4096 },
  { vendor: "AuthenticAMD", brand: "AMD Ryzen 5 5625U with Radeon Graphics", family: 25, model: 80, stepping: 0, mhz: 2300, l2Kb: 512, l3Kb: 16384 },
  { vendor: "AuthenticAMD", brand: "AMD Ryzen 7 5800U 8-Core Processor", family: 25, model: 80, stepping: 0, mhz: 1900, l2Kb: 512, l3Kb: 16384 },
  { vendor: "AuthenticAMD", brand: "AMD Ryzen 7 5800X3D 8-Core Processor", family: 25, model: 33, stepping: 2, mhz: 3400, l2Kb: 512, l3Kb: 98304 },
  { vendor: "AuthenticAMD", brand: "AMD Ryzen 7 7800X3D 8-Core Processor", family: 25, model: 97, stepping: 2, mhz: 4200, l2Kb: 1024, l3Kb: 98304 },
  { vendor: "AuthenticAMD", brand: "AMD Ryzen 7 7840U w/ Radeon 780M Graphics", family: 25, model: 116, stepping: 1, mhz: 3300, l2Kb: 1024, l3Kb: 16384 },
  { vendor: "AuthenticAMD", brand: "AMD Ryzen 9 5950X 16-Core Processor", family: 25, model: 33, stepping: 0, mhz: 3400, l2Kb: 512, l3Kb: 65536 },
  { vendor: "AuthenticAMD", brand: "AMD Ryzen 9 7950X 16-Core Processor", family: 25, model: 97, stepping: 2, mhz: 4500, l2Kb: 1024, l3Kb: 65536 },
];
const CPU_CATALOG_ALL: typeof CPU_CATALOG = [...CPU_CATALOG, ...CPU_CATALOG_EXTRA];

const DMI_CATALOG = [
  { sysVendor: "Dell Inc.", product: "OptiPlex 7090", boardVendor: "Dell Inc.", boardName: "0K3J1V", biosVendor: "Dell Inc.", chassisVendor: "Dell Inc." },
  { sysVendor: "LENOVO", product: "ThinkCentre M70q Gen 3", boardVendor: "LENOVO", boardName: "32T1", biosVendor: "LENOVO", chassisVendor: "LENOVO" },
  { sysVendor: "HP", product: "EliteDesk 800 G6 Desktop Mini PC", boardVendor: "HP", boardName: "87C4", biosVendor: "HP", chassisVendor: "HP" },
  { sysVendor: "ASUS", product: "System Product Name", boardVendor: "ASUSTeK COMPUTER INC.", boardName: "PRIME B560M-A", biosVendor: "American Megatrends Inc.", chassisVendor: "Default string" },
];

const LAPTOP_CATALOG = [
  { sysVendor: "Dell Inc.", product: "Latitude 5420", boardVendor: "Dell Inc.", boardName: "0H2X3V", biosVendor: "Dell Inc.", chassisVendor: "Dell Inc." },
  { sysVendor: "LENOVO", product: "ThinkPad T14 Gen 2i", boardVendor: "LENOVO", boardName: "20W0S0P800", biosVendor: "LENOVO", chassisVendor: "LENOVO" },
  { sysVendor: "HP", product: "EliteBook 840 G8 Notebook PC", boardVendor: "HP", boardName: "8800", biosVendor: "HP", chassisVendor: "HP" },
  { sysVendor: "ASUS", product: "ZenBook UX425EA", boardVendor: "ASUSTeK COMPUTER INC.", boardName: "UX425EA", biosVendor: "ASUSTeK COMPUTER INC.", chassisVendor: "ASUSTeK COMPUTER INC." },
];

const DISK_MODELS = [
  { model: "Samsung SSD 980 PRO 500GB", vendor: "Samsung", sizeGb: 500, rotational: false, nvme: true },
  { model: "WDC PC SN730 SDBPNTY-512G-1001", vendor: "WDC", sizeGb: 512, rotational: false, nvme: true },
  { model: "CT1000MX500SSD1", vendor: "Crucial", sizeGb: 1000, rotational: false, nvme: false },
  { model: "ST2000DM008-2FR102", vendor: "Seagate", sizeGb: 2000, rotational: true, nvme: false },
];

const GPU_CATALOG = [
  { model: "Intel(R) UHD Graphics 630", vendorId: "8086", deviceId: "3e92", vramMb: 1024 },
  { model: "Intel(R) UHD Graphics 770", vendorId: "8086", deviceId: "4680", vramMb: 2048 },
  { model: "AMD Radeon RX 6600", vendorId: "1002", deviceId: "73ff", vramMb: 8192 },
  { model: "NVIDIA GeForce GTX 1650", vendorId: "10de", deviceId: "1f82", vramMb: 4096 },
];

const MONITOR_CATALOG = [
  { make: "Dell Inc.", model: "DELL P2419H", width: 1920, height: 1080, widthMm: 527, heightMm: 296, refresh: 60 },
  { make: "LG Electronics", model: "LG 27UL500", width: 3840, height: 2160, widthMm: 597, heightMm: 336, refresh: 60 },
  { make: "ASUSTeK Computer Inc.", model: "ASUS VG27AQ", width: 2560, height: 1440, widthMm: 596, heightMm: 336, refresh: 165 },
  { make: "AOC", model: "AOC 24G2W1G4", width: 1920, height: 1080, widthMm: 527, heightMm: 296, refresh: 144 },
];

const KEYBOARDS = [
  "AT Translated Set 2 keyboard",
  "Dell KB216 Wired Keyboard",
  "Logitech K120 Keyboard",
  "Lenovo Calliope Keyboard",
];

const MICE = [
  "Logitech USB Optical Mouse",
  "Dell MS116 USB Optical Mouse",
  "Primax Electronics Ltd Dell MS116 Optical Mouse",
  "Microsoft Basic Optical Mouse",
];

const OS_CATALOG = [
  {
    sysname: "Linux",
    osName: "Ubuntu",
    osVersion: "24.04.1 LTS",
    osId: "ubuntu",
    osCodename: "noble",
    osVersionId: "24.04",
    osIdLike: "debian",
    homeUrl: "https://www.ubuntu.com/",
    supportUrl: "https://help.ubuntu.com/",
    bugReportUrl: "https://bugs.launchpad.net/ubuntu/",
    privacyUrl: "https://www.ubuntu.com/legal/terms-and-policies/privacy-policy",
    release: "6.8.0-51-generic",
    version: "#52-Ubuntu SMP PREEMPT_DYNAMIC Mon Oct 14 13:42:15 UTC 2024",
    build: "(buildd@lcy02-amd64-080) (gcc (Ubuntu 13.2.0-23ubuntu4) 13.2.0, GNU ld (GNU Binutils for Ubuntu) 2.42)",
    desktop: "GNOME",
  },
  {
    sysname: "Linux",
    osName: "Ubuntu",
    osVersion: "22.04.5 LTS",
    osId: "ubuntu",
    osCodename: "jammy",
    osVersionId: "22.04",
    osIdLike: "debian",
    homeUrl: "https://www.ubuntu.com/",
    supportUrl: "https://help.ubuntu.com/",
    bugReportUrl: "https://bugs.launchpad.net/ubuntu/",
    privacyUrl: "https://www.ubuntu.com/legal/terms-and-policies/privacy-policy",
    release: "5.15.0-125-generic",
    version: "#135-Ubuntu SMP Fri Sep 27 13:42:21 UTC 2024",
    build: "(buildd@lcy02-amd64-080) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38)",
    desktop: "GNOME",
  },
  {
    sysname: "Linux",
    osName: "Debian GNU/Linux",
    osVersion: "12 (bookworm)",
    osId: "debian",
    osCodename: "bookworm",
    osVersionId: "12",
    homeUrl: "https://www.debian.org/",
    supportUrl: "https://www.debian.org/support",
    bugReportUrl: "https://bugs.debian.org/",
    release: "6.1.0-28-amd64",
    version: "#1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1 (2024-11-22)",
    build: "(buildd@lcy02-amd64-080) (gcc (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40)",
    desktop: "GNOME",
  },
  {
    sysname: "Linux",
    osName: "Fedora Linux",
    osVersion: "41 (Workstation Edition)",
    osId: "fedora",
    osCodename: "Forty One",
    osVersionId: "41",
    osIdLike: "rhel fedora",
    homeUrl: "https://fedoraproject.org/",
    supportUrl: "https://fedoraproject.org/wiki/Support",
    bugReportUrl: "https://bugzilla.redhat.com/",
    privacyUrl: "https://fedoraproject.org/wiki/Legal:PrivacyPolicy",
    release: "6.11.10-300.fc41.x86_64",
    version: "#1 SMP PREEMPT_DYNAMIC Fri Nov 22 18:04:11 UTC 2024",
    build: "(mockbuild@bkernel01.iad2.fedoraproject.org) (gcc (GCC) 14.2.1 20240912 (Red Hat 14.2.1-3), GNU ld version 2.43.1-2.fc41)",
    desktop: "GNOME",
  },
];

const TCP_PROFILES: Record<SpoofingTcpProfile, { ttl: number; mss: number; timestamps: boolean; sack: boolean; windowScaling: boolean; ecn: number; windowKb: number }> = {
  linux: { ttl: 64, mss: 1460, timestamps: true, sack: true, windowScaling: true, ecn: 2, windowKb: 128 },
  windows: { ttl: 128, mss: 1460, timestamps: false, sack: true, windowScaling: true, ecn: 2, windowKb: 64 },
  macos: { ttl: 64, mss: 1460, timestamps: true, sack: true, windowScaling: true, ecn: 2, windowKb: 128 },
};

export function buildSpoofModel(config: BoxConfig): SpoofModel {
  const sp = config.spoofing;
  const seed = effectiveSpoofSeed(config);
  const hwPreset = resolveSpoofingHardwarePreset(sp.hardwarePreset);
  const laptop = hwPreset ? hwPreset.profile === "generic-laptop" : sp.profile === "generic-laptop";

  const cpuPick = pick(seed, "cpu/catalog", CPU_CATALOG);
  const hwCpu = hwPreset?.cpu.length ? pick(seed, "hw/cpu", hwPreset.cpu) : undefined;
  const maxCores = Math.max(1, Math.min(64, Math.floor(coresHost() / 1)));
  const defaultCores = Math.min(maxCores, hwCpu?.cores ?? (laptop ? pick(seed, "cpu/cores", [4, 6, 8]) : pick(seed, "cpu/cores", [4, 6, 8, 12])));
  const cores = Math.max(1, sp.cpu.cores ?? defaultCores);
  const defaultThreads = hwCpu?.threads ?? (pick(seed, "cpu/ht", [true, true, false]) ? cores * 2 : cores);
  const threads = Math.max(cores, sp.cpu.threads ?? defaultThreads);
  const vendor =
    sp.cpu.vendor === "AuthenticAMD" || sp.cpu.vendor === "GenuineIntel"
      ? sp.cpu.vendor
      : hwCpu?.vendor ?? cpuPick.vendor;
  const catalog = CPU_CATALOG_ALL.filter((c) => c.vendor === vendor);
  const cpuInfo =
    (hwCpu ? catalog.find((c) => c.brand === hwCpu.brand) : undefined) ??
    catalog[range(seed, "cpu/model", 0, catalog.length - 1)];
  const brand = sp.cpu.brand ?? hwCpu?.brand ?? cpuInfo.brand;
  const mhz = sp.cpu.mhz ?? hwCpu?.mhz ?? cpuInfo.mhz;
  const cpu: SpoofCpuModel = {
    vendor,
    brand,
    cores,
    threads,
    mhz,
    family: cpuInfo.family,
    model: cpuInfo.model,
    stepping: cpuInfo.stepping,
    cacheL2Kb: cpuInfo.l2Kb,
    cacheL3Kb: cpuInfo.l3Kb,
    flags: [
      "fpu", "vme", "de", "pse", "tsc", "msr", "pae", "mce", "cx8", "apic", "sep", "mtrr", "pge", "mca", "cmov",
      "pat", "pse36", "clflush", "mmx", "fxsr", "sse", "sse2", "ss", "ht", "syscall", "nx", "pdpe1gb", "rdtscp",
      "lm", "constant_tsc", "rep_good", "nopl", "xtopology", "cpuid", "pni", "pclmulqdq", "ssse3", "fma", "cx16",
      "pcid", "sse4_1", "sse4_2", "x2apic", "movbe", "popcnt", "aes", "xsave", "avx", "f16c", "rdrand", "lahf_lm",
      "abm", "3dnowprefetch", "invpcid", "avx2", "smep", "smap", "xsaveopt", "arat", "md_clear",
    ],
  };

  const hwMem = hwPreset?.memory.length ? pick(seed, "hw/memory", hwPreset.memory) : undefined;
  const memoryMb = sp.memory.totalMb ?? hwMem?.totalMb ?? pick(seed, "memory/total", laptop ? [8192, 16384, 32768] : [8192, 16384, 32768, 65536]);
  const swapMb = laptop ? 2048 : 0;
  const memoryType = (sp.memory.type ?? hwMem?.type ?? pick(seed, "memory/type", ["DDR4", "DDR5"])).toUpperCase();
  const memorySpeed = sp.memory.speedMhz ?? hwMem?.speedMhz ?? (memoryType === "DDR5" ? pick(seed, "memory/speed", [4800, 5200, 5600]) : memoryType === "DDR3" ? pick(seed, "memory/speed", [1333, 1600]) : pick(seed, "memory/speed", [2666, 3200]));
  const memoryModules = sp.memory.modules ?? hwMem?.modules ?? (laptop ? 2 : pick(seed, "memory/modules", [2, 2, 4]));
  const memoryManufacturer = sp.memory.manufacturer ?? pick(seed, "memory/vendor", ["Samsung", "SK Hynix", "Micron Technology", "Kingston"]);
  const memoryPart = sp.memory.partNumber ?? `${memoryManufacturer.split(/\s+/)[0].slice(0, 2).toUpperCase()}${range(seed, "memory/part1", 1000, 9999)}${serialFrom(seed, "memory/part", 4)}`;
  const memorySerial = sp.memory.serial ?? serialFrom(seed, "memory/serial", 8);
  const memoryForm = sp.memory.formFactor ?? hwMem?.formFactor ?? (laptop ? "SODIMM" : "DIMM");

  const hwDmi = hwPreset?.dmi.length ? pick(seed, "hw/dmi", hwPreset.dmi) : undefined;
  const dmiCat = hwDmi ?? (laptop ? pick(seed, "dmi/catalog", LAPTOP_CATALOG) : pick(seed, "dmi/catalog", DMI_CATALOG));
  const dmiChassisVendor = "chassisVendor" in dmiCat && dmiCat.chassisVendor ? dmiCat.chassisVendor : dmiCat.sysVendor;
  const serial = sp.dmi.serial ?? serialFrom(seed, "dmi/serial", 7);
  const dmi = {
    sysVendor: sp.dmi.sysVendor ?? dmiCat.sysVendor,
    product: sp.dmi.product ?? dmiCat.product,
    version: sp.dmi.serial ? sp.dmi.product ?? dmiCat.product : dmiCat.product,
    serial,
    uuid: sp.dmi.uuid ?? uuidFrom(seed, "dmi/uuid"),
    sku: serialFrom(seed, "dmi/sku", 6),
    family: hwDmi?.family ?? (laptop ? "Latitude" : "OptiPlex"),
    boardVendor: sp.dmi.boardVendor ?? dmiCat.boardVendor,
    boardName: sp.dmi.boardName ?? dmiCat.boardName,
    boardVersion: "A00",
    boardSerial: sp.dmi.boardSerial ?? `/7${serialFrom(seed, "dmi/board", 8)}/CN${serialFrom(seed, "dmi/board2", 6)}`,
    chassisVendor: dmiChassisVendor,
    chassisType: sp.dmi.chassisType ?? (laptop ? 10 : 3),
    chassisSerial: serial,
    biosVendor: sp.dmi.biosVendor ?? dmiCat.biosVendor,
    biosVersion: sp.dmi.biosVersion ?? `${range(seed, "bios/major", 1, 2)}.${range(seed, "bios/minor", 0, 20)}.${range(seed, "bios/patch", 0, 9)}`,
    biosDate: sp.dmi.biosDate ?? pick(seed, "bios/date", ["06/12/2023", "03/14/2024", "11/08/2024", "01/23/2025"]),
    assetTag: serialFrom(seed, "dmi/asset", 8),
  };

  const hwDisk = hwPreset?.disks.length ? pick(seed, "hw/disk", hwPreset.disks) : undefined;
  const diskPick = hwDisk ?? pick(seed, "disk/catalog", DISK_MODELS);
  const sizeGb = sp.disks.sizeGb ?? diskPick.sizeGb;
  const sectors = Math.floor((sizeGb * 1024 * 1024 * 1024) / 512);
  const diskSerial = sp.disks.serial ?? (diskPick.nvme ? `S${serialFrom(seed, "disk/serial", 15)}` : `W${serialFrom(seed, "disk/serial", 15)}`);
  const wwn = sp.disks.wwn ?? `5002538${hex(seed, "disk/wwn", 4)}`;
  const disk = {
    name: diskPick.nvme ? "nvme0n1" : "sda",
    part: diskPick.nvme ? "nvme0n1p1" : "sda1",
    nvme: diskPick.nvme,
    model: sp.disks.model ?? diskPick.model,
    serial: diskSerial,
    wwn,
    vendor: diskPick.vendor,
    sizeGb,
    sectors,
    rotational: sp.disks.rotational ?? diskPick.rotational,
    uuid: sp.disks.volumeUuid ?? uuidFrom(seed, "disk/uuid"),
    label: sp.disks.volumeLabel ?? (laptop ? "ubuntu--vg-ubuntu--lv" : "System"),
    partUuid: uuidFrom(seed, "disk/partuuid"),
  };

  const hwGpu = hwPreset?.gpu.length ? pick(seed, "hw/gpu", hwPreset.gpu) : undefined;
  const gpuPick = hwGpu ?? pick(seed, "gpu/catalog", GPU_CATALOG);
  const gpu = {
    mode: sp.gpu.mode,
    model: sp.gpu.model ?? gpuPick.model,
    vendorId: (sp.gpu.vendorId ?? gpuPick.vendorId).toLowerCase().replace(/^0x/, "").padStart(4, "0"),
    deviceId: (sp.gpu.deviceId ?? gpuPick.deviceId).toLowerCase().replace(/^0x/, "").padStart(4, "0"),
    vramMb: sp.gpu.vramMb ?? gpuPick.vramMb,
    pciAddress: "0000:00:02.0",
  };

  const identity = deriveNetworkIdentity(config.name, config.network, "pasta");
  const iface =
    sp.network.iface ??
    (config.network.mode === "managed" && config.network.backend === "slirp4netns" ? "tap0" : "eth0");
  const networkApplicable =
    config.network.mode === "managed" ||
    (config.isolation?.backend === "microvm" && config.network.mode !== "isolated");
  const network = {
    applicable: networkApplicable,
    iface,
    type: sp.network.type,
    speedMb: sp.network.speedMb ?? pick(seed, "net/speed", [1000, 1000, 2500]),
    mtu: sp.network.mtu ?? 1500,
    mac: identity.mac,
    ip: identity.ip,
    ipWithPrefix: identity.ipWithPrefix,
    gateway: identity.gateway,
  };

  const hwMonitor = hwPreset?.monitors.length ? pick(seed, "hw/monitor", hwPreset.monitors) : undefined;
  const monitorPick = hwMonitor ?? pick(seed, "monitor/catalog", MONITOR_CATALOG);
  const monitor = {
    make: sp.monitors.make ?? monitorPick.make,
    model: sp.monitors.model ?? monitorPick.model,
    serial: sp.monitors.serial ?? serialFrom(seed, "monitor/serial", 10),
    widthMm: sp.monitors.widthMm ?? monitorPick.widthMm,
    heightMm: sp.monitors.heightMm ?? monitorPick.heightMm,
    width: sp.monitors.width ?? monitorPick.width,
    height: sp.monitors.height ?? monitorPick.height,
    refresh: sp.monitors.refresh ?? monitorPick.refresh,
    scale: sp.monitors.scale ?? 1,
  };

  const input = {
    keyboard: sp.input.keyboard ?? hwPreset?.keyboard ?? pick(seed, "input/keyboard", KEYBOARDS),
    mouse: sp.input.mouse ?? hwPreset?.mouse ?? pick(seed, "input/mouse", MICE),
  };

  const audioCard =
    sp.audio.card ??
    hwPreset?.audioCard ??
    pick(seed, "audio/card", ["HDA Intel PCH", "HDA Intel Alder Lake PCH-P High Definition Audio Controller", "HDA ATI HDMI"]);
  const audio = {
    card: audioCard,
    cardId: sp.audio.card || hwPreset?.audioCard ? audioCard.slice(0, 12) : "PCH",
    sink: "Built-in Audio Analog Stereo",
    source: "Built-in Audio Analog Stereo",
    driver: "snd_hda_intel",
  };

  const osPreset = resolveSpoofingOsPreset(sp.os.preset);
  const osPick = pick(seed, "os/catalog", OS_CATALOG);
  const osBase = osPreset ?? osPick;
  const osName = sp.os.osName ?? osBase.osName;
  const osVersion = sp.os.osVersion ?? osBase.osVersion;
  const osId = sp.os.osId ?? osBase.osId;
  const osMeta =
    osPreset ??
    OS_CATALOG.find((e) => e.osId === osId && e.osVersion === osVersion) ??
    resolveSpoofingOsPreset(osId) ??
    osPick;
  const osCodename = osMeta.osCodename ?? "";
  const osVersionId =
    osMeta.osVersion === osVersion
      ? osMeta.osVersionId ?? /\d+(?:\.\d+)?/.exec(osVersion)?.[0]
      : /\d+(?:\.\d+)?/.exec(osVersion)?.[0] ?? osMeta.osVersionId;
  const osIdLike =
    osMeta.osIdLike ??
    (osId === "ubuntu" ? "debian" : osId === "fedora" ? "rhel fedora" : "");
  const os = {
    sysname: sp.os.sysname ?? osBase.sysname ?? "Linux",
    release: sp.os.release ?? osBase.release,
    version: sp.os.version ?? osBase.version,
    osName,
    osVersion,
    osId,
    osCodename,
    osVersionId,
    osIdLike,
    homeUrl:
      osMeta.homeUrl ??
      `https://www.${osId === "ubuntu" ? "ubuntu.com" : osId === "debian" ? "debian.org" : osId === "fedora" ? "fedoraproject.org" : "example.org"}/`,
    supportUrl: osMeta.supportUrl,
    bugReportUrl: osMeta.bugReportUrl,
    privacyUrl: osMeta.privacyUrl,
    build: osMeta.build ?? "(buildd@localhost) (gcc (GCC) 13.2.0, GNU ld (GNU Binutils) 2.42)",
    procPrefix: (osMeta as { procPrefix?: string }).procPrefix ?? "Linux version",
    fsType: osId === "windows" ? "ntfs" : "ext4",
    timezone: sp.os.timezone ?? "UTC",
    locale: sp.os.locale ?? osPreset?.locale ?? "C.UTF-8",
    desktop: sp.os.desktop ?? osMeta.desktop ?? "GNOME",
    bootId: uuidFrom(seed, "os/boot-id"),
    uptimeSec: 3600 + (digest(seed, "os/uptime").readUInt32BE(0) % 172800),
  };

  const batteryPresent = sp.sensors.battery ?? (hwPreset ? hwPreset.battery : laptop);
  const sensors = {
    batteryPresent,
    batteryModel: sp.sensors.model ?? "DELL 5R9F41B",
    batterySerial: sp.sensors.serial ?? serialFrom(seed, "battery/serial", 8),
    batteryManufacturer: "SMP",
    batteryCapacity: sp.sensors.capacity ?? range(seed, "battery/capacity", 42000, 68000),
    batteryPercent: 55 + (digest(seed, "battery/percent").readUInt16BE(0) % 41),
    batteryStatus: "Discharging",
    acOnline: false,
    tempC: range(seed, "sensors/temp", 38, 52),
  };

  const baseTcp = TCP_PROFILES[sp.tcp.profile] ?? TCP_PROFILES.linux;
  const tcp = {
    profile: sp.tcp.profile,
    ttl: sp.tcp.ttl ?? baseTcp.ttl,
    mss: sp.tcp.mss ?? baseTcp.mss,
    timestamps: sp.tcp.timestamps ?? baseTcp.timestamps,
    sack: sp.tcp.sack ?? baseTcp.sack,
    windowScaling: baseTcp.windowScaling,
    ecn: baseTcp.ecn,
    windowKb: baseTcp.windowKb,
  };

  const pci: SpoofModel["pci"] = [
    { address: "0000:00:00.0", vendorId: "8086", deviceId: "9b33", classId: "060000", subsystemVendorId: "8086", subsystemDeviceId: "7270", revision: 5, driver: "" },
    { address: gpu.pciAddress, vendorId: gpu.vendorId, deviceId: gpu.deviceId, classId: "030000", subsystemVendorId: "8086", subsystemDeviceId: "2212", revision: 1, driver: gpu.vendorId === "10de" ? "nouveau" : gpu.vendorId === "1002" ? "amdgpu" : "i915" },
    { address: "0000:00:1f.0", vendorId: "8086", deviceId: "4387", classId: "060100", subsystemVendorId: "8086", subsystemDeviceId: "7270", revision: 2, driver: "" },
    { address: "0000:00:1f.3", vendorId: "8086", deviceId: "a0c8", classId: "040300", subsystemVendorId: "8086", subsystemDeviceId: "7270", revision: 1, driver: "snd_hda_intel" },
    { address: disk.nvme ? "0000:01:00.0" : "0000:00:17.0", vendorId: "8086", deviceId: disk.nvme ? "f1a6" : "a0d3", classId: disk.nvme ? "010802" : "010601", subsystemVendorId: "8086", subsystemDeviceId: "7270", revision: 0, driver: disk.nvme ? "nvme" : "ahci" },
    { address: "0000:00:1f.6", vendorId: "8086", deviceId: "15bc", classId: "020000", subsystemVendorId: "8086", subsystemDeviceId: "7270", revision: 0, driver: "e1000e" },
  ];
  if (sp.gpu.mode === "none") pci.splice(1, 1);

  const usb = [
    { bus: 1, dev: 1, idVendor: "1d6b", idProduct: "0002", manufacturer: "Linux Foundation", product: "xHCI Host Controller", serial: "0000:00:14.0" },
    { bus: 2, dev: 1, idVendor: "1d6b", idProduct: "0003", manufacturer: "Linux Foundation", product: "xHCI Host Controller", serial: "0000:00:14.0" },
    { bus: 1, dev: 2, idVendor: "413c", idProduct: "2113", manufacturer: "Dell", product: "Dell KB216 Wired Keyboard", serial: serialFrom(seed, "usb/kbd", 8) },
  ];

  return {
    seed,
    profile: sp.profile,
    cpu,
    memory: {
      totalMb: memoryMb,
      swapMb,
      type: memoryType,
      speedMhz: memorySpeed,
      modules: memoryModules,
      manufacturer: memoryManufacturer,
      partNumber: memoryPart,
      serial: memorySerial,
      formFactor: memoryForm,
    },
    dmi,
    disk,
    gpu,
    pci,
    usb,
    network,
    monitor,
    input,
    audio,
    os,
    sensors,
    tcp,
  };
}

function coresHost(): number {
  try {
    return Math.max(1, typeof os.availableParallelism === "function" ? os.availableParallelism() : os.cpus().length);
  } catch {
    return 4;
  }
}

/* ------------------------------------------------------------------ */
/* SMBIOS tables                                                       */
/* ------------------------------------------------------------------ */

function smbiosStructure(type: number, handle: number, body: Buffer, strings: string[]): Buffer {
  const header = Buffer.alloc(4);
  header[0] = type;
  header[1] = 4 + body.length;
  header.writeUInt16LE(handle, 2);
  const strBuf = strings.length
    ? Buffer.from(strings.join("\0") + "\0\0", "utf8")
    : Buffer.from([0, 0]);
  return Buffer.concat([header, body, strBuf]);
}

function buildSmbiosTables(model: SpoofModel): { entry: Buffer; table: Buffer } {
  const s = (v: string) => v.slice(0, 64);
  const chunks: Buffer[] = [];
  let maxSize = 0;

  // Type 0: BIOS
  {
    const strings = [s(model.dmi.biosVendor), s(model.dmi.biosVersion), s(model.dmi.biosDate)];
    const body = Buffer.alloc(0x12);
    body[0] = 1; body[1] = 2; body.writeUInt16LE(0xf000, 2); body[4] = 3; body[5] = 0x10;
    body.writeBigUInt64LE(0n, 6);
    body[0x0e] = 0x01; body[0x0f] = 0x02; // BIOS characteristics extension bytes
    chunks.push(smbiosStructure(0, 0x0000, body, strings));
  }
  // Type 1: System
  {
    const strings = [s(model.dmi.sysVendor), s(model.dmi.product), s(model.dmi.version), s(model.dmi.serial), s(model.dmi.sku), s(model.dmi.family)];
    const body = Buffer.alloc(0x1b);
    body[0] = 1; body[1] = 2; body[2] = 3; body[3] = 4;
    const rawUuid = Buffer.from(model.dmi.uuid.replace(/-/g, ""), "hex");
    const uuid = Buffer.alloc(16);
    if (rawUuid.length === 16) {
      // SMBIOS stores the first three UUID fields little-endian; tools print the canonical form.
      uuid[0] = rawUuid[3]; uuid[1] = rawUuid[2]; uuid[2] = rawUuid[1]; uuid[3] = rawUuid[0];
      uuid[4] = rawUuid[5]; uuid[5] = rawUuid[4];
      uuid[6] = rawUuid[7]; uuid[7] = rawUuid[6];
      rawUuid.copy(uuid, 8, 8, 16);
    }
    uuid.copy(body, 4, 0, 16);
    body[0x14] = 6; // wake-up type: power switch
    body[0x15] = 5; body[0x16] = 6;
    chunks.push(smbiosStructure(1, 0x0100, body, strings));
  }
  // Type 2: Baseboard
  {
    const strings = [s(model.dmi.boardVendor), s(model.dmi.boardName), s(model.dmi.boardVersion), s(model.dmi.boardSerial), s(model.dmi.assetTag), "Default string"];
    const body = Buffer.alloc(0x0f);
    body[0] = 1; body[1] = 2; body[2] = 3; body[3] = 4; body[4] = 5; body[5] = 0x09;
    body[6] = 6; body.writeUInt16LE(0x0300, 7); body[9] = 0x0a; body[0x0a] = 0;
    chunks.push(smbiosStructure(2, 0x0200, body, strings));
  }
  // Type 3: Chassis
  {
    const strings = [s(model.dmi.chassisVendor), s(model.dmi.version), s(model.dmi.chassisSerial), s(model.dmi.assetTag)];
    const body = Buffer.alloc(0x15);
    body[0] = 1; body[1] = model.dmi.chassisType & 0x7f; body[2] = 2; body[3] = 3; body[4] = 4;
    body[5] = 3; body[6] = 3; body[7] = 3; body[8] = 3;
    chunks.push(smbiosStructure(3, 0x0300, body, strings));
  }
  // Type 4: Processor
  {
    const socket = model.cpu.vendor === "AuthenticAMD" ? "AM4" : "LGA1200";
    const strings = [socket, s(model.cpu.vendor === "AuthenticAMD" ? "Advanced Micro Devices, Inc." : "Intel(R) Corporation"), s(model.cpu.brand), s(model.dmi.serial), "Not Specified", "Not Specified"];
    const body = Buffer.alloc(0x30 - 4);
    body[0] = 1; body[1] = 3; body[2] = 0xc6;
    body[3] = 2;
    // processor ID: family/model/stepping-ish + feature flags
    const eax = ((model.cpu.family & 0xf) << 8) | ((model.cpu.model & 0xf) << 4) | (model.cpu.stepping & 0xf);
    body.writeUInt32LE(0x00000000, 4);
    body.writeUInt32LE(eax, 8);
    body[12] = 3; // version string
    body[13] = 0x8c; // voltage
    body.writeUInt16LE(100, 14);
    body.writeUInt16LE(model.cpu.mhz, 16);
    body.writeUInt16LE(model.cpu.mhz, 18);
    body[20] = 0x41; // status: populated, enabled
    body[21] = 0x2c; // upgrade
    body[26] = 4; body[27] = 5; body[28] = 6;
    body[29] = Math.min(255, model.cpu.cores);
    body[30] = Math.min(255, model.cpu.cores);
    body[31] = Math.min(255, model.cpu.threads);
    body.writeUInt16LE(0x00fc, 32);
    body.writeUInt16LE(0x00c6, 34);
    body.writeUInt16LE(model.cpu.cores, 36);
    body.writeUInt16LE(model.cpu.cores, 38);
    body.writeUInt16LE(model.cpu.threads, 40);
    chunks.push(smbiosStructure(4, 0x0400, body, strings));
  }
  // Type 16: Physical Memory Array
  {
    const body = Buffer.alloc(0x13);
    body[0] = 3; body[1] = 3; body[2] = 3;
    body.writeUInt32LE(Math.min(0xffffffff, model.memory.totalMb * 1024), 3);
    body.writeUInt16LE(0xfffe, 7);
    body.writeUInt16LE(Math.min(0xffff, model.memory.modules), 9);
    body.writeBigUInt64LE(BigInt(model.memory.totalMb) * 1024n * 1024n, 11);
    chunks.push(smbiosStructure(16, 0x1000, body, []));
  }
  // Type 17: Memory Device (one per module)
  {
    const typeCode = model.memory.type === "DDR5" ? 0x22 : model.memory.type === "DDR3" ? 0x18 : 0x1a;
    const formCode = model.memory.formFactor === "SODIMM" ? 0x0d : 0x09;
    const modules = Math.max(1, Math.min(16, model.memory.modules));
    const baseMb = Math.floor(model.memory.totalMb / modules);
    for (let i = 0; i < modules; i++) {
      const moduleMb = i === modules - 1 ? model.memory.totalMb - baseMb * (modules - 1) : baseMb;
      const locator = `${model.memory.formFactor} ${i}`;
      const strings = [locator, `BANK ${i}`, s(model.memory.manufacturer), s(model.memory.serial), "Not Specified", s(model.memory.partNumber)];
      const body = Buffer.alloc(0x28 - 4);
      body.writeUInt16LE(0x1000, 0); // physical memory array handle
      body.writeUInt16LE(0xfffe, 2); // memory error info handle
      body.writeUInt16LE(64, 4); // total width
      body.writeUInt16LE(64, 6); // data width
      if (moduleMb > 0x7fff) {
        body.writeUInt16LE(0x7fff, 8);
        body.writeUInt32LE(moduleMb, 0x18);
      } else {
        body.writeUInt16LE(moduleMb, 8);
        body.writeUInt32LE(0, 0x18);
      }
      body[0x0a] = formCode;
      body[0x0b] = 0; // device set
      body[0x0c] = 1; // device locator string
      body[0x0d] = 2; // bank locator string
      body[0x0e] = typeCode;
      body.writeUInt16LE(0x0080, 0x0f); // type detail: synchronous
      body.writeUInt16LE(model.memory.speedMhz, 0x11);
      body[0x13] = 3; // manufacturer
      body[0x14] = 4; // serial
      body[0x15] = 5; // asset tag
      body[0x16] = 6; // part number
      body[0x17] = 0; // attributes
      body.writeUInt16LE(model.memory.speedMhz, 0x1c); // configured memory speed
      body.writeUInt16LE(1200, 0x1e); // min voltage 1.2V
      body.writeUInt16LE(1200, 0x20); // max voltage
      body.writeUInt16LE(1200, 0x22); // configured voltage
      chunks.push(smbiosStructure(17, 0x1100 + i, body, strings));
    }
  }
  // Type 32: System Boot Information
  {
    const body = Buffer.alloc(7);
    chunks.push(smbiosStructure(32, 0x2000, body, []));
  }
  // Type 127: End-of-table
  chunks.push(smbiosStructure(127, 0x7f00, Buffer.alloc(0), []));

  const table = Buffer.concat(chunks);
  maxSize = Math.max(...chunks.map((c) => c.length));
  const entry = Buffer.alloc(0x1f);
  entry.write("_SM_", 0, "ascii");
  entry[4] = 0; /* checksum filled below */
  entry[5] = 0x1f; /* entry point length */
  entry[6] = 2; entry[7] = 8;
  entry.writeUInt16LE(maxSize, 8);
  entry[0x0a] = 0;
  entry.write("_DMI_", 0x10, "ascii");
  entry.writeUInt16LE(table.length, 0x16);
  entry.writeUInt32LE(0x000f0000, 0x18);
  entry[0x1c] = 0; entry[0x1d] = 0; entry[0x1e] = 0;
  let sum2 = 0;
  for (let i = 0x10; i < 0x1f; i++) sum2 = (sum2 + entry[i]) & 0xff;
  entry[0x15] = (0x100 - sum2) & 0xff;
  let sum = 0;
  for (let i = 0; i < 0x1f; i++) sum = (sum + entry[i]) & 0xff;
  entry[4] = (0x100 - sum) & 0xff;
  return { entry, table };
}

/* ------------------------------------------------------------------ */
/* Fake filesystem tree                                                */
/* ------------------------------------------------------------------ */

function writeFile(file: string, content: string | Buffer, mode = 0o444): void {
  mkdirSync(path.dirname(file), { recursive: true });
  writeFileSync(file, content, { mode });
  try {
    chmodSync(file, mode);
  } catch {
    /* ignore */
  }
}

function writeDir(dir: string): void {
  mkdirSync(dir, { recursive: true, mode: 0o755 });
}

function cpuinfoText(model: SpoofModel): string {
  const lines: string[] = [];
  const coresPerSocket = model.cpu.cores;
  const threadsPerCore = Math.max(1, Math.floor(model.cpu.threads / model.cpu.cores));
  for (let i = 0; i < model.cpu.threads; i++) {
    const coreId = i % coresPerSocket;
    const physId = Math.floor(i / coresPerSocket);
    lines.push(
      `processor\t: ${i}`,
      `vendor_id\t: ${model.cpu.vendor}`,
      `cpu family\t: ${model.cpu.family}`,
      `model\t\t: ${model.cpu.model}`,
      `model name\t: ${model.cpu.brand}`,
      `stepping\t: ${model.cpu.stepping}`,
      `microcode\t: 0x${hex(model.seed, `cpu/ucode/${i}`, 1)}`,
      `cpu MHz\t\t: ${(model.cpu.mhz + (i % 5) * 3).toFixed(3)}`,
      `cache size\t: ${model.cpu.cacheL3Kb} KB`,
      `physical id\t: ${physId}`,
      `siblings\t: ${model.cpu.threads}`,
      `core id\t\t: ${coreId}`,
      `cpu cores\t: ${coresPerSocket}`,
      `apicid\t\t: ${i}`,
      `initial apicid\t: ${i}`,
      "fpu\t\t: yes",
      "fpu_exception\t: yes",
      "cpuid level\t: 22",
      "wp\t\t: yes",
      `flags\t\t: ${model.cpu.flags.join(" ")}`,
      "bugs\t\t: spectre_v1 spectre_v2 spec_store_bypass swapgs",
      `bogomips\t: ${(model.cpu.mhz * 2 / 1000).toFixed(2)}`,
      "clflush size\t: 64",
      "cache_alignment\t: 64",
      "address sizes\t: 46 bits physical, 48 bits virtual",
      "power management:",
      "",
    );
  }
  void threadsPerCore;
  return lines.join("\n");
}

function meminfoText(model: SpoofModel): string {
  const totalKb = model.memory.totalMb * 1024;
  const freeKb = Math.floor(totalKb * 0.38);
  const availKb = Math.floor(totalKb * 0.62);
  const buffersKb = Math.floor(totalKb * 0.015);
  const cachedKb = Math.floor(totalKb * 0.22);
  const swapTotal = model.memory.swapMb * 1024;
  return [
    `MemTotal:       ${String(totalKb).padStart(8)} kB`,
    `MemFree:        ${String(freeKb).padStart(8)} kB`,
    `MemAvailable:   ${String(availKb).padStart(8)} kB`,
    `Buffers:        ${String(buffersKb).padStart(8)} kB`,
    `Cached:         ${String(cachedKb).padStart(8)} kB`,
    "SwapCached:            0 kB",
    "Active:         " + String(Math.floor(totalKb * 0.18)).padStart(8) + " kB",
    "Inactive:       " + String(Math.floor(totalKb * 0.12)).padStart(8) + " kB",
    "Active(anon):   " + String(Math.floor(totalKb * 0.09)).padStart(8) + " kB",
    "Inactive(anon): " + String(Math.floor(totalKb * 0.05)).padStart(8) + " kB",
    "Active(file):   " + String(Math.floor(totalKb * 0.09)).padStart(8) + " kB",
    "Inactive(file): " + String(Math.floor(totalKb * 0.07)).padStart(8) + " kB",
    "Unevictable:           0 kB",
    "Mlocked:               0 kB",
    `SwapTotal:      ${String(swapTotal).padStart(8)} kB`,
    `SwapFree:       ${String(swapTotal).padStart(8)} kB`,
    "Dirty:               256 kB",
    "Writeback:             0 kB",
    "AnonPages:      " + String(Math.floor(totalKb * 0.13)).padStart(8) + " kB",
    "Mapped:         " + String(Math.floor(totalKb * 0.04)).padStart(8) + " kB",
    "Shmem:          " + String(Math.floor(totalKb * 0.02)).padStart(8) + " kB",
    "KReclaimable:   " + String(Math.floor(totalKb * 0.015)).padStart(8) + " kB",
    "Slab:           " + String(Math.floor(totalKb * 0.02)).padStart(8) + " kB",
    "SReclaimable:   " + String(Math.floor(totalKb * 0.015)).padStart(8) + " kB",
    "SUnreclaim:     " + String(Math.floor(totalKb * 0.005)).padStart(8) + " kB",
    "KernelStack:        8192 kB",
    "PageTables:       " + String(Math.floor(totalKb * 0.002)).padStart(8) + " kB",
    "CommitLimit:    " + String(Math.floor(totalKb * 0.5) + Math.floor(swapTotal * 0.5)).padStart(8) + " kB",
    "Committed_AS:   " + String(Math.floor(totalKb * 0.08)).padStart(8) + " kB",
    "VmallocTotal:   34359738367 kB",
    "HugePages_Total:       0",
    "HugePages_Free:        0",
    "Hugepagesize:       2048 kB",
    "DirectMap4k:       " + String(Math.floor(totalKb * 0.02)).padStart(8) + " kB",
    "DirectMap2M:       " + String(Math.floor(totalKb * 0.5)).padStart(8) + " kB",
    "",
  ].join("\n");
}

function swapsText(model: SpoofModel): string {
  const header = "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n";
  if (model.os.osId === "windows" || model.memory.swapMb <= 0) return header;
  const sizeKb = model.memory.swapMb * 1024;
  return `${header}/swapfile\t\t\t\tfile\t\t${sizeKb}\t\t0\t\t-2\n`;
}

function mountsText(model: SpoofModel): string {
  const disk = model.disk;
  const fsType = model.os.fsType || "ext4";
  return [
    `sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0`,
    `proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0`,
    `udev /dev devtmpfs rw,nosuid,relatime,size=8192k,nr_inodes=1000000,mode=0755 0 0`,
    `devpts /dev/pts devpts rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000 0 0`,
    `tmpfs /run tmpfs rw,nosuid,nodev,noexec,relatime,size=819200k,nr_inodes=204800,mode=755 0 0`,
    `/dev/${disk.part} / ${fsType} rw,relatime,errors=remount-ro 0 0`,
    `tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0`,
    `tmpfs /run/lock tmpfs rw,nosuid,nodev,noexec,relatime,size=5120k 0 0`,
    `tmpfs /tmp tmpfs rw,nosuid,nodev,relatime,size=2097152k 0 0`,
    `tmpfs /run/user/1000 tmpfs rw,nosuid,nodev,relatime,size=1638400k,nr_inodes=409600,mode=700 0 0`,
    "",
  ].join("\n");
}

function mountinfoText(model: SpoofModel): string {
  const disk = model.disk;
  const fsType = model.os.fsType || "ext4";
  const lines = [
    "21 1 0:20 / /sys rw,nosuid,nodev,noexec,relatime shared:2 - sysfs sysfs rw",
    "22 1 0:21 / /proc rw,nosuid,nodev,noexec,relatime shared:3 - proc proc rw",
    "23 1 0:22 / /dev rw,nosuid,relatime shared:4 - devtmpfs udev rw,size=8192k,nr_inodes=1000000,mode=0755",
    "24 23 0:23 / /dev/pts rw,nosuid,noexec,relatime shared:5 - devpts devpts rw,gid=5,mode=620,ptmxmode=000",
    "25 1 0:24 / /run rw,nosuid,nodev,noexec,relatime shared:6 - tmpfs tmpfs rw,size=819200k,nr_inodes=204800,mode=755",
    `26 1 259:1 / / rw,relatime shared:1 - ${fsType} /dev/${disk.part} rw,errors=remount-ro`,
    "27 25 0:25 / /run/lock rw,nosuid,nodev,noexec,relatime shared:7 - tmpfs tmpfs rw,size=5120k",
    "28 1 0:26 / /dev/shm rw,nosuid,nodev shared:8 - tmpfs tmpfs rw",
    "29 1 0:27 / /tmp rw,nosuid,nodev,relatime shared:9 - tmpfs tmpfs rw,size=2097152k",
    "30 25 0:28 / /run/user/1000 rw,nosuid,nodev,noexec,relatime shared:10 - tmpfs tmpfs rw,size=1638400k,nr_inodes=409600,mode=700",
  ];
  return lines.join("\n") + "\n";
}

function osReleaseText(model: SpoofModel): string {
  const o = model.os;
  const lines = [
    `NAME="${o.osName}"`,
    `VERSION="${o.osVersion}"`,
    `ID=${o.osId}`,
  ];
  if (o.osIdLike) lines.push(`ID_LIKE="${o.osIdLike}"`);
  lines.push(`PRETTY_NAME="${o.osName} ${o.osVersion}"`);
  if (o.osVersionId) lines.push(`VERSION_ID="${o.osVersionId}"`);
  if (o.osCodename) lines.push(`VERSION_CODENAME=${o.osCodename}`);
  lines.push(`HOME_URL="${o.homeUrl}"`);
  if (o.supportUrl) lines.push(`SUPPORT_URL="${o.supportUrl}"`);
  if (o.bugReportUrl) lines.push(`BUG_REPORT_URL="${o.bugReportUrl}"`);
  if (o.privacyUrl) lines.push(`PRIVACY_POLICY_URL="${o.privacyUrl}"`);
  if (o.osId === "ubuntu" && o.osCodename) lines.push(`UBUNTU_CODENAME=${o.osCodename}`);
  lines.push("");
  return lines.join("\n");
}

function modulesText(model: SpoofModel): string {
  const gpuMod = model.gpu.vendorId === "10de" ? "nouveau" : model.gpu.vendorId === "1002" ? "amdgpu" : "i915";
  const diskMod = model.disk.nvme ? "nvme" : "sd_mod";
  const lines = [
    `${gpuMod} 2949120 0 - Live 0x0000000000000000`,
    `${diskMod} 61440 1 - Live 0x0000000000000000`,
    "snd_hda_intel 61440 2 - Live 0x0000000000000000",
    "e1000e 331776 0 - Live 0x0000000000000000",
    "xhci_pci 24576 0 - Live 0x0000000000000000",
    "atkbd 40960 0 - Live 0x0000000000000000",
    "psmouse 204800 0 - Live 0x0000000000000000",
    `${model.os.fsType === "ntfs" ? "ntfs3" : "ext4"} 1146880 1 - Live 0x0000000000000000`,
    "",
  ];
  return lines.join("\n");
}

function inputDevicesText(model: SpoofModel): string {
  return [
    "I: Bus=0011 Vendor=0001 Product=0001 Version=ab41",
    `N: Name="${model.input.keyboard}"`,
    "P: Phys=isa0060/serio0/input0",
    "S: Sysfs=/devices/platform/i8042/serio0/input/input0",
    "U: Uniq=",
    "H: Handlers=sysrq kbd leds event0",
    "B: PROP=0",
    "B: EV=120013",
    "B: KEY=402000000 3803078f800d001 feffffdfffefffff fffffffffffffffe",
    "B: MSC=10",
    "B: LED=7",
    "",
    "I: Bus=0003 Vendor=046d Product=c077 Version=0111",
    `N: Name="${model.input.mouse}"`,
    "P: Phys=usb-0000:00:14.0-2/input0",
    "S: Sysfs=/devices/pci0000:00/0000:00:14.0/usb1/1-2/1-2:1.0/0003:046D:C077.0001/input/input5",
    "U: Uniq=",
    "H: Handlers=mouse0 event5",
    "B: PROP=0",
    "B: EV=17",
    "B: KEY=70000 0 0 0 0",
    "B: REL=903",
    "B: MSC=10",
    "",
  ].join("\n");
}

function pciDevicesText(model: SpoofModel): string {
  return model.pci
    .map((d) => {
      const bus = parseInt(d.address.slice(5, 7), 16);
      const devfn = (parseInt(d.address.slice(8, 10), 16) << 3) | parseInt(d.address.slice(11, 12), 16);
      const id = `${d.vendorId}${d.deviceId}`;
      return `0000\t${id}\t0\t0\t0\t0\t0\t0\t0\t0\t0\t0\t0\t0\t0\t0\t0`;
    })
    .join("\n") + "\n";
}

function audioCardsText(model: SpoofModel): string {
  return [
    ` 0 [${model.audio.cardId.padEnd(15)}]: HDA-Intel - ${model.audio.card}`,
    `                      ${model.audio.card} at 0x00000000 irq 130`,
    "",
  ].join("\n");
}

function audioDevicesText(model: SpoofModel): string {
  void model;
  return [
    "  0: [ 0- 3]: Digital Audio Playback : ALC897 Analog : playback 1 : capture 1",
    "  1: [ 0- 0]: hardware dependent : HDA Intel PCH : playback 1 : capture 1",
    "",
  ].join("\n");
}

function writePciDevice(dir: string, d: SpoofModel["pci"][number]): void {
  writeFile(path.join(dir, "vendor"), `0x${d.vendorId}\n`);
  writeFile(path.join(dir, "device"), `0x${d.deviceId}\n`);
  writeFile(path.join(dir, "class"), `0x${d.classId}\n`);
  writeFile(path.join(dir, "subsystem_vendor"), `0x${d.subsystemVendorId}\n`);
  writeFile(path.join(dir, "subsystem_device"), `0x${d.subsystemDeviceId}\n`);
  writeFile(path.join(dir, "revision"), `0x${d.revision.toString(16).padStart(2, "0")}\n`);
  writeFile(path.join(dir, "irq"), "130\n");
  writeFile(path.join(dir, "local_cpulist"), "0-3\n");
  writeFile(path.join(dir, "modalias"), `pci:v0000${d.vendorId.toUpperCase()}d0000${d.deviceId.toUpperCase()}sv0000${d.subsystemVendorId.toUpperCase()}sd0000${d.subsystemDeviceId.toUpperCase()}bc06sc00i00\n`);
  writeFile(path.join(dir, "uevent"), `DRIVER=${d.driver}\nPCI_CLASS=${parseInt(d.classId, 16).toString(16)}\nPCI_ID=${d.vendorId.toUpperCase()}:${d.deviceId.toUpperCase()}\nPCI_SUBSYS_ID=${d.subsystemVendorId.toUpperCase()}:${d.subsystemDeviceId.toUpperCase()}\nPCI_SLOT_NAME=${d.address}\nMODALIAS=pci:v0000${d.vendorId.toUpperCase()}d0000${d.deviceId.toUpperCase()}sv0000${d.subsystemVendorId.toUpperCase()}sd0000${d.subsystemDeviceId.toUpperCase()}bc06sc00i00\n`);
  writeFile(path.join(dir, "resource"), "0x00000000 0x00000000 0x00000000\n".repeat(13));
  const cfg = Buffer.alloc(256);
  cfg.writeUInt16LE(parseInt(d.vendorId, 16), 0);
  cfg.writeUInt16LE(parseInt(d.deviceId, 16), 2);
  cfg.writeUInt16LE(parseInt(d.classId.slice(2), 16), 0x0a);
  cfg.writeUInt16LE(parseInt(d.classId.slice(0, 2), 16), 0x0b);
  cfg[8] = d.revision;
  writeFile(path.join(dir, "config"), cfg, 0o444);
  if (d.driver) {
    const drv = path.join(dir, "driver");
    mkdirSync(drv, { recursive: true });
  }
}

function generateTree(root: string, model: SpoofModel, config: BoxConfig): Record<string, string> {
  const sp = config.spoofing;
  const files: Record<string, string> = {};
  const put = (rel: string, content: string | Buffer, mode = 0o444) => {
    const full = path.join(root, rel);
    writeFile(full, content, mode);
    if (typeof content === "string") files[rel] = content;
  };

  // CPU / memory / kernel
  if (sp.cpu.enabled) {
    put("proc/cpuinfo", cpuinfoText(model));
    const topoRange = model.cpu.threads > 1 ? `0-${model.cpu.threads - 1}` : "0";
    for (const rel of [
      "sys/devices/system/cpu/online",
      "sys/devices/system/cpu/present",
      "sys/devices/system/cpu/possible",
    ]) {
      put(rel, `${topoRange}\n`);
    }
    put("sys/devices/system/cpu/offline", "\n");
    put("sys/devices/system/cpu/vulnerabilities/spectre_v1", "Mitigation: usercopy/swapgs barriers and __user pointer sanitization\n");
    put("sys/devices/system/cpu/vulnerabilities/spectre_v2", "Mitigation: Retpolines; IBPB: conditional; IBRS_FW; STIBP: always-on; RSB filling\n");
    put("sys/devices/system/cpu/vulnerabilities/meltdown", "Not affected\n");
    put("sys/devices/system/cpu/vulnerabilities/spec_store_bypass", "Mitigation: Speculative Store Bypass disabled via prctl\n");
    put("sys/devices/system/cpu/vulnerabilities/mds", "Not affected\n");
    put("sys/devices/system/cpu/isolated", "\n");
    put("sys/devices/system/cpu/kernel_max", "511\n");
    for (let i = 0; i < model.cpu.threads; i++) {
      const base = `sys/devices/system/cpu/cpu${i}`;
      put(`${base}/online`, "1\n");
      put(`${base}/topology/core_id`, `${i % model.cpu.cores}\n`);
      put(`${base}/topology/physical_package_id`, `${Math.floor(i / model.cpu.cores)}\n`);
      put(`${base}/topology/thread_siblings_list`, `${i}\n`);
      put(`${base}/topology/core_siblings_list`, `${topoRange}\n`);
      put(`${base}/topology/die_id`, "0\n");
      put(`${base}/cpufreq/scaling_cur_freq`, `${model.cpu.mhz * 1000}\n`);
      put(`${base}/cpufreq/scaling_min_freq`, `${Math.floor(model.cpu.mhz * 0.4) * 1000}\n`);
      put(`${base}/cpufreq/scaling_max_freq`, `${model.cpu.mhz * 1000}\n`);
      put(`${base}/cpufreq/cpuinfo_max_freq`, `${model.cpu.mhz * 1000}\n`);
      put(`${base}/cpufreq/cpuinfo_min_freq`, `${Math.floor(model.cpu.mhz * 0.4) * 1000}\n`);
      const caches = [
        { level: 1, type: "Data", size: "32K" },
        { level: 1, type: "Instruction", size: "32K" },
        { level: 2, type: "Unified", size: `${model.cpu.cacheL2Kb}K` },
        { level: 3, type: "Unified", size: `${model.cpu.cacheL3Kb}K` },
      ];
      caches.forEach((c, idx) => {
        const cb = `${base}/cache/index${idx}`;
        put(`${cb}/level`, `${c.level}\n`);
        put(`${cb}/type`, `${c.type}\n`);
        put(`${cb}/size`, `${c.size}\n`);
        put(`${cb}/coherency_line_size`, "64\n");
        put(`${cb}/number_of_sets`, `${c.level === 1 ? 64 : c.level === 2 ? 1024 : 8192}\n`);
        put(`${cb}/ways_of_associativity`, `${c.level === 1 ? 8 : c.level === 2 ? 8 : 16}\n`);
        put(`${cb}/shared_cpu_list`, `${topoRange}\n`);
      });
    }
  }
  if (sp.memory.enabled) {
    put("proc/meminfo", meminfoText(model));
    put("sys/devices/system/node/online", "0\n");
    put("sys/devices/system/node/possible", "0\n");
    const totalKb = model.memory.totalMb * 1024;
    put(
      "sys/devices/system/node/node0/meminfo",
      `Node 0 MemTotal:       ${String(totalKb).padStart(8)} kB\nNode 0 MemFree:        ${String(Math.floor(totalKb * 0.38)).padStart(8)} kB\nNode 0 MemUsed:        ${String(Math.floor(totalKb * 0.62)).padStart(8)} kB\nNode 0 Active:         ${String(Math.floor(totalKb * 0.18)).padStart(8)} kB\nNode 0 Inactive:       ${String(Math.floor(totalKb * 0.12)).padStart(8)} kB\nNode 0 Slab:           ${String(Math.floor(totalKb * 0.02)).padStart(8)} kB\n`,
    );
    put("sys/devices/system/node/node0/cpulist", `0-${model.cpu.threads - 1}\n`);
    put("sys/devices/system/node/node0/distance", "10\n");
    put("sys/devices/system/memory/block_size_bytes", "8000000\n");
    for (let i = 0; i < Math.max(1, Math.ceil(model.memory.totalMb / 128)); i++) {
      put(`sys/devices/system/memory/memory${i}/state`, "online\n");
      put(`sys/devices/system/memory/memory${i}/phys_index`, `${i.toString(16).padStart(8, "0")}\n`);
      put(`sys/devices/system/memory/memory${i}/removable`, "0\n");
    }
  }
  if (sp.memory.enabled || (sp.os.enabled && model.os.osId === "windows")) {
    put("proc/swaps", swapsText(model));
  }

  // DMI
  if (sp.dmi.enabled) {
    const d = model.dmi;
    const dmiFiles: Record<string, string> = {
      bios_date: d.biosDate,
      bios_vendor: d.biosVendor,
      bios_version: d.biosVersion,
      board_asset_tag: d.assetTag,
      board_name: d.boardName,
      board_serial: d.boardSerial,
      board_vendor: d.boardVendor,
      board_version: d.boardVersion,
      chassis_asset_tag: d.assetTag,
      chassis_serial: d.chassisSerial,
      chassis_type: String(d.chassisType),
      chassis_vendor: d.chassisVendor,
      chassis_version: d.version,
      product_family: d.family,
      product_name: d.product,
      product_serial: d.serial,
      product_sku: d.sku,
      product_uuid: d.uuid,
      product_version: d.version,
      sys_vendor: d.sysVendor,
      modalias: "dmi:bvnDell:bvr1.0:bd01/01/2024:svnDell:pnProduct:pvr1.0:rvnBoard:rnName:rvrA00:cvnChassis:ct3:cvr1.0:",
      uevent: `MODALIAS=dmi:bvnDell:bvr1.0:bd01/01/2024:svnDell:pnProduct:pvr1.0:rvnBoard:rnName:rvrA00:cvnChassis:ct3:cvr1.0:\n`,
    };
    for (const [k, v] of Object.entries(dmiFiles)) put(`sys/class/dmi/id/${k}`, `${v}\n`);
    const tables = buildSmbiosTables(model);
    put("sys/firmware/dmi/tables/smbios_entry_point", tables.entry, 0o444);
    put("sys/firmware/dmi/tables/DMI", tables.table, 0o444);
    put("sys/firmware/dmi/tables/uevent", "");
  }

  // Disks
  if (sp.disks.enabled) {
    const d = model.disk;
    const blocks = d.sizeGb * 1024 * 1024;
    const diskFiles = (base: string) => {
      put(`${base}/size`, `${d.sectors}\n`);
      put(`${base}/serial`, `${d.serial}\n`);
      put(`${base}/removable`, "0\n");
      put(`${base}/ro`, "0\n");
      put(`${base}/dev`, `${d.nvme ? "259:0" : "8:0"}\n`);
      put(`${base}/queue/rotational`, `${d.rotational ? 1 : 0}\n`);
      put(`${base}/queue/logical_block_size`, "512\n");
      put(`${base}/queue/physical_block_size`, "4096\n");
      put(`${base}/queue/scheduler`, `${d.nvme ? "none" : "mq-deadline"}\n`);
      put(`${base}/device/model`, `${d.model.padEnd(20)}\n`);
      put(`${base}/device/serial`, `${d.serial}\n`);
      put(`${base}/device/wwid`, `naa.${d.wwn}\n`);
      put(`${base}/device/vendor`, `${d.vendor.padEnd(8).slice(0, 8)}\n`);
      put(`${base}/device/type`, `${d.nvme ? "disk" : "disk"}\n`);
      put(`${base}/uevent`, `DEVTYPE=disk\nDISK_MEDIA_CHANGE=1\nMAJOR=${d.nvme ? 259 : 8}\nMINOR=0\nDEVNAME=${d.name}\n`);
      put(`${base}/inflight`, "       0        0\n");
    };
    diskFiles(`sys/block/${d.name}`);
    diskFiles(`sys/class/block/${d.name}`);
    const partSectors = d.sectors - 2048;
    for (const base of [`sys/block/${d.name}/${d.part}`, `sys/class/block/${d.part}`]) {
      put(`${base}/partition`, "1\n");
      put(`${base}/size`, `${partSectors}\n`);
      put(`${base}/start`, "2048\n");
      put(`${base}/dev`, `${d.nvme ? "259:1" : "8:1"}\n`);
      put(`${base}/uevent`, `DEVTYPE=partition\nPARTN=1\nMAJOR=${d.nvme ? 259 : 8}\nMINOR=1\nDEVNAME=${d.part}\n`);
    }
    put("proc/partitions", `major minor  #blocks  name\n\n  ${d.nvme ? "259" : "  8"}        0 ${String(blocks).padStart(10)} ${d.name}\n  ${d.nvme ? "259" : "  8"}        1 ${String(partSectors / 1024).padStart(10)} ${d.part}\n`);
    put("proc/mounts", mountsText(model));
    put("proc/self/mountinfo", mountinfoText(model));
    const idBase = d.nvme ? `nvme-${d.model.replace(/\s+/g, "_")}_${d.serial}` : `${d.vendor}-${d.model.replace(/\s+/g, "_")}_${d.serial}`;
    writeDir(path.join(root, "dev/disk/by-id"));
    writeDir(path.join(root, "dev/disk/by-uuid"));
    writeDir(path.join(root, "dev/disk/by-label"));
    writeDir(path.join(root, "dev/disk/by-partuuid"));
    writeDir(path.join(root, "sys/dev/block"));
    try {
      symlinkSync(`../../block/${d.name}`, path.join(root, "sys/dev/block", d.nvme ? "259:0" : "8:0"));
      symlinkSync(`../../block/${d.name}/${d.part}`, path.join(root, "sys/dev/block", d.nvme ? "259:1" : "8:1"));
    } catch {
      /* ignore */
    }
    const rel = "../../";
    for (const [dir, name, target] of [
      ["by-id", idBase, d.name],
      ["by-id", `${idBase}-part1`, d.part],
      ["by-id", `wwn-0x${d.wwn}`, d.name],
      ["by-id", `wwn-0x${d.wwn}-part1`, d.part],
      ["by-uuid", d.uuid, d.part],
      ["by-label", d.label, d.part],
      ["by-partuuid", d.partUuid, d.part],
    ] as Array<[string, string, string]>) {
      const link = path.join(root, "dev/disk", dir, name);
      try {
        symlinkSync(`${rel}${target}`, link);
      } catch {
        /* ignore */
      }
    }
    put("udev/data/b259:0", `E:ID_MODEL=${d.model.replace(/\s+/g, "_")}\nE:ID_SERIAL=${d.serial}\nE:ID_WWN=0x${d.wwn}\nE:ID_FS_UUID=${d.uuid}\nE:ID_FS_LABEL=${d.label}\nE:ID_FS_TYPE=${model.os.fsType}\n`);
    put("udev/data/b8:0", `E:ID_MODEL=${d.model.replace(/\s+/g, "_")}\nE:ID_SERIAL=${d.serial}\nE:ID_WWN=0x${d.wwn}\nE:ID_FS_UUID=${d.uuid}\nE:ID_FS_LABEL=${d.label}\nE:ID_FS_TYPE=${model.os.fsType}\n`);
  }

  // GPU / PCI
  if (sp.gpu.enabled || sp.pci.enabled) {
    const gpuList = model.gpu.mode === "none" ? model.pci.filter((d) => d.classId !== "030000") : model.pci;
    for (const d of gpuList) writePciDevice(path.join(root, "sys/bus/pci/devices", d.address), d);
    if (sp.pci.enabled) {
      put("proc/bus/pci/devices", pciDevicesText(model));
    }
    if (sp.gpu.enabled && model.gpu.mode === "none") {
      writeDir(path.join(root, "sys/class/drm"));
    }
    if (sp.gpu.enabled && model.gpu.mode !== "none") {
      put("sys/class/drm/version", "drm 1.1.0 20060810\n");
      put("sys/class/drm/card0/dev", "226:0\n");
      put("sys/class/drm/card0/uevent", `DEVTYPE=drm_minor\nMAJOR=226\nMINOR=0\nDEVNAME=dri/card0\n`);
      put("sys/class/drm/renderD128/dev", "226:128\n");
      put("sys/class/drm/renderD128/uevent", `DEVTYPE=drm_minor\nMAJOR=226\nMINOR=128\nDEVNAME=dri/renderD128\n`);
    }
  }

  // USB
  if (sp.usb.enabled) {
    for (const u of model.usb) {
      const name = u.dev === 1 ? `usb${u.bus}` : `${u.bus}-${u.dev - 1}`;
      const base = `sys/bus/usb/devices/${name}`;
      put(`${base}/idVendor`, `${u.idVendor}\n`);
      put(`${base}/idProduct`, `${u.idProduct}\n`);
      put(`${base}/manufacturer`, `${u.manufacturer}\n`);
      put(`${base}/product`, `${u.product}\n`);
      put(`${base}/serial`, `${u.serial}\n`);
      put(`${base}/busnum`, `${String(u.bus).padStart(3, "0")}\n`);
      put(`${base}/devnum`, `${String(u.dev).padStart(3, "0")}\n`);
      put(`${base}/bDeviceClass`, "09\n");
      put(`${base}/bDeviceSubClass`, "00\n");
      put(`${base}/bDeviceProtocol`, "01\n");
      put(`${base}/bNumInterfaces`, "1\n");
      put(`${base}/bConfigurationValue`, "1\n");
      put(`${base}/bNumConfigurations`, "1\n");
      put(`${base}/configuration`, "1\n");
      put(`${base}/maxchild`, "4\n");
      put(`${base}/quirks`, "0x0\n");
      put(`${base}/rx_lanes`, "1\n");
      put(`${base}/tx_lanes`, "1\n");
      put(`${base}/version`, " 2.00\n");
      put(`${base}/speed`, "480\n");
      put(`${base}/bMaxPower`, "0mA\n");
      put(`${base}/dev`, `${189}:${u.bus * 16 + u.dev}\n`);
      put(`${base}/uevent`, `DEVTYPE=usb_device\nDRIVER=usb\nPRODUCT=${u.idVendor}/${u.idProduct}/100\nTYPE=9/0/1\nBUSNUM=${String(u.bus).padStart(3, "0")}\nDEVNUM=${String(u.dev).padStart(3, "0")}\n`);
    }
  }

  // Network
  if (sp.network.enabled && model.network.applicable) {
    const n = model.network;
    const netFiles = (base: string) => {
      put(`${base}/address`, `${n.mac}\n`);
      put(`${base}/addr_len`, "6\n");
      put(`${base}/broadcast`, "ff:ff:ff:ff:ff:ff\n");
      put(`${base}/type`, "1\n");
      put(`${base}/speed`, `${n.speedMb}\n`);
      put(`${base}/duplex`, "full\n");
      put(`${base}/mtu`, `${n.mtu}\n`);
      put(`${base}/operstate`, "up\n");
      put(`${base}/carrier`, "1\n");
      put(`${base}/flags`, "0x1003\n");
      put(`${base}/ifindex`, "2\n");
      put(`${base}/tx_queue_len`, "1000\n");
      put(`${base}/addr_assign_type`, "0\n");
      put(`${base}/uevent`, `INTERFACE=${n.iface}\nIFINDEX=2\n`);
    };
    netFiles(`sys/class/net/${n.iface}`);
    put("sys/class/net/lo/address", "00:00:00:00:00:00\n");
    put("sys/class/net/lo/addr_len", "6\n");
    put("sys/class/net/lo/type", "772\n");
    put("sys/class/net/lo/operstate", "unknown\n");
    put("sys/class/net/lo/flags", "0x8\n");
    put("sys/class/net/lo/ifindex", "1\n");
    put("sys/class/net/lo/mtu", "65536\n");
    put("sys/class/net/lo/uevent", "INTERFACE=lo\nIFINDEX=1\n");
    put("udev/data/n2", `E:ID_NET_NAME=${n.iface}\nE:ID_NET_DRIVER=e1000e\nE:ID_NET_LINK_FILE=/usr/lib/systemd/network/99-default.link\n`);
  } else if (sp.network.enabled && config.network.mode === "isolated") {
    put("sys/class/net/lo/address", "00:00:00:00:00:00\n");
    put("sys/class/net/lo/type", "772\n");
    put("sys/class/net/lo/operstate", "unknown\n");
    put("sys/class/net/lo/flags", "0x8\n");
    put("sys/class/net/lo/ifindex", "1\n");
    put("sys/class/net/lo/mtu", "65536\n");
    put("sys/class/net/lo/uevent", "INTERFACE=lo\nIFINDEX=1\n");
  }

  // Input
  if (sp.input.enabled) {
    put("proc/bus/input/devices", inputDevicesText(model));
    for (const [idx, name, bus, vendor, product, version, handlers, ev] of [
      [0, model.input.keyboard, "0011", "0001", "0001", "ab41", "sysrq kbd leds event0", "120013"],
      [5, model.input.mouse, "0003", "046d", "c077", "0111", "mouse0 event5", "17"],
    ] as Array<[number, string, string, string, string, string, string, string]>) {
      const base = `sys/class/input/event${idx}`;
      put(`${base}/dev`, `13:${64 + idx}\n`);
      put(`${base}/name`, `${name}\n`);
      put(`${base}/uevent`, `PRODUCT=${bus}/${vendor}/${product}/${version}\nNAME="${name}"\nEV=${ev}\n`);
      put(`${base}/id/bustype`, `0003\n`);
      put(`${base}/id/vendor`, `${vendor}\n`);
      put(`${base}/id/product`, `${product}\n`);
      put(`${base}/id/version`, `${version}\n`);
    }
  }

  // Audio
  if (sp.audio.enabled) {
    put("proc/asound/cards", audioCardsText(model));
    put("proc/asound/devices", audioDevicesText(model));
    put("proc/asound/modules", " 0 snd_hda_intel\n");
    put("proc/asound/pcm", "00-00: ALC897 Analog : ALC897 Analog : playback 1 : capture 1\n");
    put("sys/class/sound/card0/id", `${model.audio.cardId}\n`);
    put("sys/class/sound/card0/number", "0\n");
    put("sys/class/sound/card0/uevent", `SOUND_INITIALIZED=1\n`);
    put("sys/class/sound/controlC0/dev", "116:0\n");
    put("sys/class/sound/pcmC0D0p/dev", "116:16\n");
  }

  // Sensors / power
  if (sp.sensors.enabled) {
    const s = model.sensors;
    put("sys/class/hwmon/hwmon0/name", "coretemp\n");
    put("sys/class/hwmon/hwmon0/temp1_input", `${s.tempC * 1000}\n`);
    put("sys/class/hwmon/hwmon0/temp1_label", "Package id 0\n");
    put("sys/class/thermal/thermal_zone0/type", "x86_pkg_temp\n");
    put("sys/class/thermal/thermal_zone0/temp", `${s.tempC * 1000}\n`);
    put("sys/class/thermal/thermal_zone0/policy", "step_wise\n");
    put("sys/class/power_supply/AC/type", "Mains\n");
    put("sys/class/power_supply/AC/online", `${s.acOnline ? 1 : 0}\n`);
    put("sys/class/power_supply/AC/uevent", `POWER_SUPPLY_NAME=AC\nPOWER_SUPPLY_TYPE=Mains\nPOWER_SUPPLY_ONLINE=${s.acOnline ? 1 : 0}\n`);
    if (s.batteryPresent) {
      put("sys/class/power_supply/BAT0/type", "Battery\n");
      put("sys/class/power_supply/BAT0/status", `${s.batteryStatus}\n`);
      put("sys/class/power_supply/BAT0/capacity", `${s.batteryPercent}\n`);
      put("sys/class/power_supply/BAT0/model_name", `${s.batteryModel}\n`);
      put("sys/class/power_supply/BAT0/manufacturer", `${s.batteryManufacturer}\n`);
      put("sys/class/power_supply/BAT0/serial_number", `${s.batterySerial}\n`);
      put("sys/class/power_supply/BAT0/technology", "Li-ion\n");
      put("sys/class/power_supply/BAT0/cycle_count", "142\n");
      put("sys/class/power_supply/BAT0/voltage_now", "11800000\n");
      put("sys/class/power_supply/BAT0/energy_full", `${s.batteryCapacity * 1000}\n`);
      put("sys/class/power_supply/BAT0/energy_now", `${Math.floor(s.batteryCapacity * 1000 * s.batteryPercent / 100)}\n`);
      put("sys/class/power_supply/BAT0/power_now", "6500000\n");
      put("sys/class/power_supply/BAT0/uevent", `POWER_SUPPLY_NAME=BAT0\nPOWER_SUPPLY_TYPE=Battery\nPOWER_SUPPLY_STATUS=${s.batteryStatus}\nPOWER_SUPPLY_CAPACITY=${s.batteryPercent}\nPOWER_SUPPLY_MODEL_NAME=${s.batteryModel}\nPOWER_SUPPLY_MANUFACTURER=${s.batteryManufacturer}\nPOWER_SUPPLY_SERIAL_NUMBER=${s.batterySerial}\n`);
    }
  }

  // OS / kernel / environment
  if (sp.os.enabled) {
    const o = model.os;
    put("proc/version", `${o.procPrefix} ${o.release}${o.build ? ` ${o.build}` : ""} ${o.version}\n`);
    put("proc/sys/kernel/osrelease", `${o.release}\n`);
    put("proc/uptime", `${o.uptimeSec}.00 ${o.uptimeSec}.00\n`);
    put("proc/sys/kernel/random/boot_id", `${o.bootId}\n`);
    put("proc/modules", modulesText(model));
    put("etc/os-release", osReleaseText(model));
    put("usr/lib/os-release", osReleaseText(model));
    put("etc/issue", `${o.osName} ${o.osVersion} \\n \\l\n\n`);
    put("etc/issue.net", `${o.osName} ${o.osVersion}\n`);
    const hostname = config.hostname || config.name;
    put("etc/hostname", `${hostname}\n`);
  }

  return files;
}

function resolveMountTarget(target: string): string | null {
  try {
    const st = lstatSync(target);
    if (st.isSymbolicLink()) {
      const real = realpathSync(target);
      return existsSync(real) ? real : null;
    }
    return target;
  } catch {
    return null;
  }
}

function addMount(mounts: SpoofMount[], source: string, target: string): void {
  if (!existsSync(source)) return;
  let realTarget = resolveMountTarget(target);
  if (!realTarget) {
    // bwrap can create files inside its fresh /tmp tmpfs (used for spoofed mount tables).
    if (target.startsWith("/tmp/")) realTarget = target;
    else return;
  }
  if (mounts.some((m) => m.realTarget === realTarget)) return;
  mounts.push({ source, target, realTarget });
}

export function ensureSpoofingTree(name: string, config: BoxConfig): SpoofPaths | null {
  const sp = config.spoofing;
  if (!sp?.enabled) return null;
  const p = boxPaths(name, config.storagePath, config.ramDisk);
  const root = path.join(p.root, "spoof");
  const model = buildSpoofModel(config);
  const hash = createHash("sha256").update(JSON.stringify({ v: 7, model, config: { hostname: config.hostname, network: config.network.mode, isolation: config.isolation?.backend, gui: { enabled: config.gui.enabled }, spoofing: sp } })).digest("hex");
  const hashFile = path.join(root, ".hash");
  let reuse = false;
  try {
    reuse = existsSync(hashFile) && readFileSync(hashFile, "utf8").trim() === hash;
  } catch {
    reuse = false;
  }
  let files: Record<string, string> = {};
  if (!reuse) {
    try {
      rmSync(root, { recursive: true, force: true });
    } catch {
      /* ignore */
    }
    mkdirSync(root, { recursive: true, mode: 0o700 });
    files = generateTree(root, model, config);
    writeFile(hashFile, hash + "\n", 0o600);
  }

  const mounts: SpoofMount[] = [];
  const m = (rel: string, target: string) => addMount(mounts, path.join(root, rel), target);

  if (sp.dmi.enabled) {
    m("sys/class/dmi/id", "/sys/class/dmi/id");
    // /sys/class/dmi/id is a symlink on most systems; also bind the virtual path directly.
    m("sys/class/dmi/id", "/sys/devices/virtual/dmi/id");
    if (existsSync("/sys/firmware/dmi")) {
      // Replace the whole dmi firmware dir so tables come from our SMBIOS.
      m("sys/firmware/dmi", "/sys/firmware/dmi");
    }
    if (existsSync("/sys/firmware/acpi")) {
      // handled as tmpfs mask in runtime (no files generated)
    }
  }
  if (sp.cpu.enabled) {
    m("proc/cpuinfo", "/proc/cpuinfo");
    m("sys/devices/system/cpu", "/sys/devices/system/cpu");
  }
  if (sp.memory.enabled) {
    m("proc/meminfo", "/proc/meminfo");
    m("sys/devices/system/node", "/sys/devices/system/node");
  }
  if (sp.memory.enabled || (sp.os.enabled && model.os.osId === "windows")) {
    m("proc/swaps", "/proc/swaps");
  }
  if (sp.disks.enabled) {
    m("sys/block", "/sys/block");
    m("sys/class/block", "/sys/class/block");
    m("sys/dev/block", "/sys/dev/block");
    m("proc/partitions", "/proc/partitions");
    m("proc/mounts", "/tmp/.sandbox-spoof-mounts");
    m("proc/self/mountinfo", "/tmp/.sandbox-spoof-mountinfo");
    m("dev/disk/by-id", "/dev/disk/by-id");
    m("dev/disk/by-uuid", "/dev/disk/by-uuid");
    m("dev/disk/by-label", "/dev/disk/by-label");
    m("dev/disk/by-partuuid", "/dev/disk/by-partuuid");
  }
  if (sp.gpu.enabled || sp.pci.enabled) {
    m("sys/bus/pci/devices", "/sys/bus/pci/devices");
    if (sp.pci.enabled) m("proc/bus/pci/devices", "/proc/bus/pci/devices");
    if (sp.gpu.enabled) m("sys/class/drm", "/sys/class/drm");
  }
  if (sp.usb.enabled) {
    m("sys/bus/usb/devices", "/sys/bus/usb/devices");
  }
  if (sp.network.enabled) {
    if (model.network.applicable || config.network.mode === "isolated") {
      m("sys/class/net", "/sys/class/net");
    }
  }
  if (sp.input.enabled) {
    m("proc/bus/input/devices", "/proc/bus/input/devices");
    m("sys/class/input", "/sys/class/input");
  }
  if (sp.audio.enabled) {
    m("proc/asound", "/proc/asound");
    m("sys/class/sound", "/sys/class/sound");
  }
  if (sp.sensors.enabled) {
    m("sys/class/hwmon", "/sys/class/hwmon");
    m("sys/class/thermal", "/sys/class/thermal");
    m("sys/class/power_supply", "/sys/class/power_supply");
  }
  if (sp.os.enabled) {
    m("proc/version", "/proc/version");
    m("proc/sys/kernel/osrelease", "/proc/sys/kernel/osrelease");
    m("proc/uptime", "/proc/uptime");
    m("proc/sys/kernel/random/boot_id", "/proc/sys/kernel/random/boot_id");
    m("proc/modules", "/proc/modules");
    m("etc/os-release", "/etc/os-release");
    if (existsSync("/usr/lib/os-release")) m("usr/lib/os-release", "/usr/lib/os-release");
    if (existsSync("/etc/issue")) m("etc/issue", "/etc/issue");
    if (existsSync("/etc/issue.net")) m("etc/issue.net", "/etc/issue.net");
    if (existsSync("/etc/hostname")) m("etc/hostname", "/etc/hostname");
    const tz = model.os.timezone;
    if (tz && /^[A-Za-z0-9_+\-/]+$/.test(tz)) {
      const zone = `/usr/share/zoneinfo/${tz}`;
      if (existsSync(zone)) {
        // /etc/localtime is usually a symlink into /usr/share/zoneinfo; bind the target.
        addMount(mounts, zone, "/etc/localtime");
      }
    }
  }
  if (sp.disks.enabled) {
    if (existsSync("/run/udev/data")) m("udev/data", "/run/udev/data");
  }

  return { root, model, mounts, files };
}

/** Extra tmpfs masks that pair with spoofing (ACPI, Windows package DBs). */
export function spoofingMaskPaths(config: BoxConfig): string[] {
  const sp = config.spoofing;
  if (!sp?.enabled) return [];
  const out: string[] = [];
  if (sp.dmi.enabled && existsSync("/sys/firmware/acpi")) out.push("/sys/firmware/acpi");
  const windows =
    sp.os.preset === "windows" || sp.os.osId === "windows" || sp.os.sysname === "Windows_NT";
  if (windows) {
    for (const dir of [
      "/var/lib/pacman",
      "/var/lib/dpkg",
      "/var/lib/rpm",
      "/var/lib/apk",
      "/usr/lib/sysimage/rpm",
      "/var/lib/flatpak",
      "/var/lib/snapd",
    ]) {
      if (existsSync(dir)) out.push(dir);
    }
  }
  return out;
}

export function spoofShimEnv(config: BoxConfig): Record<string, string> {
  const sp = config.spoofing;
  if (!sp?.enabled) return {};
  const model = buildSpoofModel(config);
  const seed = effectiveSpoofSeed(config);
  const env: Record<string, string> = { SANDBOX_SPOOF: "1" };
  if (sp.gpu.enabled) {
    env.SANDBOX_SPOOF_GPU = "1";
    env.SANDBOX_SPOOF_GPU_DRIVER =
      model.gpu.vendorId === "10de" ? "nouveau" : model.gpu.vendorId === "1002" ? "amdgpu" : "i915";
    env.SANDBOX_SPOOF_GPU_MODEL = model.gpu.model;
    env.SANDBOX_SPOOF_GPU_DEVICE = "/tmp/.sandbox-gpu/renderD128";
  }
  if (sp.network.enabled && model.network.applicable) {
    env.SANDBOX_SPOOF_NET = "1";
    env.SANDBOX_SPOOF_IFACE = model.network.iface;
    env.SANDBOX_SPOOF_IP = model.network.ip;
    env.SANDBOX_SPOOF_PREFIX = "24";
    env.SANDBOX_SPOOF_MAC = model.network.mac;
  }
  if (sp.disks.enabled) env.SANDBOX_SPOOF_FS_TYPE = model.os.fsType || "ext4";
  if (sp.audio.enabled) {
    // Mask client identity toward the shared PipeWire/Pulse server: box apps
    // present neutral names instead of the real application identity.
    env.PIPEWIRE_PROPS = '{ node.description = "Built-in Audio Analog Stereo" }';
    env["PULSE_PROP_application.name"] = "audio-client";
  }
  if (model.os.osId === "windows") {
    env.XCURSOR_THEME = "Windows";
  }
  if (sp.cpu.enabled) {
    env.SANDBOX_SPOOF_CPUID = "1";
    env.SANDBOX_SPOOF_CPUID_VENDOR = model.cpu.vendor;
    env.SANDBOX_SPOOF_CPUID_BRAND = model.cpu.brand.padEnd(48, " ").slice(0, 48);
    env.SANDBOX_SPOOF_CPUID_FAMILY = String(model.cpu.family);
    env.SANDBOX_SPOOF_CPUID_MODEL = String(model.cpu.model);
    env.SANDBOX_SPOOF_CPUID_STEPPING = String(model.cpu.stepping);
    env.SANDBOX_SPOOF_NPROCS = String(model.cpu.threads);
    if (sp.antiVm.enabled && sp.antiVm.hideHypervisor) env.SANDBOX_SPOOF_CPUID_HYPERVISOR = "0";
    if (sp.cpu.rdtsc) {
      env.SANDBOX_SPOOF_TSC = "1";
      env.SANDBOX_SPOOF_TSC_MHZ = String(model.cpu.mhz);
      env.SANDBOX_SPOOF_TSC_OFFSET = `0x${digest(seed, "tsc/offset").subarray(0, 4).toString("hex")}`;
      env.SANDBOX_SPOOF_TSC_AUX = String(digest(seed, "tsc/aux")[0] % Math.max(1, model.cpu.threads));
    }
  }
  if (sp.memory.enabled) {
    env.SANDBOX_SPOOF_SYSINFO = "1";
    env.SANDBOX_SPOOF_TOTALRAM_KB = String(model.memory.totalMb * 1024);
    env.SANDBOX_SPOOF_TOTALSWAP_KB = String(model.memory.swapMb * 1024);
  }
  if (sp.disks.enabled) {
    env.SANDBOX_SPOOF_STATFS = "1";
    env.SANDBOX_SPOOF_DISK_TOTAL_KB = String(model.disk.sizeGb * 1024 * 1024);
    env.SANDBOX_SPOOF_MOUNTS = "/tmp/.sandbox-spoof-mounts";
    env.SANDBOX_SPOOF_MOUNTINFO = "/tmp/.sandbox-spoof-mountinfo";
  }
  if (sp.os.enabled) {
    env.SANDBOX_SPOOF_UNAME = "1";
    env.SANDBOX_SPOOF_SYSNAME = model.os.sysname;
    env.SANDBOX_SPOOF_RELEASE = model.os.release;
    env.SANDBOX_SPOOF_VERSION = model.os.version;
    env.SANDBOX_SPOOF_MACHINE = "x86_64";
    if (model.os.timezone) env.TZ = model.os.timezone;
    if (model.os.locale) env.LANG = model.os.locale;
    if (model.os.desktop) {
      env.XDG_CURRENT_DESKTOP = model.os.desktop;
      env.XDG_SESSION_DESKTOP = model.os.desktop.toLowerCase();
      env.DESKTOP_SESSION = model.os.desktop.toLowerCase();
    }
  }
  return env;
}

export function spoofWaylandArgs(config: BoxConfig): string[] | null {
  const sp = config.spoofing;
  if (!sp?.enabled || !sp.monitors.enabled) return null;
  const m = buildSpoofModel(config).monitor;
  return [
    "--output-make", m.make,
    "--output-model", m.model,
    "--output-serial", m.serial,
    "--output-width", String(m.width),
    "--output-height", String(m.height),
    "--output-refresh", String(m.refresh),
    "--output-scale", String(m.scale),
    "--output-phys-width", String(m.widthMm),
    "--output-phys-height", String(m.heightMm),
  ];
}

export function spoofingSuppressesGpuPassthrough(config: BoxConfig): boolean {
  return Boolean(config.spoofing?.enabled && config.spoofing.gpu.enabled);
}

export function spoofingSuppressesX11(config: BoxConfig): boolean {
  return Boolean(config.spoofing?.enabled && config.spoofing.monitors.enabled);
}

export function spoofingForcesNestedWayland(config: BoxConfig): boolean {
  return Boolean(config.spoofing?.enabled && config.spoofing.monitors.enabled && config.gui.enabled && config.gui.wayland);
}

/** TCP spoof sysctls to apply inside the managed network namespace. */
export function spoofTcpSysctls(config: BoxConfig): Array<{ path: string; value: string }> {
  const sp = config.spoofing;
  if (!sp?.enabled || !sp.tcp.enabled) return [];
  const model = buildSpoofModel(config);
  const t = model.tcp;
  const extra =
    t.profile === "windows"
      ? { synRetries: 2, finTimeout: 30, keepaliveTime: 7200, keepaliveIntvl: 1, keepaliveProbes: 10 }
      : t.profile === "macos"
        ? { synRetries: 6, finTimeout: 15, keepaliveTime: 7200, keepaliveIntvl: 75, keepaliveProbes: 8 }
        : { synRetries: 6, finTimeout: 60, keepaliveTime: 7200, keepaliveIntvl: 75, keepaliveProbes: 9 };
  return [
    { path: "net/ipv4/ip_default_ttl", value: String(t.ttl) },
    { path: "net/ipv4/tcp_timestamps", value: t.timestamps ? "1" : "0" },
    { path: "net/ipv4/tcp_sack", value: t.sack ? "1" : "0" },
    { path: "net/ipv4/tcp_window_scaling", value: t.windowScaling ? "1" : "0" },
    { path: "net/ipv4/tcp_ecn", value: String(t.ecn) },
    { path: "net/ipv4/tcp_mtu_probing", value: "0" },
    { path: "net/ipv4/tcp_syn_retries", value: String(extra.synRetries) },
    { path: "net/ipv4/tcp_fin_timeout", value: String(extra.finTimeout) },
    { path: "net/ipv4/tcp_keepalive_time", value: String(extra.keepaliveTime) },
    { path: "net/ipv4/tcp_keepalive_intvl", value: String(extra.keepaliveIntvl) },
    { path: "net/ipv4/tcp_keepalive_probes", value: String(extra.keepaliveProbes) },
  ];
}

export function spoofNetworkMtu(config: BoxConfig): number | null {
  const sp = config.spoofing;
  if (!sp?.enabled || !sp.network.enabled || config.network.mode !== "managed") return null;
  return buildSpoofModel(config).network.mtu;
}

export function spoofTcpMss(config: BoxConfig): number | null {
  const sp = config.spoofing;
  if (!sp?.enabled || !sp.tcp.enabled) return null;
  return buildSpoofModel(config).tcp.mss;
}

/** TCP fingerprint values for managed-relay upstream sockets (host side).
 * The relay terminates the outer TCP connection, so the remote server sees
 * the relay's kernel stack; these setsockopts reshape it to the profile. */
export function spoofTcpRelayOptions(config: BoxConfig): { ttl?: number; mss?: number; rcvbuf?: number } | undefined {
  const sp = config.spoofing;
  if (!sp?.enabled || !sp.tcp.enabled) return undefined;
  const t = buildSpoofModel(config).tcp;
  const out = {
    ttl: t.ttl > 0 ? t.ttl : undefined,
    mss: t.mss > 0 ? t.mss : undefined,
    rcvbuf: t.windowKb > 0 ? t.windowKb * 1024 : undefined,
  };
  if (!out.ttl && !out.mss && !out.rcvbuf) return undefined;
  return out;
}

export function validateSpoofingConfig(sp: SpoofingConfig): void {
  if (!sp.enabled) return;
  if (sp.seed.length > 256) throw new Error("spoofing.seed is too long (max 256 chars)");
  if (sp.cpu.cores !== undefined && (sp.cpu.cores < 1 || sp.cpu.cores > 256)) {
    throw new Error("spoofing.cpu.cores must be between 1 and 256");
  }
  if (sp.cpu.threads !== undefined && (sp.cpu.threads < 1 || sp.cpu.threads > 512)) {
    throw new Error("spoofing.cpu.threads must be between 1 and 512");
  }
  if (sp.cpu.vendor && sp.cpu.vendor !== "GenuineIntel" && sp.cpu.vendor !== "AuthenticAMD") {
    throw new Error('spoofing.cpu.vendor must be "GenuineIntel" or "AuthenticAMD"');
  }
  if (sp.dmi.uuid && !/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$/.test(sp.dmi.uuid)) {
    throw new Error("spoofing.dmi.uuid must be a UUID (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)");
  }
  if (sp.gpu.vendorId && !/^(0x)?[0-9a-fA-F]{4}$/.test(sp.gpu.vendorId)) throw new Error("spoofing.gpu.vendorId must be 4 hex digits");
  if (sp.gpu.deviceId && !/^(0x)?[0-9a-fA-F]{4}$/.test(sp.gpu.deviceId)) throw new Error("spoofing.gpu.deviceId must be 4 hex digits");
  if (sp.network.iface && !/^[a-zA-Z0-9_.-]{1,15}$/.test(sp.network.iface)) throw new Error("spoofing.network.iface must be a valid interface name (max 15 chars)");
  if (sp.os.preset && !resolveSpoofingOsPreset(sp.os.preset)) {
    throw new Error(`spoofing.os.preset is invalid (${sp.os.preset})`);
  }
  if (sp.hardwarePreset && !resolveSpoofingHardwarePreset(sp.hardwarePreset)) {
    throw new Error(`spoofing.hardwarePreset is invalid (${sp.hardwarePreset})`);
  }
  if (sp.browser.profile && !resolveSpoofingBrowserProfile(sp.browser.profile)) {
    throw new Error(`spoofing.browser.profile is invalid (${sp.browser.profile})`);
  }
  if (sp.browser.enabled) {
    try {
      spoofingBrowserProfileForOs(sp.os, sp.browser.profile);
    } catch (error) {
      throw new Error(error instanceof Error ? error.message : String(error));
    }
    for (const host of sp.browser.bypass) {
      if (!/^(\*\.)?[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:[0-9]{1,5})?$|^\[?[0-9a-f:.]+\]?(:[0-9]{1,5})?$/.test(host)) {
        throw new Error(`spoofing.browser.bypass contains an invalid host pattern: ${host}`);
      }
    }
  }
  if (sp.os.timezone && !/^[A-Za-z0-9_+\-/]+$/.test(sp.os.timezone)) throw new Error("spoofing.os.timezone contains invalid characters");
  if (sp.tcp.mss !== undefined && (sp.tcp.mss < 536 || sp.tcp.mss > 65535)) throw new Error("spoofing.tcp.mss must be between 536 and 65535");
  if (sp.tcp.ttl !== undefined && (sp.tcp.ttl < 1 || sp.tcp.ttl > 255)) throw new Error("spoofing.tcp.ttl must be between 1 and 255");
  for (const [label, val] of [
    ["spoofing.os.release", sp.os.release],
    ["spoofing.os.version", sp.os.version],
    ["spoofing.os.sysname", sp.os.sysname],
    ["spoofing.os.osName", sp.os.osName],
    ["spoofing.os.osVersion", sp.os.osVersion],
    ["spoofing.os.osId", sp.os.osId],
    ["spoofing.os.desktop", sp.os.desktop],
  ] as Array<[string, string | undefined]>) {
    if (val && /[\0\n]/.test(val)) throw new Error(`${label} must not contain newlines`);
  }
}

/** Read generated model for an already-prepared box (for RPC/audit/UI). */
export function readSpoofModel(name: string, config: BoxConfig): SpoofModel {
  return buildSpoofModel(config);
}
