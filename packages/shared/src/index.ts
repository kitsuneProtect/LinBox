export type FilesystemMode = "overlay" | "ephemeral" | "readonly";

export type NetworkMode = "isolated" | "host" | "managed";
export type NetworkBackend = "auto" | "pasta" | "slirp4netns" | "veth" | "tap";
export type ActiveNetworkBackend = "pasta" | "slirp4netns" | "veth" | "tap";
export type ProxyMode = "off" | "env" | "transparent" | "both";
export type NetworkProtocol = "tcp" | "udp" | "icmp" | "any";
export type NetworkRuleAction = "allow" | "deny";

export interface PortForward {
  host: number;
  guest: number;
  protocol?: "tcp" | "udp";
  /** Host bind address (default 127.0.0.1) */
  hostAddress?: string;
}

export interface NetworkDnsConfig {
  enabled: boolean;
  /** any: allow all except deny; allow: allow-list only (deny overrides); deny: deny-list */
  mode: "any" | "allow" | "deny";
  /** Domain patterns: "example.com" (also subdomains), "*.example.com", "*" */
  allow: string[];
  deny: string[];
  /** Upstream DNS servers (IP or IP:port); empty = host /etc/resolv.conf */
  servers: string[];
}

export interface NetworkRule {
  action: NetworkRuleAction;
  /** IPv4/IPv6 address or CIDR; empty / "*" / "any" = any destination */
  cidr?: string;
  /** Port or range "443", "8000-8100"; ignored for icmp */
  port?: number | string;
  protocol?: NetworkProtocol;
  comment?: string;
}

export interface FilesystemConfig {
  /** overlay: persistent copy-on-write; ephemeral: writes vanish; readonly: host is read-only */
  mode: FilesystemMode;
  /** Directories overlaid inside the sandbox (defaults to $HOME) */
  overlayPaths: string[];
  /** Extra host paths mounted read-write */
  rwPaths: string[];
  /** Extra host paths mounted read-only */
  roPaths: string[];
  /** Paths replaced with an empty tmpfs */
  tmpfs: string[];
}

export interface NetworkConfig {
  /** Legacy flag kept in sync with mode !== "isolated" */
  enabled: boolean;
  mode: NetworkMode;
  /** Managed backend: auto prefers pasta, then slirp4netns; veth requires the privileged helper */
  backend?: NetworkBackend;
  /** Optional proxy URL: http://[user:pass@]host:port or socks5://[user:pass@]host:port */
  proxy?: string;
  proxyMode: ProxyMode;
  dns: NetworkDnsConfig;
  rules: NetworkRule[];
  /** Reserved for the netns port publisher */
  ports: PortForward[];
  /** Static IPv4 address with prefix (e.g. 10.0.2.15/24); default derived from box name */
  staticIp?: string;
  /** Static MAC address (e.g. 02:42:0a:00:02:0f); default derived from box name */
  staticMac?: string;
  /** Host bridge for the tap backend (e.g. br0); the box tap attaches to it */
  tapBridge?: string;
  /** Incoming connections policy in managed mode (default deny except published ports) */
  incoming: "deny" | "allow";
}

export type AudioPolicy = "full" | "pulse";
export type ClipboardPolicy = "host" | "private" | "none";

export interface GuiConfig {
  /** Bind display and audio sockets into the sandbox */
  enabled: boolean;
  wayland: boolean;
  x11: boolean;
  audio: boolean;
  /** Bind /dev/dri render nodes (hardware acceleration; weakens isolation) */
  gpu: boolean;
  /** Bind the session D-Bus socket (portals, notifications, settings) */
  dbus: boolean;
  /** Filter the session bus through the allow-list D-Bus proxy (default true) */
  dbusFilter: boolean;
  /** Extra allowed D-Bus bus-name patterns (exact or trailing *) */
  dbusAllow: string[];
  /** Denied D-Bus bus-name patterns (override allow; secrets/keyring are always denied in filtered mode) */
  dbusDeny: string[];
  /** Audio socket policy: full = PipeWire + Pulse; pulse = PulseAudio socket only (no PipeWire capture/device access) */
  audioPolicy: AudioPolicy;
  /** Clipboard isolation: host (direct host Wayland clipboard), private (nested compositor local), none */
  clipboard: ClipboardPolicy;
  /** Run Wayland clients through a nested wlroots compositor (hides host screencopy/data-control/virtual-keyboard protocols) */
  nestedWayland: boolean;
  /** Desktop protection: blocks screenshots/keylogging (forces nested Wayland, disables X11, filtered D-Bus, Pulse-only audio, private clipboard) */
  protect: boolean;
}

export type GuiInput = Partial<GuiConfig>;

export interface EventFilter {
  name?: string;
  tab?: "log" | "files" | "net";
  lines?: number;
  intervalMs?: number;
}

export interface PreviewEventData {
  name?: string;
  tab?: "log" | "files" | "net";
  content?: string;
  path?: string;
  changes?: ChangeEntry[];
  totalSize?: number;
  activities?: FileActivity[];
  auditAvailable?: boolean;
  traceEnabled?: boolean;
  connections?: ConnectionEntry[];
  traced?: ConnectionEntry[];
  running?: boolean;
  error?: string;
}

export interface TickEvent {
  boxes: BoxInfo[];
  processes: Record<string, ProcessNode[]>;
  preview?: PreviewEventData;
  ts: number;
}

export interface PtyOpenResult {
  id: string;
  pid: number;
  cols: number;
  rows: number;
}

export interface PtyEvent {
  type: "snapshot" | "data" | "exit";
  data?: string;
  exitCode?: number | null;
  signal?: string | null;
}

export type SeccompMode = "deny" | "allowlist";
export type LandlockMode = "allowlist" | "denylist";
export type LandlockAccess = "read" | "write" | "full";

export interface LandlockNetworkConfig {
  enabled: boolean;
  /** Allowed TCP connect destination ports; empty = deny all TCP connect */
  connectPorts: number[];
  /** Allowed TCP bind ports (0 = ephemeral port); empty = deny all TCP bind */
  bindPorts: number[];
}

export interface LandlockConfig {
  enabled: boolean;
  mode: LandlockMode;
  /** Paths granted access in allowlist mode */
  allow: string[];
  /** Paths denied in denylist mode (default: ~/.ssh, ~/.gnupg, ~/.local/share/keyrings) */
  deny: string[];
  /** Access granted to allow paths in allowlist mode */
  access: LandlockAccess;
  network: LandlockNetworkConfig;
}

export interface SecurityConfig {
  /** Install a seccomp-bpf filter */
  seccomp: boolean;
  /** deny: block-list of dangerous syscalls; allowlist: only explicitly allowed syscalls */
  seccompMode: SeccompMode;
  /** Disable creation of nested user namespaces inside the sandbox */
  disableUserns: boolean;
  /** Drop all capabilities inside the sandbox */
  dropCaps: boolean;
  /** Landlock filesystem/network restriction (per-path allow/deny, TCP port policy) */
  landlock: LandlockConfig;
  /** Confidential box: non-dumpable processes (LD_PRELOAD shim + launcher), private supervisor for nsenter; partial same-UID host protection */
  confidential: boolean;
}

export interface SecurityInput {
  seccomp?: boolean;
  seccompMode?: SeccompMode;
  disableUserns?: boolean;
  dropCaps?: boolean;
  landlock?: Partial<Omit<LandlockConfig, "network">> & { network?: Partial<LandlockNetworkConfig> };
  confidential?: boolean;
}

export interface LimitsConfig {
  memoryMb?: number;
  pidsMax?: number;
  cpuPercent?: number;
  /** Per-process RLIMIT_AS in MiB (box command and nsenter-spawned commands) */
  processMemoryMb?: number;
  /** cgroup v2 memory.high in MiB */
  memoryHighMb?: number;
  /** cgroup v2 memory.swap.max in MiB (0 disables swap) */
  memorySwapMaxMb?: number;
  /** cgroup v2 cpu.weight (1..10000) */
  cpuWeight?: number;
  /** cgroup v2 io.weight (1..10000) */
  ioWeight?: number;
  /** cgroup v2 io.max raw lines, separated by ';' or newlines, e.g. "8:0 rbps=1048576 wbps=524288" */
  ioMax?: string;
  /** cgroup v2 cpuset.cpus, e.g. "0-3" */
  cpusetCpus?: string;
  /** cgroup v2 cpuset.mems, e.g. "0" */
  cpusetMems?: string;
}

export interface FingerprintConfig {
  /** Spoof /etc/machine-id (and /var/lib/dbus/machine-id) with a deterministic per-box id */
  machineId: boolean;
  /** Replace /etc/passwd, /etc/group (and /etc/hostname) with a minimal sandbox view */
  passwd: boolean;
  /** Spoof MAC address (managed network identity; host sysfs net view is hidden) */
  mac: boolean;
  /** Spoof IP addresses (managed network identity; host sysfs net view is hidden) */
  ip: boolean;
}

export interface PrivacyConfig {
  /** Mask default secret dirs (~/.ssh, ~/.gnupg, ~/.local/share/keyrings) with empty tmpfs */
  maskSecrets: boolean;
  /** Additional paths to mask with empty tmpfs (dirs) or an empty read-only file (files) */
  maskPaths: string[];
  /** Anti-fingerprinting master toggle */
  antiFingerprint: boolean;
  fingerprint: FingerprintConfig;
}

export interface PrivacyInput {
  maskSecrets?: boolean;
  maskPaths?: string[];
  antiFingerprint?: boolean;
  fingerprint?: Partial<FingerprintConfig>;
}

export const DEFAULT_SECRET_MASK_PATHS = ["~/.ssh", "~/.gnupg", "~/.local/share/keyrings"] as const;

export type SpoofingConsistency = "strict" | "best-effort";
export type SpoofingProfile = "generic-desktop" | "generic-laptop";
export type SpoofingTcpProfile = "linux" | "windows" | "macos";
export type SpoofingOsPresetId =
  | "ubuntu"
  | "debian"
  | "fedora"
  | "arch"
  | "android"
  | "windows"
  | "linuxmint"
  | "kali"
  | "opensuse"
  | "alpine";

export interface SpoofingOsPresetDefinition {
  id: SpoofingOsPresetId;
  label: string;
  sysname: string;
  release: string;
  version: string;
  /** Compiler/build line used in /proc/version after the kernel release. */
  build: string;
  /** Prefix used in /proc/version (Linux version / Windows NT version). */
  procPrefix?: string;
  osName: string;
  osVersion: string;
  osId: string;
  osCodename?: string;
  osVersionId?: string;
  osIdLike?: string;
  homeUrl: string;
  supportUrl?: string;
  bugReportUrl?: string;
  privacyUrl?: string;
  desktop?: string;
  locale?: string;
}

export const SPOOFING_OS_PRESETS: readonly SpoofingOsPresetDefinition[] = [
  {
    id: "ubuntu",
    label: "Ubuntu 24.04 LTS",
    sysname: "Linux",
    release: "6.8.0-51-generic",
    version: "#52-Ubuntu SMP PREEMPT_DYNAMIC Mon Oct 14 13:42:15 UTC 2024",
    build: "(buildd@lcy02-amd64-080) (gcc (Ubuntu 13.2.0-23ubuntu4) 13.2.0, GNU ld (GNU Binutils for Ubuntu) 2.42)",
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
    desktop: "GNOME",
  },
  {
    id: "debian",
    label: "Debian 12 (bookworm)",
    sysname: "Linux",
    release: "6.1.0-28-amd64",
    version: "#1 SMP PREEMPT_DYNAMIC Debian 6.1.119-1 (2024-11-22)",
    build: "(buildd@lcy02-amd64-080) (gcc (Debian 12.2.0-14) 12.2.0, GNU ld (GNU Binutils for Debian) 2.40)",
    osName: "Debian GNU/Linux",
    osVersion: "12 (bookworm)",
    osId: "debian",
    osCodename: "bookworm",
    osVersionId: "12",
    homeUrl: "https://www.debian.org/",
    supportUrl: "https://www.debian.org/support",
    bugReportUrl: "https://bugs.debian.org/",
    desktop: "GNOME",
  },
  {
    id: "fedora",
    label: "Fedora 41 Workstation",
    sysname: "Linux",
    release: "6.11.10-300.fc41.x86_64",
    version: "#1 SMP PREEMPT_DYNAMIC Fri Nov 22 18:04:11 UTC 2024",
    build: "(mockbuild@bkernel01.iad2.fedoraproject.org) (gcc (GCC) 14.2.1 20240912 (Red Hat 14.2.1-3), GNU ld version 2.43.1-2.fc41)",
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
    desktop: "GNOME",
  },
  {
    id: "arch",
    label: "Arch Linux (rolling)",
    sysname: "Linux",
    release: "6.12.4-arch1-1",
    version: "#1 SMP PREEMPT_DYNAMIC Thu, 12 Dec 2024 18:20:00 +0000",
    build: "(linux@archlinux) (gcc (GCC) 14.2.1 20240910, GNU ld (GNU Binutils) 2.43.0)",
    osName: "Arch Linux",
    osVersion: "rolling",
    osId: "arch",
    homeUrl: "https://archlinux.org/",
    supportUrl: "https://bbs.archlinux.org/",
    bugReportUrl: "https://gitlab.archlinux.org/archlinux/archlinux/-/issues",
    privacyUrl: "https://terms.archlinux.org/docs/privacy-policy/",
    desktop: "GNOME",
  },
  {
    id: "android",
    label: "Android 14",
    sysname: "Linux",
    release: "6.1.75-android14-11-g3f1a2b4c5d6e",
    version: "#1 SMP PREEMPT Tue Oct 8 12:00:00 UTC 2024",
    build: "(build-user@build-host) (Android (11368308, +pgo, +bolt, +lto, +mlgo, based on r416183c) clang version 18.0.0, LLD 18.0.0)",
    osName: "Android",
    osVersion: "14",
    osId: "android",
    osCodename: "UpsideDownCake",
    osVersionId: "14",
    homeUrl: "https://www.android.com/",
    supportUrl: "https://support.google.com/android/",
    bugReportUrl: "https://issuetracker.google.com/",
    privacyUrl: "https://policies.google.com/privacy",
    desktop: "Android",
  },
  {
    id: "windows",
    label: "Windows 11 24H2",
    sysname: "Windows_NT",
    release: "10.0.26100",
    version: "Windows 11 Pro 24H2 (build 26100)",
    procPrefix: "Windows NT version",
    build: "",
    osName: "Windows 11",
    osVersion: "24H2 (build 26100)",
    osId: "windows",
    osCodename: "24H2",
    osVersionId: "26100",
    homeUrl: "https://www.microsoft.com/windows/",
    supportUrl: "https://support.microsoft.com/windows",
    bugReportUrl: "https://feedbackportal.microsoft.com/",
    privacyUrl: "https://privacy.microsoft.com/privacystatement",
    desktop: "Windows",
    locale: "en-US",
  },
  {
    id: "linuxmint",
    label: "Linux Mint 22 (Wilma)",
    sysname: "Linux",
    release: "6.8.0-51-generic",
    version: "#52-Ubuntu SMP PREEMPT_DYNAMIC Mon Oct 14 13:42:15 UTC 2024",
    build: "(buildd@lcy02-amd64-080) (gcc (Ubuntu 13.2.0-23ubuntu4) 13.2.0, GNU ld (GNU Binutils for Ubuntu) 2.42)",
    osName: "Linux Mint",
    osVersion: "22 (Wilma)",
    osId: "linuxmint",
    osCodename: "wilma",
    osVersionId: "22",
    osIdLike: "ubuntu debian",
    homeUrl: "https://linuxmint.com/",
    supportUrl: "https://forums.linuxmint.com/",
    bugReportUrl: "https://github.com/linuxmint/linuxmint/issues",
    privacyUrl: "https://linuxmint.com/privacy.php",
    desktop: "Cinnamon",
  },
  {
    id: "kali",
    label: "Kali Linux 2024.4",
    sysname: "Linux",
    release: "6.11.2-amd64",
    version: "#1 SMP PREEMPT_DYNAMIC Kali 6.11.2-1kali1 (2024-10-15)",
    build: "(buildd@kali) (gcc (Debian 14.2.0-8) 14.2.0, GNU ld (GNU Binutils for Debian) 2.43.1)",
    osName: "Kali GNU/Linux",
    osVersion: "2024.4",
    osId: "kali",
    osCodename: "kali-rolling",
    osVersionId: "2024.4",
    osIdLike: "debian",
    homeUrl: "https://www.kali.org/",
    supportUrl: "https://forums.kali.org/",
    bugReportUrl: "https://bugs.kali.org/",
    privacyUrl: "https://www.kali.org/legal/privacy-policy/",
    desktop: "XFCE",
  },
  {
    id: "opensuse",
    label: "openSUSE Tumbleweed",
    sysname: "Linux",
    release: "6.11.8-1-default",
    version: "#1 SMP PREEMPT_DYNAMIC openSUSE Tumbleweed 6.11.8-1 (2024-12-05)",
    build: "(abuild@buildhost) (gcc (SUSE Linux) 14.2.0, GNU ld (GNU Binutils; openSUSE Tumbleweed) 2.43.0)",
    osName: "openSUSE Tumbleweed",
    osVersion: "20241201",
    osId: "opensuse-tumbleweed",
    osCodename: "tumbleweed",
    osVersionId: "20241201",
    osIdLike: "opensuse suse",
    homeUrl: "https://www.opensuse.org/",
    supportUrl: "https://forums.opensuse.org/",
    bugReportUrl: "https://bugzilla.opensuse.org/",
    privacyUrl: "https://en.opensuse.org/Privacy_policy",
    desktop: "KDE",
  },
  {
    id: "alpine",
    label: "Alpine Linux 3.21",
    sysname: "Linux",
    release: "6.12.4-0-lts",
    version: "#1-Alpine SMP PREEMPT_DYNAMIC 2024-12-12 10:00:00",
    build: "(buildozer@build) (gcc (Alpine 14.2.0) 14.2.0, GNU ld (GNU Binutils) 2.43)",
    osName: "Alpine Linux",
    osVersion: "3.21.0",
    osId: "alpine",
    osCodename: "v3.21",
    osVersionId: "3.21.0",
    homeUrl: "https://alpinelinux.org/",
    supportUrl: "https://wiki.alpinelinux.org/",
    bugReportUrl: "https://gitlab.alpinelinux.org/alpine/aports/-/issues",
    privacyUrl: "https://alpinelinux.org/privacy-policy/",
    desktop: "XFCE",
  },
];

export const SPOOFING_OS_PRESET_IDS = SPOOFING_OS_PRESETS.map((p) => p.id) as readonly SpoofingOsPresetId[];
export const SPOOFING_OS_IDENTITY_FIELDS = [
  "sysname",
  "release",
  "version",
  "osName",
  "osVersion",
  "osId",
  "desktop",
] as const;

export function resolveSpoofingOsPreset(id?: string | null): SpoofingOsPresetDefinition | undefined {
  if (!id) return undefined;
  const key = id.trim().toLowerCase();
  if (!key || key === "auto" || key === "none") return undefined;
  return SPOOFING_OS_PRESETS.find((p) => p.id === key || p.osId === key);
}

export function spoofingOsPresetFields(id: string): Partial<SpoofingOsConfig> | undefined {
  const preset = resolveSpoofingOsPreset(id);
  if (!preset) return undefined;
  return {
    preset: preset.id,
    sysname: preset.sysname,
    release: preset.release,
    version: preset.version,
    osName: preset.osName,
    osVersion: preset.osVersion,
    osId: preset.osId,
    desktop: preset.desktop,
  };
}

export type SpoofingHardwarePresetId = "office" | "gaming" | "workstation" | "laptop" | "ultrabook" | "minimal";

export interface SpoofingHardwareCpuChoice {
  brand: string;
  vendor: "GenuineIntel" | "AuthenticAMD";
  cores: number;
  threads: number;
  mhz: number;
}

export interface SpoofingHardwareMemoryChoice {
  totalMb: number;
  type: string;
  speedMhz: number;
  modules: number;
  formFactor: "DIMM" | "SODIMM";
}

export interface SpoofingHardwareDiskChoice {
  model: string;
  vendor: string;
  sizeGb: number;
  rotational: boolean;
  nvme: boolean;
}

export interface SpoofingHardwareGpuChoice {
  model: string;
  vendorId: string;
  deviceId: string;
  vramMb: number;
}

export interface SpoofingHardwareMonitorChoice {
  make: string;
  model: string;
  width: number;
  height: number;
  refresh: number;
  widthMm: number;
  heightMm: number;
}

export interface SpoofingHardwareDmiChoice {
  sysVendor: string;
  product: string;
  boardVendor: string;
  boardName: string;
  biosVendor: string;
  family?: string;
}

export interface SpoofingHardwarePresetDefinition {
  id: SpoofingHardwarePresetId;
  label: string;
  description: string;
  profile: SpoofingProfile;
  cpu: readonly SpoofingHardwareCpuChoice[];
  memory: readonly SpoofingHardwareMemoryChoice[];
  disks: readonly SpoofingHardwareDiskChoice[];
  gpu: readonly SpoofingHardwareGpuChoice[];
  monitors: readonly SpoofingHardwareMonitorChoice[];
  dmi: readonly SpoofingHardwareDmiChoice[];
  battery: boolean;
  keyboard?: string;
  mouse?: string;
  audioCard?: string;
}

export const SPOOFING_HARDWARE_PRESETS: readonly SpoofingHardwarePresetDefinition[] = [
  {
    id: "office",
    label: "Office PC",
    description: "офисный ПК: 8–32 ГБ RAM, 512 ГБ–1 ТБ SSD, 1080p 60 Гц",
    profile: "generic-desktop",
    cpu: [
      { brand: "Intel(R) Core(TM) i5-12400 CPU @ 2.50GHz", vendor: "GenuineIntel", cores: 6, threads: 12, mhz: 2500 },
      { brand: "Intel(R) Core(TM) i5-10400 CPU @ 2.90GHz", vendor: "GenuineIntel", cores: 6, threads: 12, mhz: 2904 },
      { brand: "Intel(R) Core(TM) i7-10700 CPU @ 2.90GHz", vendor: "GenuineIntel", cores: 8, threads: 16, mhz: 2904 },
    ],
    memory: [
      { totalMb: 8192, type: "DDR4", speedMhz: 2666, modules: 2, formFactor: "DIMM" },
      { totalMb: 16384, type: "DDR4", speedMhz: 3200, modules: 2, formFactor: "DIMM" },
      { totalMb: 32768, type: "DDR4", speedMhz: 3200, modules: 2, formFactor: "DIMM" },
    ],
    disks: [
      { model: "Samsung SSD 870 EVO 500GB", vendor: "Samsung", sizeGb: 500, rotational: false, nvme: false },
      { model: "WDC PC SN730 SDBPNTY-512G-1001", vendor: "WDC", sizeGb: 512, rotational: false, nvme: true },
      { model: "CT1000MX500SSD1", vendor: "Crucial", sizeGb: 1000, rotational: false, nvme: false },
    ],
    gpu: [
      { model: "Intel(R) UHD Graphics 630", vendorId: "8086", deviceId: "3e92", vramMb: 1024 },
      { model: "Intel(R) UHD Graphics 770", vendorId: "8086", deviceId: "4680", vramMb: 2048 },
    ],
    monitors: [
      { make: "Dell Inc.", model: "DELL P2419H", width: 1920, height: 1080, refresh: 60, widthMm: 527, heightMm: 296 },
      { make: "LG Electronics", model: "LG 24MK600M", width: 1920, height: 1080, refresh: 60, widthMm: 527, heightMm: 296 },
      { make: "HP", model: "HP E24 G5", width: 1920, height: 1080, refresh: 60, widthMm: 527, heightMm: 296 },
    ],
    dmi: [
      { sysVendor: "Dell Inc.", product: "OptiPlex 7090", boardVendor: "Dell Inc.", boardName: "0K3J1V", biosVendor: "Dell Inc." },
      { sysVendor: "HP", product: "EliteDesk 800 G6 Desktop Mini PC", boardVendor: "HP", boardName: "87C4", biosVendor: "HP" },
      { sysVendor: "LENOVO", product: "ThinkCentre M70q Gen 3", boardVendor: "LENOVO", boardName: "32T1", biosVendor: "LENOVO" },
    ],
    battery: false,
    keyboard: "Dell KB216 Wired Keyboard",
    mouse: "Dell MS116 USB Optical Mouse",
    audioCard: "HDA Intel PCH",
  },
  {
    id: "gaming",
    label: "Gaming PC",
    description: "игровой ПК: 32–64 ГБ DDR5, 2 ТБ NVMe, 1440p 165 Гц",
    profile: "generic-desktop",
    cpu: [
      { brand: "AMD Ryzen 7 5800X3D 8-Core Processor", vendor: "AuthenticAMD", cores: 8, threads: 16, mhz: 3400 },
      { brand: "AMD Ryzen 7 7800X3D 8-Core Processor", vendor: "AuthenticAMD", cores: 8, threads: 16, mhz: 4200 },
      { brand: "Intel(R) Core(TM) i7-13700K", vendor: "GenuineIntel", cores: 16, threads: 24, mhz: 3400 },
    ],
    memory: [
      { totalMb: 32768, type: "DDR5", speedMhz: 5600, modules: 2, formFactor: "DIMM" },
      { totalMb: 32768, type: "DDR5", speedMhz: 6000, modules: 2, formFactor: "DIMM" },
      { totalMb: 65536, type: "DDR5", speedMhz: 5600, modules: 2, formFactor: "DIMM" },
    ],
    disks: [
      { model: "Samsung SSD 990 PRO 2TB", vendor: "Samsung", sizeGb: 2000, rotational: false, nvme: true },
      { model: "WDC Black SN850X 2TB", vendor: "WDC", sizeGb: 2000, rotational: false, nvme: true },
      { model: "Crucial P5 Plus 2TB", vendor: "Crucial", sizeGb: 2000, rotational: false, nvme: true },
    ],
    gpu: [
      { model: "AMD Radeon RX 6700 XT", vendorId: "1002", deviceId: "73df", vramMb: 12288 },
      { model: "NVIDIA GeForce RTX 3060", vendorId: "10de", deviceId: "2504", vramMb: 12288 },
      { model: "NVIDIA GeForce RTX 4070", vendorId: "10de", deviceId: "2786", vramMb: 12288 },
    ],
    monitors: [
      { make: "ASUSTeK Computer Inc.", model: "ASUS VG27AQ", width: 2560, height: 1440, refresh: 165, widthMm: 596, heightMm: 336 },
      { make: "LG Electronics", model: "LG 27GL850", width: 2560, height: 1440, refresh: 144, widthMm: 597, heightMm: 336 },
      { make: "AOC", model: "AOC 24G2W1G4", width: 1920, height: 1080, refresh: 144, widthMm: 527, heightMm: 296 },
    ],
    dmi: [
      { sysVendor: "ASUS", product: "System Product Name", boardVendor: "ASUSTeK COMPUTER INC.", boardName: "ROG STRIX B650E-F GAMING WIFI", biosVendor: "American Megatrends Inc." },
      { sysVendor: "Micro-Star International Co., Ltd.", product: "MS-7D75", boardVendor: "Micro-Star International Co., Ltd.", boardName: "MAG B650 TOMAHAWK WIFI", biosVendor: "American Megatrends Inc." },
      { sysVendor: "Gigabyte Technology Co., Ltd.", product: "X670 AORUS ELITE AX", boardVendor: "Gigabyte Technology Co., Ltd.", boardName: "X670 AORUS ELITE AX", biosVendor: "American Megatrends Inc." },
    ],
    battery: false,
    keyboard: "Logitech G413 Carbon Mechanical Keyboard",
    mouse: "Logitech G502 HERO Gaming Mouse",
    audioCard: "HDA ATI HDMI",
  },
  {
    id: "workstation",
    label: "Workstation",
    description: "рабочая станция: 64–128 ГБ RAM, 2 ТБ NVMe, 4K 60 Гц",
    profile: "generic-desktop",
    cpu: [
      { brand: "AMD Ryzen 9 7950X 16-Core Processor", vendor: "AuthenticAMD", cores: 16, threads: 32, mhz: 4500 },
      { brand: "Intel(R) Core(TM) i9-13900K", vendor: "GenuineIntel", cores: 24, threads: 32, mhz: 3000 },
      { brand: "AMD Ryzen 9 5950X 16-Core Processor", vendor: "AuthenticAMD", cores: 16, threads: 32, mhz: 3400 },
    ],
    memory: [
      { totalMb: 65536, type: "DDR5", speedMhz: 5600, modules: 4, formFactor: "DIMM" },
      { totalMb: 131072, type: "DDR5", speedMhz: 5200, modules: 4, formFactor: "DIMM" },
      { totalMb: 65536, type: "DDR4", speedMhz: 3600, modules: 4, formFactor: "DIMM" },
    ],
    disks: [
      { model: "Samsung SSD 990 PRO 2TB", vendor: "Samsung", sizeGb: 2000, rotational: false, nvme: true },
      { model: "WDC Black SN850X 2TB", vendor: "WDC", sizeGb: 2000, rotational: false, nvme: true },
      { model: "Seagate FireCuda 530 2TB", vendor: "Seagate", sizeGb: 2000, rotational: false, nvme: true },
    ],
    gpu: [
      { model: "NVIDIA GeForce RTX 4070", vendorId: "10de", deviceId: "2786", vramMb: 12288 },
      { model: "NVIDIA GeForce RTX 4090", vendorId: "10de", deviceId: "2684", vramMb: 24576 },
      { model: "AMD Radeon PRO W6800", vendorId: "1002", deviceId: "73a3", vramMb: 32768 },
    ],
    monitors: [
      { make: "Dell Inc.", model: "DELL U2723QE", width: 3840, height: 2160, refresh: 60, widthMm: 597, heightMm: 336 },
      { make: "LG Electronics", model: "LG 27UL500", width: 3840, height: 2160, refresh: 60, widthMm: 597, heightMm: 336 },
      { make: "ASUSTeK Computer Inc.", model: "ASUS ProArt PA279CV", width: 3840, height: 2160, refresh: 60, widthMm: 596, heightMm: 335 },
    ],
    dmi: [
      { sysVendor: "HP", product: "HP Z4 G4 Workstation", boardVendor: "HP", boardName: "81C5", biosVendor: "HP" },
      { sysVendor: "Dell Inc.", product: "Precision 3660 Tower", boardVendor: "Dell Inc.", boardName: "0K3J1V", biosVendor: "Dell Inc." },
      { sysVendor: "LENOVO", product: "ThinkStation P360 Tower", boardVendor: "LENOVO", boardName: "1058", biosVendor: "LENOVO" },
    ],
    battery: false,
    keyboard: "Dell KB522 Business Multimedia Keyboard",
    mouse: "Logitech MX Master 3S",
    audioCard: "HDA Intel PCH",
  },
  {
    id: "laptop",
    label: "Laptop",
    description: "ноутбук: 8–32 ГБ RAM, 512 ГБ–1 ТБ SSD, 1080p 60 Гц, батарея",
    profile: "generic-laptop",
    cpu: [
      { brand: "Intel(R) Core(TM) i5-1240P", vendor: "GenuineIntel", cores: 12, threads: 16, mhz: 1700 },
      { brand: "Intel(R) Core(TM) i7-1260P", vendor: "GenuineIntel", cores: 12, threads: 16, mhz: 2100 },
      { brand: "AMD Ryzen 5 5625U with Radeon Graphics", vendor: "AuthenticAMD", cores: 6, threads: 12, mhz: 2300 },
    ],
    memory: [
      { totalMb: 8192, type: "DDR4", speedMhz: 3200, modules: 2, formFactor: "SODIMM" },
      { totalMb: 16384, type: "DDR4", speedMhz: 3200, modules: 2, formFactor: "SODIMM" },
      { totalMb: 16384, type: "DDR5", speedMhz: 4800, modules: 2, formFactor: "SODIMM" },
      { totalMb: 32768, type: "DDR5", speedMhz: 4800, modules: 2, formFactor: "SODIMM" },
    ],
    disks: [
      { model: "WDC PC SN730 SDBPNTY-512G-1001", vendor: "WDC", sizeGb: 512, rotational: false, nvme: true },
      { model: "Samsung SSD 980 1TB", vendor: "Samsung", sizeGb: 1000, rotational: false, nvme: true },
      { model: "Crucial P3 Plus 1TB", vendor: "Crucial", sizeGb: 1000, rotational: false, nvme: true },
    ],
    gpu: [
      { model: "Intel(R) Iris(R) Xe Graphics", vendorId: "8086", deviceId: "9a49", vramMb: 4096 },
      { model: "AMD Radeon 660M", vendorId: "1002", deviceId: "1681", vramMb: 2048 },
      { model: "Intel(R) UHD Graphics 620", vendorId: "8086", deviceId: "5917", vramMb: 1024 },
    ],
    monitors: [
      { make: "BOE", model: "BOE NV140FHM-N4K", width: 1920, height: 1080, refresh: 60, widthMm: 309, heightMm: 174 },
      { make: "AU Optronics", model: "AUO B156HAN02.1", width: 1920, height: 1080, refresh: 60, widthMm: 344, heightMm: 194 },
      { make: "Sharp", model: "LQ133M1JW41", width: 2560, height: 1600, refresh: 60, widthMm: 286, heightMm: 179 },
    ],
    dmi: [
      { sysVendor: "Dell Inc.", product: "Latitude 5420", boardVendor: "Dell Inc.", boardName: "0H2X3V", biosVendor: "Dell Inc.", family: "Latitude" },
      { sysVendor: "LENOVO", product: "ThinkPad T14 Gen 2i", boardVendor: "LENOVO", boardName: "20W0S0P800", biosVendor: "LENOVO", family: "ThinkPad" },
      { sysVendor: "HP", product: "EliteBook 840 G8 Notebook PC", boardVendor: "HP", boardName: "8800", biosVendor: "HP", family: "EliteBook" },
      { sysVendor: "ASUS", product: "ZenBook UX425EA", boardVendor: "ASUSTeK COMPUTER INC.", boardName: "UX425EA", biosVendor: "ASUSTeK COMPUTER INC.", family: "ZenBook" },
    ],
    battery: true,
    keyboard: "AT Translated Set 2 keyboard",
    mouse: "SynPS/2 Synaptics TouchPad",
    audioCard: "HDA Intel PCH",
  },
  {
    id: "ultrabook",
    label: "Ultrabook",
    description: "ультрабук: 16–32 ГБ RAM, 1–2 ТБ NVMe, 2.8K/3K 120 Гц, батарея",
    profile: "generic-laptop",
    cpu: [
      { brand: "Intel(R) Core(TM) i7-1355U", vendor: "GenuineIntel", cores: 10, threads: 12, mhz: 1700 },
      { brand: "Intel(R) Core(TM) i7-1165G7 @ 2.80GHz", vendor: "GenuineIntel", cores: 4, threads: 8, mhz: 2800 },
      { brand: "AMD Ryzen 7 7840U w/ Radeon 780M Graphics", vendor: "AuthenticAMD", cores: 8, threads: 16, mhz: 3300 },
    ],
    memory: [
      { totalMb: 16384, type: "DDR5", speedMhz: 5200, modules: 2, formFactor: "SODIMM" },
      { totalMb: 32768, type: "DDR5", speedMhz: 5600, modules: 2, formFactor: "SODIMM" },
      { totalMb: 32768, type: "DDR4", speedMhz: 4266, modules: 2, formFactor: "SODIMM" },
    ],
    disks: [
      { model: "Samsung SSD 980 1TB", vendor: "Samsung", sizeGb: 1000, rotational: false, nvme: true },
      { model: "Samsung SSD 990 PRO 2TB", vendor: "Samsung", sizeGb: 2000, rotational: false, nvme: true },
      { model: "WDC Black SN850X 2TB", vendor: "WDC", sizeGb: 2000, rotational: false, nvme: true },
    ],
    gpu: [
      { model: "Intel(R) Iris(R) Xe Graphics", vendorId: "8086", deviceId: "9a49", vramMb: 4096 },
      { model: "AMD Radeon 780M", vendorId: "1002", deviceId: "15bf", vramMb: 4096 },
    ],
    monitors: [
      { make: "Samsung", model: "ATNA40CU05-0", width: 2880, height: 1800, refresh: 120, widthMm: 302, heightMm: 189 },
      { make: "BOE", model: "BOE NE135A1M-N61", width: 2560, height: 1600, refresh: 120, widthMm: 286, heightMm: 179 },
      { make: "Sharp", model: "LQ134R1JX52", width: 3840, height: 2400, refresh: 60, widthMm: 288, heightMm: 180 },
    ],
    dmi: [
      { sysVendor: "Dell Inc.", product: "XPS 13 9340", boardVendor: "Dell Inc.", boardName: "0N0W1V", biosVendor: "Dell Inc.", family: "XPS" },
      { sysVendor: "LENOVO", product: "ThinkPad X1 Carbon Gen 11", boardVendor: "LENOVO", boardName: "21HM000GUS", biosVendor: "LENOVO", family: "ThinkPad" },
      { sysVendor: "HP", product: "Spectre x360 14", boardVendor: "HP", boardName: "8BE1", biosVendor: "HP", family: "Spectre" },
    ],
    battery: true,
    keyboard: "AT Translated Set 2 keyboard",
    mouse: "MSFT0001:00 04F3:3140 Touchpad",
    audioCard: "HDA Intel PCH",
  },
  {
    id: "minimal",
    label: "Minimal / Budget",
    description: "бюджетный ПК: 4–8 ГБ RAM, 240–500 ГБ диск, 1366x768–1080p",
    profile: "generic-desktop",
    cpu: [
      { brand: "Intel(R) Core(TM) i3-10100 CPU @ 3.60GHz", vendor: "GenuineIntel", cores: 4, threads: 8, mhz: 3600 },
      { brand: "Intel(R) Core(TM) i5-10400 CPU @ 2.90GHz", vendor: "GenuineIntel", cores: 6, threads: 12, mhz: 2904 },
      { brand: "AMD Ryzen 3 3200G with Radeon Vega Graphics", vendor: "AuthenticAMD", cores: 4, threads: 4, mhz: 3600 },
    ],
    memory: [
      { totalMb: 4096, type: "DDR4", speedMhz: 2400, modules: 1, formFactor: "DIMM" },
      { totalMb: 8192, type: "DDR4", speedMhz: 2666, modules: 2, formFactor: "DIMM" },
      { totalMb: 8192, type: "DDR3", speedMhz: 1600, modules: 2, formFactor: "DIMM" },
    ],
    disks: [
      { model: "Kingston A400 240GB", vendor: "Kingston", sizeGb: 240, rotational: false, nvme: false },
      { model: "Crucial BX500 240GB", vendor: "Crucial", sizeGb: 240, rotational: false, nvme: false },
      { model: "ST500DM002-1BD142", vendor: "Seagate", sizeGb: 500, rotational: true, nvme: false },
    ],
    gpu: [
      { model: "Intel(R) UHD Graphics 630", vendorId: "8086", deviceId: "3e92", vramMb: 1024 },
      { model: "AMD Radeon Vega 8 Graphics", vendorId: "1002", deviceId: "15d8", vramMb: 2048 },
    ],
    monitors: [
      { make: "AOC", model: "AOC e1670Sw", width: 1366, height: 768, refresh: 60, widthMm: 410, heightMm: 230 },
      { make: "Dell Inc.", model: "DELL E2016H", width: 1600, height: 900, refresh: 60, widthMm: 442, heightMm: 249 },
      { make: "LG Electronics", model: "LG 22MK400H", width: 1920, height: 1080, refresh: 60, widthMm: 487, heightMm: 274 },
    ],
    dmi: [
      { sysVendor: "Dell Inc.", product: "OptiPlex 3070", boardVendor: "Dell Inc.", boardName: "0K3J1V", biosVendor: "Dell Inc." },
      { sysVendor: "HP", product: "ProDesk 400 G5 Desktop Mini", boardVendor: "HP", boardName: "843F", biosVendor: "HP" },
      { sysVendor: "LENOVO", product: "ThinkCentre M720q", boardVendor: "LENOVO", boardName: "312D", biosVendor: "LENOVO" },
    ],
    battery: false,
    keyboard: "Logitech K120 Keyboard",
    mouse: "Logitech USB Optical Mouse",
    audioCard: "HDA Intel PCH",
  },
];

export const SPOOFING_HARDWARE_PRESET_IDS = SPOOFING_HARDWARE_PRESETS.map((p) => p.id) as readonly SpoofingHardwarePresetId[];

export function resolveSpoofingHardwarePreset(id?: string | null): SpoofingHardwarePresetDefinition | undefined {
  if (!id) return undefined;
  const key = id.trim().toLowerCase();
  if (!key || key === "auto" || key === "none") return undefined;
  return SPOOFING_HARDWARE_PRESETS.find((p) => p.id === key);
}

export type SpoofingBrowserProfileId = "chrome-131" | "edge-131" | "firefox-133" | "chrome-android-131";
export type SpoofingBrowserPlatform = "windows" | "linux" | "android";
export type SpoofingBrowserFailMode = "fail-open" | "fail-closed";

export interface SpoofingBrowserTlsProfile {
  /** utls ClientHello preset id (engine maps it to a concrete utls.ClientHelloID). */
  utlsClientHello: string;
  minVersion: "1.2" | "1.3";
  maxVersion: "1.2" | "1.3";
  alpn: string[];
  cipherSuites: number[];
  extensions: number[];
  grease: boolean;
  extensionPermutation: boolean;
  supportedGroups: number[];
  keyShares: number[];
  signatureAlgorithms: number[];
  certCompression: string[];
  sessionTickets: boolean;
  targetJa3?: string;
  targetJa4?: string;
}

export interface SpoofingBrowserHttp2Profile {
  settings: Array<{ id: number; value: number }>;
  windowUpdate: number;
  priorities: Array<{ stream: number; dependency: number; weight: number; exclusive: boolean }>;
  pseudoHeaderOrder: string[];
  headerOrder: string[];
}

export interface SpoofingBrowserJsProfile {
  platform: string;
  vendor: string;
  oscpu?: string;
  hardwareConcurrency: number;
  deviceMemory?: number;
  maxTouchPoints: number;
  language: string;
  languages: string[];
  webglVendor: string;
  webglRenderer: string;
  screen: { width: number; height: number; availWidth: number; availHeight: number; colorDepth: number; pixelDepth: number };
  mobile: boolean;
}

export interface SpoofingBrowserPlatformData {
  userAgent: string;
  /** Client Hints low-entropy values (Chromium only). */
  secChUa?: string;
  secChUaMobile?: string;
  secChUaPlatform?: string;
  /** High-entropy Client Hints values, used only when the client requested them. */
  secChUaPlatformVersion?: string;
  secChUaArch?: string;
  secChUaBitness?: string;
  secChUaModel?: string;
  secChUaFullVersionList?: string;
  secChUaFullVersion?: string;
  accept: string;
  acceptLanguage: string;
  js: SpoofingBrowserJsProfile;
}

export interface SpoofingBrowserProfileDefinition {
  id: SpoofingBrowserProfileId;
  label: string;
  family: "chromium" | "firefox";
  version: string;
  platforms: readonly SpoofingBrowserPlatform[];
  osPresets: readonly SpoofingOsPresetId[];
  tls: SpoofingBrowserTlsProfile;
  http2: SpoofingBrowserHttp2Profile;
  platform: Record<SpoofingBrowserPlatform, SpoofingBrowserPlatformData>;
}

export interface SpoofingBrowserConfig {
  enabled: boolean;
  /** undefined = auto (compatible profile for the selected OS preset) */
  profile?: SpoofingBrowserProfileId;
  /** Hosts/patterns that bypass TLS interception and are relayed raw (pinning/mTLS/ECH). */
  bypass: string[];
  /** fail-open relays raw TCP when upstream MITM cannot be established; fail-closed returns an error. */
  failMode: SpoofingBrowserFailMode;
  /** Block QUIC (UDP/443) so browsers fall back to TCP/TLS interception. */
  blockQuic: boolean;
  /** Inject navigator/screen/WebGL JS patch into supported browsers. */
  jsPatch: boolean;
}

const CHROME_CIPHERS = [
  4865, 4866, 4867, 49195, 49199, 49196, 49200, 52393, 52392, 49171, 49172, 156, 157, 47, 53,
];
const CHROME_EXTENSIONS = [
  35, 18, 65281, 10, 5, 13, 45, 11, 16, 17513, 27, 51, 23, 65037, 43, 0,
];
const CHROME_GROUPS = [4588, 29, 23, 24];
const CHROME_KEY_SHARES = [4588, 29];
const CHROME_SIGALGS = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601];
const CHROME_HTTP2: SpoofingBrowserHttp2Profile = {
  settings: [
    { id: 1, value: 65536 },
    { id: 2, value: 0 },
    { id: 4, value: 6291456 },
    { id: 6, value: 262144 },
  ],
  windowUpdate: 15663105,
  priorities: [
    { stream: 3, dependency: 0, weight: 200, exclusive: false },
    { stream: 5, dependency: 0, weight: 100, exclusive: false },
    { stream: 7, dependency: 0, weight: 0, exclusive: false },
    { stream: 9, dependency: 7, weight: 0, exclusive: false },
    { stream: 11, dependency: 3, weight: 0, exclusive: false },
    { stream: 13, dependency: 0, weight: 0, exclusive: false },
  ],
  pseudoHeaderOrder: [":method", ":authority", ":scheme", ":path"],
  headerOrder: [
    "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "upgrade-insecure-requests",
    "user-agent", "accept", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-user",
    "sec-fetch-dest", "referer", "accept-encoding", "accept-language", "priority", "cookie",
  ],
};
const FIREFOX_TLS: SpoofingBrowserTlsProfile = {
  utlsClientHello: "HelloFirefox_120",
  minVersion: "1.2",
  maxVersion: "1.3",
  alpn: ["h2", "http/1.1"],
  cipherSuites: [4865, 4867, 4866, 49195, 49199, 52393, 52392, 49196, 49200, 49162, 49161, 49171, 49172, 156, 157, 47, 53],
  extensions: [0, 23, 65281, 10, 11, 35, 16, 5, 34, 51, 43, 13, 45, 28, 65037],
  grease: false,
  extensionPermutation: false,
  supportedGroups: [29, 23, 24, 25, 256, 257],
  keyShares: [29, 23],
  signatureAlgorithms: [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601],
  certCompression: ["zlib", "brotli", "zstd"],
  sessionTickets: true,
  targetJa3: "b5001237acdf006056b409cc433726b0",
  targetJa4: "t13d1715h2_5b57614c22b0_5c2c66f702b0",
};
const FIREFOX_HTTP2: SpoofingBrowserHttp2Profile = {
  settings: [
    { id: 1, value: 65536 },
    { id: 4, value: 131072 },
    { id: 5, value: 16384 },
  ],
  windowUpdate: 12517377,
  priorities: [],
  pseudoHeaderOrder: [":method", ":path", ":authority", ":scheme"],
  headerOrder: [
    "user-agent", "accept", "accept-language", "accept-encoding", "sec-fetch-dest",
    "sec-fetch-mode", "sec-fetch-site", "sec-fetch-user", "upgrade-insecure-requests",
    "referer", "cookie",
  ],
};

export const SPOOFING_BROWSER_PROFILES: readonly SpoofingBrowserProfileDefinition[] = [
  {
    id: "chrome-131",
    label: "Chrome 131 · Windows/Linux",
    family: "chromium",
    version: "131",
    platforms: ["windows", "linux"],
    osPresets: ["windows", "ubuntu", "debian", "fedora", "arch", "linuxmint", "kali", "opensuse", "alpine"],
    tls: {
      utlsClientHello: "HelloChrome_131",
      minVersion: "1.2",
      maxVersion: "1.3",
      alpn: ["h2", "http/1.1"],
      cipherSuites: CHROME_CIPHERS,
      extensions: CHROME_EXTENSIONS,
      grease: true,
      extensionPermutation: true,
      supportedGroups: CHROME_GROUPS,
      keyShares: CHROME_KEY_SHARES,
      signatureAlgorithms: CHROME_SIGALGS,
      certCompression: ["brotli", "zstd"],
      sessionTickets: true,
      targetJa3: "0c2f05de7885e0fac75331e94086c1e2",
      targetJa4: "t13d1516h2_8daaf6152771_02713d6af862",
    },
    http2: CHROME_HTTP2,
    platform: {
      windows: {
        userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        secChUa: '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
        secChUaMobile: "?0",
        secChUaPlatform: '"Windows"',
        secChUaPlatformVersion: '"15.0.0"',
        secChUaArch: '"x86"',
        secChUaBitness: '"64"',
        secChUaModel: '""',
        secChUaFullVersionList: '"Google Chrome";v="131.0.6778.86", "Chromium";v="131.0.6778.86", "Not_A Brand";v="24.0.0.0"',
        secChUaFullVersion: '"131.0.6778.86"',
        accept: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
        acceptLanguage: "en-US,en;q=0.9",
        js: {
          platform: "Win32",
          vendor: "Google Inc.",
          hardwareConcurrency: 8,
          deviceMemory: 8,
          maxTouchPoints: 0,
          language: "en-US",
          languages: ["en-US", "en"],
          webglVendor: "Google Inc. (NVIDIA)",
          webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
          screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelDepth: 24 },
          mobile: false,
        },
      },
      linux: {
        userAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        secChUa: '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
        secChUaMobile: "?0",
        secChUaPlatform: '"Linux"',
        secChUaArch: '"x86"',
        secChUaBitness: '"64"',
        secChUaModel: '""',
        secChUaFullVersionList: '"Google Chrome";v="131.0.6778.86", "Chromium";v="131.0.6778.86", "Not_A Brand";v="24.0.0.0"',
        secChUaFullVersion: '"131.0.6778.86"',
        accept: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
        acceptLanguage: "en-US,en;q=0.9",
        js: {
          platform: "Linux x86_64",
          vendor: "Google Inc.",
          hardwareConcurrency: 8,
          deviceMemory: 8,
          maxTouchPoints: 0,
          language: "en-US",
          languages: ["en-US", "en"],
          webglVendor: "Google Inc. (Mesa)",
          webglRenderer: "ANGLE (Mesa, llvmpipe (LLVM 19.1.7, 256 bits), OpenGL 4.5)",
          screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelDepth: 24 },
          mobile: false,
        },
      },
      android: {
        userAgent: "",
        accept: "",
        acceptLanguage: "",
        js: {
          platform: "Linux armv8l", vendor: "Google Inc.", hardwareConcurrency: 8, deviceMemory: 8,
          maxTouchPoints: 5, language: "en-US", languages: ["en-US", "en"], webglVendor: "Google Inc.",
          webglRenderer: "ANGLE (ARM, Mali-G715, OpenGL ES 3.2)", screen: { width: 412, height: 915, availWidth: 412, availHeight: 915, colorDepth: 24, pixelDepth: 24 }, mobile: true,
        },
      },
    },
  },
  {
    id: "edge-131",
    label: "Edge 131 · Windows",
    family: "chromium",
    version: "131",
    platforms: ["windows"],
    osPresets: ["windows"],
    tls: {
      utlsClientHello: "HelloChrome_131",
      minVersion: "1.2",
      maxVersion: "1.3",
      alpn: ["h2", "http/1.1"],
      cipherSuites: CHROME_CIPHERS,
      extensions: CHROME_EXTENSIONS,
      grease: true,
      extensionPermutation: true,
      supportedGroups: CHROME_GROUPS,
      keyShares: CHROME_KEY_SHARES,
      signatureAlgorithms: CHROME_SIGALGS,
      certCompression: ["brotli", "zstd"],
      sessionTickets: true,
      targetJa3: "0c2f05de7885e0fac75331e94086c1e2",
      targetJa4: "t13d1516h2_8daaf6152771_02713d6af862",
    },
    http2: CHROME_HTTP2,
    platform: {
      windows: {
        userAgent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
        secChUa: '"Microsoft Edge";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
        secChUaMobile: "?0",
        secChUaPlatform: '"Windows"',
        secChUaPlatformVersion: '"15.0.0"',
        secChUaArch: '"x86"',
        secChUaBitness: '"64"',
        secChUaModel: '""',
        secChUaFullVersionList: '"Microsoft Edge";v="131.0.2903.86", "Chromium";v="131.0.6778.86", "Not_A Brand";v="24.0.0.0"',
        secChUaFullVersion: '"131.0.2903.86"',
        accept: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
        acceptLanguage: "en-US,en;q=0.9",
        js: {
          platform: "Win32", vendor: "Google Inc.", hardwareConcurrency: 8, deviceMemory: 8, maxTouchPoints: 0,
          language: "en-US", languages: ["en-US", "en"], webglVendor: "Google Inc. (NVIDIA)",
          webglRenderer: "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
          screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelDepth: 24 }, mobile: false,
        },
      },
      linux: { userAgent: "", accept: "", acceptLanguage: "", js: { platform: "Linux x86_64", vendor: "Google Inc.", hardwareConcurrency: 8, maxTouchPoints: 0, language: "en-US", languages: ["en-US", "en"], webglVendor: "Google Inc. (Mesa)", webglRenderer: "ANGLE (Mesa, llvmpipe)", screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelDepth: 24 }, mobile: false } },
      android: { userAgent: "", accept: "", acceptLanguage: "", js: { platform: "Linux armv8l", vendor: "Google Inc.", hardwareConcurrency: 8, maxTouchPoints: 5, language: "en-US", languages: ["en-US", "en"], webglVendor: "Google Inc.", webglRenderer: "ANGLE", screen: { width: 412, height: 915, availWidth: 412, availHeight: 915, colorDepth: 24, pixelDepth: 24 }, mobile: true } },
    },
  },
  {
    id: "firefox-133",
    label: "Firefox 133 · Linux",
    family: "firefox",
    version: "133",
    platforms: ["linux"],
    osPresets: ["ubuntu", "debian", "fedora", "arch", "linuxmint", "kali", "opensuse", "alpine"],
    tls: FIREFOX_TLS,
    http2: FIREFOX_HTTP2,
    platform: {
      windows: { userAgent: "", accept: "", acceptLanguage: "", js: { platform: "Win32", vendor: "", hardwareConcurrency: 8, maxTouchPoints: 0, language: "en-US", languages: ["en-US", "en"], webglVendor: "Mozilla", webglRenderer: "Mozilla", screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelDepth: 24 }, mobile: false } },
      linux: {
        userAgent: "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
        accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        acceptLanguage: "en-US,en;q=0.5",
        js: {
          platform: "Linux x86_64", vendor: "", oscpu: "Linux x86_64", hardwareConcurrency: 8, maxTouchPoints: 0,
          language: "en-US", languages: ["en-US", "en"], webglVendor: "Mozilla", webglRenderer: "Mozilla",
          screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelDepth: 24 }, mobile: false,
        },
      },
      android: { userAgent: "", accept: "", acceptLanguage: "", js: { platform: "Linux armv8l", vendor: "", hardwareConcurrency: 8, maxTouchPoints: 5, language: "en-US", languages: ["en-US", "en"], webglVendor: "Mozilla", webglRenderer: "Mozilla", screen: { width: 412, height: 915, availWidth: 412, availHeight: 915, colorDepth: 24, pixelDepth: 24 }, mobile: true } },
    },
  },
  {
    id: "chrome-android-131",
    label: "Chrome 131 · Android",
    family: "chromium",
    version: "131",
    platforms: ["android"],
    osPresets: ["android"],
    tls: {
      utlsClientHello: "HelloChrome_131",
      minVersion: "1.2",
      maxVersion: "1.3",
      alpn: ["h2", "http/1.1"],
      cipherSuites: CHROME_CIPHERS,
      extensions: CHROME_EXTENSIONS,
      grease: true,
      extensionPermutation: true,
      supportedGroups: CHROME_GROUPS,
      keyShares: CHROME_KEY_SHARES,
      signatureAlgorithms: CHROME_SIGALGS,
      certCompression: ["brotli", "zstd"],
      sessionTickets: true,
      targetJa3: "0c2f05de7885e0fac75331e94086c1e2",
      targetJa4: "t13d1516h2_8daaf6152771_02713d6af862",
    },
    http2: CHROME_HTTP2,
    platform: {
      windows: { userAgent: "", accept: "", acceptLanguage: "", js: { platform: "Win32", vendor: "Google Inc.", hardwareConcurrency: 8, maxTouchPoints: 0, language: "en-US", languages: ["en-US", "en"], webglVendor: "Google Inc.", webglRenderer: "ANGLE", screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelDepth: 24 }, mobile: false } },
      linux: { userAgent: "", accept: "", acceptLanguage: "", js: { platform: "Linux x86_64", vendor: "Google Inc.", hardwareConcurrency: 8, maxTouchPoints: 0, language: "en-US", languages: ["en-US", "en"], webglVendor: "Google Inc.", webglRenderer: "ANGLE", screen: { width: 1920, height: 1080, availWidth: 1920, availHeight: 1040, colorDepth: 24, pixelDepth: 24 }, mobile: false } },
      android: {
        userAgent: "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
        secChUa: '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"',
        secChUaMobile: "?1",
        secChUaPlatform: '"Android"',
        secChUaPlatformVersion: '"14.0.0"',
        secChUaArch: '""',
        secChUaBitness: '""',
        secChUaModel: '"Pixel 8"',
        secChUaFullVersionList: '"Google Chrome";v="131.0.6778.135", "Chromium";v="131.0.6778.135", "Not_A Brand";v="24.0.0.0"',
        secChUaFullVersion: '"131.0.6778.135"',
        accept: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
        acceptLanguage: "en-US,en;q=0.9",
        js: {
          platform: "Linux armv8l", vendor: "Google Inc.", hardwareConcurrency: 8, deviceMemory: 8, maxTouchPoints: 5,
          language: "en-US", languages: ["en-US", "en"], webglVendor: "Google Inc.",
          webglRenderer: "ANGLE (ARM, Mali-G715, OpenGL ES 3.2)",
          screen: { width: 412, height: 915, availWidth: 412, availHeight: 915, colorDepth: 24, pixelDepth: 24 }, mobile: true,
        },
      },
    },
  },
];

export const SPOOFING_BROWSER_PROFILE_IDS = SPOOFING_BROWSER_PROFILES.map((p) => p.id) as readonly SpoofingBrowserProfileId[];

export function resolveSpoofingBrowserProfile(id?: string | null): SpoofingBrowserProfileDefinition | undefined {
  if (!id) return undefined;
  const key = id.trim().toLowerCase();
  if (!key || key === "auto" || key === "none") return undefined;
  return SPOOFING_BROWSER_PROFILES.find((p) => p.id === key);
}

/** Resolve the browser platform implied by the OS spoofing configuration. */
export function resolveSpoofingBrowserPlatform(os?: Partial<SpoofingOsConfig> | null): SpoofingBrowserPlatform {
  const preset = resolveSpoofingOsPreset(os?.preset);
  if (preset?.id === "windows") return "windows";
  if (preset?.id === "android") return "android";
  if (preset) return "linux";
  const sysname = os?.sysname?.trim().toLowerCase() ?? "";
  const osId = os?.osId?.trim().toLowerCase() ?? "";
  if (sysname === "windows_nt" || osId === "windows") return "windows";
  if (osId === "android") return "android";
  return "linux";
}

export function spoofingBrowserProfileForOs(
  os?: Partial<SpoofingOsConfig> | null,
  requested?: string | null,
): SpoofingBrowserProfileDefinition {
  const platform = resolveSpoofingBrowserPlatform(os);
  const explicit = resolveSpoofingBrowserProfile(requested);
  if (explicit) {
    if (!explicit.platforms.includes(platform)) {
      throw new Error(
        `browser.profile "${explicit.id}" is incompatible with OS platform "${platform}" (supported: ${explicit.platforms.join(", ")})`,
      );
    }
    return explicit;
  }
  const preferred =
    platform === "windows" ? "chrome-131" : platform === "android" ? "chrome-android-131" : "chrome-131";
  return SPOOFING_BROWSER_PROFILES.find((p) => p.id === preferred)!;
}

export function spoofingBrowserSupportsOs(profile: SpoofingBrowserProfileDefinition, os?: Partial<SpoofingOsConfig> | null): boolean {
  return profile.platforms.includes(resolveSpoofingBrowserPlatform(os));
}

export interface SpoofingCpuConfig {
  enabled: boolean;
  cores?: number;
  threads?: number;
  brand?: string;
  vendor?: string;
  mhz?: number;
  /** Trap RDTSC/RDTSCP via PR_SET_TSC and emulate a fake TSC (dynamic binaries) */
  rdtsc: boolean;
}

export interface SpoofingMemoryConfig {
  enabled: boolean;
  totalMb?: number;
  /** Memory type shown in SMBIOS (DDR3/DDR4/DDR5) */
  type?: string;
  speedMhz?: number;
  modules?: number;
  manufacturer?: string;
  partNumber?: string;
  serial?: string;
  formFactor?: "DIMM" | "SODIMM";
}

export interface SpoofingDmiConfig {
  enabled: boolean;
  sysVendor?: string;
  product?: string;
  serial?: string;
  uuid?: string;
  boardVendor?: string;
  boardName?: string;
  boardSerial?: string;
  chassisType?: number;
  biosVendor?: string;
  biosVersion?: string;
  biosDate?: string;
}

export interface SpoofingDisksConfig {
  enabled: boolean;
  model?: string;
  serial?: string;
  wwn?: string;
  sizeGb?: number;
  rotational?: boolean;
  volumeUuid?: string;
  volumeLabel?: string;
}

export interface SpoofingGpuConfig {
  enabled: boolean;
  mode: "none" | "virtual";
  model?: string;
  vendorId?: string;
  deviceId?: string;
  vramMb?: number;
}

export interface SpoofingNetworkConfig {
  enabled: boolean;
  iface?: string;
  type: "ethernet" | "wifi";
  speedMb?: number;
  mtu?: number;
}

export interface SpoofingMonitorsConfig {
  enabled: boolean;
  make?: string;
  model?: string;
  serial?: string;
  widthMm?: number;
  heightMm?: number;
  width?: number;
  height?: number;
  refresh?: number;
  scale?: number;
}

export interface SpoofingInputConfig {
  enabled: boolean;
  keyboard?: string;
  mouse?: string;
}

export interface SpoofingAudioConfig {
  enabled: boolean;
  card?: string;
}

export interface SpoofingUsbConfig {
  enabled: boolean;
}

export interface SpoofingPciConfig {
  enabled: boolean;
}

export interface SpoofingOsConfig {
  enabled: boolean;
  /** Optional OS/distro preset; explicit fields below override preset values. */
  preset?: SpoofingOsPresetId;
  sysname?: string;
  release?: string;
  version?: string;
  osName?: string;
  osVersion?: string;
  osId?: string;
  timezone?: string;
  locale?: string;
  desktop?: string;
}

export interface SpoofingSensorsConfig {
  enabled: boolean;
  battery?: boolean;
  model?: string;
  serial?: string;
  capacity?: number;
}

export interface SpoofingTcpConfig {
  enabled: boolean;
  profile: SpoofingTcpProfile;
  ttl?: number;
  mss?: number;
  timestamps?: boolean;
  sack?: boolean;
}

export interface SpoofingAntiVmConfig {
  enabled: boolean;
  hideHypervisor: boolean;
  smbios: boolean;
  diskSerial: boolean;
}

export interface SpoofingConfig {
  enabled: boolean;
  /** Deterministic per-box seed; empty = derived from box name */
  seed: string;
  /** Generate a fresh random seed (and hardware characteristics) on every start */
  random: boolean;
  consistency: SpoofingConsistency;
  profile: SpoofingProfile;
  /** Optional coherent hardware class preset (CPU/RAM/disk/GPU/monitor/DMI) */
  hardwarePreset?: SpoofingHardwarePresetId;
  /** Browser/TLS/HTTP2/User-Agent/JS spoofing profile and interception policy */
  browser: SpoofingBrowserConfig;
  cpu: SpoofingCpuConfig;
  memory: SpoofingMemoryConfig;
  dmi: SpoofingDmiConfig;
  disks: SpoofingDisksConfig;
  gpu: SpoofingGpuConfig;
  network: SpoofingNetworkConfig;
  monitors: SpoofingMonitorsConfig;
  input: SpoofingInputConfig;
  audio: SpoofingAudioConfig;
  usb: SpoofingUsbConfig;
  pci: SpoofingPciConfig;
  os: SpoofingOsConfig;
  sensors: SpoofingSensorsConfig;
  tcp: SpoofingTcpConfig;
  antiVm: SpoofingAntiVmConfig;
}

export interface SpoofingInput {
  enabled?: boolean;
  seed?: string;
  random?: boolean;
  consistency?: SpoofingConsistency;
  profile?: SpoofingProfile;
  hardwarePreset?: SpoofingHardwarePresetId;
  browser?: Partial<SpoofingBrowserConfig>;
  cpu?: Partial<SpoofingCpuConfig>;
  memory?: Partial<SpoofingMemoryConfig>;
  dmi?: Partial<SpoofingDmiConfig>;
  disks?: Partial<SpoofingDisksConfig>;
  gpu?: Partial<SpoofingGpuConfig>;
  network?: Partial<SpoofingNetworkConfig>;
  monitors?: Partial<SpoofingMonitorsConfig>;
  input?: Partial<SpoofingInputConfig>;
  audio?: Partial<SpoofingAudioConfig>;
  usb?: Partial<SpoofingUsbConfig>;
  pci?: Partial<SpoofingPciConfig>;
  os?: Partial<SpoofingOsConfig>;
  sensors?: Partial<SpoofingSensorsConfig>;
  tcp?: Partial<SpoofingTcpConfig>;
  antiVm?: Partial<SpoofingAntiVmConfig>;
}

export interface EncryptionConfig {
  /** Encrypt the box upper directory at rest in a password-protected container */
  enabled: boolean;
  /** Automatically lock (encrypt upper and remove plaintext) when the box stops/exits */
  autoLock: boolean;
  /** Encrypt snapshots created for this box by default */
  encryptSnapshots: boolean;
  /** Root protection while mounted: keep upper encrypted at rest and expose plaintext only via a PID-filtered FUSE mount (fuse3) */
  rootProtection: boolean;
}

export interface EncryptionInput {
  enabled?: boolean;
  autoLock?: boolean;
  encryptSnapshots?: boolean;
  rootProtection?: boolean;
}

export interface ContainerStatus {
  name: string;
  enabled: boolean;
  initialized: boolean;
  locked: boolean;
  /** Master key is currently held in daemon memory (unlocked in this daemon session) */
  keyLoaded: boolean;
  autoLock: boolean;
  encryptSnapshots: boolean;
  rootProtection: boolean;
  /** Protected FUSE mount is currently active (rootProtection mode) */
  mounted?: boolean;
  algorithm?: string;
  createdAt?: string;
  updatedAt?: string;
  size?: number;
  hasBackup?: boolean;
  backupPath?: string;
  dataPath?: string;
}

export type TriggerEvent = "init" | "start" | "stop" | "exit" | "recovery";

export interface TriggersConfig {
  /** Host shell commands executed when the box is created/initialized */
  init: string[];
  /** Host shell commands executed after the box starts */
  start: string[];
  /** Host shell commands executed after an explicit stop */
  stop: string[];
  /** Host shell commands executed when the box process exits (natural exit or stop) */
  exit: string[];
  /** Host shell commands executed after a recovery operation (commit / snapshot restore) */
  recovery: string[];
  /** Timeout per trigger command in milliseconds (default 10000) */
  timeoutMs: number;
}

export interface TriggersInput {
  init?: string[];
  start?: string[];
  stop?: string[];
  exit?: string[];
  recovery?: string[];
  timeoutMs?: number;
}

export type CommandLineAction = "add" | "remove" | "replace" | "set" | "clear";

export interface CommandLineRule {
  /** Executable basename glob, e.g. "curl", "chrom*", "*" */
  exe: string;
  action: CommandLineAction;
  /** Arguments to add/set/replace (shell-like quoting), or replacement tokens */
  args?: string;
  /** Argument glob to match for remove/replace */
  match?: string;
  /** Placement for add: start (after argv[0]) or end (default) */
  at?: "start" | "end";
  /** Require at least one argument matching this glob */
  ifArg?: string;
  /** Skip rule if any argument matches this glob */
  skipArg?: string;
  /** Require parent executable basename matching this glob */
  ifParent?: string;
  /** Skip rule if parent executable basename matches this glob */
  skipParent?: string;
  /** Require no arguments */
  ifEmpty?: boolean;
  /** Require at least one argument */
  ifNotEmpty?: boolean;
  /** Rule ordering, lower first (default 100) */
  order?: number;
  id?: string;
  disabled?: boolean;
}

export interface ProgramsConfig {
  /** Program patterns forced into this box by `sandbox launch` (exact, basename or glob with * / ?) */
  force: string[];
  /** Commands automatically spawned inside the box after it starts */
  start: string[];
  /** CustomProcessCommandLine rules applied by the LD_PRELOAD shim to dynamic binaries */
  commandLine: CommandLineRule[];
}

export interface ProgramsInput {
  force?: string[];
  start?: string[];
  commandLine?: CommandLineRule[];
}

export interface PrivilegedConfig {
  /** Privileged mode: use the setuid helper for host port relays (and allow custom in-sandbox UID/GID) */
  enabled: boolean;
  /** Optional custom UID inside the sandbox user namespace (bwrap --uid) */
  uid?: number;
  /** Optional custom GID inside the sandbox user namespace (bwrap --gid) */
  gid?: number;
  /**
   * Root-in-userns package install mode: run as uid 0 inside the user namespace,
   * overlay /usr /etc /var/lib /var/cache /var/log /opt with a writable directory
   * skeleton, patch pacman.conf for the userns (no DownloadUser/sandbox), and
   * provide a no-op sudo shim. Host files stay protected by the user namespace.
   */
  packageInstall: boolean;
}

export interface PrivilegedInput {
  enabled?: boolean;
  uid?: number | null;
  gid?: number | null;
  packageInstall?: boolean;
}

/** Dedicated in-sandbox Linux profile/user (separate home and host subordinate UID). */
export interface UserConfig {
  /** Run box processes as a dedicated user with an isolated home (default false for legacy/direct configs; CLI/TUI new boxes enable it) */
  enabled: boolean;
  /** Username inside the sandbox (/etc/passwd, $USER, $HOME) */
  name: string;
  /** Home directory inside the sandbox (default /home/<name>) */
  home?: string;
}

export interface UserInput {
  enabled?: boolean;
  name?: string;
  home?: string | null;
}

export type IsolationBackend = "namespace" | "microvm" | "wine";

/**
 * Wine (WinVM) runtime layer. Wine itself is NOT an isolation boundary — the box
 * still runs on the namespace backend (bwrap + seccomp/Landlock/userns/network);
 * these options only configure how Windows applications execute inside it:
 * a per-box WINEPREFIX, the DOS drive view, and the reported Windows version.
 */
export interface WineConfig {
  /** Windows version reported to applications (registry HKCU\Software\Wine "Version") */
  windowsVersion: "win11" | "win10" | "win8" | "win7" | "winxp";
  /** Prefix architecture: 64-bit (default) or 32-bit (WINEARCH at prefix init) */
  arch: "win64" | "win32";
  /** Hide the host filesystem from Windows apps: drop the Z: drive, keep only the prefix (W:) and explicit drives */
  hideHostFs: boolean;
  /** Explicit host paths exposed to Windows apps as DOS drive letters (letters are normalized, e.g. C=/path) */
  drives: WineDriveConfig[];
  /** Run Windows apps in a Wine virtual desktop ("WxH", e.g. 1280x800); empty = native windows */
  virtualDesktop: string;
  /** Opt-in esync eventfd synchronization (WINEESYNC=1) */
  esync: boolean;
  /** Opt-in fsync futex2 synchronization (WINEFSYNC=1) */
  fsync: boolean;
}

export interface WineDriveConfig {
  /** Single DOS drive letter A-Z */
  letter: string;
  /** Host path exposed inside the box (mounted read-only unless it is a box filesystem overlay) */
  path: string;
}

export interface WineInput {
  windowsVersion?: WineConfig["windowsVersion"];
  arch?: WineConfig["arch"];
  hideHostFs?: boolean;
  drives?: Array<{ letter?: string; path?: string }>;
  virtualDesktop?: string | null;
  esync?: boolean;
  fsync?: boolean;
}

export interface MicroVmConfig {
  /** Guest vCPUs (KVM) */
  vcpus: number;
  /** Guest RAM in MiB */
  memoryMb: number;
  /** Persistent ext4 upper disk image size in MiB (overlay mode) */
  diskMb: number;
  /**
   * Root upper disk image layout: "raw" — single ext4 image (legacy);
   * "layered" — immutable base + reflink-CoW session image with commit,
   * snapshots and optional LUKS encryption (opt-in).
   */
  imageMode?: "raw" | "layered";
  /** Optional guest kernel bzImage path (default: host /usr/lib/modules/<release>/vmlinuz) */
  kernel?: string;
  /**
   * Run QEMU inside a user namespace mapped to the sandbox subuid (opt-in):
   * the VM process shows up on the host as the box subuser, not the daemon uid.
   * Requires the subuid/ACL infrastructure (SANDBOX_USER with setfacl).
   */
  userns?: boolean;
  /**
   * Attach a virtio-vsock device (CID allocated per VM) so guest services can
   * reach host sockets through a vsock relay (GUI/audio tunnels). Opt-in;
   * requires /dev/vhost-vsock on the host.
   */
  vsock?: boolean;
}

export interface IsolationConfig {
  /** How box commands are launched: namespaces (bwrap), a KVM microVM with its own guest kernel, or namespaces + Wine (WinVM) */
  backend: IsolationBackend;
  microvm: MicroVmConfig;
  wine: WineConfig;
}

export interface IsolationInput {
  backend?: IsolationBackend;
  microvm?: Partial<MicroVmConfig>;
  wine?: WineInput;
}

export interface MicroVmStatus {
  available: boolean;
  qemu: string | null;
  kvm: boolean;
  kernel: string | null;
  modulesDir: string | null;
  agent: string | null;
  message: string;
}

export interface WineStatus {
  available: boolean;
  wine: string | null;
  version: string | null;
  /** wine-mono installed on the host (needed for .NET applications) */
  mono: boolean;
  /** wine-gecko installed on the host (needed for embedded HTML) */
  gecko: boolean;
  message: string;
}

export interface PresetPatch {
  gui?: Partial<GuiConfig>;
  security?: SecurityInput;
  privacy?: PrivacyInput;
  network?: Partial<NetworkConfig>;
  filesystem?: Partial<FilesystemConfig>;
  isolation?: IsolationInput;
  encryption?: Partial<EncryptionConfig>;
  audit?: boolean;
  trace?: boolean;
}

export interface PresetTraits {
  securityHardened: boolean;
  dataProtection: boolean;
  compatibility: boolean;
  virtualization: boolean;
  encrypted: boolean;
  confidential: boolean;
}

export const PRESET_TRAIT_COLUMNS: ReadonlyArray<{ key: keyof PresetTraits; label: string; short: string }> = [
  { key: "securityHardened", label: "Security Hardened", short: "SECURITY" },
  { key: "dataProtection", label: "Data Protection", short: "DATA" },
  { key: "compatibility", label: "Compatibility", short: "COMPAT" },
  { key: "virtualization", label: "Virtualization", short: "VIRTUAL" },
  { key: "encrypted", label: "Encrypted", short: "ENCRYPTED" },
  { key: "confidential", label: "Confidential", short: "CONFIDENTIAL" },
];

export interface PresetDefinition {
  name: string;
  label: string;
  description: string;
  /** Comparison matrix columns. */
  traits: PresetTraits;
  /** Preset enables the encrypted container and therefore needs a password. */
  requiresPassword?: boolean;
  patch: PresetPatch;
}

export interface BoxConfig {
  name: string;
  description: string;
  /** Default command executed inside the box */
  command: string;
  workingDir?: string;
  hostname?: string;
  /** Optional custom directory for all box data (upper, work, logs, snapshots); default ~/.local/share/sandbox/boxes/<name> */
  storagePath?: string;
  filesystem: FilesystemConfig;
  network: NetworkConfig;
  gui: GuiConfig;
  security: SecurityConfig;
  /** Command launch isolation backend: namespace (shared host kernel) or microvm (separate guest kernel) */
  isolation: IsolationConfig;
  privacy: PrivacyConfig;
  spoofing: SpoofingConfig;
  encryption: EncryptionConfig;
  /** Store box data on a tmpfs RAM disk (/dev/shm) instead of persistent storage */
  ramDisk: boolean;
  triggers: TriggersConfig;
  programs: ProgramsConfig;
  privileged: PrivilegedConfig;
  user: UserConfig;
  /** Last applied preset/template name (informational) */
  preset?: string;
  limits: LimitsConfig;
  /** LD_PRELOAD audit shim for attributing file writes to processes (default true) */
  audit: boolean;
  /** Extended tracing of file reads/writes, sockets, DNS, exec into trace.log (default false) */
  trace: boolean;
  env: Record<string, string>;
  createdAt: string;
  updatedAt: string;
}

export type BoxStatus = "running" | "exited" | "stopped";

export interface BoxRuntime {
  status: BoxStatus;
  pid?: number;
  /** Active isolation backend for the current/last run */
  backend?: IsolationBackend;
  /** Unix socket of the microVM control channel while running */
  vmSocket?: string;
  /** Host-side network supervisor PID (pasta, or the unshare/netns agent for slirp4netns/veth) */
  netPid?: number;
  /** Auxiliary network process PID (slirp4netns) */
  netAuxPid?: number;
  netBackend?: string;
  /** Proxy URL rewritten for the managed netns (gateway/resolved proxy IP) */
  netProxyUrl?: string;
  /** Host TCP port of the per-box pipewire-pulse audio bridge (microVM, gui.audio) */
  audioPort?: number;
  /** PID of the pipewire-pulse audio bridge process */
  audioPid?: number;
  /** PIDs of sandbox-privhelper port relay processes */
  relayPids?: number[];
  startedAt?: string;
  exitedAt?: string;
  exitCode?: number | null;
  command?: string;
  cgroup?: string;
}

export interface NetworkIdentityInfo {
  ipWithPrefix: string;
  ip: string;
  gateway: string;
  mac: string;
  ipv6WithPrefix?: string;
  ipv6?: string;
  gateway6?: string;
}

export interface DnsStats {
  queries: number;
  allowed: number;
  denied: number;
  failed: number;
  cacheHits: number;
  cacheMisses: number;
  since: string;
  updatedAt: string;
}

export interface NetworkStatus {
  name: string;
  mode: NetworkMode;
  running: boolean;
  backend?: ActiveNetworkBackend | null;
  backendRequested?: NetworkBackend;
  identity?: NetworkIdentityInfo;
  proxyMode: ProxyMode;
  proxy?: string;
  /** UDP proxying capability for transparent proxy modes (socks5 supports UDP ASSOCIATE) */
  udpProxy?: "socks5" | "none";
  dns: NetworkDnsConfig;
  dnsStats?: DnsStats;
  rules: NetworkRule[];
  ports: PortForward[];
  nft?: string;
}

export interface BoxPaths {
  root: string;
  upper: string;
  work: string;
  log: string;
}

export interface BoxInfo {
  config: BoxConfig;
  runtime: BoxRuntime;
  paths: BoxPaths;
}

export interface CreateBoxInput {
  name: string;
  description?: string;
  command?: string;
  workingDir?: string;
  hostname?: string;
  storagePath?: string;
  filesystemMode?: FilesystemMode;
  overlayPaths?: string[];
  networkEnabled?: boolean;
  networkMode?: NetworkMode;
  networkBackend?: NetworkBackend;
  proxy?: string;
  proxyMode?: ProxyMode;
  dns?: Partial<NetworkDnsConfig>;
  rules?: NetworkRule[];
  ports?: PortForward[];
  staticIp?: string;
  staticMac?: string;
  tapBridge?: string;
  incoming?: "deny" | "allow";
  gui?: Partial<GuiConfig>;
  security?: SecurityInput;
  isolation?: IsolationInput;
  privacy?: PrivacyInput;
  spoofing?: SpoofingInput;
  encryption?: EncryptionInput;
  ramDisk?: boolean;
  triggers?: TriggersInput;
  programs?: ProgramsInput;
  privileged?: PrivilegedInput;
  user?: UserInput;
  /** Optional preset/template applied at creation */
  preset?: string;
  /** Initial container password (only used at creation when encryption.enabled) */
  containerPassword?: string;
  limits?: LimitsConfig;
  audit?: boolean;
  trace?: boolean;
  env?: Record<string, string>;
}

export interface ChangeEntry {
  /** Absolute path on the host (same as inside the box) */
  path: string;
  /** Path relative to the overlaid directory */
  rel: string;
  /** Overlay index (which overlayPaths entry) */
  index: number;
  action: "added" | "modified" | "deleted";
  size: number;
  mode?: number;
}

export interface ChangesResult {
  changes: ChangeEntry[];
  totalSize: number;
}

export interface CommitResult {
  committed: number;
  deleted: number;
  skipped: number;
  errors: string[];
}

export type SnapshotKind = "full" | "incremental" | "btrfs" | "zfs" | "reflink" | "image";

export interface SnapshotInfo {
  id: string;
  path: string;
  size: number;
  createdAt: string;
  kind?: SnapshotKind;
  parent?: string;
  encrypted?: boolean;
  keyMode?: "password" | "container";
  note?: string;
}

export interface SnapshotFileEntry {
  /** Path relative to the box upper directory (e.g. "0/home/user/file") */
  path: string;
  size: number;
  type: "file" | "dir" | "symlink" | "other";
}

export interface SecureEraseResult {
  wiped: number;
  bytes: number;
  snapshots: number;
  logs: number;
}

export interface BoxExportResult {
  path: string;
  size: number;
  encrypted: boolean;
}

export interface BoxImportResult {
  name: string;
  config: BoxConfig;
}

export interface ConnectionEntry {
  pid: number;
  process: string;
  protocol: "tcp" | "tcp6" | "udp" | "udp6" | "unix" | "dns";
  localAddress: string;
  localPort: number;
  remoteAddress: string;
  remotePort: number;
  /** Reverse-DNS / hosts name for the remote IP when available */
  remoteHost?: string;
  state: string;
  /** Process ancestry chain for trace events */
  chain?: string[];
  source?: "live" | "trace";
  ts?: number;
}

export interface ConnectionsResult {
  connections: ConnectionEntry[];
  /** Historical network events from trace.log (when trace is enabled) */
  traced?: ConnectionEntry[];
  running: boolean;
}

export interface ProcessNode {
  pid: number;
  ppid: number;
  /** Process name (comm) */
  name: string;
  /** Real UID as seen on the host */
  uid: number;
  children: ProcessNode[];
}

export interface ProcessesResult {
  /** Top-level active processes inside the sandbox (box wrappers excluded) */
  processes: ProcessNode[];
  running: boolean;
}

export interface FileActivity {
  path: string;
  action: string;
  pid: number;
  ppid: number;
  process: string;
  parentProcess?: string;
  /** Process ancestry chain from root to writer, e.g. ["bash", "python3"] */
  chain: string[];
  ts: number;
  source: "audit" | "trace" | "overlay";
  oldPath?: string;
}

export interface FileGraphResult {
  activities: FileActivity[];
  running: boolean;
  auditAvailable: boolean;
  auditLogPath: string;
  traceEnabled?: boolean;
}

export interface TraceResult {
  content: string;
  path: string;
  enabled: boolean;
  running: boolean;
}

export interface ExecResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
}

export interface LogsResult {
  content: string;
  path: string;
}

export interface RpcRequest {
  id: number | string;
  method: string;
  params?: unknown;
}

export interface RpcResponse {
  id: number | string;
  result?: unknown;
  error?: { code: string; message: string };
}

export const DEFAULT_SLEEP_SEC = 10000;

export function defaultCommand(sleepSec = DEFAULT_SLEEP_SEC): string {
  const sec = Number.isFinite(sleepSec) && sleepSec > 0 ? Math.floor(sleepSec) : DEFAULT_SLEEP_SEC;
  return `/bin/sh -c 'echo Sandbox ready; id; pwd; exec sleep ${sec}'`;
}

export function normalizeGuiConfig(input?: GuiInput | null): GuiConfig {
  const raw = input ?? {};
  const list = (values: unknown): string[] =>
    (Array.isArray(values) ? values : [])
      .map((v) => String(v).trim())
      .filter(Boolean);
  return {
    enabled: raw.enabled ?? true,
    wayland: raw.wayland ?? true,
    x11: raw.x11 ?? true,
    audio: raw.audio ?? true,
    gpu: raw.gpu ?? true,
    dbus: raw.dbus ?? true,
    dbusFilter: raw.dbusFilter ?? true,
    dbusAllow: list(raw.dbusAllow),
    dbusDeny: list(raw.dbusDeny),
    audioPolicy: raw.audioPolicy === "pulse" ? "pulse" : "full",
    clipboard: raw.clipboard === "private" || raw.clipboard === "none" ? raw.clipboard : "host",
    nestedWayland: raw.nestedWayland ?? false,
    protect: raw.protect ?? false,
  };
}

export function normalizeDnsConfig(input?: Partial<NetworkDnsConfig> | null): NetworkDnsConfig {
  const allow = (input?.allow ?? []).map((s) => String(s).trim()).filter(Boolean);
  const deny = (input?.deny ?? []).map((s) => String(s).trim()).filter(Boolean);
  const servers = (input?.servers ?? []).map((s) => String(s).trim()).filter(Boolean);
  const mode = input?.mode ?? (allow.length > 0 ? "allow" : "any");
  return {
    enabled: input?.enabled ?? true,
    mode: mode === "allow" || mode === "deny" || mode === "any" ? mode : "any",
    allow,
    deny,
    servers,
  };
}

export function normalizeNetworkConfig(
  input?: (Partial<Omit<NetworkConfig, "dns">> & { dns?: Partial<NetworkDnsConfig> | null }) | null,
): NetworkConfig {
  const raw = (input ?? {}) as Partial<Omit<NetworkConfig, "dns">> & {
    enabled?: boolean;
    dns?: Partial<NetworkDnsConfig> | null;
  };
  const legacyMode: NetworkMode = raw.mode ?? (raw.enabled ? "host" : "isolated");
  const mode: NetworkMode = legacyMode === "host" || legacyMode === "managed" || legacyMode === "isolated" ? legacyMode : "isolated";
  const backendRaw = raw.backend;
  const backend: NetworkBackend =
    backendRaw === "pasta" || backendRaw === "slirp4netns" || backendRaw === "veth" || backendRaw === "tap"
      ? backendRaw
      : "auto";
  const proxyModeRaw = raw.proxyMode ?? (raw.proxy ? "env" : "off");
  const proxyMode: ProxyMode =
    proxyModeRaw === "off" || proxyModeRaw === "env" || proxyModeRaw === "transparent" || proxyModeRaw === "both"
      ? proxyModeRaw
      : raw.proxy
        ? "env"
        : "off";
  const rules = (Array.isArray(raw.rules) ? raw.rules : [])
    .filter((r): r is NetworkRule => Boolean(r) && (r.action === "allow" || r.action === "deny"))
    .map((r) => ({
      action: r.action,
      cidr: r.cidr?.trim() || undefined,
      port: r.port === "" || r.port === undefined || r.port === null ? undefined : r.port,
      protocol: r.protocol ?? "any",
      comment: r.comment?.trim() || undefined,
    }));
  const ports: PortForward[] = (Array.isArray(raw.ports) ? raw.ports : [])
    .map((p) => ({
      host: Number(p.host),
      guest: Number(p.guest),
      protocol: (p.protocol === "udp" ? "udp" : "tcp") as "tcp" | "udp",
      hostAddress: p.hostAddress?.trim() || undefined,
    }))
    .filter((p) => Number.isInteger(p.host) && p.host > 0 && p.host <= 65535 && Number.isInteger(p.guest) && p.guest > 0 && p.guest <= 65535);
  return {
    enabled: mode !== "isolated",
    mode,
    backend,
    proxy: raw.proxy?.trim() || undefined,
    proxyMode,
    dns: normalizeDnsConfig(raw.dns),
    rules,
    ports,
    staticIp: raw.staticIp?.trim() || undefined,
    staticMac: raw.staticMac?.trim() || undefined,
    tapBridge: raw.tapBridge?.trim() || undefined,
    incoming: raw.incoming === "allow" ? "allow" : "deny",
  };
}

export function normalizeLandlockConfig(
  input?: (Partial<Omit<LandlockConfig, "network">> & { network?: Partial<LandlockNetworkConfig> }) | null,
): LandlockConfig {
  const raw = input ?? {};
  const network = raw.network ?? {};
  const portList = (values: unknown): number[] => {
    if (!Array.isArray(values)) return [];
    return [...new Set(values.map(Number).filter((n) => Number.isInteger(n) && n >= 0 && n <= 65535))].sort(
      (a, b) => a - b,
    );
  };
  return {
    enabled: raw.enabled ?? false,
    mode: raw.mode === "allowlist" ? "allowlist" : "denylist",
    allow: (raw.allow ?? []).map((s) => String(s).trim()).filter(Boolean),
    deny:
      raw.deny !== undefined
        ? (raw.deny ?? []).map((s) => String(s).trim()).filter(Boolean)
        : ["~/.ssh", "~/.gnupg", "~/.local/share/keyrings"],
    access: raw.access === "read" || raw.access === "write" || raw.access === "full" ? raw.access : "full",
    network: {
      enabled: network.enabled ?? false,
      connectPorts: portList(network.connectPorts),
      bindPorts: portList(network.bindPorts),
    },
  };
}

export function normalizeSecurityConfig(input?: SecurityInput | null): SecurityConfig {
  const raw = input ?? {};
  return {
    seccomp: raw.seccomp ?? true,
    seccompMode: raw.seccompMode === "allowlist" ? "allowlist" : "deny",
    disableUserns: raw.disableUserns ?? false,
    dropCaps: raw.dropCaps ?? true,
    landlock: normalizeLandlockConfig(raw.landlock),
    confidential: raw.confidential ?? false,
  };
}

export function normalizeTriggersConfig(input?: TriggersInput | null): TriggersConfig {
  const raw = input ?? {};
  const list = (values: unknown): string[] =>
    (Array.isArray(values) ? values : []).map((v) => String(v).trim()).filter(Boolean);
  const t = Number(raw.timeoutMs);
  const timeoutMs = Number.isFinite(t) ? Math.max(100, Math.min(120000, Math.floor(t))) : 10000;
  return {
    init: list(raw.init),
    start: list(raw.start),
    stop: list(raw.stop),
    exit: list(raw.exit),
    recovery: list(raw.recovery),
    timeoutMs,
  };
}

export function normalizeProgramsConfig(input?: ProgramsInput | null): ProgramsConfig {
  const raw = input ?? {};
  const list = (values: unknown): string[] =>
    (Array.isArray(values) ? values : []).map((v) => String(v).trim()).filter(Boolean);
  const actions: CommandLineAction[] = ["add", "remove", "replace", "set", "clear"];
  const rules: CommandLineRule[] = (Array.isArray(raw.commandLine) ? raw.commandLine : [])
    .filter((r): r is CommandLineRule => Boolean(r) && typeof r === "object")
    .map((r) => {
      const action = actions.includes(r.action) ? r.action : "add";
      const clean = (v: unknown): string | undefined => {
        const s = typeof v === "string" ? v.trim() : "";
        return s || undefined;
      };
      const orderNum = Number(r.order);
      const at: "start" | "end" = r.at === "start" ? "start" : "end";
      return {
        exe: String(r.exe ?? "").trim(),
        action,
        args: clean(r.args),
        match: clean(r.match),
        at,
        ifArg: clean(r.ifArg),
        skipArg: clean(r.skipArg),
        ifParent: clean(r.ifParent),
        skipParent: clean(r.skipParent),
        ifEmpty: r.ifEmpty === true ? true : undefined,
        ifNotEmpty: r.ifNotEmpty === true ? true : undefined,
        order: Number.isFinite(orderNum) ? Math.max(0, Math.min(9999, Math.floor(orderNum))) : 100,
        id: clean(r.id),
        disabled: r.disabled === true ? true : undefined,
      };
    })
    .filter((r) => Boolean(r.exe) && !r.disabled);
  rules.sort((a, b) => (a.order ?? 100) - (b.order ?? 100));
  return { force: list(raw.force), start: list(raw.start), commandLine: rules };
}

export function normalizePrivilegedConfig(input?: PrivilegedInput | null): PrivilegedConfig {
  const raw = input ?? {};
  const id = (v: unknown): number | undefined => {
    if (v === undefined || v === null || v === "") return undefined;
    const n = Number(v);
    return Number.isInteger(n) && n >= 0 && n <= 4294967294 ? n : undefined;
  };
  return {
    enabled: raw.enabled ?? false,
    uid: id(raw.uid),
    gid: id(raw.gid),
    packageInstall: raw.packageInstall === true,
  };
}

export function normalizeUserConfig(input?: UserInput | null): UserConfig {
  const raw = input ?? {};
  const rawName = typeof raw.name === "string" ? raw.name.trim() : "";
  const name = /^[a-zA-Z_][a-zA-Z0-9_-]{0,31}$/.test(rawName) && rawName !== "root" && rawName !== "nobody" ? rawName : "sandbox";
  const rawHome = typeof raw.home === "string" ? raw.home.trim() : "";
  const home =
    rawHome.startsWith("/home/") && rawHome !== "/home/" && !rawHome.split("/").includes("..") ? rawHome : undefined;
  return {
    enabled: raw.enabled ?? false,
    name,
    home,
  };
}

export function usesProtectedContainer(encryption?: { enabled?: boolean; rootProtection?: boolean } | null): boolean {
  return Boolean(encryption?.enabled && encryption?.rootProtection);
}

export function normalizeEncryptionConfig(input?: EncryptionInput | null): EncryptionConfig {
  const raw = input ?? {};
  return {
    enabled: raw.enabled ?? false,
    autoLock: raw.autoLock ?? true,
    encryptSnapshots: raw.encryptSnapshots ?? false,
    rootProtection: raw.rootProtection ?? false,
  };
}

export function normalizeWineConfig(input?: WineInput | null): WineConfig {
  const raw = input ?? {};
  const version: WineConfig["windowsVersion"] =
    raw.windowsVersion === "win11" ||
    raw.windowsVersion === "win10" ||
    raw.windowsVersion === "win8" ||
    raw.windowsVersion === "win7" ||
    raw.windowsVersion === "winxp"
      ? raw.windowsVersion
      : "win10";
  const arch: WineConfig["arch"] = raw.arch === "win32" ? "win32" : "win64";
  const virtualDesktop =
    typeof raw.virtualDesktop === "string" && /^\d{2,5}x\d{2,5}$/.test(raw.virtualDesktop.trim())
      ? raw.virtualDesktop.trim()
      : "";
  const seen = new Set<string>();
  const drives: WineDriveConfig[] = (Array.isArray(raw.drives) ? raw.drives : [])
    .map((d) => ({ letter: String(d.letter ?? "").trim().toUpperCase().replace(/:$/, ""), path: String(d.path ?? "").trim() }))
    .filter((d) => /^[A-Z]$/.test(d.letter) && d.path.startsWith("/") && !d.path.includes(".."))
    .filter((d) => {
      if (seen.has(d.letter)) return false;
      seen.add(d.letter);
      return true;
    });
  return {
    windowsVersion: version,
    arch,
    hideHostFs: raw.hideHostFs !== false,
    drives,
    virtualDesktop,
    esync: raw.esync === true,
    fsync: raw.fsync === true,
  };
}

export function normalizeIsolationConfig(input?: IsolationInput | null): IsolationConfig {
  const raw = input ?? {};
  const vm = (raw.microvm ?? {}) as Partial<MicroVmConfig>;
  const intInRange = (value: unknown, fallback: number, min: number, max: number): number => {
    const n = Number(value);
    return Number.isFinite(n) ? Math.max(min, Math.min(max, Math.floor(n))) : fallback;
  };
  return {
    backend: raw.backend === "microvm" ? "microvm" : raw.backend === "wine" ? "wine" : "namespace",
    microvm: {
      vcpus: intInRange(vm.vcpus, 2, 1, 64),
      memoryMb: intInRange(vm.memoryMb, 1024, 128, 262144),
      diskMb: intInRange(vm.diskMb, 2048, 256, 1048576),
      // Legacy configs stay on the raw layout; layered is opt-in.
      imageMode: vm.imageMode === "layered" ? "layered" : "raw",
      kernel: typeof vm.kernel === "string" && vm.kernel.trim() ? vm.kernel.trim() : undefined,
      userns: vm.userns === true,
      vsock: vm.vsock === true,
    },
    wine: normalizeWineConfig(raw.wine),
  };
}

export function normalizePrivacyConfig(input?: PrivacyInput | null): PrivacyConfig {
  const raw = input ?? {};
  const fpRaw = raw.fingerprint ?? {};
  const anyFp = Object.values(fpRaw).some((v) => v === true);
  const anti = raw.antiFingerprint ?? anyFp;
  const bool = (v: unknown, fallback: boolean): boolean => (typeof v === "boolean" ? v : fallback);
  return {
    maskSecrets: raw.maskSecrets ?? false,
    maskPaths: (Array.isArray(raw.maskPaths) ? raw.maskPaths : [])
      .map((s) => String(s).trim())
      .filter(Boolean),
    antiFingerprint: anti,
    fingerprint: {
      machineId: bool(fpRaw.machineId, anti),
      passwd: bool(fpRaw.passwd, anti),
      mac: bool(fpRaw.mac, anti),
      ip: bool(fpRaw.ip, anti),
    },
  };
}

function cleanOptString(v: unknown): string | undefined {
  if (typeof v !== "string") return undefined;
  const s = v.trim();
  return s || undefined;
}

function optInt(v: unknown, min: number, max: number): number | undefined {
  if (v === undefined || v === null || v === "") return undefined;
  const n = Number(v);
  return Number.isFinite(n) ? Math.max(min, Math.min(max, Math.floor(n))) : undefined;
}

export function normalizeSpoofingConfig(input?: SpoofingInput | null): SpoofingConfig {
  const raw = (input ?? {}) as SpoofingInput;
  const enabled = raw.enabled === true;
  const grpOn = (v: unknown): boolean => (typeof v === "boolean" ? v : enabled);
  const profile: SpoofingProfile = raw.profile === "generic-laptop" ? "generic-laptop" : "generic-desktop";
  const consistency: SpoofingConsistency = raw.consistency === "best-effort" ? "best-effort" : "strict";
  const cpu = raw.cpu ?? {};
  const memory = raw.memory ?? {};
  const dmi = raw.dmi ?? {};
  const disks = raw.disks ?? {};
  const gpu = raw.gpu ?? {};
  const network = raw.network ?? {};
  const monitors = raw.monitors ?? {};
  const inputCfg = raw.input ?? {};
  const audio = raw.audio ?? {};
  const usb = raw.usb ?? {};
  const pci = raw.pci ?? {};
  const osCfg = raw.os ?? {};
  const sensors = raw.sensors ?? {};
  const tcp = raw.tcp ?? {};
  const antiVm = raw.antiVm ?? {};
  const browserRaw = raw.browser ?? {};
  const tcpProfile: SpoofingTcpProfile =
    tcp.profile === "windows" || tcp.profile === "macos" ? tcp.profile : "linux";
  const browserBypass = (Array.isArray(browserRaw.bypass) ? browserRaw.bypass : [])
    .map((v) => String(v).trim().toLowerCase())
    .filter(Boolean);
  return {
    enabled,
    seed: typeof raw.seed === "string" ? raw.seed.trim() : "",
    random: raw.random === true,
    consistency,
    profile,
    hardwarePreset: resolveSpoofingHardwarePreset(typeof raw.hardwarePreset === "string" ? raw.hardwarePreset : undefined)?.id,
    browser: {
      // New opt-in layer: old configs without `browser` keep the previous behavior even when spoofing is enabled.
      enabled: browserRaw.enabled === true,
      profile: resolveSpoofingBrowserProfile(typeof browserRaw.profile === "string" ? browserRaw.profile : undefined)?.id,
      bypass: [...new Set(browserBypass)],
      failMode: browserRaw.failMode === "fail-open" ? "fail-open" : "fail-closed",
      blockQuic: browserRaw.blockQuic !== false,
      jsPatch: browserRaw.jsPatch !== false,
    },
    cpu: {
      enabled: grpOn(cpu.enabled),
      cores: optInt(cpu.cores, 1, 256),
      threads: optInt(cpu.threads, 1, 512),
      brand: cleanOptString(cpu.brand),
      vendor: cleanOptString(cpu.vendor),
      mhz: optInt(cpu.mhz, 100, 10000),
      rdtsc: cpu.rdtsc === true,
    },
    memory: {
      enabled: grpOn(memory.enabled),
      totalMb: optInt(memory.totalMb, 128, 1048576),
      type: cleanOptString(memory.type)?.toUpperCase(),
      speedMhz: optInt(memory.speedMhz, 400, 10000),
      modules: optInt(memory.modules, 1, 16),
      manufacturer: cleanOptString(memory.manufacturer),
      partNumber: cleanOptString(memory.partNumber),
      serial: cleanOptString(memory.serial),
      formFactor: memory.formFactor === "SODIMM" ? "SODIMM" : memory.formFactor === "DIMM" ? "DIMM" : undefined,
    },
    dmi: {
      enabled: grpOn(dmi.enabled),
      sysVendor: cleanOptString(dmi.sysVendor),
      product: cleanOptString(dmi.product),
      serial: cleanOptString(dmi.serial),
      uuid: cleanOptString(dmi.uuid),
      boardVendor: cleanOptString(dmi.boardVendor),
      boardName: cleanOptString(dmi.boardName),
      boardSerial: cleanOptString(dmi.boardSerial),
      chassisType: optInt(dmi.chassisType, 1, 36),
      biosVendor: cleanOptString(dmi.biosVendor),
      biosVersion: cleanOptString(dmi.biosVersion),
      biosDate: cleanOptString(dmi.biosDate),
    },
    disks: {
      enabled: grpOn(disks.enabled),
      model: cleanOptString(disks.model),
      serial: cleanOptString(disks.serial),
      wwn: cleanOptString(disks.wwn),
      sizeGb: optInt(disks.sizeGb, 8, 65536),
      rotational: typeof disks.rotational === "boolean" ? disks.rotational : undefined,
      volumeUuid: cleanOptString(disks.volumeUuid),
      volumeLabel: cleanOptString(disks.volumeLabel),
    },
    gpu: {
      enabled: grpOn(gpu.enabled),
      mode: gpu.mode === "none" ? "none" : "virtual",
      model: cleanOptString(gpu.model),
      vendorId: cleanOptString(gpu.vendorId),
      deviceId: cleanOptString(gpu.deviceId),
      vramMb: optInt(gpu.vramMb, 64, 262144),
    },
    network: {
      enabled: grpOn(network.enabled),
      iface: cleanOptString(network.iface),
      type: network.type === "wifi" ? "wifi" : "ethernet",
      speedMb: optInt(network.speedMb, 1, 400000),
      mtu: optInt(network.mtu, 576, 65535),
    },
    monitors: {
      enabled: grpOn(monitors.enabled),
      make: cleanOptString(monitors.make),
      model: cleanOptString(monitors.model),
      serial: cleanOptString(monitors.serial),
      widthMm: optInt(monitors.widthMm, 10, 10000),
      heightMm: optInt(monitors.heightMm, 10, 10000),
      width: optInt(monitors.width, 320, 16384),
      height: optInt(monitors.height, 240, 16384),
      refresh: optInt(monitors.refresh, 30, 480),
      scale: (() => {
        const n = Number(monitors.scale);
        return Number.isFinite(n) && n >= 0.5 && n <= 4 ? Math.round(n * 100) / 100 : undefined;
      })(),
    },
    input: {
      enabled: grpOn(inputCfg.enabled),
      keyboard: cleanOptString(inputCfg.keyboard),
      mouse: cleanOptString(inputCfg.mouse),
    },
    audio: {
      enabled: grpOn(audio.enabled),
      card: cleanOptString(audio.card),
    },
    usb: { enabled: grpOn(usb.enabled) },
    pci: { enabled: grpOn(pci.enabled) },
    os: {
      enabled: grpOn(osCfg.enabled),
      preset: resolveSpoofingOsPreset(typeof osCfg.preset === "string" ? osCfg.preset : undefined)?.id,
      sysname: cleanOptString(osCfg.sysname),
      release: cleanOptString(osCfg.release),
      version: cleanOptString(osCfg.version),
      osName: cleanOptString(osCfg.osName),
      osVersion: cleanOptString(osCfg.osVersion),
      osId: cleanOptString(osCfg.osId),
      timezone: cleanOptString(osCfg.timezone),
      locale: cleanOptString(osCfg.locale),
      desktop: cleanOptString(osCfg.desktop),
    },
    sensors: {
      enabled: grpOn(sensors.enabled),
      battery: typeof sensors.battery === "boolean" ? sensors.battery : undefined,
      model: cleanOptString(sensors.model),
      serial: cleanOptString(sensors.serial),
      capacity: optInt(sensors.capacity, 1, 1000),
    },
    tcp: {
      enabled: grpOn(tcp.enabled),
      profile: tcpProfile,
      ttl: optInt(tcp.ttl, 1, 255),
      mss: optInt(tcp.mss, 536, 65535),
      timestamps: typeof tcp.timestamps === "boolean" ? tcp.timestamps : undefined,
      sack: typeof tcp.sack === "boolean" ? tcp.sack : undefined,
    },
    antiVm: {
      enabled: grpOn(antiVm.enabled),
      hideHypervisor: antiVm.hideHypervisor === true,
      smbios: antiVm.smbios === true,
      diskSerial: antiVm.diskSerial ?? true,
    },
  };
}

/** Merge a partial spoofing patch into an existing normalized config (deep per group). */
export function mergeSpoofingConfig(current: SpoofingConfig, patch?: SpoofingInput | null): SpoofingConfig {
  if (!patch) return normalizeSpoofingConfig(current);
  // Enabling spoofing on a previously disabled box turns all groups on unless the patch overrides them,
  // while preserving overrides already stored in the group objects (e.g. from --spoof-json).
  let base = current;
  if (patch.enabled === true && !current.enabled) {
    const raw = { ...(current as unknown as Record<string, unknown>), enabled: true } as Record<string, unknown>;
    for (const key of [
      "browser", "cpu", "memory", "dmi", "disks", "gpu", "network", "monitors", "input",
      "audio", "usb", "pci", "os", "sensors", "tcp", "antiVm",
    ]) {
      const g = raw[key];
      if (g && typeof g === "object") raw[key] = { ...(g as Record<string, unknown>), enabled: true };
    }
    base = normalizeSpoofingConfig(raw as unknown as SpoofingInput);
  }
  const cur = base as unknown as Record<string, unknown>;
  const pat = patch as unknown as Record<string, unknown>;
  const merged: Record<string, unknown> = { ...cur };
  for (const key of Object.keys(pat)) {
    const pv = pat[key];
    const cv = cur[key];
    if (pv && typeof pv === "object" && !Array.isArray(pv) && cv && typeof cv === "object" && !Array.isArray(cv)) {
      merged[key] = { ...(cv as Record<string, unknown>), ...(pv as Record<string, unknown>) };
    } else if (pv !== undefined) {
      merged[key] = pv;
    }
  }
  return normalizeSpoofingConfig(merged as SpoofingInput);
}

export function normalizeLimitsConfig(input?: LimitsConfig | null): LimitsConfig {
  const raw = input ?? {};
  const pos = (v: unknown): number | undefined => {
    const n = Number(v);
    return Number.isFinite(n) && n > 0 ? n : undefined;
  };
  const nonNeg = (v: unknown): number | undefined => {
    if (v === undefined || v === null || v === "") return undefined;
    const n = Number(v);
    return Number.isFinite(n) && n >= 0 ? n : undefined;
  };
  const weight = (v: unknown): number | undefined => {
    const n = Number(v);
    return Number.isInteger(n) && n >= 1 && n <= 10000 ? n : undefined;
  };
  const out: LimitsConfig = {
    memoryMb: pos(raw.memoryMb),
    pidsMax: pos(raw.pidsMax),
    cpuPercent: pos(raw.cpuPercent),
    processMemoryMb: pos(raw.processMemoryMb),
    memoryHighMb: pos(raw.memoryHighMb),
    memorySwapMaxMb: nonNeg(raw.memorySwapMaxMb),
    cpuWeight: weight(raw.cpuWeight),
    ioWeight: weight(raw.ioWeight),
    ioMax: raw.ioMax?.trim() || undefined,
    cpusetCpus: raw.cpusetCpus?.trim() || undefined,
    cpusetMems: raw.cpusetMems?.trim() || undefined,
  };
  return out;
}

export function createDefaultBoxConfig(input: CreateBoxInput): BoxConfig {
  const now = new Date().toISOString();
  const mode: NetworkMode = input.networkMode ?? (input.networkEnabled ? "managed" : "isolated");
  return {
    name: input.name,
    description: input.description ?? "",
    command: input.command ?? defaultCommand(),
    workingDir: input.workingDir,
    hostname: input.hostname ?? input.name,
    storagePath: input.storagePath?.trim() || undefined,
    filesystem: {
      mode: input.filesystemMode ?? "overlay",
      overlayPaths: input.overlayPaths ?? [process.env.HOME ?? "/home"],
      rwPaths: [],
      roPaths: [],
      tmpfs: [],
    },
    network: normalizeNetworkConfig({
      mode,
      enabled: mode !== "isolated",
      backend: input.networkBackend,
      proxy: input.proxy,
      proxyMode: input.proxyMode,
      dns: input.dns,
      rules: input.rules,
      ports: input.ports,
      staticIp: input.staticIp,
      staticMac: input.staticMac,
      tapBridge: input.tapBridge,
      incoming: input.incoming,
    }),
    gui: normalizeGuiConfig(input.gui),
    security: normalizeSecurityConfig(input.security),
    isolation: normalizeIsolationConfig(input.isolation),
    privacy: normalizePrivacyConfig(input.privacy),
    spoofing: normalizeSpoofingConfig(input.spoofing),
    encryption: normalizeEncryptionConfig(input.encryption),
    ramDisk: input.ramDisk ?? false,
    triggers: normalizeTriggersConfig(input.triggers),
    programs: normalizeProgramsConfig(input.programs),
    privileged: normalizePrivilegedConfig(input.privileged),
    user: normalizeUserConfig(input.user),
    preset: input.preset?.trim() || undefined,
    limits: normalizeLimitsConfig(input.limits),
    audit: input.audit ?? true,
    trace: input.trace ?? false,
    env: input.env ?? {},
    createdAt: now,
    updatedAt: now,
  };
}

/** Fill in fields missing from older config files on disk. */
export function normalizeBoxConfig(config: BoxConfig): BoxConfig {
  const defaults = createDefaultBoxConfig({ name: config.name });
  const rawNet = (config.network ?? {}) as Partial<NetworkConfig> & { enabled?: boolean };
  const legacyNetMode: NetworkMode = rawNet.mode ?? (rawNet.enabled ? "host" : "isolated");
  return {
    ...defaults,
    ...config,
    filesystem: { ...defaults.filesystem, ...(config.filesystem ?? {}) },
    network: normalizeNetworkConfig({
      ...defaults.network,
      ...rawNet,
      mode: legacyNetMode,
    }),
    gui: normalizeGuiConfig({ ...defaults.gui, ...(config.gui ?? {}) }),
    security: normalizeSecurityConfig({ ...defaults.security, ...(config.security ?? {}) }),
    isolation: normalizeIsolationConfig({
      ...(defaults.isolation ?? {}),
      ...(config.isolation ?? {}),
      microvm: {
        ...(defaults.isolation?.microvm ?? {}),
        ...(config.isolation?.microvm ?? {}),
      },
    }),
    privacy: normalizePrivacyConfig(config.privacy ?? defaults.privacy),
    spoofing: normalizeSpoofingConfig(config.spoofing ?? defaults.spoofing),
    encryption: normalizeEncryptionConfig(config.encryption ?? defaults.encryption),
    ramDisk: typeof config.ramDisk === "boolean" ? config.ramDisk : false,
    triggers: normalizeTriggersConfig(config.triggers ?? defaults.triggers),
    programs: normalizeProgramsConfig(config.programs ?? defaults.programs),
    privileged: normalizePrivilegedConfig(config.privileged ?? defaults.privileged),
    user: normalizeUserConfig(config.user ?? defaults.user),
    limits: normalizeLimitsConfig({ ...defaults.limits, ...(config.limits ?? {}) }),
    env: { ...(config.env ?? {}) },
  };
}

export const PRESETS: PresetDefinition[] = [
  {
    name: "hardened",
    label: "Security Hardened",
    description:
      "Strict userns + seccomp allowlist + Landlock, privacy masking/fingerprinting, desktop protection (nested Wayland, private clipboard, pulse-only, filtered D-Bus)",
    traits: {
      securityHardened: true,
      dataProtection: true,
      compatibility: false,
      virtualization: false,
      encrypted: false,
      confidential: false,
    },
    patch: {
      security: {
        seccomp: true,
        seccompMode: "allowlist",
        disableUserns: true,
        dropCaps: true,
        confidential: false,
        landlock: { enabled: true, mode: "denylist", deny: ["~/.ssh", "~/.gnupg", "~/.local/share/keyrings"] },
      },
      privacy: {
        maskSecrets: true,
        maskPaths: [],
        antiFingerprint: true,
        fingerprint: { machineId: true, passwd: true, mac: true, ip: true },
      },
      gui: {
        enabled: true,
        wayland: true,
        x11: false,
        audio: true,
        gpu: true,
        dbus: true,
        dbusFilter: true,
        nestedWayland: true,
        clipboard: "private",
        audioPolicy: "pulse",
        protect: true,
      },
    },
  },
  {
    name: "security-only",
    label: "Security Only",
    description: "Strict userns + seccomp allowlist + Landlock, GUI off, isolated network; без маскировки данных",
    traits: {
      securityHardened: true,
      dataProtection: false,
      compatibility: false,
      virtualization: false,
      encrypted: false,
      confidential: false,
    },
    patch: {
      security: {
        seccomp: true,
        seccompMode: "allowlist",
        disableUserns: true,
        dropCaps: true,
        confidential: false,
        landlock: {
          enabled: true,
          mode: "denylist",
          allow: [],
          deny: ["~/.ssh", "~/.gnupg", "~/.local/share/keyrings"],
          access: "full",
          network: { enabled: false, connectPorts: [], bindPorts: [] },
        },
      },
      privacy: {
        maskSecrets: false,
        maskPaths: [],
        antiFingerprint: false,
        fingerprint: { machineId: false, passwd: false, mac: false, ip: false },
      },
      gui: {
        enabled: false,
        wayland: false,
        x11: false,
        audio: false,
        gpu: false,
        dbus: false,
        nestedWayland: false,
        clipboard: "host",
        audioPolicy: "full",
        protect: false,
      },
      network: {
        mode: "isolated",
        enabled: false,
        proxy: undefined,
        proxyMode: "off",
      },
    },
  },
  {
    name: "private",
    label: "Data Protection",
    description: "Mask secrets, anti-fingerprinting, nested Wayland, private clipboard, filtered D-Bus, pulse-only audio",
    traits: {
      securityHardened: false,
      dataProtection: true,
      compatibility: false,
      virtualization: false,
      encrypted: false,
      confidential: false,
    },
    patch: {
      security: {
        seccomp: true,
        seccompMode: "deny",
        disableUserns: false,
        dropCaps: true,
        confidential: false,
        landlock: { enabled: false },
      },
      privacy: {
        maskSecrets: true,
        maskPaths: [],
        antiFingerprint: true,
        fingerprint: { machineId: true, passwd: true, mac: true, ip: true },
      },
      gui: {
        enabled: true,
        wayland: true,
        x11: false,
        audio: true,
        gpu: true,
        dbus: true,
        dbusFilter: true,
        nestedWayland: true,
        clipboard: "private",
        audioPolicy: "pulse",
        protect: true,
      },
    },
  },
  {
    name: "headless",
    label: "Headless (Baseline)",
    description: "Compat seccomp, GUI disabled, isolated network; без дополнительных защит",
    traits: {
      securityHardened: false,
      dataProtection: false,
      compatibility: false,
      virtualization: false,
      encrypted: false,
      confidential: false,
    },
    patch: {
      security: {
        seccomp: true,
        seccompMode: "deny",
        disableUserns: false,
        dropCaps: true,
        confidential: false,
        landlock: { enabled: false },
      },
      privacy: {
        maskSecrets: false,
        maskPaths: [],
        antiFingerprint: false,
        fingerprint: { machineId: false, passwd: false, mac: false, ip: false },
      },
      gui: {
        enabled: false,
        wayland: false,
        x11: false,
        audio: false,
        gpu: false,
        dbus: false,
      },
      network: {
        mode: "isolated",
        enabled: false,
        proxy: undefined,
        proxyMode: "off",
      },
    },
  },
  {
    name: "private-compat",
    label: "Data + Compatibility",
    description: "Mask secrets, anti-fingerprinting, filtered D-Bus with full GUI (Wayland/X11/audio/GPU, host clipboard)",
    traits: {
      securityHardened: false,
      dataProtection: true,
      compatibility: true,
      virtualization: false,
      encrypted: false,
      confidential: false,
    },
    patch: {
      security: {
        seccomp: true,
        seccompMode: "deny",
        disableUserns: false,
        dropCaps: true,
        confidential: false,
        landlock: { enabled: false },
      },
      privacy: {
        maskSecrets: true,
        maskPaths: [],
        antiFingerprint: true,
        fingerprint: { machineId: true, passwd: true, mac: true, ip: true },
      },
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
    name: "compat",
    label: "Compatibility",
    description: "Compat seccomp, GPU + Wayland/X11/audio/D-Bus, filtered D-Bus, no strict userns (Chromium/Electron and desktop apps)",
    traits: {
      securityHardened: false,
      dataProtection: false,
      compatibility: true,
      virtualization: false,
      encrypted: false,
      confidential: false,
    },
    patch: {
      security: {
        seccomp: true,
        seccompMode: "deny",
        disableUserns: false,
        dropCaps: true,
        confidential: false,
        landlock: { enabled: false },
      },
      privacy: {
        maskSecrets: false,
        maskPaths: [],
        antiFingerprint: false,
        fingerprint: { machineId: false, passwd: false, mac: false, ip: false },
      },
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
    name: "virtual",
    label: "Virtual",
    description:
      "KVM microVM backend (QEMU -M microvm): separate guest kernel, ext4 disk, headless, isolated network",
    traits: {
      securityHardened: false,
      dataProtection: false,
      compatibility: false,
      virtualization: true,
      encrypted: false,
      confidential: false,
    },
    patch: {
      filesystem: { mode: "overlay" },
      isolation: { backend: "microvm" },
      security: {
        seccomp: true,
        seccompMode: "deny",
        disableUserns: false,
        dropCaps: true,
        confidential: false,
        landlock: { enabled: false },
      },
      privacy: {
        maskSecrets: false,
        maskPaths: [],
        antiFingerprint: false,
        fingerprint: { machineId: false, passwd: false, mac: false, ip: false },
      },
      gui: {
        enabled: false,
        wayland: false,
        x11: false,
        audio: false,
        gpu: false,
        dbus: false,
        dbusFilter: true,
        nestedWayland: false,
        clipboard: "host",
        audioPolicy: "full",
        protect: false,
      },
      network: {
        mode: "isolated",
        enabled: false,
        proxy: undefined,
        proxyMode: "off",
      },
    },
  },
  {
    name: "windows",
    label: "Windows (Wine)",
    description:
      "Wine (WinVM) runtime: Windows apps in a per-box WINEPREFIX inside the namespace stack; prefix view limited to W: + explicit drives, compat seccomp, GUI + audio",
    traits: {
      securityHardened: false,
      dataProtection: false,
      compatibility: true,
      virtualization: false,
      encrypted: false,
      confidential: false,
    },
    patch: {
      filesystem: { mode: "overlay" },
      isolation: {
        backend: "wine",
        wine: {
          windowsVersion: "win10",
          arch: "win64",
          hideHostFs: true,
          virtualDesktop: undefined,
          esync: true,
          fsync: true,
        },
      },
      security: {
        seccomp: true,
        seccompMode: "deny",
        disableUserns: false,
        dropCaps: false,
        confidential: false,
        landlock: { enabled: false },
      },
      privacy: {
        maskSecrets: false,
        maskPaths: [],
        antiFingerprint: false,
        fingerprint: { machineId: false, passwd: false, mac: false, ip: false },
      },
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
    name: "vault",
    label: "Confidential Vault",
    description:
      "Compatibility GUI + encrypted container (AES-256-GCM/scrypt), auto-lock, encrypted snapshots, root protection (FUSE) and confidential box (dumpable=0); requires password",
    traits: {
      securityHardened: false,
      dataProtection: false,
      compatibility: true,
      virtualization: false,
      encrypted: true,
      confidential: true,
    },
    requiresPassword: true,
    patch: {
      filesystem: { mode: "overlay" },
      security: {
        seccomp: true,
        seccompMode: "deny",
        disableUserns: false,
        dropCaps: true,
        confidential: true,
        landlock: { enabled: false },
      },
      privacy: {
        maskSecrets: false,
        maskPaths: [],
        antiFingerprint: false,
        fingerprint: { machineId: false, passwd: false, mac: false, ip: false },
      },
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
      encryption: { enabled: true, autoLock: true, encryptSnapshots: true, rootProtection: true },
    },
  },
];

export const PRESET_ALIASES: Readonly<Record<string, string>> = {
  security: "hardened",
  privacy: "private",
  "compat-chromium": "compat",
  "compat-headless": "headless",
  "privacy-compat": "private-compat",
  wine: "windows",
  winvm: "windows",
};

export function resolvePresetName(name: string): string {
  const trimmed = name.trim();
  return Object.hasOwn(PRESET_ALIASES, trimmed) ? PRESET_ALIASES[trimmed] : trimmed;
}

export const PRESET_NAMES = ["none", ...PRESETS.map((p) => p.name)] as const;

export function applyPreset(config: BoxConfig, name: string): BoxConfig {
  const resolvedName = resolvePresetName(name);
  const preset = PRESETS.find((p) => p.name === resolvedName);
  if (!preset) {
    throw new Error(`Unknown preset "${name}" (available: ${PRESETS.map((p) => p.name).join(", ")})`);
  }
  const patch = preset.patch;
  return normalizeBoxConfig({
    ...config,
    preset: resolvedName,
    gui: normalizeGuiConfig({ ...config.gui, ...(patch.gui ?? {}) }),
    security: normalizeSecurityConfig({
      ...config.security,
      ...(patch.security ?? {}),
      landlock: {
        ...config.security.landlock,
        ...(patch.security?.landlock ?? {}),
        network: {
          ...config.security.landlock.network,
          ...(patch.security?.landlock?.network ?? {}),
        },
      },
    }),
    privacy: normalizePrivacyConfig({
      ...config.privacy,
      ...(patch.privacy ?? {}),
      fingerprint: { ...config.privacy.fingerprint, ...(patch.privacy?.fingerprint ?? {}) },
    }),
    network: patch.network ? normalizeNetworkConfig({ ...config.network, ...patch.network }) : config.network,
    filesystem: patch.filesystem
      ? {
          ...config.filesystem,
          ...patch.filesystem,
          overlayPaths: [...(patch.filesystem.overlayPaths ?? config.filesystem.overlayPaths)],
          rwPaths: [...(patch.filesystem.rwPaths ?? config.filesystem.rwPaths)],
          roPaths: [...(patch.filesystem.roPaths ?? config.filesystem.roPaths)],
          tmpfs: [...(patch.filesystem.tmpfs ?? config.filesystem.tmpfs)],
        }
      : config.filesystem,
    isolation: patch.isolation
      ? normalizeIsolationConfig({
          ...config.isolation,
          ...patch.isolation,
          microvm: { ...config.isolation.microvm, ...(patch.isolation.microvm ?? {}) },
        })
      : config.isolation,
    encryption: patch.encryption
      ? normalizeEncryptionConfig({ ...config.encryption, ...patch.encryption })
      : config.encryption,
    audit: patch.audit !== undefined ? patch.audit : config.audit,
    trace: patch.trace !== undefined ? patch.trace : config.trace,
  });
}

export function isValidBoxName(name: string): boolean {
  return /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$/.test(name);
}
