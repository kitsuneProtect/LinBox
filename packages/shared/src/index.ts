export type FilesystemMode = "overlay" | "ephemeral" | "readonly";

export type NetworkMode = "isolated" | "host" | "managed";
export type NetworkBackend = "auto" | "pasta" | "slirp4netns" | "veth";
export type ActiveNetworkBackend = "pasta" | "slirp4netns" | "veth";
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

export interface SpoofingCpuConfig {
  enabled: boolean;
  cores?: number;
  threads?: number;
  brand?: string;
  vendor?: string;
  mhz?: number;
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
  consistency: SpoofingConsistency;
  profile: SpoofingProfile;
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
  consistency?: SpoofingConsistency;
  profile?: SpoofingProfile;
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
}

export interface PrivilegedInput {
  enabled?: boolean;
  uid?: number | null;
  gid?: number | null;
}

export type IsolationBackend = "namespace" | "microvm";

export interface MicroVmConfig {
  /** Guest vCPUs (KVM) */
  vcpus: number;
  /** Guest RAM in MiB */
  memoryMb: number;
  /** Persistent ext4 upper disk image size in MiB (overlay mode) */
  diskMb: number;
  /** Optional guest kernel bzImage path (default: host /usr/lib/modules/<release>/vmlinuz) */
  kernel?: string;
}

export interface IsolationConfig {
  /** How box commands are launched: namespaces (bwrap) or a KVM microVM with its own guest kernel */
  backend: IsolationBackend;
  microvm: MicroVmConfig;
}

export interface IsolationInput {
  backend?: IsolationBackend;
  microvm?: Partial<MicroVmConfig>;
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

export type SnapshotKind = "full" | "incremental" | "btrfs" | "zfs";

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

export function defaultCommand(): string {
  return "/bin/sh -c 'echo Sandbox ready; id; pwd; exec sleep 3600'";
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
    backendRaw === "pasta" || backendRaw === "slirp4netns" || backendRaw === "veth" ? backendRaw : "auto";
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

export function normalizeIsolationConfig(input?: IsolationInput | null): IsolationConfig {
  const raw = input ?? {};
  const vm = (raw.microvm ?? {}) as Partial<MicroVmConfig>;
  const intInRange = (value: unknown, fallback: number, min: number, max: number): number => {
    const n = Number(value);
    return Number.isFinite(n) ? Math.max(min, Math.min(max, Math.floor(n))) : fallback;
  };
  return {
    backend: raw.backend === "microvm" ? "microvm" : "namespace",
    microvm: {
      vcpus: intInRange(vm.vcpus, 2, 1, 64),
      memoryMb: intInRange(vm.memoryMb, 1024, 128, 262144),
      diskMb: intInRange(vm.diskMb, 2048, 256, 1048576),
      kernel: typeof vm.kernel === "string" && vm.kernel.trim() ? vm.kernel.trim() : undefined,
    },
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
  const tcpProfile: SpoofingTcpProfile =
    tcp.profile === "windows" || tcp.profile === "macos" ? tcp.profile : "linux";
  return {
    enabled,
    seed: typeof raw.seed === "string" ? raw.seed.trim() : "",
    consistency,
    profile,
    cpu: {
      enabled: grpOn(cpu.enabled),
      cores: optInt(cpu.cores, 1, 256),
      threads: optInt(cpu.threads, 1, 512),
      brand: cleanOptString(cpu.brand),
      vendor: cleanOptString(cpu.vendor),
      mhz: optInt(cpu.mhz, 100, 10000),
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
      "cpu", "memory", "dmi", "disks", "gpu", "network", "monitors", "input",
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
};

export function resolvePresetName(name: string): string {
  const trimmed = name.trim();
  return PRESET_ALIASES[trimmed] ?? trimmed;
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
