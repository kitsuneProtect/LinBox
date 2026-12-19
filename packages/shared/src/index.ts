export type FilesystemMode = "overlay" | "ephemeral" | "readonly";

export interface PortForward {
  host: number;
  guest: number;
  protocol?: "tcp" | "udp";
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
  enabled: boolean;
  /** Optional proxy URL propagated to common env variables (SOCKS5/HTTP) */
  proxy?: string;
  /** Reserved for the netns port publisher */
  ports: PortForward[];
}

export interface GuiConfig {
  /** Bind display and audio sockets into the sandbox */
  enabled: boolean;
  wayland: boolean;
  x11: boolean;
  audio: boolean;
  /** Bind /dev/dri render nodes (hardware acceleration; weakens isolation) */
  gpu: boolean;
  /** Bind the session D-Bus socket (portals, notifications, settings; shares the session bus) */
  dbus: boolean;
}

export interface SecurityConfig {
  /** Install a seccomp-bpf deny-list filter (ptrace, bpf, mount, io_uring, ...) */
  seccomp: boolean;
  /** Disable creation of nested user namespaces inside the sandbox */
  disableUserns: boolean;
  /** Drop all capabilities inside the sandbox */
  dropCaps: boolean;
}

export interface LimitsConfig {
  memoryMb?: number;
  pidsMax?: number;
  cpuPercent?: number;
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
  startedAt?: string;
  exitedAt?: string;
  exitCode?: number | null;
  command?: string;
  cgroup?: string;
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
  proxy?: string;
  gui?: Partial<GuiConfig>;
  security?: Partial<SecurityConfig>;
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

export interface SnapshotInfo {
  id: string;
  path: string;
  size: number;
  createdAt: string;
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

export function createDefaultBoxConfig(input: CreateBoxInput): BoxConfig {
  const now = new Date().toISOString();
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
    network: {
      enabled: input.networkEnabled ?? false,
      proxy: input.proxy,
      ports: [],
    },
    gui: {
      enabled: input.gui?.enabled ?? true,
      wayland: input.gui?.wayland ?? true,
      x11: input.gui?.x11 ?? true,
      audio: input.gui?.audio ?? true,
      gpu: input.gui?.gpu ?? true,
      dbus: input.gui?.dbus ?? true,
    },
    security: {
      seccomp: input.security?.seccomp ?? true,
      disableUserns: input.security?.disableUserns ?? false,
      dropCaps: input.security?.dropCaps ?? true,
    },
    limits: {
      memoryMb: input.limits?.memoryMb,
      pidsMax: input.limits?.pidsMax,
      cpuPercent: input.limits?.cpuPercent,
    },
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
  return {
    ...defaults,
    ...config,
    filesystem: { ...defaults.filesystem, ...(config.filesystem ?? {}) },
    network: { ...defaults.network, ...(config.network ?? {}) },
    gui: { ...defaults.gui, ...(config.gui ?? {}) },
    security: { ...defaults.security, ...(config.security ?? {}) },
    limits: { ...defaults.limits, ...(config.limits ?? {}) },
    env: { ...(config.env ?? {}) },
  };
}

export function isValidBoxName(name: string): boolean {
  return /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$/.test(name);
}
