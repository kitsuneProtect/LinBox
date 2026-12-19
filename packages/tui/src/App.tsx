import { createEffect, createMemo, createSignal, For, onCleanup, onMount, Show } from "solid-js";
import { useKeyboard, usePaste, useRenderer, useTerminalDimensions } from "@opentui/solid";
import { ensureDaemon, openEventStream, openPtyStream, rpcCall, type EventStream, type PtyStream } from "@sandbox/client";
import type {
  BoxInfo,
  ChangeEntry,
  ClipboardPolicy,
  ChangesResult,
  CommitResult,
  ConnectionEntry,
  ConnectionsResult,
  ContainerStatus,
  EventFilter,
  FileActivity,
  FileGraphResult,
  FilesystemMode,
  GuiConfig,
  LogsResult,
  NetworkBackend,
  NetworkMode,
  ProcessNode,
  ProcessesResult,
  ProxyMode,
  PtyEvent,
  SeccompMode,
  SnapshotFileEntry,
  SnapshotInfo,
  TickEvent,
} from "@sandbox/shared";
import { theme, statusColor, statusDot } from "./theme";
import { copyToClipboard } from "./clipboard";
import { buildConnectionGraph, buildFileGraph } from "./graph";
import { TerminalScreen, type TermSnapshot } from "./terminal";

type View =
  | "main"
  | "new"
  | "edit"
  | "logs"
  | "run"
  | "help"
  | "confirm-delete"
  | "snapshots"
  | "snapshot-files"
  | "password"
  | "terminal";
type PreviewTab = "log" | "files" | "net";
const PREVIEW_TABS: PreviewTab[] = ["log", "files", "net"];
const SIDEBAR_WIDTH = 40;

const FS_MODES: FilesystemMode[] = ["overlay", "ephemeral", "readonly"];
const NET_MODES: NetworkMode[] = ["isolated", "host", "managed"];
const NET_BACKENDS: NetworkBackend[] = ["auto", "pasta", "slirp4netns", "veth"];
const PROXY_MODES: ProxyMode[] = ["off", "env", "transparent", "both"];
const SECCOMP_MODES: SeccompMode[] = ["deny", "allowlist"];
const CLIPBOARD_POLICIES: ClipboardPolicy[] = ["host", "private", "none"];
const FORM_FIELDS = [
  "name",
  "description",
  "command",
  "dataDir",
  "ramDisk",
  "encrypt",
  "filesystem",
  "network",
  "netMode",
  "netBackend",
  "proxy",
  "proxyMode",
  "wayland",
  "x11",
  "audio",
  "gpu",
  "dbus",
  "dbusFilter",
  "nestedWayland",
  "clipboard",
  "pulseOnly",
  "protect",
  "security",
  "seccomp",
  "seccompMode",
  "landlock",
  "maskSecrets",
  "antiFingerprint",
  "audit",
  "trace",
] as const;
type FormField = (typeof FORM_FIELDS)[number];
const EDIT_FIELDS = [
  "description",
  "command",
  "hostname",
  "dataDir",
  "ramDisk",
  "filesystem",
  "network",
  "netMode",
  "netBackend",
  "proxy",
  "proxyMode",
  "wayland",
  "x11",
  "audio",
  "gpu",
  "dbus",
  "dbusFilter",
  "nestedWayland",
  "clipboard",
  "pulseOnly",
  "protect",
  "security",
  "seccomp",
  "seccompMode",
  "landlock",
  "maskSecrets",
  "antiFingerprint",
  "audit",
  "trace",
  "memory",
  "pids",
  "cpu",
] as const;
type EditField = (typeof EDIT_FIELDS)[number];

function truncate(s: string, max: number): string {
  if (s.length <= max) return s;
  return s.slice(0, Math.max(0, max - 1)) + "…";
}

const EDIT_TOGGLES = [
  "ramDisk",
  "filesystem",
  "network",
  "netMode",
  "netBackend",
  "proxyMode",
  "wayland",
  "x11",
  "audio",
  "gpu",
  "dbus",
  "dbusFilter",
  "nestedWayland",
  "clipboard",
  "pulseOnly",
  "protect",
  "security",
  "seccomp",
  "seccompMode",
  "landlock",
  "maskSecrets",
  "antiFingerprint",
  "audit",
  "trace",
] as const;
const NEW_TOGGLES = ["ramDisk", "encrypt", "filesystem", "network", "netMode", "netBackend", "proxyMode", "wayland", "x11", "audio", "gpu", "dbus", "dbusFilter", "nestedWayland", "clipboard", "pulseOnly", "protect", "security", "seccomp", "seccompMode", "landlock", "maskSecrets", "antiFingerprint", "audit", "trace"] as const;

type GroupId = "network" | "gui" | "protect" | "hardening" | "privacy" | "audit" | "limits";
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
  audit: "Audit",
  limits: "Limits",
};

const GROUP_CHILDREN: Record<GroupId, FormNode[]> = {
  network: ["network", "netMode", "netBackend", "proxy", "proxyMode"],
  gui: ["wayland", "x11", "audio", "gpu", "dbus"],
  protect: ["protect", "dbusFilter", "nestedWayland", "clipboard", "pulseOnly"],
  hardening: ["security", "seccomp", "seccompMode", "landlock"],
  privacy: ["maskSecrets", "antiFingerprint"],
  audit: ["audit", "trace"],
  limits: ["memory", "pids", "cpu"],
};

const NEW_TREE: FormNode[] = [
  "name",
  "description",
  "command",
  "dataDir",
  "ramDisk",
  "encrypt",
  "filesystem",
  "group:network",
  "group:gui",
  "group:protect",
  "group:hardening",
  "group:privacy",
  "group:audit",
];

const EDIT_TREE: FormNode[] = [
  "description",
  "command",
  "hostname",
  "dataDir",
  "ramDisk",
  "filesystem",
  "group:network",
  "group:gui",
  "group:protect",
  "group:hardening",
  "group:privacy",
  "group:audit",
  "group:limits",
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

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / 1024 / 1024).toFixed(1)} MB`;
  return `${(n / 1024 / 1024 / 1024).toFixed(2)} GB`;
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
  const [fDataDir, setFDataDir] = createSignal("");
  const [fRamDisk, setFRamDisk] = createSignal(false);
  const [fEncrypt, setFEncrypt] = createSignal(false);
  const [fMode, setFMode] = createSignal<FilesystemMode>("overlay");
  const [fNet, setFNet] = createSignal(false);
  const [fNetMode, setFNetMode] = createSignal<NetworkMode>("isolated");
  const [fNetBackend, setFNetBackend] = createSignal<NetworkBackend>("auto");
  const [fProxy, setFProxy] = createSignal("");
  const [fProxyMode, setFProxyMode] = createSignal<ProxyMode>("off");
  const [fWayland, setFWayland] = createSignal(true);
  const [fX11, setFX11] = createSignal(true);
  const [fAudio, setFAudio] = createSignal(true);
  const [fGpu, setFGpu] = createSignal(true);
  const [fDbus, setFDbus] = createSignal(true);
  const [fDbusFilter, setFDbusFilter] = createSignal(true);
  const [fNestedWayland, setFNestedWayland] = createSignal(false);
  const [fClipboard, setFClipboard] = createSignal<ClipboardPolicy>("host");
  const [fPulseOnly, setFPulseOnly] = createSignal(false);
  const [fProtect, setFProtect] = createSignal(false);
  const [fStrict, setFStrict] = createSignal(false);
  const [fSeccomp, setFSeccomp] = createSignal(true);
  const [fSeccompMode, setFSeccompMode] = createSignal<SeccompMode>("deny");
  const [fLandlock, setFLandlock] = createSignal(false);
  const [fMaskSecrets, setFMaskSecrets] = createSignal(false);
  const [fAntiFingerprint, setFAntiFingerprint] = createSignal(false);
  const [fAudit, setFAudit] = createSignal(true);
  const [fTrace, setFTrace] = createSignal(false);

  // edit-box form
  const [eField, setEField] = createSignal<FormRowId>("description");
  const [eExpanded, setEExpanded] = createSignal<Set<GroupId>>(new Set());
  const [eDesc, setEDesc] = createSignal("");
  const [eCommand, setECommand] = createSignal("");
  const [eHostname, setEHostname] = createSignal("");
  const [eDataDir, setEDataDir] = createSignal("");
  const [eRamDisk, setERamDisk] = createSignal(false);
  const [eMode, setEMode] = createSignal<FilesystemMode>("overlay");
  const [eNet, setENet] = createSignal(false);
  const [eNetMode, setENetMode] = createSignal<NetworkMode>("isolated");
  const [eNetBackend, setENetBackend] = createSignal<NetworkBackend>("auto");
  const [eProxy, setEProxy] = createSignal("");
  const [eProxyMode, setEProxyMode] = createSignal<ProxyMode>("off");
  const [eWayland, setEWayland] = createSignal(true);
  const [eX11, setEX11] = createSignal(true);
  const [eAudio, setEAudio] = createSignal(true);
  const [eGpu, setEGpu] = createSignal(true);
  const [eDbus, setEDbus] = createSignal(true);
  const [eDbusFilter, setEDbusFilter] = createSignal(true);
  const [eNestedWayland, setENestedWayland] = createSignal(false);
  const [eClipboard, setEClipboard] = createSignal<ClipboardPolicy>("host");
  const [ePulseOnly, setEPulseOnly] = createSignal(false);
  const [eProtect, setEProtect] = createSignal(false);
  const [eStrict, setEStrict] = createSignal(false);
  const [eSeccomp, setESeccomp] = createSignal(true);
  const [eSeccompMode, setESeccompMode] = createSignal<SeccompMode>("deny");
  const [eLandlock, setELandlock] = createSignal(false);
  const [eMaskSecrets, setEMaskSecrets] = createSignal(false);
  const [eAntiFingerprint, setEAntiFingerprint] = createSignal(false);
  const [eAudit, setEAudit] = createSignal(true);
  const [eTrace, setETrace] = createSignal(false);
  const [eMem, setEMem] = createSignal("");
  const [ePids, setEPids] = createSignal("");
  const [eCpu, setECpu] = createSignal("");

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
      case "network":
        return `${fNetMode()}${fNetMode() !== "isolated" ? ` · ${fNetBackend()}` : ""}${fProxy().trim() ? ` · proxy:${fProxyMode()}` : ""}`;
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
        return `portal:${fProtect() ? "on" : "off"} nested:${fNestedWayland() ? "on" : "off"} clip:${fClipboard()} ${fPulseOnly() ? "pulse" : "full"} dbus:${fDbusFilter() ? "filter" : "full"}`;
      case "hardening":
        return `seccomp:${fSeccomp() ? fSeccompMode() : "off"}${fLandlock() ? " · landlock" : ""} · ${fStrict() ? "strict" : "compat"}`;
      case "privacy":
        return [fMaskSecrets() ? "mask" : null, fAntiFingerprint() ? "fingerprint" : null].filter(Boolean).join(" · ") || "off";
      case "audit":
        return [fAudit() ? "audit" : null, fTrace() ? "trace" : null].filter(Boolean).join(" · ") || "off";
      case "limits":
        return "";
    }
  }

  function editGroupSummary(gid: GroupId): string {
    switch (gid) {
      case "network":
        return `${eNetMode()}${eNetMode() !== "isolated" ? ` · ${eNetBackend()}` : ""}${eProxy().trim() ? ` · proxy:${eProxyMode()}` : ""}`;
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
        return `portal:${eProtect() ? "on" : "off"} nested:${eNestedWayland() ? "on" : "off"} clip:${eClipboard()} ${ePulseOnly() ? "pulse" : "full"} dbus:${eDbusFilter() ? "filter" : "full"}`;
      case "hardening":
        return `seccomp:${eSeccomp() ? eSeccompMode() : "off"}${eLandlock() ? " · landlock" : ""} · ${eStrict() ? "strict" : "compat"}`;
      case "privacy":
        return [eMaskSecrets() ? "mask" : null, eAntiFingerprint() ? "fingerprint" : null].filter(Boolean).join(" · ") || "off";
      case "audit":
        return [eAudit() ? "audit" : null, eTrace() ? "trace" : null].filter(Boolean).join(" · ") || "off";
      case "limits":
        return (
          [
            eMem().trim() ? `${eMem().trim()}MB` : null,
            ePids().trim() ? `${ePids().trim()} pids` : null,
            eCpu().trim() ? `${eCpu().trim()}% cpu` : null,
          ]
            .filter(Boolean)
            .join(" · ") || "unlimited"
        );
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

  function resetForm() {
    setField("name");
    setFExpanded(new Set<GroupId>());
    setFName("");
    setFDesc("");
    setFCommand("/bin/sh -c 'echo Sandbox ready; id; pwd; exec sleep 3600'");
    setFDataDir("");
    setFRamDisk(false);
    setFEncrypt(false);
    setFMode("overlay");
    setFNet(false);
    setFNetMode("isolated");
    setFNetBackend("auto");
    setFProxy("");
    setFProxyMode("off");
    setFWayland(true);
    setFX11(true);
    setFAudio(true);
    setFGpu(true);
    setFDbus(true);
    setFDbusFilter(true);
    setFNestedWayland(false);
    setFClipboard("host");
    setFPulseOnly(false);
    setFProtect(false);
    setFStrict(false);
    setFSeccomp(true);
    setFSeccompMode("deny");
    setFLandlock(false);
    setFMaskSecrets(false);
    setFAntiFingerprint(false);
    setFAudit(true);
    setFTrace(false);
  }

  async function createBox() {
    const name = fName().trim();
    if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,47}$/.test(name)) {
      showToast("error", "Name: [a-zA-Z0-9][a-zA-Z0-9._-]{0,47}");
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
          storagePath: fDataDir().trim() || undefined,
          ramDisk: fRamDisk(),
          encryption: {
            enabled: fEncrypt(),
            autoLock: true,
            encryptSnapshots: false,
          },
          containerPassword,
          filesystemMode: fMode(),
          networkEnabled: fNetMode() !== "isolated",
          networkMode: fNetMode(),
          networkBackend: fNetBackend(),
          proxy: fProxy().trim() || undefined,
          proxyMode: fProxy().trim() ? fProxyMode() : "off",
          gui: {
            enabled: fWayland() || fX11() || fAudio() || fGpu() || fDbus(),
            wayland: fWayland(),
            x11: fX11(),
            audio: fAudio(),
            gpu: fGpu(),
            dbus: fDbus(),
            dbusFilter: fDbusFilter(),
            nestedWayland: fNestedWayland(),
            clipboard: fClipboard(),
            audioPolicy: fPulseOnly() ? "pulse" : "full",
            protect: fProtect(),
          },
          security: {
            seccomp: fSeccomp(),
            seccompMode: fSeccompMode(),
            disableUserns: fStrict(),
            dropCaps: true,
            landlock: { enabled: fLandlock() },
          },
          privacy: {
            maskSecrets: fMaskSecrets(),
            antiFingerprint: fAntiFingerprint(),
            fingerprint: {
              machineId: fAntiFingerprint(),
              passwd: fAntiFingerprint(),
              mac: fAntiFingerprint(),
              ip: fAntiFingerprint(),
            },
          },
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
    setEDataDir(c.storagePath ?? "");
    setERamDisk(c.ramDisk);
    setEMode(c.filesystem.mode);
    setENet(c.network.enabled);
    setENetMode(c.network.mode);
    setENetBackend(c.network.backend ?? "auto");
    setEProxy(c.network.proxy ?? "");
    setEProxyMode(c.network.proxyMode);
    setEWayland(c.gui.enabled && c.gui.wayland);
    setEX11(c.gui.enabled && c.gui.x11);
    setEAudio(c.gui.enabled && c.gui.audio);
    setEGpu(c.gui.enabled && c.gui.gpu);
    setEDbus(c.gui.enabled && c.gui.dbus);
    setEDbusFilter(c.gui.dbusFilter ?? true);
    setENestedWayland(Boolean(c.gui.nestedWayland));
    setEClipboard(c.gui.clipboard ?? "host");
    setEPulseOnly(c.gui.audioPolicy === "pulse");
    setEProtect(c.gui.protect);
    setEStrict(c.security.disableUserns);
    setESeccomp(c.security.seccomp);
    setESeccompMode(c.security.seccompMode);
    setELandlock(c.security.landlock.enabled);
    setEMaskSecrets(c.privacy.maskSecrets);
    setEAntiFingerprint(c.privacy.antiFingerprint);
    setEAudit(c.audit ?? true);
    setETrace(c.trace ?? false);
    setEMem(c.limits.memoryMb ? String(c.limits.memoryMb) : "");
    setEPids(c.limits.pidsMax ? String(c.limits.pidsMax) : "");
    setECpu(c.limits.cpuPercent ? String(c.limits.cpuPercent) : "");
    setEField("description");
    setEExpanded(new Set<GroupId>());
    setView("edit");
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
    setBusy(true);
    try {
      const memoryMb = parseLimitField(eMem(), "Memory MB");
      const pidsMax = parseLimitField(ePids(), "PIDs max");
      const cpuPercent = parseLimitField(eCpu(), "CPU %");
      const gui: GuiConfig = {
        ...box.config.gui,
        enabled: eWayland() || eX11() || eAudio() || eGpu() || eDbus(),
        wayland: eWayland(),
        x11: eX11(),
        audio: eAudio(),
        gpu: eGpu(),
        dbus: eDbus(),
        dbusFilter: eDbusFilter(),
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
        storagePath: eDataDir().trim() || undefined,
        ramDisk: eRamDisk(),
        filesystem: { ...box.config.filesystem, mode: eMode() },
        network: {
          ...box.config.network,
          enabled: eNetMode() !== "isolated",
          mode: eNetMode(),
          backend: eNetBackend(),
          proxy: proxy || undefined,
          proxyMode: proxy ? eProxyMode() : "off",
        },
        gui,
        security: {
          ...box.config.security,
          seccomp: eSeccomp(),
          seccompMode: eSeccompMode(),
          disableUserns: eStrict(),
          dropCaps: true,
          landlock: { ...box.config.security.landlock, enabled: eLandlock() },
        },
        privacy: {
          ...box.config.privacy,
          maskSecrets: eMaskSecrets(),
          antiFingerprint: eAntiFingerprint(),
          fingerprint:
            eAntiFingerprint() === box.config.privacy.antiFingerprint
              ? { ...box.config.privacy.fingerprint }
              : { machineId: eAntiFingerprint(), passwd: eAntiFingerprint(), mac: eAntiFingerprint(), ip: eAntiFingerprint() },
        },
        audit: eAudit(),
        trace: eTrace(),
        limits: { memoryMb, pidsMax, cpuPercent },
      };
      await rpcCall("boxes.update", { name: box.config.name, patch });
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

    if (view() === "help") {
      if (name === "y") {
        void copyText(HELP_TEXT, "help");
        return;
      }
      if (name === "return" || name === "enter" || name === "?" || name === "q") setView("main");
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
          case "landlock":
            setELandlock(!eLandlock());
            return;
          case "maskSecrets":
            setEMaskSecrets(!eMaskSecrets());
            return;
          case "antiFingerprint":
            setEAntiFingerprint(!eAntiFingerprint());
            return;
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
        if (!key.ctrl && !key.meta && key.sequence && key.sequence.length === 1 && key.sequence.charCodeAt(0) >= 32) {
          if ((eField() === "memory" || eField() === "pids" || eField() === "cpu") && !/[0-9]/.test(key.sequence)) return;
          tf.set(tf.get() + key.sequence);
          return;
        }
      }
      return;
    }

    if (view() === "new") {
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
          case "landlock":
            setFLandlock(!fLandlock());
            return;
          case "maskSecrets":
            setFMaskSecrets(!fMaskSecrets());
            return;
          case "antiFingerprint":
            setFAntiFingerprint(!fAntiFingerprint());
            return;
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
        if (!key.ctrl && !key.meta && key.sequence && key.sequence.length === 1 && key.sequence.charCodeAt(0) >= 32) {
          tf.set(tf.get() + key.sequence);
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
      if (!key.ctrl && !key.meta && key.sequence && key.sequence.length === 1 && key.sequence.charCodeAt(0) >= 32) {
        setRunCommand(runCommand() + key.sequence);
      }
      return;
    }

    // main view
    if (name === "q" || (key.ctrl && name === "c")) {
      process.exit(0);
    }
    if (name === "tab") {
      cyclePreviewTab(key.shift ? -1 : 1);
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
      case "audit":
        return <ToggleRow indent={indent} label="Audit" focused={field() === "audit"} on={fAudit()} note="write-only LD_PRELOAD shim" />;
      case "trace":
        return <ToggleRow indent={indent} label="Trace" focused={field() === "trace"} on={fTrace()} note="reads/sockets/dns/exec → files & net" />;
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
      default:
        return null;
    }
  }

  let previewBodyEl: { height: number } | undefined;
  const syncPreviewRows = () => {
    const h = Math.max(1, Math.floor(previewBodyEl?.height ?? 8));
    if (h !== previewRows()) setPreviewRows(h);
  };

  return (
    <box flexDirection="column" width="100%" height="100%" backgroundColor={theme.bg}>
      {/* Header — OpenCode-style top bar */}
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
                        {box().config.network.mode === "managed"
                          ? `managed (${box().runtime.netBackend ?? "netns"}+nft)`
                          : box().config.network.mode === "host"
                            ? "host (shared netns)"
                            : "isolated (private)"}
                      </text>
                    </box>
                    <Show when={box().config.network.mode === "managed"}>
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
          top={Math.max(0, Math.floor((termHeight() - Math.min(termHeight(), editVisibleRows().length + 4)) / 2))}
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
          <text fg={theme.muted}>Tab/↑↓ move · Enter/→ group · ←→ toggle · Ctrl+S save · Esc</text>
          <box flexDirection="column" gap={0}>
            <For each={editVisibleRows()}>{(row) => renderEditRow(row)}</For>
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
          top={Math.max(0, Math.floor((termHeight() - Math.min(termHeight(), newVisibleRows().length + 4)) / 2))}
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
          <text fg={theme.muted}>Tab/↑↓ move · Enter/→ group · ←→ toggle · Enter create · Esc</text>
          <box flexDirection="column" gap={0}>
            <For each={newVisibleRows()}>{(row) => renderNewRow(row)}</For>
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
            <text fg={theme.text}>? / h        this help</text>
            <text fg={theme.text}>q / Ctrl+C   quit</text>
          </box>
          <text fg={theme.dim}>Esc / Enter close · y copy help</text>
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
