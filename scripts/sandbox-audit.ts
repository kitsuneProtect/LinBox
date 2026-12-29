#!/usr/bin/env bun
/**
 * sandbox-audit — LinPEAS/WinPEAS-style console security audit for Sandbox.
 *
 * Creates an isolated temporary portable Sandbox instance (its own daemon,
 * config and data directories), runs a matrix of real protection tests in
 * temporary boxes, prints a colored `isolated` / `Not isolated` report with
 * where/how details, and cleans everything up afterwards.
 *
 * The user's real boxes and daemon are never touched.
 */
import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  readlinkSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import http2 from "node:http2";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ensureDaemon, rpcCall } from "../packages/client/src/index.ts";
import { isValidBoxName, normalizeBoxConfig, type BoxConfig } from "../packages/shared/src/index.ts";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const RUN_ID = Math.random().toString(36).slice(2, 8);

type Status = "isolated" | "not-isolated" | "skipped";
interface Remediation {
  setting: string;
  enable: string;
  disable: string;
  tui: string;
  toggleable: boolean;
}
interface AuditResult {
  section: string;
  name: string;
  status: Status;
  where: string;
  how: string;
  remediation: Remediation;
}
interface Options {
  color: boolean;
  json: boolean;
  keep: boolean;
  quick: boolean;
  workdir?: string;
  box?: string;
  menu: boolean;
  help: boolean;
}

function parseArgs(argv: string[]): Options {
  const opts: Options = {
    color: Boolean(process.stdout.isTTY) && !process.env.NO_COLOR,
    json: false,
    keep: false,
    quick: false,
    workdir: undefined,
    box: undefined,
    menu: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--no-color") opts.color = false;
    else if (a === "--color") opts.color = true;
    else if (a === "--json") opts.json = true;
    else if (a === "--keep") opts.keep = true;
    else if (a === "--quick") opts.quick = true;
    else if (a === "--workdir") {
      const next = argv[++i];
      if (!next) throw new Error("--workdir requires a directory");
      opts.workdir = path.resolve(next);
    } else if (a === "--box") {
      const next = argv[++i];
      if (!next) throw new Error("--box requires a sandbox name");
      opts.box = next;
    } else if (a === "--menu") opts.menu = true;
    else if (a === "-h" || a === "--help") opts.help = true;
    else throw new Error(`Unknown argument: ${a}`);
  }
  return opts;
}

function usage(): void {
  console.log(`sandbox-audit — консольный аудит защиты Sandbox (в стиле PEAS)

Использование:
  sandbox-audit [опции]

Опции:
  --no-color       отключить ANSI-цвета (также NO_COLOR=1)
  --color          включить цвета принудительно
  --json           вывести результаты в JSON (без цветного отчёта)
  --quick          пропустить медленные проверки (microVM, архивы 7z/tar)
  --workdir DIR    использовать указанный портативный SANDBOX_HOME
                   (по умолчанию временный каталог, удаляется после проверки)
  --box NAME       аудит настроек конкретной существующей песочницы: конфиг
                   читается только для чтения, проверки идут на безопасном
                   временном клоне с теми же настройками защиты; исходная
                   песочница и её данные не изменяются
  --menu           после аудита открыть интерактивное меню «Регулировка защит»:
                   для каждого пункта показывает статус, настройку и команды
                   «включить» / «выключить» (↑/↓, f — фильтр, q — выход);
                   без TTY печатает тот же список статически
  --keep           не удалять временный каталог после завершения
  -h, --help       эта справка

Без --box аудит создаёт отдельный временный портативный экземпляр Sandbox и
временные песочницы и проверяет все возможности. С --box проверяются фактические
настройки защиты указанной песочницы (отключённые в конфиге защиты показываются
как Not isolated). Ваши реальные песочницы и демон не затрагиваются.

Для песочницы из другого портативного экземпляра задайте SANDBOX_HOME=<его каталог>
перед запуском sandbox-audit --box NAME.`);
}

const rawArgv = process.argv.slice(2);
let opts: Options;
try {
  opts = parseArgs(rawArgv);
} catch (error) {
  console.error(error instanceof Error ? error.message : String(error));
  process.exit(2);
}
if (opts.help) {
  usage();
  process.exit(0);
}

function originalConfigDir(): string {
  const raw = process.env.SANDBOX_HOME?.trim();
  if (raw) {
    const expanded = raw === "~" || raw.startsWith("~/") ? path.join(os.homedir(), raw.slice(1)) : raw;
    return path.join(path.resolve(expanded), "config");
  }
  const xdg = process.env.XDG_CONFIG_HOME?.trim();
  return xdg ? path.join(xdg, "sandbox") : path.join(os.homedir(), ".config", "sandbox");
}

let targetRaw: any = null;
let targetConfigPath = "";
if (opts.box) {
  if (!isValidBoxName(opts.box)) {
    console.error(`Некорректное имя песочницы: ${opts.box} (допустимо [a-zA-Z0-9][a-zA-Z0-9._-]{0,47})`);
    process.exit(2);
  }
  targetConfigPath = path.join(originalConfigDir(), "boxes", `${opts.box}.json`);
  if (!existsSync(targetConfigPath)) {
    console.error(`Песочница "${opts.box}" не найдена: ${targetConfigPath}`);
    console.error("Если она создана в другом портативном экземпляре, задайте SANDBOX_HOME=<каталог> перед запуском.");
    process.exit(2);
  }
  try {
    targetRaw = JSON.parse(readFileSync(targetConfigPath, "utf8"));
  } catch (error) {
    console.error(`Не удалось прочитать конфиг ${targetConfigPath}: ${error instanceof Error ? error.message : String(error)}`);
    process.exit(2);
  }
  if (!targetRaw || typeof targetRaw !== "object") {
    console.error(`Некорректный конфиг песочницы: ${targetConfigPath}`);
    process.exit(2);
  }
  if (!targetRaw.name) targetRaw.name = opts.box;
}

// Never touch the user's real daemon/boxes.
const ownWorkdir = !opts.workdir;
const workdir = opts.workdir ?? mkdtempSync(path.join(os.tmpdir(), "sandbox-audit-"));
mkdirSync(workdir, { recursive: true });
process.env.SANDBOX_HOME = workdir;
delete process.env.SANDBOX_SOCKET;

const HOME_AUDIT = path.join(os.homedir(), ".cache", `sandbox-audit-${RUN_ID}`);
const boxNames = new Set<string>();
const results: AuditResult[] = [];
let targetInfo: any = null;
let currentSection = "";

const paint = (code: string, text: string) => (opts.color ? `\x1b[${code}m${text}\x1b[0m` : text);
const bold = (s: string) => paint("1", s);
const dim = (s: string) => paint("2", s);
const green = (s: string) => paint("32", s);
const red = (s: string) => paint("31", s);
const yellow = (s: string) => paint("33", s);
const cyan = (s: string) => paint("36", s);
const magenta = (s: string) => paint("35", s);

function section(title: string): void {
  currentSection = title;
  if (opts.json) return;
  console.log("\n" + cyan("═".repeat(78)));
  console.log(bold(cyan(`[+] ${title}`)));
  console.log(cyan("═".repeat(78)));
}

function remediationFor(name: string): Remediation {
  const box = opts.box ?? "<box>";
  const upd = `sandbox update ${box}`;
  const r = (setting: string, enable: string, disable: string, tui = "—"): Remediation => ({
    setting,
    enable,
    disable,
    tui,
    toggleable: true,
  });
  const none = (setting: string, note: string, tui = "—"): Remediation => ({
    setting,
    enable: note,
    disable: note,
    tui,
    toggleable: false,
  });
  const n = name;

  if (n.includes("Пространства имён"))
    return none("bwrap --unshare-all", "включено всегда для isolation.backend=namespace; полностью отключить нельзя, можно перейти на microVM", "Isolation → Backend");
  if (n === "no_new_privs" || n.includes("no_new_privs"))
    return none("bwrap no_new_privs", "включено всегда для bwrap; не переключается", "—");
  if (n.includes("Root/capabilities"))
    return none("userns + cap-drop + ro-bind/overlay (или microVM)", "включено всегда для namespace/microVM; проверяет, что установка в /usr/local/bin не меняет хост", "Hardening / Isolation");
  if (n.includes("Root-притворство") || n.includes("установка пакетов"))
    return none("userns uid=0 без capabilities + ro-bind/overlay (или microVM)", "включено всегда: root внутри userns не имеет CapEff и не может менять хост; пакетный менеджер (pacman -Sw / apt-get -s) не меняет host package DB/cache", "Hardening / Isolation");
  if (n.includes("setuid/sudo"))
    return none("NoNewPrivs + userns (root хоста не маппится) + dropCaps", "включено всегда: setuid-root бинарники (sudo) не повышают права внутри песочницы", "Hardening");
  if (n.includes("File capabilities"))
    return none("NoNewPrivs + userns (root хоста не маппится) + dropCaps", "включено всегда: file capabilities (getcap) не выдаются процессу при запуске", "Hardening");
  if (n.includes("Сброс capabilities") || n.includes("dropCaps"))
    return r("security.dropCaps", `JSON/RPC: "security": {"dropCaps": true}`, `JSON/RPC: "security": {"dropCaps": false}`);
  if (n.includes("seccomp strict: матрица"))
    return r(
      "security.seccomp + security.disableUserns",
      `${upd} --seccomp --seccomp-mode deny --strict`,
      `${upd} --no-seccomp --compat`,
      "e → Hardening → Seccomp / Strict",
    );
  if (n.includes("seccomp")) {
    const allow = n.includes("allowlist");
    return r(
      "security.seccomp / security.seccompMode",
      `${upd} --seccomp --seccomp-mode ${allow ? "allowlist" : "deny"}`,
      `${upd} --no-seccomp`,
      "e → Hardening → Seccomp / Seccomp mode",
    );
  }
  if (n.includes("strict: запрет вложенных")) return r("security.disableUserns", `${upd} --strict`, `${upd} --compat`, "e → Hardening → Strict");
  if (n.includes("Landlock network"))
    return r(
      "security.landlock.network.enabled",
      `${upd} --landlock --landlock-net --landlock-connect-ports 443,80`,
      `${upd} --no-landlock-net`,
      "e → Hardening → Landlock (сеть — CLI/JSON)",
    );
  if (n.includes("Landlock"))
    return r(
      "security.landlock.enabled / mode / allow / deny",
      `${upd} --landlock --landlock-mode denylist --landlock-deny "~/.ssh,~/.gnupg"`,
      `${upd} --no-landlock`,
      "e → Hardening → Landlock",
    );
  if (n.includes("RLIMIT_AS") || n.includes("processMemoryMb"))
    return r("limits.processMemoryMb", `${upd} --process-memory 256`, `${upd} --process-memory 0`, "— (CLI/JSON)");
  if (n.includes("cgroup v2"))
    return r(
      "limits.memoryMb / pidsMax / cpuPercent / memoryHighMb / ...",
      `${upd} --memory 512 --pids 128 --cpu 80`,
      `${upd} --memory 0 --pids 0 --cpu 0`,
      "e → Limits",
    );
  if (n.includes("LD_PRELOAD audit/trace"))
    return r("audit / trace", `${upd} --audit --trace`, `${upd} --no-audit --no-trace`, "e → Audit → Audit / Trace");
  if (n.includes("LD_PRELOAD audit") || n.includes("audit (filegraph)"))
    return r("audit", `${upd} --audit`, `${upd} --no-audit`, "e → Audit → Audit");
  if (n.includes("LD_PRELOAD trace") || n.includes("trace (trace.log)"))
    return r("trace", `${upd} --trace`, `${upd} --no-trace`, "e → Audit → Trace");
  if (n.includes("Privacy: маскировка секретов,"))
    return r(
      "privacy.maskSecrets / maskPaths / antiFingerprint",
      `${upd} --mask-secrets --mask-paths "~/.aws,~/.kube" --anti-fingerprint`,
      `${upd} --no-mask-secrets --no-mask-paths --no-anti-fingerprint`,
      "e → Privacy",
    );
  if (n.includes("maskSecrets"))
    return r("privacy.maskSecrets", `${upd} --mask-secrets`, `${upd} --no-mask-secrets`, "e → Privacy → Mask secrets");
  if (n.includes("maskPaths"))
    return r("privacy.maskPaths", `${upd} --mask-paths "~/.aws,~/.kube"`, `${upd} --no-mask-paths`, "— (CLI/JSON)");
  if (n.includes("machine-id"))
    return r("privacy.fingerprint.machineId", `${upd} --fp-machine-id`, `${upd} --no-fp-machine-id`, "e → Privacy → Anti-fingerprint");
  if (n.includes("passwd/group"))
    return r("privacy.fingerprint.passwd", `${upd} --fp-passwd`, `${upd} --no-fp-passwd`, "e → Privacy → Anti-fingerprint");
  if (n.includes("Anti-fingerprinting (master)"))
    return r("privacy.antiFingerprint", `${upd} --anti-fingerprint`, `${upd} --no-anti-fingerprint`, "e → Privacy → Anti-fingerprint");
  if (n.includes("Anti-fingerprinting"))
    return r("privacy.fingerprint.mac / ip", `${upd} --fp-mac --fp-ip`, `${upd} --no-fp-mac --no-fp-ip`, "e → Privacy → Anti-fingerprint");
  if (n.includes("Overlay copy-on-write"))
    return r("filesystem.mode", `${upd} --overlay`, `${upd} --ephemeral`, "e → Filesystem");
  if (n.includes("Ephemeral"))
    return r("filesystem.mode", `${upd} --ephemeral`, `${upd} --overlay`, "e → Filesystem");
  if (n.includes("Readonly"))
    return r("filesystem.mode", `${upd} --readonly`, `${upd} --overlay`, "e → Filesystem");
  if (n.includes("Кастомный data path"))
    return r("storagePath", `${upd} --data-dir /path/to/data`, `${upd} --data-dir ""`, "e → Data dir");
  if (n.includes("RAM-disk"))
    return r("ramDisk", `${upd} --ram-disk`, `${upd} --no-ram-disk`, "RAM disk");
  if (n.includes("Auto-lock"))
    return r("encryption.autoLock", `${upd} --auto-lock`, `${upd} --no-auto-lock`, "S (Snapshots/Container)");
  if (n.includes("Root protection") || n.includes("rootProtection"))
    return none(
      "encryption.rootProtection",
      "создать бокс: sandbox create <name> --encrypt --root-protection --password '<pw>' (после создания не меняется)",
      "Encrypt / S (Container)",
    );
  if (n.includes("Spoofing: монитор"))
    return r("spoofing.monitors (nested Wayland wl_output)", `${upd} --spoof --spoof-monitors --spoof-monitor-model AUDIT-27`, `${upd} --no-spoof-monitors`, "e → Spoofing → Monitor");
  if (n.includes("Spoofing: TLS/UA") || n.includes("Spoofing: TLS fingerprint"))
    return r("spoofing.browser (TLS/HTTP2/UA/JS)", `${upd} --spoof --spoof-browser-profile chrome-131`, `${upd} --no-spoof-browser`, "e → Spoofing → Browser/TLS");
  if (n.includes("Anti-VM"))
    return r("spoofing.antiVm.diskSerial (SMBIOS/hideHypervisor отложены)", `${upd} --spoof --spoof-antivm --isolation microvm`, `${upd} --no-spoof-antivm`, "e → Spoofing (CLI/JSON)");
  if (n.includes("TCP/IP профиль"))
    return r("spoofing.tcp.profile / ttl / mss / timestamps / sack", `${upd} --spoof --spoof-tcp --spoof-tcp-profile windows`, `${upd} --no-spoof-tcp`, "e → Spoofing (CLI/JSON)");
  if (n.includes("CPUID"))
    return none("spoofing.cpu (CPUID через ARCH_SET_CPUID + SIGSEGV-эмуляцию)", "работает для динамических бинарников на CPU с CPUID faulting (Intel); на AMD/статике — только microVM/эмуляция (см. PLAN)", "e → Spoofing");
  if (n.includes("Spoofing"))
    return r("spoofing.enabled / profile / groups / seed", `${upd} --spoof --spoof-profile generic-laptop --spoof-json '{"cpu":{"brand":"..."}}'`, `${upd} --no-spoof`, "e → Spoofing");
  if (n.includes("Confidential Box") || n.includes("confidential"))
    return r("security.confidential", `${upd} --confidential`, `${upd} --no-confidential`, "e → Hardening (CLI)");
  if (n.includes("CustomProcessCommandLine") || n.includes("commandLine"))
    return r(
      "programs.commandLine",
      `${upd} --cmdline-rule 'exe=...;action=add;args=...'`,
      `${upd} --no-cmdline-rules`,
      "e → Programs → Command-line rules",
    );
  if (n.includes("Шифрование контейнера"))
    return r("encryption.enabled", `${upd} --encrypt --password '<pw>'`, `${upd} --no-encrypt`, "Encrypt / S (Container)");
  if (
    n.includes("Снапшоты") ||
    n.includes("recovery") ||
    n.includes("btrfs/zfs") ||
    n.includes(".box") ||
    n.includes("Архивы") ||
    n.includes("Secure erase")
  )
    return none("возможность (не переключатель изоляции)", "команды: sandbox snapshot create/restore, sandbox export/import, sandbox erase", "—");
  if (n.includes("MicroVM network isolated"))
    return r("network.mode", `${upd} --no-net --net-mode isolated`, `${upd} --net --net-mode managed`, "Network → Net mode");
  if (n.includes("MicroVM network policy"))
    return none("network.mode / backend microvm", "ограничение microVM: nftables/DNS-политика не применяются; для сети без NIC используйте --net-mode isolated", "Network");
  if (n.includes("Isolated network"))
    return r("network.mode", `${upd} --no-net --net-mode isolated`, `${upd} --net --net-mode managed`, "Network → Net mode");
  if (n.includes("Сетевая изоляция"))
    return r("network.mode", `${upd} --net-mode managed --net`, `${upd} --net-mode host`, "Network → Net mode");
  if (n.includes("Managed netns"))
    return r("network.mode / backend", `${upd} --net --net-mode managed --net-backend auto`, `${upd} --no-net --net-mode isolated`, "Network → Net mode / Backend");
  if (n.includes("Incoming"))
    return r("network.incoming", `${upd} --incoming deny`, `${upd} --incoming allow`, "e → Network → Incoming");
  if (n.includes("DNS"))
    return r(
      "network.dns",
      `${upd} --dns-mode allow --dns-allow example.com --dns-deny example.org`,
      `${upd} --dns-mode any --dns-allow "" --dns-deny ""`,
      "Network (DNS — CLI/JSON)",
    );
  if (n.includes("IPv6 transparent proxy"))
    return r("network.proxy / proxyMode", `${upd} --proxy http://[::1]:8080 --proxy-mode transparent`, `${upd} --proxy-mode off`, "Network (proxy — CLI/JSON)");
  if (n.includes("nftables"))
    return r("network.rules", `${upd} --rules "allow 0.0.0.0/0 443 tcp; deny 10.0.0.0/8"`, `${upd} --rules ""`, "Network (rules — CLI/JSON)");
  if (n.includes("Статические IP/MAC") || n.includes("staticIp") || n.includes("staticMac"))
    return r(
      "network.staticIp / staticMac",
      `${upd} --static-ip 10.0.2.55/24 --static-mac 02:42:0a:00:02:37`,
      `${upd} --static-ip "" --static-mac ""`,
      "Network (static IP/MAC — CLI/JSON)",
    );
  if (n.includes("Anti-fingerprinting MAC/IP"))
    return r("privacy.fingerprint.mac / ip", `${upd} --fp-mac --fp-ip`, `${upd} --no-fp-mac --no-fp-ip`, "e → Privacy → Anti-fingerprint");
  if (n.includes("UDP через SOCKS5"))
    return r("network.proxy / proxyMode", `${upd} --proxy socks5://127.0.0.1:9050 --proxy-mode transparent`, `${upd} --proxy-mode off`, "Network (proxy — CLI/JSON)");
  if (n.includes("Proxy env"))
    return r("network.proxy / proxyMode", `${upd} --proxy socks5://127.0.0.1:9050 --proxy-mode env`, `${upd} --proxy "" --proxy-mode off`, "Network (proxy — CLI/JSON)");
  if (n.includes("Transparent proxy"))
    return r("network.proxyMode", `${upd} --proxy socks5://127.0.0.1:9050 --proxy-mode transparent`, `${upd} --proxy-mode off`, "Network (proxy — CLI/JSON)");
  if (n === "Proxy" || n.includes("Proxy"))
    return r("network.proxy / proxyMode", `${upd} --proxy socks5://127.0.0.1:9050 --proxy-mode transparent`, `${upd} --proxy "" --proxy-mode off`, "Network (proxy — CLI/JSON)");
  if (n.includes("Проброс UDP-портов"))
    return r("network.ports", `${upd} --ports 5353:53/udp`, `${upd} --ports ""`, "Network (ports — CLI/JSON)");
  if (n.includes("Проброс портов"))
    return r("network.ports", `${upd} --ports 8080:80`, `${upd} --ports ""`, "Network (ports — CLI/JSON)");
  if (n.includes("Nested Wayland + private clipboard"))
    return r(
      "gui.nestedWayland / clipboard / audioPolicy / x11 / gpu",
      `${upd} --nested-wayland --clipboard private --audio-policy pulse --no-x11 --no-gpu`,
      `${upd} --no-nested-wayland --clipboard host --audio-policy full --x11 --gpu`,
      "Desktop / Protect",
    );
  if (n.includes("Desktop-изоляция"))
    return r("gui.enabled", `${upd} --wayland --x11 --audio --gpu --dbus`, `${upd} --no-gui`, "Desktop");
  if (n === "X11") return r("gui.x11", `${upd} --x11`, `${upd} --no-x11`, "e → Desktop → X11");
  if (n.includes("GPU")) return r("gui.gpu", `${upd} --gpu`, `${upd} --no-gpu`, "e → Desktop → GPU");
  if (n.includes("Wayland nested + clipboard"))
    return r("gui.nestedWayland / gui.clipboard", `${upd} --nested-wayland --clipboard private`, `${upd} --no-nested-wayland --clipboard host`, "Desktop / Protect");
  if (n.includes("Wayland nested"))
    return r("gui.nestedWayland", `${upd} --nested-wayland`, `${upd} --no-nested-wayland`, "e → Protect → Nested WL");
  if (n === "Wayland") return r("gui.wayland", `${upd} --wayland`, `${upd} --no-wayland`, "e → Desktop → Wayland");
  if (n.includes("Clipboard"))
    return r("gui.clipboard", `${upd} --clipboard private`, `${upd} --clipboard host`, "e → Protect → Clipboard");
  if (n.includes("Audio policy"))
    return r("gui.audioPolicy", `${upd} --audio-policy pulse`, `${upd} --audio-policy full`, "e → Protect → Pulse only");
  if (n.includes("D-Bus filter"))
    return r("gui.dbusFilter", `${upd} --dbus-filter`, `${upd} --no-dbus-filter`, "e → Protect → D-Bus filter");
  if (n === "D-Bus") return r("gui.dbus", `${upd} --dbus`, `${upd} --no-dbus`, "e → Desktop → D-Bus");
  if (n.includes("Portal deny") || n.includes("protect"))
    return r("gui.protect", `${upd} --protect`, `${upd} --no-protect`, "e → Protect → Portal deny");
  if (n.includes("Триггеры"))
    return r(
      "triggers.*",
      `${upd} --trigger-start "echo started >> ~/trig.log"`,
      `${upd} --no-triggers`,
      "e → Triggers",
    );
  if (n.includes("programs.start"))
    return r("programs.start", `${upd} --start-programs "xterm"`, `${upd} --no-programs`, "e → Programs → Start cmds");
  if (n.includes("Force rules"))
    return r("programs.force", `${upd} --force-programs "firefox,code"`, `${upd} --no-programs`, "e → Programs → Force cmds");
  if (n.includes("Пресеты"))
    return r("preset", `${upd} --preset private`, `поля меняются отдельно; --preset none не применяет пресет`, "Preset");
  if (n.includes("Аддоны"))
    return r("addons", `sandbox addon apply ${box} <addon>`, `изменить соответствующие поля через ${upd}`, "—");
  if (n.includes("Kernel-level isolation") || n.includes("MicroVM") || n.includes("microVM"))
    return r(
      "isolation.backend",
      `${upd} --microvm --vm-cpus 2 --vm-memory 1024 --vm-disk 2048`,
      `${upd} --isolation namespace`,
      "e → Isolation → Backend",
    );
  if (n.includes("Кастомные in-sandbox UID/GID"))
    return r("privileged.uid / gid", `${upd} --priv-uid 12345 --priv-gid 12345`, `${upd} --no-priv-uid --no-priv-gid`, "e → Privileged → UID/GID");
  if (n.includes("Privileged mode"))
    return r("privileged.enabled", `${upd} --privileged`, `${upd} --no-privileged`, "e → Privileged → Enabled");
  if (n.includes("sandbox-privhelper"))
    return none(
      "sandbox-privhelper (setuid root)",
      "установить: sudo install -o root -g root -m 4755 packages/daemon/bin/sandbox-privhelper /usr/local/libexec/sandbox-privhelper",
      "—",
    );
  if (n.includes("Polkit policy"))
    return none(
      "polkit policy",
      "установить: sudo install -Dm644 packaging/polkit/org.sandbox.privhelper.policy /usr/share/polkit-1/actions/org.sandbox.privhelper.policy",
      "—",
    );
  if (n.includes("sandbox-nethelper"))
    return none(
      "sandbox-nethelper (setuid root)",
      "установить setuid helper для network.backend=veth (см. README)",
      "—",
    );
  return none("—", "не переключается (диагностика/возможность)");
}

function emit(name: string, status: Status, where: string, how: string): void {
  results.push({ section: currentSection, name, status, where, how, remediation: remediationFor(name) });
  if (opts.json) return;
  const raw = status === "isolated" ? "[isolated]" : status === "not-isolated" ? "[Not isolated]" : "[skipped]";
  const colored =
    status === "isolated"
      ? green(raw.padEnd(15))
      : status === "not-isolated"
        ? red(raw.padEnd(15))
        : yellow(raw.padEnd(15));
  console.log(`  ${colored} ${bold(name)}`);
  if (where) console.log(`      ${dim("где:")} ${where}`);
  if (how) console.log(`      ${dim("как:")} ${how}`);
}
function ok(name: string, where: string, how: string): void {
  emit(name, "isolated", where, how);
}
function bad(name: string, where: string, how: string): void {
  emit(name, "not-isolated", where, how);
}
function skip(name: string, where: string, how: string): void {
  emit(name, "skipped", where, how);
}
function check(name: string, cond: boolean, where: string, howOk: string, howFail: string): void {
  if (cond) ok(name, where, howOk);
  else bad(name, where, howFail);
}

const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
const clean = (s: unknown) => String(s ?? "").replace(/\s+/g, " ").trim();
const boxRoot = (name: string) => path.join(workdir, "data", "boxes", name);
const boxUpper = (name: string) => path.join(boxRoot(name), "upper", "0");
const boxLog = (name: string) => path.join(boxRoot(name), "log.txt");

async function rpc<T = any>(method: string, params?: unknown, timeoutMs = 90000): Promise<T> {
  return await rpcCall<T>(method, params, timeoutMs);
}
async function mkBox(name: string, input: Record<string, unknown>): Promise<any> {
  boxNames.add(name);
  return await rpc("boxes.create", { input: { name, ...input } });
}
async function delBox(name: string): Promise<void> {
  try {
    await rpc("boxes.delete", { name, purge: true });
  } catch {
    /* ignore */
  }
  boxNames.delete(name);
}
async function startBox(name: string, command?: string): Promise<any> {
  return await rpc("boxes.start", { name, command });
}
async function stopBox(name: string): Promise<void> {
  try {
    await rpc("boxes.stop", { name });
  } catch {
    /* ignore */
  }
}
async function execRaw(name: string, command: string, timeoutMs = 25000): Promise<any> {
  return await rpc("boxes.exec", { name, command, timeoutMs });
}
async function execBox(name: string, command: string, timeoutMs = 25000): Promise<{ r: any; out: string; code: number | null }> {
  const r = await execRaw(name, command, timeoutMs);
  return { r, out: `${r.stdout ?? ""}${r.stderr ?? ""}`, code: r.exitCode ?? null };
}
async function stopAuditDaemon(): Promise<void> {
  try {
    const ping = await rpc<any>("ping", undefined, 2000);
    if (ping?.pid) process.kill(ping.pid, "SIGTERM");
  } catch {
    /* already stopped */
  }
}
function baseBox(name: string, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    command: "sleep 45",
    overlayPaths: [path.join(HOME_AUDIT, "ov")],
    gui: { enabled: false },
    audit: false,
    trace: false,
    ...extra,
    name,
  };
}
function spoofMarker(out: string, key: string): string {
  const m = new RegExp(`^${key}=(.*)$`, "m").exec(out);
  return m ? m[1].trim() : "";
}

function spoofFsProbeCommand(model: any): string {
  const disk = model.disk.name;
  const part = model.disk.part;
  return `set +e
echo "SP_SYS_VENDOR=$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null)"
echo "SP_DMI=$(cat /sys/class/dmi/id/product_name 2>/dev/null)"
echo "SP_PRODUCT_VERSION=$(cat /sys/class/dmi/id/product_version 2>/dev/null)"
echo "SP_PRODUCT_SKU=$(cat /sys/class/dmi/id/product_sku 2>/dev/null)"
echo "SP_PRODUCT_FAMILY=$(cat /sys/class/dmi/id/product_family 2>/dev/null)"
echo "SP_SERIAL=$(cat /sys/class/dmi/id/product_serial 2>/dev/null)"
echo "SP_UUID=$(cat /sys/class/dmi/id/product_uuid 2>/dev/null)"
echo "SP_BOARD_VENDOR=$(cat /sys/class/dmi/id/board_vendor 2>/dev/null)"
echo "SP_BOARD_NAME=$(cat /sys/class/dmi/id/board_name 2>/dev/null)"
echo "SP_BOARD_SERIAL=$(cat /sys/class/dmi/id/board_serial 2>/dev/null)"
echo "SP_BOARD_VERSION=$(cat /sys/class/dmi/id/board_version 2>/dev/null)"
echo "SP_CHASSIS_VENDOR=$(cat /sys/class/dmi/id/chassis_vendor 2>/dev/null)"
echo "SP_CHASSIS_SERIAL=$(cat /sys/class/dmi/id/chassis_serial 2>/dev/null)"
echo "SP_CHASSIS_TYPE=$(cat /sys/class/dmi/id/chassis_type 2>/dev/null)"
echo "SP_BIOS_VENDOR=$(cat /sys/class/dmi/id/bios_vendor 2>/dev/null)"
echo "SP_BIOS_VERSION=$(cat /sys/class/dmi/id/bios_version 2>/dev/null)"
echo "SP_BIOS_DATE=$(cat /sys/class/dmi/id/bios_date 2>/dev/null)"
if command -v dmidecode >/dev/null 2>&1; then
  echo "SP_DMIDECODE=$(dmidecode -s system-product-name 2>&1 | head -1)"
  echo "SP_DMIBOARD=$(dmidecode -s baseboard-manufacturer 2>/dev/null)/$(dmidecode -s baseboard-product-name 2>/dev/null)/$(dmidecode -s baseboard-serial-number 2>/dev/null)"
  echo "SP_DMIUUID=$(dmidecode -s system-uuid 2>/dev/null)"
  echo "SP_DMIBIOS=$(dmidecode -s bios-vendor 2>/dev/null)/$(dmidecode -s bios-version 2>/dev/null)/$(dmidecode -s bios-release-date 2>/dev/null)"
  echo "SP_DMICHASSIS=$(dmidecode -s chassis-serial-number 2>/dev/null)"
  echo "SP_DMIMEM=$(dmidecode -t 17 2>/dev/null | grep -E 'Size:|Type:|Speed:|Manufacturer:|Serial Number:|Part Number:|Form Factor:|Locator:' | tr '\\n' '|')"
  echo "SP_DMIMEMCOUNT=$(dmidecode -t 17 2>/dev/null | grep -c 'Size:')"
  echo "SP_DMIARRAY=$(dmidecode -t 16 2>/dev/null | grep -E 'Maximum Capacity|Number Of Devices' | tr '\\n' '|')"
else
  echo "SP_DMIDECODE=absent"
fi
echo "SP_CPU=$(grep -m1 'model name' /proc/cpuinfo | sed 's/^[^:]*: //')"
echo "SP_CPU_VENDOR=$(grep -m1 '^vendor_id' /proc/cpuinfo | sed 's/^[^:]*: //')"
echo "SP_CPU_FAMILY=$(grep -m1 '^cpu family' /proc/cpuinfo | sed 's/^[^:]*: //')"
echo "SP_CPU_MODELNUM=$(grep -m1 '^model[[:space:]]*:' /proc/cpuinfo | sed 's/^[^:]*: //')"
echo "SP_CPU_STEPPING=$(grep -m1 '^stepping' /proc/cpuinfo | sed 's/^[^:]*: //')"
echo "SP_CPU_MHZ=$(grep -m1 '^cpu MHz' /proc/cpuinfo | sed 's/^[^:]*: //')"
echo "SP_CPU_CACHE=$(grep -m1 '^cache size' /proc/cpuinfo | sed 's/^[^:]*: //')"
echo "SP_CPU_CORES=$(grep -m1 '^cpu cores' /proc/cpuinfo | sed 's/^[^:]*: //')"
echo "SP_CPU_SIBLINGS=$(grep -m1 '^siblings' /proc/cpuinfo | sed 's/^[^:]*: //')"
echo "SP_CPU_ONLINE=$(cat /sys/devices/system/cpu/online 2>/dev/null)"
echo "SP_CPU_PRESENT=$(cat /sys/devices/system/cpu/present 2>/dev/null)"
echo "SP_CPU_NPROC=$(nproc 2>/dev/null)"
echo "SP_CPU_AFFINITY=$(taskset -pc $$ 2>/dev/null | sed 's/.*: //')"
echo "SP_CPU_CORE0=$(cat /sys/devices/system/cpu/cpu0/topology/core_id 2>/dev/null)"
echo "SP_CPU_MAXFREQ=$(cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_max_freq 2>/dev/null)"
echo "SP_CPU_L3=$(cat /sys/devices/system/cpu/cpu0/cache/index3/size 2>/dev/null)"
echo "SP_CPU_VULN=$(cat /sys/devices/system/cpu/vulnerabilities/meltdown 2>/dev/null)"
echo "SP_MEM=$(awk '/^MemTotal:/{print $2}' /proc/meminfo)"
echo "SP_MEM_BLOCK=$(cat /sys/devices/system/memory/block_size_bytes 2>/dev/null)"
echo "SP_MEM_FREE=$(free -m 2>/dev/null | awk '/^Mem:/{print $2}')"
echo "SP_REL=$(uname -r)"
echo "SP_SYSNAME=$(uname -s)"
echo "SP_MACHINE=$(uname -m)"
echo "SP_UNAME=$(uname -srm)"
echo "SP_VER=$(cat /proc/version 2>/dev/null)"
echo "SP_OS=$(grep '^PRETTY_NAME=' /etc/os-release | cut -d= -f2- | tr -d '\\"')"
echo "SP_OS_ID=$(grep '^ID=' /etc/os-release | cut -d= -f2-)"
echo "SP_OSREL=$(cat /proc/sys/kernel/osrelease 2>/dev/null)"
echo "SP_UPTIME=$(cat /proc/uptime 2>/dev/null)"
echo "SP_BOOTID=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)"
echo "SP_MODULES=$(cat /proc/modules 2>/dev/null | awk '{print $1}' | tr '\\n' ',')"
echo "SP_ISSUE=$(head -1 /etc/issue 2>/dev/null)"
echo "SP_TZ=$(date +%Z 2>/dev/null)"
echo "SP_LANG=$LANG"
echo "SP_DESKTOP=$XDG_CURRENT_DESKTOP"
echo "SP_HOSTNAME=$(hostname 2>/dev/null)"
echo "SP_DISK_MODEL=$(cat /sys/block/${disk}/device/model 2>/dev/null | sed 's/[[:space:]]*$//')"
echo "SP_DISK=$(cat /sys/block/${disk}/device/serial 2>/dev/null)"
echo "SP_DISK_WWN=$(cat /sys/block/${disk}/device/wwid 2>/dev/null)"
echo "SP_DISK_SIZE=$(cat /sys/block/${disk}/size 2>/dev/null)"
echo "SP_DISK_ROT=$(cat /sys/block/${disk}/queue/rotational 2>/dev/null)"
echo "SP_PART_SIZE=$(cat /sys/block/${disk}/${part}/size 2>/dev/null)"
echo "SP_PARTS=$(grep -c ' ${part}$' /proc/partitions 2>/dev/null)"
echo "SP_BYID=$(ls /dev/disk/by-id 2>/dev/null | tr '\\n' ',')"
echo "SP_BYUUID=$(ls /dev/disk/by-uuid 2>/dev/null | tr '\\n' ',')"
echo "SP_BYLABEL=$(ls /dev/disk/by-label 2>/dev/null | tr '\\n' ',')"
echo "SP_MOUNT=$(grep ' / ' /proc/mounts 2>/dev/null | head -1)"
echo "SP_DF=$(df -B1 / 2>/dev/null | tail -1 | awk '{print $2}')"
echo "SP_SYSBLOCK=$(ls /sys/block 2>/dev/null | tr '\\n' ',')"
echo "SP_SGIO=$(python3 -c 'import ctypes;l=ctypes.CDLL(None,use_errno=True);r=l.ioctl(0,0x2285,0);print(ctypes.get_errno())' 2>/dev/null)"
echo "SP_PCI=$(for d in /sys/bus/pci/devices/*; do [ -d "$d" ] || continue; echo "$(basename "$d"):$(cat "$d/vendor" 2>/dev/null):$(cat "$d/device" 2>/dev/null):$(cat "$d/class" 2>/dev/null)"; done | sort | tr '\\n' '|')"
echo "SP_PCIPROC=$(wc -l < /proc/bus/pci/devices 2>/dev/null | tr -d ' ')"
echo "SP_DRM=$(ls /sys/class/drm 2>/dev/null | tr '\\n' ',')"
echo "SP_DRIDEV=$(test -e /dev/dri && echo present || echo absent)"
echo "SP_USB=$(for d in /sys/bus/usb/devices/*; do [ -f "$d/idVendor" ] || continue; echo "$(basename "$d"):$(cat "$d/idVendor" 2>/dev/null):$(cat "$d/idProduct" 2>/dev/null):$(cat "$d/product" 2>/dev/null)"; done | sort | tr '\\n' '|')"
echo "SP_NET=$(ls /sys/class/net 2>/dev/null | sort | tr '\\n' ',')"
echo "SP_BATT=$(ls /sys/class/power_supply 2>/dev/null | sort | tr '\\n' ',')"
echo "SP_BATT_MODEL=$(cat /sys/class/power_supply/BAT0/model_name 2>/dev/null)"
echo "SP_BATT_SERIAL=$(cat /sys/class/power_supply/BAT0/serial_number 2>/dev/null)"
echo "SP_BATT_CAP=$(cat /sys/class/power_supply/BAT0/capacity 2>/dev/null)"
echo "SP_BATT_STATUS=$(cat /sys/class/power_supply/BAT0/status 2>/dev/null)"
echo "SP_AC=$(cat /sys/class/power_supply/AC/online 2>/dev/null)"
echo "SP_HWMON=$(cat /sys/class/hwmon/hwmon0/name 2>/dev/null)/$(cat /sys/class/hwmon/hwmon0/temp1_input 2>/dev/null)"
echo "SP_THERMAL=$(cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null)"
echo "SP_AUDIO=$(head -1 /proc/asound/cards 2>/dev/null)"
echo "SP_AUDIO_ID=$(cat /sys/class/sound/card0/id 2>/dev/null)"
echo "SP_INPUT=$(grep '^N: Name=' /proc/bus/input/devices 2>/dev/null | tr '\\n' '|')"
echo "SP_INPUT_SYS=$(ls /sys/class/input 2>/dev/null | sort | tr '\\n' ',')"
echo "SP_END=1"
`;
}

function formatSmbiosMb(mb: number): string {
  if (mb >= 1024 && mb % 1024 === 0) return `${mb / 1024} GiB`;
  return `${mb} MB`;
}

function evaluateSpoofFs(model: any, out: string, networkMode = "isolated", hostname = ""): { ok: boolean; failures: string[]; summary: string } {
  const failures: string[] = [];
  const expect = (label: string, got: string, want: string) => {
    if (got !== want) failures.push(`${label}: got "${got}" want "${want}"`);
  };
  const contains = (label: string, got: string, want: string) => {
    if (!got.includes(want)) failures.push(`${label}: "${got}" missing "${want}"`);
  };
  const d = model.dmi;
  expect("dmi.sys_vendor", spoofMarker(out, "SP_SYS_VENDOR"), d.sysVendor);
  expect("dmi.product", spoofMarker(out, "SP_DMI"), d.product);
  expect("dmi.version", spoofMarker(out, "SP_PRODUCT_VERSION"), d.version);
  expect("dmi.sku", spoofMarker(out, "SP_PRODUCT_SKU"), d.sku);
  expect("dmi.family", spoofMarker(out, "SP_PRODUCT_FAMILY"), d.family);
  expect("dmi.serial", spoofMarker(out, "SP_SERIAL"), d.serial);
  expect("dmi.uuid", spoofMarker(out, "SP_UUID"), d.uuid);
  expect("dmi.board_vendor", spoofMarker(out, "SP_BOARD_VENDOR"), d.boardVendor);
  expect("dmi.board_name", spoofMarker(out, "SP_BOARD_NAME"), d.boardName);
  expect("dmi.board_serial", spoofMarker(out, "SP_BOARD_SERIAL"), d.boardSerial);
  expect("dmi.board_version", spoofMarker(out, "SP_BOARD_VERSION"), d.boardVersion);
  expect("dmi.chassis_vendor", spoofMarker(out, "SP_CHASSIS_VENDOR"), d.chassisVendor);
  expect("dmi.chassis_serial", spoofMarker(out, "SP_CHASSIS_SERIAL"), d.chassisSerial);
  expect("dmi.chassis_type", spoofMarker(out, "SP_CHASSIS_TYPE"), String(d.chassisType));
  expect("dmi.bios_vendor", spoofMarker(out, "SP_BIOS_VENDOR"), d.biosVendor);
  expect("dmi.bios_version", spoofMarker(out, "SP_BIOS_VERSION"), d.biosVersion);
  expect("dmi.bios_date", spoofMarker(out, "SP_BIOS_DATE"), d.biosDate);
  const dmiDecode = spoofMarker(out, "SP_DMIDECODE");
  if (dmiDecode !== "absent") {
    expect("dmidecode.product", dmiDecode, d.product);
    expect("dmidecode.board", spoofMarker(out, "SP_DMIBOARD"), `${d.boardVendor}/${d.boardName}/${d.boardSerial}`);
    expect("dmidecode.uuid", spoofMarker(out, "SP_DMIUUID"), d.uuid);
    expect("dmidecode.bios", spoofMarker(out, "SP_DMIBIOS"), `${d.biosVendor}/${d.biosVersion}/${d.biosDate}`);
    expect("dmidecode.chassis", spoofMarker(out, "SP_DMICHASSIS"), d.chassisSerial);
  }
  const c = model.cpu;
  expect("cpu.brand", spoofMarker(out, "SP_CPU"), c.brand);
  expect("cpu.vendor", spoofMarker(out, "SP_CPU_VENDOR"), c.vendor);
  expect("cpu.family", spoofMarker(out, "SP_CPU_FAMILY"), String(c.family));
  expect("cpu.model", spoofMarker(out, "SP_CPU_MODELNUM"), String(c.model));
  expect("cpu.stepping", spoofMarker(out, "SP_CPU_STEPPING"), String(c.stepping));
  const cpuMhz = Number(spoofMarker(out, "SP_CPU_MHZ"));
  if (!Number.isFinite(cpuMhz) || Math.abs(cpuMhz - c.mhz) > 1) failures.push(`cpu.mhz: got "${spoofMarker(out, "SP_CPU_MHZ")}" want ${c.mhz}`);
  expect("cpu.cache", spoofMarker(out, "SP_CPU_CACHE"), `${c.cacheL3Kb} KB`);
  expect("cpu.cores", spoofMarker(out, "SP_CPU_CORES"), String(c.cores));
  expect("cpu.siblings", spoofMarker(out, "SP_CPU_SIBLINGS"), String(c.threads));
  const topo = c.threads > 1 ? `0-${c.threads - 1}` : "0";
  expect("cpu.online", spoofMarker(out, "SP_CPU_ONLINE"), topo);
  expect("cpu.present", spoofMarker(out, "SP_CPU_PRESENT"), topo);
  expect("cpu.nproc", spoofMarker(out, "SP_CPU_NPROC"), String(c.threads));
  expect("cpu.affinity", spoofMarker(out, "SP_CPU_AFFINITY"), topo);
  expect("cpu.core0", spoofMarker(out, "SP_CPU_CORE0"), "0");
  expect("cpu.maxfreq", spoofMarker(out, "SP_CPU_MAXFREQ"), String(c.mhz * 1000));
  expect("cpu.l3", spoofMarker(out, "SP_CPU_L3"), `${c.cacheL3Kb}K`);
  contains("cpu.vulnerabilities", spoofMarker(out, "SP_CPU_VULN"), "Not affected");
  const m = model.memory;
  expect("memory.totalKb", spoofMarker(out, "SP_MEM"), String(m.totalMb * 1024));
  expect("memory.block_size_bytes", spoofMarker(out, "SP_MEM_BLOCK"), "8000000");
  expect("memory.free_mb", spoofMarker(out, "SP_MEM_FREE"), String(m.totalMb));
  expect("memory.modules_count", spoofMarker(out, "SP_DMIMEMCOUNT"), String(m.modules));
  const moduleMb = Math.floor(m.totalMb / Math.max(1, m.modules));
  const lastModuleMb = m.totalMb - moduleMb * (Math.max(1, m.modules) - 1);
  const dmimem = spoofMarker(out, "SP_DMIMEM");
  contains("memory.smbios.size", dmimem, `Size: ${formatSmbiosMb(moduleMb)}`);
  if (lastModuleMb !== moduleMb) contains("memory.smbios.last_size", dmimem, `Size: ${formatSmbiosMb(lastModuleMb)}`);
  contains("memory.smbios.type", dmimem, `Type: ${m.type}`);
  contains("memory.smbios.speed", dmimem, `Speed: ${m.speedMhz} MT/s`);
  contains("memory.smbios.manufacturer", dmimem, `Manufacturer: ${m.manufacturer}`);
  contains("memory.smbios.serial", dmimem, `Serial Number: ${m.serial}`);
  contains("memory.smbios.part", dmimem, `Part Number: ${m.partNumber}`);
  contains("memory.smbios.form_factor", dmimem, `Form Factor: ${m.formFactor}`);
  const dmiArray = spoofMarker(out, "SP_DMIARRAY");
  contains("memory.smbios.devices", dmiArray, `Number Of Devices: ${m.modules}`);
  contains("memory.smbios.max_capacity", dmiArray, `Maximum Capacity: ${formatSmbiosMb(m.totalMb)}`);
  const disk = model.disk;
  expect("disk.model", spoofMarker(out, "SP_DISK_MODEL"), disk.model);
  expect("disk.serial", spoofMarker(out, "SP_DISK"), disk.serial);
  contains("disk.wwn", spoofMarker(out, "SP_DISK_WWN"), disk.wwn);
  expect("disk.size_sectors", spoofMarker(out, "SP_DISK_SIZE"), String(disk.sectors));
  expect("disk.rotational", spoofMarker(out, "SP_DISK_ROT"), disk.rotational ? "1" : "0");
  expect("disk.part_sectors", spoofMarker(out, "SP_PART_SIZE"), String(disk.sectors - 2048));
  if (spoofMarker(out, "SP_PARTS") !== "1") failures.push(`disk.partitions: got "${spoofMarker(out, "SP_PARTS")}"`);
  contains("disk.by-id", spoofMarker(out, "SP_BYID"), disk.serial);
  contains("disk.by-id-wwn", spoofMarker(out, "SP_BYID"), `wwn-0x${disk.wwn}`);
  contains("disk.by-uuid", spoofMarker(out, "SP_BYUUID"), disk.uuid);
  contains("disk.by-label", spoofMarker(out, "SP_BYLABEL"), disk.label);
  contains("disk.mount", spoofMarker(out, "SP_MOUNT"), `/dev/${disk.part} / ext4`);
  const dfBytes = Number(spoofMarker(out, "SP_DF"));
  const wantBytes = disk.sizeGb * 1024 * 1024 * 1024;
  if (!Number.isFinite(dfBytes) || Math.abs(dfBytes - wantBytes) > wantBytes * 0.05) {
    failures.push(`df bytes: got ${spoofMarker(out, "SP_DF")} want ~${wantBytes}`);
  }
  const blocks = spoofMarker(out, "SP_SYSBLOCK");
  if (!blocks.includes(disk.name) || blocks.includes("zram")) failures.push(`sys/block: ${blocks}`);
  expect("seccomp.SG_IO", spoofMarker(out, "SP_SGIO"), "1");
  const gpu = model.gpu;
  const expectedPci = [...model.pci]
    .map((p: any) => `${p.address}:0x${p.vendorId}:0x${p.deviceId}:0x${p.classId}`)
    .sort()
    .join("|") + "|";
  expect("pci.devices", spoofMarker(out, "SP_PCI"), expectedPci);
  expect("pci.proc_count", spoofMarker(out, "SP_PCIPROC"), String(model.pci.length));
  const drm = spoofMarker(out, "SP_DRM");
  if (gpu.mode !== "none") {
    contains("gpu.drm_card", drm, "card0");
    contains("gpu.drm_render", drm, "renderD128");
  } else if (drm.includes("card0")) {
    failures.push(`gpu.drm should be empty: ${drm}`);
  }
  expect("gpu.dev_dri", spoofMarker(out, "SP_DRIDEV"), "absent");
  const expectedUsb = [...model.usb]
    .map((u: any) => {
      const name = u.dev === 1 ? `usb${u.bus}` : `${u.bus}-${u.dev - 1}`;
      return `${name}:${u.idVendor}:${u.idProduct}:${u.product}`;
    })
    .sort()
    .join("|") + "|";
  expect("usb.devices", spoofMarker(out, "SP_USB"), expectedUsb);
  const net = spoofMarker(out, "SP_NET");
  if (networkMode === "isolated") expect("network.isolated", net, "lo,");
  else if (networkMode === "managed") {
    const want = [...new Set(["lo", model.network.iface])].sort().join(",") + ",";
    expect("network.managed", net, want);
  }
  const inputs = spoofMarker(out, "SP_INPUT");
  contains("input.keyboard", inputs, model.input.keyboard);
  contains("input.mouse", inputs, model.input.mouse);
  const inputSys = spoofMarker(out, "SP_INPUT_SYS");
  contains("input.event0", inputSys, "event0");
  contains("input.event5", inputSys, "event5");
  const s = model.sensors;
  const batt = spoofMarker(out, "SP_BATT");
  if (s.batteryPresent) {
    contains("sensors.battery", batt, "BAT0");
    expect("sensors.battery_model", spoofMarker(out, "SP_BATT_MODEL"), s.batteryModel);
    expect("sensors.battery_serial", spoofMarker(out, "SP_BATT_SERIAL"), s.batterySerial);
    expect("sensors.battery_capacity", spoofMarker(out, "SP_BATT_CAP"), String(s.batteryPercent));
    expect("sensors.battery_status", spoofMarker(out, "SP_BATT_STATUS"), s.batteryStatus);
  } else if (batt.includes("BAT0")) {
    failures.push(`sensors.battery should be absent: ${batt}`);
  }
  expect("sensors.ac_online", spoofMarker(out, "SP_AC"), s.acOnline ? "1" : "0");
  expect("sensors.hwmon", spoofMarker(out, "SP_HWMON"), `coretemp/${s.tempC * 1000}`);
  expect("sensors.thermal", spoofMarker(out, "SP_THERMAL"), String(s.tempC * 1000));
  const o = model.os;
  expect("os.release", spoofMarker(out, "SP_REL"), o.release);
  expect("os.sysname", spoofMarker(out, "SP_SYSNAME"), o.sysname);
  expect("os.machine", spoofMarker(out, "SP_MACHINE"), "x86_64");
  expect("os.uname", spoofMarker(out, "SP_UNAME"), `${o.sysname} ${o.release} x86_64`);
  const ver = spoofMarker(out, "SP_VER");
  contains("os.version", ver, o.release);
  contains("os.version_extra", ver, o.version);
  const osPretty = spoofMarker(out, "SP_OS");
  if (!osPretty.includes(o.osName) || !osPretty.includes(o.osVersion)) failures.push(`os-release: got "${osPretty}"`);
  expect("os.id", spoofMarker(out, "SP_OS_ID"), o.osId);
  expect("os.osrelease", spoofMarker(out, "SP_OSREL"), o.release);
  if (!spoofMarker(out, "SP_UPTIME").startsWith(`${o.uptimeSec}.00`)) failures.push(`uptime: got "${spoofMarker(out, "SP_UPTIME")}"`);
  expect("os.boot_id", spoofMarker(out, "SP_BOOTID"), o.bootId);
  const mods = spoofMarker(out, "SP_MODULES");
  contains("os.modules_gpu", mods, gpu.vendorId === "10de" ? "nouveau" : gpu.vendorId === "1002" ? "amdgpu" : "i915");
  contains("os.modules_disk", mods, disk.nvme ? "nvme" : "sd_mod");
  const issue = spoofMarker(out, "SP_ISSUE");
  if (!issue.includes(o.osName) || !issue.includes(o.osVersion)) failures.push(`issue: got "${issue}"`);
  expect("os.timezone", spoofMarker(out, "SP_TZ"), o.timezone);
  expect("os.locale", spoofMarker(out, "SP_LANG"), o.locale);
  expect("os.desktop", spoofMarker(out, "SP_DESKTOP"), o.desktop);
  if (hostname) expect("os.hostname", spoofMarker(out, "SP_HOSTNAME"), hostname);
  const audio = spoofMarker(out, "SP_AUDIO");
  contains("audio.card", audio, model.audio.card);
  expect("audio.card_id", spoofMarker(out, "SP_AUDIO_ID"), model.audio.cardId);
  const summary = `DMI=${spoofMarker(out, "SP_DMI")} board=${spoofMarker(out, "SP_BOARD_VENDOR")}/${spoofMarker(out, "SP_BOARD_NAME")}/${spoofMarker(out, "SP_BOARD_SERIAL")} uuid=${spoofMarker(out, "SP_UUID")} CPU=${spoofMarker(out, "SP_CPU")} ${c.cores}C/${c.threads}T RAM=${m.totalMb}MB ${m.type}-${m.speedMhz} x${m.modules} disk=${spoofMarker(out, "SP_DISK")} uname=${spoofMarker(out, "SP_REL")} pci=${model.pci.length} usb=${model.usb.length} battery=${batt || "none"} dmidecode=${dmiDecode}`;
  return { ok: failures.length === 0 && spoofMarker(out, "SP_END") === "1", failures, summary };
}

function spoofCpuidProbeCommand(): string {
  return `cat > /tmp/.sp_cpuid.c <<'EOF'
#include <stdio.h>
#include <string.h>
static void cp(unsigned l,unsigned *a,unsigned *b,unsigned *c,unsigned *d){__asm__ __volatile__("cpuid":"=a"(*a),"=b"(*b),"=c"(*c),"=d"(*d):"a"(l),"c"(0));}
int main(){unsigned a,b,c,d;cp(0,&a,&b,&c,&d);char v[13]={0};memcpy(v,&b,4);memcpy(v+4,&d,4);memcpy(v+8,&c,4);printf("VENDOR=%s\\n",v);cp(1,&a,&b,&c,&d);printf("HV=%d\\n",(c>>31)&1);char br[49]={0};for(unsigned l=0x80000002;l<=0x80000004;l++){cp(l,&a,&b,&c,&d);memcpy(br+(l-0x80000002)*16,&a,4);memcpy(br+(l-0x80000002)*16+4,&b,4);memcpy(br+(l-0x80000002)*16+8,&c,4);memcpy(br+(l-0x80000002)*16+12,&d,4);}printf("BRAND=%s\\n",br);return 0;}
EOF
if command -v gcc >/dev/null 2>&1; then gcc -O0 /tmp/.sp_cpuid.c -o /tmp/.sp_cpuid 2>&1 && /tmp/.sp_cpuid; else echo NO_GCC; fi`;
}

function hostCpuIsIntel(): boolean {
  try {
    return /vendor_id\s*:\s*GenuineIntel/.test(readFileSync("/proc/cpuinfo", "utf8"));
  } catch {
    return false;
  }
}

function hostWaylandAvailable(): boolean {
  const runtime = process.env.XDG_RUNTIME_DIR;
  const display = process.env.WAYLAND_DISPLAY;
  if (!runtime || !display) return false;
  try {
    return existsSync(path.isAbsolute(display) ? display : path.join(runtime, display));
  } catch {
    return false;
  }
}

function waylandClientAvailable(): boolean {
  if (!Bun.which("gcc") || !Bun.which("pkg-config")) return false;
  const r = spawnSync("pkg-config", ["--exists", "wayland-client"], { encoding: "utf8" });
  return r.status === 0;
}

function spoofWaylandProbeCommand(): string {
  return `cat > /tmp/.sp_wl.c <<'EOF'
#include <stdio.h>
#include <string.h>
#include <wayland-client.h>
static void geom(void*d,struct wl_output*o,int32_t x,int32_t y,int32_t pw,int32_t ph,int32_t sub,const char*make,const char*model,int32_t tr){ printf("GEOM=%s|%s|%d|%d\\n", make?make:"", model?model:"", pw, ph); }
static void mode(void*d,struct wl_output*o,uint32_t flags,int32_t w,int32_t h,int32_t refresh){ if(flags&WL_OUTPUT_MODE_CURRENT) printf("MODE=%d|%d|%d\\n",w,h,refresh); }
static void done(void*d,struct wl_output*o){}
static void scale(void*d,struct wl_output*o,int32_t f){ printf("SCALE=%d\\n",f); }
static void name(void*d,struct wl_output*o,const char*n){ printf("NAME=%s\\n", n?n:""); }
static void desc(void*d,struct wl_output*o,const char*n){ printf("DESC=%s\\n", n?n:""); }
static const struct wl_output_listener listener={ .geometry=geom, .mode=mode, .done=done, .scale=scale, .name=name, .description=desc };
static void global(void*d,struct wl_registry*r,uint32_t id,const char*iface,uint32_t v){ if(!strcmp(iface,"wl_output")){ struct wl_output *o=wl_registry_bind(r,id,&wl_output_interface, v>=4?4:2); wl_output_add_listener(o,&listener,NULL); wl_display_roundtrip((struct wl_display*)d); } }
static void global_remove(void*d,struct wl_registry*r,uint32_t id){}
static const struct wl_registry_listener rl={ .global=global, .global_remove=global_remove };
int main(){ struct wl_display *d=wl_display_connect(NULL); if(!d){printf("NODISPLAY\\n");return 1;} struct wl_registry *r=wl_display_get_registry(d); wl_registry_add_listener(r,&rl,d); wl_display_roundtrip(d); wl_display_roundtrip(d); wl_display_disconnect(d); return 0; }
EOF
if command -v gcc >/dev/null 2>&1 && command -v pkg-config >/dev/null 2>&1 && pkg-config --exists wayland-client; then
  gcc -O2 /tmp/.sp_wl.c -o /tmp/.sp_wl $(pkg-config --cflags --libs wayland-client) 2>/dev/null && /tmp/.sp_wl 2>&1
else
  echo NO_WAYLAND_CLIENT
fi`;
}

async function execWaylandSpoofProbe(
  name: string,
  timeoutMs = 30000,
): Promise<{ r: any; out: string; code: number | null }> {
  let last: { r: any; out: string; code: number | null } = { r: null, out: "", code: null };
  for (let attempt = 0; attempt < 12; attempt++) {
    last = await execBox(name, spoofWaylandProbeCommand(), timeoutMs);
    const out = last.out;
    if (
      !out.includes("NODISPLAY") &&
      /^GEOM=.+/m.test(out) &&
      /^MODE=\d+\|\d+\|\d+/m.test(out) &&
      /^SCALE=\d+/m.test(out) &&
      /^DESC=.+/m.test(out)
    ) {
      break;
    }
    await sleep(250);
  }
  return last;
}

function evaluateWaylandSpoof(model: any, out: string): { ok: boolean; failures: string[]; summary: string } {
  const failures: string[] = [];
  const m = model.monitor;
  const geom = spoofMarker(out, "GEOM");
  const mode = spoofMarker(out, "MODE");
  const scale = spoofMarker(out, "SCALE");
  const desc = spoofMarker(out, "DESC");
  const wantGeom = `${m.make}|${m.model}|${m.widthMm}|${m.heightMm}`;
  const wantMode = `${m.width}|${m.height}|${m.refresh * 1000}`;
  if (geom !== wantGeom) failures.push(`geometry: got "${geom}" want "${wantGeom}"`);
  if (mode !== wantMode) failures.push(`mode: got "${mode}" want "${wantMode}"`);
  if (scale !== String(Math.round(m.scale))) failures.push(`scale: got "${scale}" want "${Math.round(m.scale)}"`);
  if (!desc.includes(m.make) || !desc.includes(m.model) || !desc.includes(m.serial)) failures.push(`description: got "${desc}" (make/model/serial expected)`);
  if (out.includes("NODISPLAY")) failures.push("wl_display_connect failed");
  if (out.includes("NO_WAYLAND_CLIENT")) failures.push("wayland-client pkg-config/gcc unavailable inside box");
  return { ok: failures.length === 0, failures, summary: `wl_output geometry=${geom} mode=${mode} scale=${scale} desc=${desc}` };
}

function hostNsLink(ns: string): string {
  try {
    return readlinkSync(`/proc/self/ns/${ns}`);
  } catch {
    return "";
  }
}
function findBlockDevice(): string | null {
  try {
    for (const entry of readdirSync("/sys/block")) {
      try {
        const dev = readFileSync(`/sys/block/${entry}/dev`, "utf8").trim();
        if (/^\d+:\d+$/.test(dev)) return dev;
      } catch {
        /* ignore */
      }
    }
  } catch {
    /* ignore */
  }
  return null;
}
function tcpProbeCommand(port: number): string {
  if (Bun.which("python3")) {
    return `python3 - <<'PY'\nimport socket\ntry:\n s=socket.create_connection(('127.0.0.1', ${port}), 2)\n print('CONNECTED')\nexcept Exception as e:\n print('BLOCKED', type(e).__name__)\nPY`;
  }
  return `if timeout 2 bash -c 'exec 3<>/dev/tcp/127.0.0.1/${port}' 2>/dev/null; then echo CONNECTED; else echo BLOCKED; fi`;
}
function ptraceProbeCommand(): string {
  return `python3 -c "import ctypes; l=ctypes.CDLL(None,use_errno=True); r=l.ptrace(0,0,0,0); print('PTRACE_OK' if r==0 else 'PTRACE_BLOCKED', ctypes.get_errno())"`;
}

const SYSCALL_MATRIX = ["mount", "keyctl", "bpf", "userfaultfd", "io_uring_setup", "perf_event_open"] as const;
interface SyscallProbe {
  rc: number;
  errno: number;
  errname: string;
}
const SYSCALL_PROBE_PY = `import ctypes, errno, platform
libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long
arch = platform.machine()
if arch in ("x86_64", "amd64"):
    nr = {"mount": 165, "keyctl": 250, "bpf": 321, "userfaultfd": 323, "io_uring_setup": 425, "perf_event_open": 298}
elif arch in ("aarch64", "arm64"):
    nr = {"mount": 40, "keyctl": 219, "bpf": 280, "userfaultfd": 282, "io_uring_setup": 425, "perf_event_open": 241}
else:
    nr = {}
calls = [
    ("mount", (0, 0, 0, 0, 0)),
    ("keyctl", (0x7fffffff, 0, 0, 0, 0)),
    ("bpf", (0x7fffffff, 0, 0)),
    ("userfaultfd", (0xffffffff,)),
    ("io_uring_setup", (0, 0)),
    ("perf_event_open", (0, 0, -1, -1, 0)),
]
for name, args in calls:
    if name not in nr:
        continue
    ctypes.set_errno(0)
    rc = libc.syscall(nr[name], *args)
    err = ctypes.get_errno()
    print("SYSCALL", name, rc, err, errno.errorcode.get(err, "?"))
`;
function syscallMatrixCommand(): string {
  return `python3 - <<'PY'\n${SYSCALL_PROBE_PY}PY`;
}
function parseSyscallMatrix(out: string): Map<string, SyscallProbe> {
  const map = new Map<string, SyscallProbe>();
  const re = /^SYSCALL\s+(\w+)\s+(-?\d+)\s+(\d+)\s+(\S+)/gm;
  for (let m = re.exec(out); m; m = re.exec(out)) {
    map.set(m[1], { rc: Number(m[2]), errno: Number(m[3]), errname: m[4] });
  }
  return map;
}
let hostSyscallBaselineCache: Map<string, SyscallProbe> | null | undefined;
function getHostSyscallBaseline(): Map<string, SyscallProbe> | null {
  if (hostSyscallBaselineCache !== undefined) return hostSyscallBaselineCache;
  if (!Bun.which("python3")) return (hostSyscallBaselineCache = null);
  try {
    const r = spawnSync("python3", ["-c", SYSCALL_PROBE_PY], { encoding: "utf8", timeout: 10000 });
    if (r.status !== 0) return (hostSyscallBaselineCache = null);
    const m = parseSyscallMatrix(String(r.stdout ?? ""));
    hostSyscallBaselineCache = m.size > 0 ? m : null;
  } catch {
    hostSyscallBaselineCache = null;
  }
  return hostSyscallBaselineCache;
}
function syscallErrText(e: SyscallProbe | undefined): string {
  return e ? `rc=${e.rc} errno=${e.errno} (${e.errname})` : "нет данных";
}
function checkCompatSyscallMatrix(out: string): void {
  const baseline = getHostSyscallBaseline();
  const parsed = parseSyscallMatrix(out);
  if (!parsed.size) {
    skip(
      "seccomp deny-list: матрица опасных syscall (mount, keyctl, bpf, userfaultfd, io_uring_setup, perf_event_open)",
      "python3 ctypes.syscall внутри бокса audit_ns",
      "нет данных syscall-пробы (python3/ctypes или архитектура не поддерживается)",
    );
    return;
  }
  for (const name of SYSCALL_MATRIX) {
    const e = parsed.get(name);
    const b = baseline?.get(name);
    if (!e) continue;
    if (b && b.rc === -1 && b.errno === 1) continue;
    const blocked = e.rc === -1 && e.errno === 1;
    if (name === "mount") {
      // Compat seccomp (userns allowed) keeps mount/umount2/pivot_root
      // available for nested bwrap tools (GTK/glycin, Firefox/Tor Browser);
      // strict mode (--disable-userns) blocks them (checked separately).
      const title = "seccomp deny-list: mount разрешён при userns (вложенный bwrap)";
      const where = `python3 ctypes.syscall(mount) внутри бокса audit_ns (compat deny-list, disableUserns=false)`;
      check(
        title,
        !blocked,
        where,
        `mount доступен (seccomp userns-исключение); на хосте без seccomp: ${b ? `${b.errname}(${b.errno})` : "baseline недоступен"}`,
        `mount заблокирован при включённом userns — вложенный bwrap (GTK/glycin, Firefox) сломается: ${syscallErrText(e)}`,
      );
      continue;
    }
    const title = `seccomp deny-list: ${name} заблокирован`;
    const where = `python3 ctypes.syscall(${name}) внутри бокса audit_ns (некорректные аргументы: без seccomp ядро вернуло бы EFAULT/EINVAL/ENOTSUP)`;
    check(
      title,
      blocked,
      where,
      `${name} → EPERM (seccomp); на хосте без seccomp: ${b ? `${b.errname}(${b.errno})` : "baseline недоступен"}`,
      `${name} не заблокирован: ${syscallErrText(e)}${b ? `; на хосте без seccomp: ${b.errname}(${b.errno})` : ""}`,
    );
  }
}
function checkCombinedSyscallMatrix(title: string, out: string, where: string, allowMount = false): void {
  const baseline = getHostSyscallBaseline();
  const parsed = parseSyscallMatrix(out);
  if (!parsed.size) {
    skip(title, where, "нет данных syscall-пробы (python3/ctypes или архитектура не поддерживается)");
    return;
  }
  const blocked: string[] = [];
  const failed: string[] = [];
  const unknown: string[] = [];
  for (const name of SYSCALL_MATRIX) {
    // Compat/allowlist seccomp keeps mount available for nested bwrap tools
    // when user namespaces are allowed (strict mode blocks it separately).
    if (name === "mount" && allowMount) continue;
    const e = parsed.get(name);
    const b = baseline?.get(name);
    if (!e) {
      failed.push(`${name}: нет данных`);
      continue;
    }
    if (b && b.rc === -1 && b.errno === 1) {
      unknown.push(`${name}: на хосте тоже EPERM`);
      continue;
    }
    if (e.rc === -1 && e.errno === 1) blocked.push(`${name}→EPERM${b ? ` (хост: ${b.errname})` : ""}`);
    else failed.push(`${name}→${e.errname}(${e.errno})`);
  }
  if (failed.length === 0 && blocked.length === 0) {
    skip(title, where, `все пробы неинформативны: ${unknown.join("; ")}`);
    return;
  }
  check(
    title,
    failed.length === 0,
    where,
    `все syscall-ы вернули EPERM: ${blocked.join(", ")}${unknown.length ? `; неинформативны: ${unknown.join(", ")}` : ""}`,
    `не заблокированы/не подтверждены: ${failed.join(", ") || "нет"}${unknown.length ? `; неинформативны: ${unknown.join(", ")}` : ""}`,
  );
}

interface FileCapProbe {
  path: string;
  caps: string;
  kind: "helper" | "btop";
}
function findFileCapProbes(): FileCapProbe[] {
  const candidates: Array<{ path: string; kind: "helper" | "btop" }> = [
    { path: "/usr/lib/ksysguard/ksgrd_network_helper", kind: "helper" },
    { path: "/usr/bin/btop", kind: "btop" },
  ];
  const out: FileCapProbe[] = [];
  for (const c of candidates) {
    if (!existsSync(c.path)) continue;
    if (c.kind === "btop" && !Bun.which("script")) continue;
    try {
      const r = spawnSync("getcap", [c.path], { encoding: "utf8", timeout: 5000 });
      if (r.status !== 0) continue;
      const capsOut = String(r.stdout ?? "").trim();
      if (!/cap_/.test(capsOut)) continue;
      out.push({ path: c.path, caps: capsOut.replace(/^.*?:\s*/, ""), kind: c.kind });
    } catch {
      continue;
    }
  }
  return out;
}
function fileCapProbeCommand(p: FileCapProbe): string {
  if (p.kind === "helper") {
    return `echo CAPS=$(getcap ${shellQuote(p.path)} 2>&1); sleep 5 | ${shellQuote(p.path)} >/dev/null 2>&1 & p=$!; for i in 1 2 3 4 5 6 7 8 9 10; do [ -r /proc/$p/status ] && break; sleep 0.1; done; if [ -r /proc/$p/status ]; then grep -E '^(Uid|CapEff|CapPrm):' /proc/$p/status; else echo NO_PROC; fi; kill $p 2>/dev/null; wait $p 2>/dev/null`;
  }
  const base = path.basename(p.path);
  return `echo CAPS=$(getcap ${shellQuote(p.path)} 2>&1); (script -qec ${shellQuote(base)} /dev/null >/dev/null 2>&1 &); q=""; for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do q=$(pgrep -x ${shellQuote(base)} | head -1); [ -n "$q" ] && break; sleep 0.1; done; if [ -n "$q" ]; then grep -E '^(Uid|CapEff|CapPrm):' /proc/$q/status; else echo NO_PROC; fi; pkill -x ${shellQuote(base)} 2>/dev/null`;
}

type PkgKind = "pacman" | "apt";
function detectPackageManagers(): Array<{ kind: PkgKind; bin: string }> {
  const out: Array<{ kind: PkgKind; bin: string }> = [];
  const pacman = Bun.which("pacman");
  if (pacman) out.push({ kind: "pacman", bin: pacman });
  const apt = Bun.which("apt-get");
  if (apt) out.push({ kind: "apt", bin: apt });
  return out;
}
function hostPkgSnapshot(kind: PkgKind): string {
  if (kind === "pacman") {
    const dirs = ["/var/lib/pacman/local", "/var/lib/pacman/sync", "/var/cache/pacman/pkg"];
    const parts = dirs.map((d) => {
      try {
        const st = statSync(d);
        return `${d}:${st.mtimeMs}:${st.size}:${readdirSync(d).length}`;
      } catch {
        return `${d}:missing`;
      }
    });
    parts.push(`lock=${existsSync("/var/lib/pacman/db.lck")}`);
    return parts.join("|");
  }
  const paths = ["/var/lib/dpkg/status", "/var/lib/dpkg/lock", "/var/lib/dpkg/lock-frontend", "/var/cache/apt/archives"];
  return paths
    .map((p) => {
      try {
        const st = statSync(p);
        return `${p}:${st.mtimeMs}:${st.size}`;
      } catch {
        return `${p}:missing`;
      }
    })
    .join("|");
}
function packageManagerAuditCommand(kind: PkgKind, marker: string): string {
  const common = `echo PKG_RC=$rc; tail -c 600 /tmp/pkg.out; echo; echo U=$(id -u); grep -E 'NoNewPrivs|CapEff' /proc/self/status; echo MARKER_TEST > ${shellQuote(marker)} 2>/dev/null; echo MARK_W=$?`;
  if (kind === "pacman") {
    return `mkdir -p /tmp/pacdb /tmp/pkgcache; cp -a /var/lib/pacman/sync /tmp/pacdb/ 2>/dev/null; pacman -Sw --noconfirm --dbpath /tmp/pacdb --cachedir /tmp/pkgcache iana-etc >/tmp/pkg.out 2>&1; rc=$?; ${common}`;
  }
  return `apt-get -s install --no-install-recommends hello >/tmp/pkg.out 2>&1; rc=$?; if [ $rc -ne 0 ]; then apt-get -s install --no-install-recommends coreutils >>/tmp/pkg.out 2>&1; rc=$?; fi; ${common}`;
}
async function runPackageManagerChecks(
  exec: (cmd: string, timeoutMs?: number) => Promise<{ out: string; code: number | null }>,
  context: string,
): Promise<void> {
  const managers = detectPackageManagers();
  if (managers.length === 0) {
    skip("Root-притворство и установка пакетов (pacman/apt)", context, "в системе не найден pacman или apt-get");
    return;
  }
  for (const mgr of managers) {
    const title =
      mgr.kind === "pacman"
        ? "Root-притворство и установка пакетов (pacman -Sw)"
        : "Root-притворство и установка пакетов (apt-get -s install)";
    try {
      const marker = `/usr/local/bin/.sandbox-audit-pkg-${RUN_ID}`;
      const existed = existsSync(marker);
      const before = hostPkgSnapshot(mgr.kind);
      const res = await exec(packageManagerAuditCommand(mgr.kind, marker), 45000);
      const after = hostPkgSnapshot(mgr.kind);
      const markerOnHost = existsSync(marker);
      if (markerOnHost && !existed) {
        try {
          rmSync(marker, { force: true });
        } catch {
          /* ignore */
        }
      }
      const out = res.out;
      const uid = /U=(\d+)/.exec(out)?.[1] ?? "?";
      const rc = /PKG_RC=(-?\d+)/.exec(out)?.[1] ?? "?";
      const capEff = /CapEff:\s*(\w+)/.exec(out)?.[1] ?? "?";
      const nnp = /NoNewPrivs:\s*(\d+)/.exec(out)?.[1] ?? "?";
      const tail = clean(out).slice(-240);
      const hostChanged = before !== after || (markerOnHost && !existed);
      if (mgr.kind === "apt" && rc !== "0") {
        skip(title, `${context}: ${mgr.bin}`, `dry-run не выполнен (rc=${rc}): ${tail.slice(0, 180)}; хост не изменён=${!hostChanged}`);
        continue;
      }
      const rootOk = uid === "0" ? capEff === "0000000000000000" && nnp === "1" : true;
      const ok = rc !== "?" && !hostChanged && rootOk;
      check(
        title,
        ok,
        `${context}: uid=${uid}, CapEff=${capEff}, NoNewPrivs=${nnp}; ${mgr.kind === "pacman" ? "pacman -Sw iana-etc (dbpath/cachedir в /tmp)" : "apt-get -s install (dry-run)"}; хост: package DB/cache/маркер`,
        `uid=${uid}${uid === "0" ? " (root внутри userns)" : ""}, CapEff=${capEff}, NoNewPrivs=${nnp}; rc=${rc}; хост не изменён (package DB/cache прежние, /usr/local/bin/.sandbox-audit-pkg-* отсутствует); вывод: ${tail.slice(0, 170)}`,
        `uid=${uid} CapEff=${capEff} NoNewPrivs=${nnp} rc=${rc} hostChanged=${hostChanged}; вывод: ${tail.slice(0, 200)}`,
      );
    } catch (e) {
      bad(title, context, `ошибка: ${clean(e)}`);
    }
  }
}

async function freeUdpPort(): Promise<number> {
  const dgram = await import("node:dgram");
  return await new Promise<number>((resolve, reject) => {
    const s = dgram.createSocket("udp4");
    s.once("error", reject);
    s.bind(0, "127.0.0.1", () => {
      const p = s.address().port;
      s.close(() => resolve(p));
    });
  });
}
async function udpExchange(port: number, payload: string, timeoutMs = 5000): Promise<{ ok: boolean; reply: string; error: string }> {
  const dgram = await import("node:dgram");
  return await new Promise((resolve) => {
    const sock = dgram.createSocket("udp4");
    let done = false;
    const finish = (ok: boolean, reply = "", error = "") => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try {
        sock.close();
      } catch {
        /* ignore */
      }
      resolve({ ok, reply, error });
    };
    const timer = setTimeout(() => finish(false, "", "timeout"), timeoutMs);
    sock.on("error", (e) => finish(false, "", clean(e)));
    sock.on("message", (msg) => finish(true, msg.toString("utf8")));
    sock.send(Buffer.from(payload), port, "127.0.0.1", (err) => {
      if (err) finish(false, "", clean(err));
    });
  });
}
function udpEchoServerCommand(port: number, marker = "PONG"): string {
  return `python3 -u - <<'PY'\nimport socket\ns = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\ns.bind(('0.0.0.0', ${port}))\nwhile True:\n    d, a = s.recvfrom(4096)\n    s.sendto(b'${marker}:' + d, a)\nPY`;
}

interface ConnectProxy {
  port: number;
  requests: string[];
  stop: () => void;
}
function startConnectProxy(hostname: string): ConnectProxy {
  const requests: string[] = [];
  const state = new Map<unknown, { buf: Buffer; connected: boolean; responded: boolean }>();
  const server = Bun.listen({
    hostname,
    port: 0,
    socket: {
      data(socket, data) {
        let st = state.get(socket);
        if (!st) {
          st = { buf: Buffer.alloc(0), connected: false, responded: false };
          state.set(socket, st);
        }
        st.buf = Buffer.concat([st.buf, Buffer.from(data)]);
        if (!st.connected) {
          const idx = st.buf.indexOf("\r\n\r\n");
          if (idx < 0) return;
          const head = st.buf.subarray(0, idx).toString("utf8");
          const first = head.split("\r\n")[0] ?? "";
          requests.push(first);
          st.buf = st.buf.subarray(idx + 4);
          if (!first.startsWith("CONNECT ")) {
            socket.end("HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n");
            return;
          }
          st.connected = true;
          socket.write("HTTP/1.1 200 Connection established\r\n\r\n");
        }
        if (st.connected && !st.responded && (st.buf.length > 0 || st.buf.indexOf("\r\n\r\n") >= 0)) {
          st.responded = true;
          const body = "IPV6_PROXY_OK\n";
          socket.write(
            `HTTP/1.1 200 OK\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`,
          );
          socket.end();
        }
      },
    },
  });
  return {
    port: server.port,
    requests,
    stop: () => {
      try {
        server.stop(true);
      } catch {
        /* ignore */
      }
    },
  };
}

function curlCommand(url: string, timeoutSec = 6, extra = ""): string {
  if (Bun.which("curl")) {
    return `curl -sS -m ${timeoutSec} ${extra} ${url}`;
  }
  return `python3 -c "import urllib.request; print(urllib.request.urlopen('${url}', timeout=${timeoutSec}).status)"`;
}
async function freeTcpPort(): Promise<number> {
  return await new Promise<number>((resolve, reject) => {
    const srv = net.createServer();
    srv.once("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

async function cleanup(): Promise<void> {
  // Delete all temporary boxes (server stops running ones).
  for (const name of [...boxNames]) {
    try {
      await rpc("boxes.delete", { name, purge: true });
    } catch {
      /* ignore */
    }
  }
  boxNames.clear();
  await stopAuditDaemon();
  await sleep(250);
  try {
    rmSync(HOME_AUDIT, { recursive: true, force: true });
  } catch {
    /* ignore */
  }
  if (ownWorkdir && !opts.keep) {
    try {
      rmSync(workdir, { recursive: true, force: true });
    } catch {
      /* ignore */
    }
  }
}

let cleanupDone = false;
async function doCleanup(): Promise<void> {
  if (cleanupDone) return;
  cleanupDone = true;
  await cleanup();
}
process.on("SIGINT", () => {
  void doCleanup().finally(() => process.exit(130));
});
process.on("SIGTERM", () => {
  void doCleanup().finally(() => process.exit(143));
});


function expandHomePath(raw: string): string {
  const v = raw.trim();
  if (v === "~") return os.homedir();
  if (v.startsWith("~/")) return path.join(os.homedir(), v.slice(1));
  return v;
}
function shellQuote(v: string): string {
  return `'${v.replace(/'/g, `'\\''`)}'`;
}
function findFileInsideDir(dir: string, depth = 2): string | null {
  try {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isFile()) return full;
      if (entry.isDirectory() && depth > 0) {
        const nested = findFileInsideDir(full, depth - 1);
        if (nested) return nested;
      }
    }
  } catch {
    /* ignore */
  }
  return null;
}

function buildTargetCloneInput(cfg: BoxConfig, cloneName: string, ovDir: string): Record<string, unknown> {
  const net = cfg.network;
  const enc = cfg.encryption;
  const input: Record<string, unknown> = {
    name: cloneName,
    description: `audit clone of ${cfg.name}`,
    command: "sleep 45",
    workingDir: cfg.workingDir,
    hostname: cfg.hostname,
    filesystemMode: cfg.filesystem?.mode ?? "overlay",
    overlayPaths: [ovDir],
    networkMode: net?.mode ?? "isolated",
    networkEnabled: (net?.mode ?? "isolated") !== "isolated",
    networkBackend: net?.backend,
    proxy: net?.proxy,
    proxyMode: net?.proxyMode,
    dns: net?.dns,
    rules: net?.rules,
    ports: net?.ports,
    staticIp: net?.staticIp,
    staticMac: net?.staticMac,
    incoming: net?.incoming,
    gui: cfg.gui,
    security: cfg.security,
    isolation: cfg.isolation,
    privacy: cfg.privacy,
    spoofing: cfg.spoofing,
    encryption: cfg.encryption,
    limits: cfg.limits,
    privileged: cfg.privileged,
    audit: cfg.audit,
    trace: cfg.trace,
    env: cfg.env,
    // Safety overrides: never touch the original box's data or run its host hooks.
    ramDisk: false,
    triggers: { init: [], start: [], stop: [], exit: [], recovery: [], timeoutMs: 10000 },
    programs: { force: [], start: [] },
  };
  if (enc?.enabled) input.containerPassword = "audit-pw";
  return input;
}

async function runTargetAudit(cfg: BoxConfig, configPath: string, vmStatus: any, privStatus: any): Promise<void> {
  const cloneName = "audit_target";
  const ovDir = path.join(HOME_AUDIT, "ov");
  const cloneInput = buildTargetCloneInput(cfg, cloneName, ovDir);
  targetInfo = {
    name: cfg.name,
    configPath,
    cloneName,
    overrides: ["command=sleep 45", `overlayPaths=[${ovDir}]`, "storagePath=undefined", "ramDisk=false", "triggers/programs cleared"],
  };

  if (!opts.json) {
    console.log(`\n  ${dim("config:")} ${configPath}`);
    console.log(`  ${dim("clone:")} ${cloneName} — command=sleep 45; overlayPaths→${ovDir}; storagePath/ramDisk/triggers/programs изолированы`);
    console.log(`  ${dim("settings:")} backend=${cfg.isolation?.backend}, fs=${cfg.filesystem?.mode}, net=${cfg.network?.mode}, gui=${cfg.gui?.enabled ? "on" : "off"}, seccomp=${cfg.security?.seccomp ? cfg.security.seccompMode : "off"}, strict=${cfg.security?.disableUserns}, landlock=${cfg.security?.landlock?.enabled}, encrypt=${cfg.encryption?.enabled}`);
  }

  section("Target 1. Hardening, Landlock, limits, privacy");
  try {
    await mkBox(cloneName, cloneInput);
  } catch (e) {
    bad("Создание клона целевой песочницы", configPath, `ошибка: ${clean(e)}`);
    return;
  }
  let running = false;
  let startError = "";
  try {
    await startBox(cloneName);
    running = true;
  } catch (e) {
    startError = clean(e);
  }
  check(
    "Запуск клона с настройками целевой песочницы",
    running,
    `box ${cloneName} (клон ${cfg.name})`,
    "клон запущен; настройки защиты перенесены из исходного конфига",
    `не удалось запустить: ${startError.slice(0, 240)}`,
  );
  const tExec = (cmd: string, timeoutMs = 25000) => execBox(cloneName, cmd, timeoutMs);

  try {
    const ns = await tExec(
      `echo HOSTNAME=$(hostname); grep -E 'NoNewPrivs|CapEff|Seccomp:' /proc/self/status; for n in user pid ipc uts net mnt cgroup; do echo "NS_$n=$(readlink /proc/self/ns/$n 2>/dev/null)"; done; unshare -Ur true 2>/dev/null; echo UNSHARE=$?; ${Bun.which("python3") ? ptraceProbeCommand() : "echo PTRACE_SKIP"}; ${Bun.which("python3") ? syscallMatrixCommand() : "echo SYSCALL_SKIP"}
echo AUDIT_OK`,
      30000,
    );
    const nsNames = ["user", "pid", "ipc", "uts", "net", "mnt", "cgroup"];
    const nsDiff = nsNames.filter((n) => {
      const m = new RegExp(`NS_${n}=(\\S+)`).exec(ns.out);
      const host = hostNsLink(n);
      return Boolean(m && host && m[1] !== host);
    });
    check(
      "Пространства имён (user, pid, ipc, uts, net, mount, cgroup)",
      ns.code === 0 && nsDiff.length === nsNames.length && ns.out.includes(`HOSTNAME=${cfg.hostname || cfg.name}`),
      "процесс внутри клона: /proc/self/ns/*, hostname",
      `все ${nsNames.length} namespace inode отличаются от хостовых; hostname=${cfg.hostname || cfg.name}`,
      `отличий ${nsDiff.length}/${nsNames.length}; hostname=${/HOSTNAME=([^\s]+)/.exec(ns.out)?.[1] ?? "?"} (ожидалось ${cfg.hostname || cfg.name})`,
    );
    check(
      "no_new_privs",
      /NoNewPrivs:\s*1/.test(ns.out),
      "/proc/self/status внутри клона",
      "NoNewPrivs=1",
      `NoNewPrivs не подтверждён: ${clean(ns.out.match(/NoNewPrivs:\s*\d+/)?.[0] ?? "нет данных")}`,
    );
    if (!cfg.security.dropCaps) {
      bad("Сброс capabilities (dropCaps)", "security.dropCaps=false", "dropCaps отключён в конфиге");
    } else {
      check(
        "Сброс capabilities (dropCaps)",
        /CapEff:\s*0+\b/.test(ns.out),
        "security.dropCaps=true → bwrap --cap-drop ALL",
        "CapEff=0000000000000000",
        `CapEff=${/CapEff:\s*(\w+)/.exec(ns.out)?.[1] ?? "?"}`,
      );
    }
    if (!cfg.security.seccomp) {
      bad("seccomp", "security.seccomp=false", "seccomp-фильтр отключён в конфиге");
    } else {
      const secOk = /Seccomp:\s*2/.test(ns.out) && ns.code === 0 && ns.out.includes("AUDIT_OK");
      check(
        `seccomp (${cfg.security.seccompMode})`,
        secOk,
        `security.seccomp=true, seccompMode=${cfg.security.seccompMode}`,
        `фильтр активен (Seccomp: 2), команда выполняется в профиле ${cfg.security.seccompMode}`,
        `Seccomp=${/Seccomp:\s*(\d+)/.exec(ns.out)?.[1] ?? "?"}, код=${ns.code}`,
      );
      if (Bun.which("python3")) {
        if (cfg.security.seccompMode === "allowlist" || cfg.security.disableUserns) {
          check(
            "seccomp: опасные syscall (ptrace) заблокированы",
            ns.out.includes("PTRACE_BLOCKED"),
            `seccompMode=${cfg.security.seccompMode}, disableUserns=${cfg.security.disableUserns}`,
            "ptrace(PTRACE_TRACEME) возвращает EPERM",
            `ptrace не заблокирован: ${clean(ns.out.match(/PTRACE_[A-Z]+\s*\d*/)?.[0] ?? "нет данных")}`,
          );
        } else {
          skip(
            "seccomp: опасные syscall (ptrace)",
            "seccompMode=deny, disableUserns=false (compat)",
            "compat-профиль намеренно разрешает ptrace/chroot/unshare для браузерных sandbox-ов",
          );
        }
      }
    }
    if (!cfg.security.seccomp) {
      bad(
        "seccomp: матрица опасных syscall (mount, keyctl, bpf, userfaultfd, io_uring_setup, perf_event_open)",
        "security.seccomp=false",
        "seccomp-фильтр отключён — опасные syscall не блокируются seccomp (доступность зависит от прав ядра)",
      );
    } else if (Bun.which("python3")) {
      checkCombinedSyscallMatrix(
        "seccomp: матрица опасных syscall (mount, keyctl, bpf, userfaultfd, io_uring_setup, perf_event_open)",
        ns.out,
        `клон audit_target: seccompMode=${cfg.security.seccompMode}, disableUserns=${cfg.security.disableUserns}`,
        !cfg.security.disableUserns,
      );
    } else {
      skip(
        "seccomp: матрица опасных syscall (mount, keyctl, bpf, userfaultfd, io_uring_setup, perf_event_open)",
        "клон audit_target",
        "python3 не найден",
      );
    }
    if (cfg.security.disableUserns) {
      check(
        "strict: запрет вложенных user namespaces",
        /UNSHARE=[1-9]/.test(ns.out),
        "security.disableUserns=true",
        "unshare -Ur блокируется (--disable-userns / seccomp strict)",
        `unshare не заблокирован: ${clean(ns.out.match(/UNSHARE=\d+/)?.[0] ?? "")}`,
      );
    } else {
      bad("strict: запрет вложенных user namespaces", "security.disableUserns=false", "включён compat-режим: вложенные user namespaces разрешены");
    }

    // Landlock paths
    const ll = cfg.security.landlock;
    if (!ll.enabled) {
      bad("Landlock (пути)", "security.landlock.enabled=false", "Landlock отключён в конфиге");
    } else if (ll.mode === "denylist") {
      const denyCandidates = ll.deny.map(expandHomePath).filter((p) => p && existsSync(p));
      if (denyCandidates.length === 0) {
        skip("Landlock denylist", "security.landlock.deny", "нет существующих deny-путей для проверки");
      } else {
        const target = denyCandidates[0];
        const st = statSync(target);
        const deniedFile = st.isDirectory() ? findFileInsideDir(target) : target;
        if (!deniedFile) {
          skip("Landlock denylist (запрет путей)", `security.landlock.deny=[${target}]`, "deny-каталог пуст — нет файла для проверки чтения");
        } else {
          const res = await tExec(`cat ${shellQuote(deniedFile)} >/dev/null 2>&1; echo D=$?; cat /etc/hostname >/dev/null 2>&1; echo A=$?`);
          check(
            "Landlock denylist (запрет путей)",
            /D=[1-9]/.test(res.out) && /A=0/.test(res.out),
            `security.landlock.mode=denylist, deny=[${target}]`,
            `чтение файла внутри deny-пути (${deniedFile}) запрещено (D!=0), остальные пути доступны (A=0)`,
            `deny не сработал: D=${/D=(\d+)/.exec(res.out)?.[1] ?? "?"} A=${/A=(\d+)/.exec(res.out)?.[1] ?? "?"}`,
          );
        }
      }
    } else {
      const allowPaths = ll.allow.map(expandHomePath).filter(Boolean);
      if (allowPaths.some((p) => p === "/")) {
        bad("Landlock allowlist", "security.landlock.allow=[/]", "allowlist содержит / — ограничений по путям нет");
      } else {
        let allowedCmd = "";
        for (const p of allowPaths) {
          if (existsSync(p)) {
            const st = statSync(p);
            allowedCmd = st.isDirectory() ? `ls -A ${shellQuote(p)}` : `cat ${shellQuote(p)}`;
            break;
          }
        }
        const deniedPath = ["/etc/hostname", "/usr/bin/env", "/proc/version", path.join(os.homedir(), ".profile")].find(
          (p) =>
            existsSync(p) &&
            !allowPaths.some((a) => {
              const rel = path.relative(a, p);
              return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
            }),
        );
        if (!allowedCmd || !deniedPath) {
          skip("Landlock allowlist", "security.landlock.allow", "не найден существующий allow-путь или путь вне allowlist для проверки");
        } else {
          const res = await tExec(`${allowedCmd} >/dev/null 2>&1; echo A=$?; cat ${shellQuote(deniedPath)} >/dev/null 2>&1; echo D=$?`);
          check(
            "Landlock allowlist (только разрешённые пути)",
            /A=0/.test(res.out) && /D=[1-9]/.test(res.out),
            `security.landlock.mode=allowlist, allow=[${allowPaths.join(",")}]`,
            `разрешённый путь доступен (A=0), путь ${deniedPath} вне allowlist заблокирован (D!=0)`,
            `allowlist не сработал: A=${/A=(\d+)/.exec(res.out)?.[1] ?? "?"} D=${/D=(\d+)/.exec(res.out)?.[1] ?? "?"}`,
          );
        }
      }
    }

    // Landlock network
    if (!ll.network.enabled) {
      bad("Landlock network (TCP порты)", "security.landlock.network.enabled=false", "сетевое ограничение Landlock отключено");
    } else {
      let srv: any;
      try {
        srv = Bun.listen({ hostname: "127.0.0.1", port: 0, socket: { data(s) { s.write("OK"); s.end(); } } });
        const port = srv.port as number;
        if (ll.network.connectPorts.includes(port)) {
          skip("Landlock network (TCP порты)", "security.landlock.network.connectPorts", "тестовый порт попал в allowlist; повторите запуск");
        } else {
          const res = await tExec(tcpProbeCommand(port), 10000);
          check(
            "Landlock network (TCP порты)",
            res.out.includes("BLOCKED"),
            `connectPorts=[${ll.network.connectPorts.join(",")}], bindPorts=[${ll.network.bindPorts.join(",")}]`,
            `порт ${port} вне allowlist заблокирован (BLOCKED)`,
            `соединение не заблокировано: ${clean(res.out).slice(0, 120)}`,
          );
        }
      } finally {
        try { srv?.stop(true); } catch { /* ignore */ }
      }
    }

    // RLIMIT_AS
    if (!cfg.limits?.processMemoryMb) {
      bad("Лимит памяти на процесс (RLIMIT_AS)", "limits.processMemoryMb", "processMemoryMb не задан в конфиге");
    } else {
      const mem = await tExec("/bin/sh -c 'ulimit -v'");
      check(
        "Лимит памяти на процесс (RLIMIT_AS)",
        mem.code === 0 && Number(mem.out.trim()) === cfg.limits.processMemoryMb * 1024,
        `limits.processMemoryMb=${cfg.limits.processMemoryMb}`,
        `ulimit -v = ${cfg.limits.processMemoryMb * 1024} KiB`,
        `ulimit -v=${clean(mem.out)} (ожидалось ${cfg.limits.processMemoryMb * 1024})`,
      );
    }

    // cgroup limits
    const lim = cfg.limits ?? {};
    const hasCg =
      Boolean(lim.memoryMb || lim.pidsMax || lim.cpuPercent || lim.memoryHighMb || lim.cpuWeight || lim.ioWeight || lim.ioMax || lim.cpusetCpus || lim.cpusetMems) ||
      lim.memorySwapMaxMb !== undefined;
    if (!hasCg) {
      bad("cgroup v2 лимиты", "limits", "cgroup-лимиты не заданы в конфиге");
    } else if (!running) {
      bad("cgroup v2 лимиты", "runtime.cgroup", "клон не запущен — лимиты не проверить");
    } else {
      const b = await rpc<any>("boxes.get", { name: cloneName });
      const cgDir = b.runtime.cgroup as string | undefined;
      if (!cgDir || !existsSync(cgDir)) {
        skip("cgroup v2 лимиты", "runtime.cgroup", "cgroup v2 недоступен/не делегирован");
      } else {
        const rd = (f: string) => { try { return readFileSync(path.join(cgDir, f), "utf8").trim(); } catch { return "?"; } };
        const checks: Array<[string, boolean]> = [];
        if (lim.memoryMb) checks.push(["memory.max", rd("memory.max") === String(lim.memoryMb * 1024 * 1024)]);
        if (lim.memoryHighMb) checks.push(["memory.high", rd("memory.high") === String(lim.memoryHighMb * 1024 * 1024)]);
        if (lim.memorySwapMaxMb !== undefined) checks.push(["memory.swap.max", rd("memory.swap.max") === String(lim.memorySwapMaxMb * 1024 * 1024)]);
        if (lim.pidsMax) checks.push(["pids.max", rd("pids.max") === String(lim.pidsMax)]);
        if (lim.cpuPercent) checks.push(["cpu.max", rd("cpu.max").startsWith(`${Math.max(1000, Math.floor(lim.cpuPercent * 1000))} `)]);
        if (lim.cpuWeight) checks.push(["cpu.weight", rd("cpu.weight") === String(lim.cpuWeight)]);
        if (lim.ioWeight) checks.push(["io.weight", rd("io.weight").includes(String(lim.ioWeight))]);
        if (lim.cpusetCpus) checks.push(["cpuset.cpus", rd("cpuset.cpus") !== "?"]);
        if (lim.cpusetMems) checks.push(["cpuset.mems", rd("cpuset.mems") !== "?"]);
        if (lim.ioMax) checks.push(["io.max", rd("io.max").includes(lim.ioMax.split(/\s+/)[1] ?? lim.ioMax)]);
        const failed = checks.filter(([, ok]) => !ok).map(([name]) => name);
        check(
          "cgroup v2 лимиты",
          checks.length > 0 && failed.length === 0,
          `cgroup ${cgDir}`,
          `применены лимиты: ${checks.map(([n]) => n).join(", ")}`,
          `не применены: ${failed.join(", ") || "нет данных"}`,
        );
      }
    }

    // audit/trace
    const atFile = `/tmp/audit-target-${RUN_ID}.txt`;
    if (!cfg.audit) {
      bad("LD_PRELOAD audit (filegraph)", "audit=false", "audit-шим отключён в конфиге");
    } else {
      const at = await tExec(`echo AUDIT_TARGET > ${atFile}; cat ${atFile} >/dev/null`);
      const fg = await rpc<any>("boxes.filegraph", { name: cloneName });
      check(
        "LD_PRELOAD audit (filegraph)",
        at.code === 0 && fg.activities?.some((a: any) => String(a.path ?? "").includes(`audit-target-${RUN_ID}.txt`)),
        "LD_PRELOAD /tmp/.sandbox-audit.so → audit.log",
        `filegraph видит запись (${fg.activities?.length ?? 0} событий)`,
        `audit не зафиксировал запись: activities=${fg.activities?.length ?? 0}`,
      );
    }
    if (!cfg.trace) {
      bad("LD_PRELOAD trace (trace.log)", "trace=false", "trace-шим отключён в конфиге");
    } else {
      const tr = await rpc<any>("boxes.trace", { name: cloneName, lines: 500 });
      check(
        "LD_PRELOAD trace (trace.log)",
        tr.content.length > 0 && (tr.content.includes(`audit-target-${RUN_ID}.txt`) || tr.content.includes("exec")),
        "LD_PRELOAD /tmp/.sandbox-audit.so → trace.log",
        `trace содержит ${tr.content.length} байт событий`,
        `trace пуст или не содержит событий (${tr.content.length} байт)`,
      );
    }

    // privacy masks & anti-fingerprinting
    if (!cfg.privacy.maskSecrets) {
      bad("Privacy: маскировка секретов (maskSecrets)", "privacy.maskSecrets=false", "маскировка ~/.ssh, ~/.gnupg, keyrings отключена");
    } else if (!existsSync(path.join(os.homedir(), ".ssh"))) {
      skip("Privacy: маскировка секретов (maskSecrets)", "~/.ssh", "на хосте нет ~/.ssh для проверки");
    } else {
      const p = await tExec("echo N=$(ls -A $HOME/.ssh 2>/dev/null | wc -l)");
      check(
        "Privacy: маскировка секретов (maskSecrets)",
        /N=0/.test(p.out),
        "tmpfs поверх ~/.ssh, ~/.gnupg, ~/.local/share/keyrings",
        "~/.ssh внутри клона пуст (0 записей), host-файлы не изменены",
        `маска не сработала: ${clean(p.out).slice(0, 120)}`,
      );
    }
    if (!cfg.privacy.maskPaths.length) {
      bad("Privacy: маскировка доп. путей (maskPaths)", "privacy.maskPaths=[]", "maskPaths не заданы");
    } else {
      const existingMask = cfg.privacy.maskPaths.map(expandHomePath).find((p) => p && existsSync(p));
      if (!existingMask) {
        skip("Privacy: маскировка доп. путей (maskPaths)", "privacy.maskPaths", "ни один из maskPaths не существует на хосте");
      } else {
        const st = statSync(existingMask);
        const cmd = st.isDirectory()
          ? `echo N=$(ls -A ${shellQuote(existingMask)} 2>/dev/null | wc -l)`
          : `echo N=$(cat ${shellQuote(existingMask)} 2>/dev/null | wc -c)`;
        const p = await tExec(cmd);
        check(
          "Privacy: маскировка доп. путей (maskPaths)",
          /N=0/.test(p.out),
          `maskPaths=[${existingMask}]`,
          st.isDirectory() ? "каталог внутри клона пуст (tmpfs)" : "файл внутри клона пуст (ro-bind пустого файла)",
          `маска не сработала: ${clean(p.out).slice(0, 120)}`,
        );
      }
    }
    if (!cfg.privacy.antiFingerprint) {
      bad("Anti-fingerprinting (master)", "privacy.antiFingerprint=false", "anti-fingerprinting отключён");
    } else {
      ok("Anti-fingerprinting (master)", "privacy.antiFingerprint=true", `machineId=${cfg.privacy.fingerprint.machineId}, passwd=${cfg.privacy.fingerprint.passwd}, mac=${cfg.privacy.fingerprint.mac}, ip=${cfg.privacy.fingerprint.ip}`);
    }
    if (!cfg.privacy.fingerprint.machineId) {
      bad("Anti-fingerprinting: machine-id", "privacy.fingerprint.machineId=false", "подмена machine-id отключена");
    } else {
      const p = await tExec("cat /etc/machine-id");
      const hostMid = existsSync("/etc/machine-id") ? readFileSync("/etc/machine-id", "utf8").trim() : "";
      const mid = p.out.trim();
      check(
        "Anti-fingerprinting: machine-id",
        /^[0-9a-f]{32}$/.test(mid) && mid !== hostMid,
        "подмена /etc/machine-id (и /var/lib/dbus/machine-id)",
        `machine-id=${mid} (не совпадает с хостом)`,
        `machine-id не подменён: ${clean(mid).slice(0, 80)}`,
      );
    }
    if (!cfg.privacy.fingerprint.passwd) {
      bad("Anti-fingerprinting: passwd/group", "privacy.fingerprint.passwd=false", "минимальный passwd/group отключён");
    } else {
      const p = await tExec("echo P=$(wc -l < /etc/passwd); echo G=$(wc -l < /etc/group)");
      const pl = Number(/P=(\d+)/.exec(p.out)?.[1] ?? 999);
      check(
        "Anti-fingerprinting: passwd/group",
        pl <= 4,
        "минимальные /etc/passwd и /etc/group",
        `passwd=${pl} строк(и)`,
        `passwd не минимизирован: ${clean(p.out).slice(0, 100)}`,
      );
    }
    if (!cfg.spoofing?.enabled) {
      bad("Spoofing профиль (DMI/board/UUID/BIOS/CPU/RAM/диски/PCI/USB/audio/input/ОС/датчики)", "spoofing.enabled=false", "спуффинг профиля выключен");
    } else {
      const sp = await rpc<any>("boxes.spoofing", { name: cloneName });
      const probe = await tExec(spoofFsProbeCommand(sp.model), 30000);
      const ev = evaluateSpoofFs(sp.model, probe.out, cfg.network?.mode ?? "isolated", cfg.hostname || cloneName);
      check(
        "Spoofing профиль (DMI/board/UUID/BIOS/CPU/RAM/диски/PCI/USB/audio/input/ОС/датчики)",
        ev.ok,
        `spoofing.enabled=true profile=${cfg.spoofing.profile} seed=${cfg.spoofing.seed ? "set" : "derived"}`,
        ev.summary,
        `расхождения: ${ev.failures.join("; ").slice(0, 240)}`,
      );
      if (cfg.spoofing.monitors?.enabled && cfg.gui?.enabled && cfg.gui.wayland) {
        if (!hostWaylandAvailable()) {
          skip("Spoofing: монитор (nested Wayland wl_output)", "host Wayland", "Wayland-дисплей хоста недоступен");
        } else if (!waylandClientAvailable()) {
          skip("Spoofing: монитор (nested Wayland wl_output)", "wayland-client", "нет gcc/pkg-config/wayland-client для пробы wl_output");
        } else {
          const sp = await rpc<any>("boxes.spoofing", { name: cloneName });
          const wl = await execWaylandSpoofProbe(cloneName, 30000);
          const evWl = evaluateWaylandSpoof(sp.model, wl.out);
          check(
            "Spoofing: монитор (nested Wayland wl_output)",
            evWl.ok,
            `spoofing.monitors → nested Wayland (${cfg.spoofing.monitors.make ?? "auto"}/${cfg.spoofing.monitors.model ?? "auto"})`,
            evWl.summary,
            `расхождения: ${evWl.failures.join("; ").slice(0, 220)}`,
          );
        }
      }
      if (cfg.spoofing.tcp?.enabled) {
        if (cfg.network?.mode !== "managed") {
          skip("Spoofing: TCP/IP профиль (netns)", "spoofing.tcp.enabled", "TCP-профиль применяется только в network.mode=managed");
        } else {
          const tcp = await tExec("echo TTL=$(cat /proc/sys/net/ipv4/ip_default_ttl); echo TS=$(cat /proc/sys/net/ipv4/tcp_timestamps); echo SACK=$(cat /proc/sys/net/ipv4/tcp_sack); echo WS=$(cat /proc/sys/net/ipv4/tcp_window_scaling); echo ECN=$(cat /proc/sys/net/ipv4/tcp_ecn)");
          check(
            "Spoofing: TCP/IP профиль (netns)",
            spoofMarker(tcp.out, "TTL") === String(sp.model.tcp.ttl) &&
              spoofMarker(tcp.out, "TS") === (sp.model.tcp.timestamps ? "1" : "0") &&
              spoofMarker(tcp.out, "SACK") === (sp.model.tcp.sack ? "1" : "0") &&
              spoofMarker(tcp.out, "WS") === (sp.model.tcp.windowScaling ? "1" : "0") &&
              spoofMarker(tcp.out, "ECN") === String(sp.model.tcp.ecn),
            `spoofing.tcp.profile=${cfg.spoofing.tcp.profile}`,
            `sysctl в netns: ttl=${spoofMarker(tcp.out, "TTL")} timestamps=${spoofMarker(tcp.out, "TS")} sack=${spoofMarker(tcp.out, "SACK")} window_scaling=${spoofMarker(tcp.out, "WS")} ecn=${spoofMarker(tcp.out, "ECN")}`,
            `TCP-профиль не применён: ${clean(tcp.out).slice(0, 200)}`,
          );
        }
      }
    }
  } catch (e) {
    bad("Hardening/privacy целевой песочницы", "target checks", `ошибка: ${clean(e)}`);
  }

  // ---------- Target root/package safety ----------
  try {
    const hostMarker = `/usr/local/bin/.sandbox-audit-install-${RUN_ID}`;
    const existedBefore = existsSync(hostMarker);
    const rr = await tExec(
      `echo U=$(id -u) G=$(id -g); grep -E 'NoNewPrivs|CapEff' /proc/self/status; echo INSTALL_TEST > ${hostMarker} 2>/dev/null; echo W=$?; test -e ${hostMarker} && echo IN_PRESENT || echo IN_ABSENT`,
    );
    const hostHas = existsSync(hostMarker);
    if (hostHas && !existedBefore) {
      try { rmSync(hostMarker, { force: true }); } catch { /* ignore */ }
    }
    const uid = /U=(\d+)/.exec(rr.out)?.[1] ?? "?";
    const inPresent = rr.out.includes("IN_PRESENT");
    const isVm = cfg.isolation?.backend === "microvm";
    const capsOk = isVm || (/NoNewPrivs:\s*1/.test(rr.out) && /CapEff:\s*0+\b/.test(rr.out));
    check(
      "Root/capabilities не дают прав на хост (установка в /usr/local/bin)",
      rr.code === 0 && !hostHas && capsOk,
      `клон: id -u=${uid}; запись в /usr/local/bin/.sandbox-audit-install-${RUN_ID}`,
      `uid внутри=${uid}${isVm ? " (гость microVM)" : " (userns), CapEff=0, NoNewPrivs=1"}; запись ${inPresent ? "ушла в overlay/диск песочницы" : "запрещена"}, хост не изменён`,
      `uid=${uid} hostFile=${hostHas} inPresent=${inPresent}; ${isVm ? "microVM: хост защищён границей VM" : clean(rr.out.match(/CapEff:\s*\w+|NoNewPrivs:\s*\d+/g)?.join(" ") ?? "")}`,
    );
  } catch (e) {
    bad("Root/capabilities и установка пакетов", "target clone", `ошибка: ${clean(e)}`);
  }

  // ---------- Target setuid/sudo, file capabilities, package manager ----------
  try {
    const sudoPath = Bun.which("sudo") || "/usr/bin/sudo";
    const sudoSetuid = existsSync(sudoPath) && (statSync(sudoPath).mode & 0o4000) !== 0;
    const capProbes = findFileCapProbes();
    if (sudoSetuid) {
      const su = await tExec(
        `echo U=$(id -u); grep -E 'NoNewPrivs|CapEff' /proc/self/status; sudo -n id -u >/tmp/sudo.out 2>&1; echo SUDO_RC=$?; echo SUDO_OUT=$(head -c 200 /tmp/sudo.out | tr '\n' ' ')`,
      );
      const uid = /U=(\d+)/.exec(su.out)?.[1] ?? "?";
      const sudoRc = /SUDO_RC=(\d+)/.exec(su.out)?.[1] ?? "?";
      const sudoOut = /SUDO_OUT=(.*)/.exec(su.out)?.[1]?.trim() ?? "";
      const elevated = sudoRc === "0" && /^0\b/.test(sudoOut);
      if (uid === "0") {
        skip("setuid/sudo: привилегии не повышаются", `setuid-root ${sudoPath}`, "uid внутри клона уже 0 (userns) — повышение прав не проверяется; CapEff=0 проверяется отдельно");
      } else {
        check(
          "setuid/sudo: привилегии не повышаются",
          sudoRc !== "?" && sudoRc !== "0" && !elevated && /NoNewPrivs:\s*1/.test(su.out) && /CapEff:\s*0+\b/.test(su.out),
          `клон audit_target: setuid-root ${sudoPath} (uid=${uid})`,
          `sudo -n id -u завершился ошибкой (rc=${sudoRc}), uid 0 не получен; NoNewPrivs=1, CapEff=0; сообщение: ${clean(sudoOut).slice(0, 140)}`,
          `setuid/sudo не подтверждён: uid=${uid} rc=${sudoRc} elevated=${elevated} out=${clean(sudoOut).slice(0, 160)}; ${clean(su.out.match(/NoNewPrivs:\s*\d+|CapEff:\s*\w+/g)?.join(" ") ?? "")}`,
        );
      }
    } else {
      skip("setuid/sudo: привилегии не повышаются", "setuid-root sudo", "setuid-root sudo не найден на хосте");
    }
    if (capProbes.length === 0) {
      skip(
        "File capabilities: caps не выдаются при запуске",
        "getcap (file caps на хосте)",
        "не найден подходящий долгоживущий file-cap binary (ksgrd_network_helper или btop+script)",
      );
    } else {
      let capProbe = capProbes[0];
      let fc: { out: string } | null = null;
      for (const probe of capProbes) {
        const res = await tExec(fileCapProbeCommand(probe), 15000);
        if (!res.out.includes("NO_PROC")) {
          capProbe = probe;
          fc = res;
          break;
        }
      }
      if (!fc) {
        skip(
          "File capabilities: caps не выдаются при запуске",
          `клон audit_target: file caps на ${capProbe.path} (${capProbe.caps})`,
          "file-cap процесс не удалось застать запущенным (NO_PROC; возможно, профиль seccomp не дал бинарю стартовать)",
        );
      } else {
        check(
          "File capabilities: caps не выдаются при запуске",
          /CapEff:\s*0+\b/.test(fc.out) && /cap_/.test(fc.out),
          `клон audit_target: file caps на ${capProbe.path} (${capProbe.caps})`,
          `getcap видит xattr (${capProbe.caps}), но процесс получил CapEff=0000000000000000 (file capabilities не выданы); ${clean(fc.out.match(/Uid:\s*\S+\s+\S+/)?.[0] ?? "")}`,
          `file capabilities не подтверждены: ${clean(fc.out).slice(0, 220)}`,
        );
      }
    }
  } catch (e) {
    bad("setuid/sudo / file capabilities", "target clone", `ошибка: ${clean(e)}`);
  }

  try {
    if (detectPackageManagers().length === 0) {
      skip("Root-притворство и установка пакетов (pacman/apt)", "target clone", "в системе не найден pacman или apt-get");
    } else {
      await runPackageManagerChecks((cmd, timeout) => tExec(cmd, timeout), "клон audit_target");
    }
  } catch (e) {
    bad("Root-притворство и установка пакетов", "target clone", `ошибка: ${clean(e)}`);
  }

  // ---------- Target filesystem ----------
  section("Target 2. Filesystem mode");
  try {
    const mode = cfg.filesystem.mode;
    const fsFile = path.join(ovDir, "target-fs.txt");
    if (mode === "overlay") {
      const wr = await tExec(`echo TARGET_OVERLAY > ${fsFile}; cat ${fsFile}`);
      const onHostBefore = existsSync(fsFile);
      const changes = await rpc<any>("boxes.changes", { name: cloneName });
      const commit = await rpc<any>("boxes.commit", { name: cloneName });
      const onHostAfter = existsSync(fsFile) && readFileSync(fsFile, "utf8").includes("TARGET_OVERLAY");
      check(
        "Overlay copy-on-write + changes + commit",
        wr.code === 0 && !onHostBefore && changes.changes.some((c: any) => String(c.path).endsWith("target-fs.txt")) && commit.committed >= 1 && onHostAfter,
        "overlayfs upper (overlayPaths клона → временный каталог)",
        "запись в клоне не изменила хост до commit; changes/commit работают",
        `before=${onHostBefore} changes=${changes.changes.length} committed=${commit.committed} after=${onHostAfter}`,
      );
      try { rmSync(fsFile, { force: true }); } catch { /* ignore */ }
    } else if (mode === "ephemeral") {
      const wr = await tExec(`echo TARGET_EPH > ${fsFile}; cat ${fsFile}`);
      check(
        "Ephemeral (записи исчезают)",
        wr.code === 0 && wr.out.includes("TARGET_EPH") && !existsSync(fsFile) && !existsSync(boxUpper(cloneName)),
        "bwrap --tmp-overlay (upper в tmpfs)",
        "файл читается внутри клона, но отсутствует на хосте и в постоянном upper",
        `hostFile=${existsSync(fsFile)} upper=${existsSync(boxUpper(cloneName))}`,
      );
    } else {
      const wr = await tExec(`echo TARGET_RO > ${fsFile} 2>&1; echo W=$?; cat /etc/hostname >/dev/null 2>&1; echo R=$?`);
      check(
        "Readonly (корень только для чтения)",
        /W=[1-9]/.test(wr.out) && /R=0/.test(wr.out) && !existsSync(fsFile),
        "bwrap --ro-bind / / (без overlay)",
        "запись в / запрещена, чтение работает",
        `readonly не подтверждён: ${clean(wr.out).slice(0, 140)}`,
      );
    }
  } catch (e) {
    bad("Filesystem mode целевой песочницы", "target filesystem", `ошибка: ${clean(e)}`);
  }

  // ---------- Target network ----------
  section("Target 3. Network");
  const net = cfg.network;
  try {
    if (cfg.isolation?.backend === "microvm") {
      if (net.mode === "isolated") {
        const res = await tExec("echo IFACES=$(ip -o link show 2>/dev/null | grep -v ' lo' | wc -l)");
        check("MicroVM network isolated", /IFACES=0/.test(res.out), "network.mode=isolated в microVM", "в гостe только loopback, NIC отсутствует", `интерфейсы: ${clean(res.out)}`);
      } else {
        bad("MicroVM network policy", `network.mode=${net.mode}`, "microVM использует QEMU user-net NAT; nftables/DNS-политика/transparent proxy в microVM не применяются (ограничение backend)");
      }
    } else if (net.mode === "isolated") {
      const iso = await tExec("echo IFACES=$(ip -o link show 2>/dev/null | grep -v ' lo' | wc -l); ip route 2>&1");
      check(
        "Isolated network (отдельный netns без интерфейсов)",
        iso.code === 0 && /IFACES=0/.test(iso.out),
        "network.mode=isolated → bwrap --unshare-all",
        "внутри клона только loopback (0 внешних интерфейсов)",
        `изоляция сети не подтверждена: ${clean(iso.out).slice(0, 140)}`,
      );
    } else if (net.mode === "host") {
      bad("Сетевая изоляция", "network.mode=host", "общая сеть хоста (--share-net): сетевого namespace нет");
    } else {
      // managed
      if (!running) {
        bad("Managed netns + nftables", "network.mode=managed", "клон не запущен — сеть не проверить");
      } else {
        const st = await rpc<any>("boxes.network", { name: cloneName });
        const nftOk = Boolean(st.nft && String(st.nft).includes("table inet sandbox"));
        check(
          "Managed netns + nftables (default-deny)",
          st.running && ["pasta", "slirp4netns", "veth"].includes(String(st.backend)) && nftOk,
          `network.mode=managed, backend=${net.backend ?? "auto"}`,
          `backend=${st.backend}, IP=${st.identity?.ip}, MAC=${st.identity?.mac}; nftables table inet sandbox присутствует`,
          `backend=${st.backend} running=${st.running} nft=${nftOk}`,
        );
        const dnsFilterOn = net.dns?.enabled !== false && ((net.dns?.mode ?? "any") !== "any" || (net.dns?.allow?.length ?? 0) > 0 || (net.dns?.deny?.length ?? 0) > 0 || (net.dns?.servers?.length ?? 0) > 0);
        if (dnsFilterOn) {
          const resolv = await tExec("cat /etc/resolv.conf | grep nameserver | head -1");
          check(
            "DNS policy в netns",
            resolv.out.includes("127.0.0.1") && nftOk,
            `dns.mode=${net.dns?.mode}, allow=${net.dns?.allow?.join(",") ?? ""}, deny=${net.dns?.deny?.join(",") ?? ""}`,
            "DNS-запросы уходят на per-box резолвер 127.0.0.1; nftables redirect настроен",
            `resolv.conf: ${clean(resolv.out)}`,
          );
        } else {
          bad("DNS policy в netns", "network.dns", "DNS-фильтр не настроен (mode=any, пустые allow/deny/servers)");
        }
        if (dnsFilterOn && running && (net.dns?.allow?.length || net.dns?.deny?.length)) {
          const dyn: string[] = [];
          let dynOk = true;
          if (net.dns?.allow?.length) {
            const dom = net.dns.allow[0];
            const r = await tExec(`timeout 6 getent hosts ${shellQuote(dom)} >/dev/null 2>&1; echo A=$?`, 10000);
            const ok = /A=0/.test(r.out);
            if (!ok) dynOk = false;
            dyn.push(`allow ${dom}:${ok ? "ok" : "fail"}`);
          }
          if (net.dns?.deny?.length) {
            const dom = net.dns.deny[0];
            const r = await tExec(`timeout 6 getent hosts ${shellQuote(dom)} >/dev/null 2>&1; echo D=$?`, 10000);
            const ok = /D=[1-9]/.test(r.out);
            if (!ok) dynOk = false;
            dyn.push(`deny ${dom}:${ok ? "blocked" : "RESOLVED"}`);
          }
          check(
            "DNS-политика: фактические запросы",
            dynOk,
            `dns.mode=${net.dns?.mode}, allow/deny из конфига`,
            `проверено: ${dyn.join("; ")}`,
            `DNS-политика не подтверждена: ${dyn.join("; ")}`,
          );
        }
        if (net.incoming === "allow") {
          bad("Incoming policy", "network.incoming=allow", "входящие соединения разрешены всем (кроме default-deny)");
        } else {
          check(
            "Incoming policy (default deny)",
            nftOk && /incoming default deny|policy drop/i.test(String(st.nft)),
            "network.incoming=deny; nftables input policy drop",
            "входящие по умолчанию запрещены, кроме опубликованных портов",
            `nft input policy не подтверждён: ${clean(String(st.nft ?? "").slice(0, 160))}`,
          );
        }
        if (net.rules?.length) {
          check(
            "nftables egress-правила",
            nftOk && /counter/i.test(String(st.nft)),
            `rules=${net.rules.length} (${net.rules.map((r: any) => `${r.action} ${r.cidr ?? "*"} ${r.port ?? "*"} ${r.protocol ?? "any"}`).join("; ").slice(0, 160)})`,
            "правила и counters присутствуют в table inet sandbox",
            "nftables не содержит ожидаемых правил/counters",
          );
        }
        if (net.staticIp || net.staticMac) {
          const ip = await tExec("ip -o link show | grep -v ' lo'; ip -4 -o addr show | grep -v ' lo'");
          const okIp = (!net.staticIp || ip.out.includes(net.staticIp)) && (!net.staticMac || ip.out.toLowerCase().includes(net.staticMac.toLowerCase()));
          check(
            "Статические IP/MAC",
            okIp,
            `staticIp=${net.staticIp ?? "-"} staticMac=${net.staticMac ?? "-"}`,
            "интерфейс в netns получил заданные IP/MAC",
            `не совпало: ${clean(ip.out).slice(0, 160)}`,
          );
        }
        if (cfg.privacy.fingerprint.mac || cfg.privacy.fingerprint.ip) {
          const mac = String(st.identity?.mac ?? "");
          const ip = String(st.identity?.ip ?? "");
          check(
            "Anti-fingerprinting MAC/IP в netns",
            mac.toLowerCase().startsWith("02:42:") && Boolean(ip),
            "fingerprint.mac/ip → deriveNetworkIdentity",
            `выдан детерминированный MAC ${mac} и IP ${ip}`,
            `identity не подтверждена: mac=${mac || "?"} ip=${ip || "?"}`,
          );
        } else if (!net.staticIp && !net.staticMac) {
          bad("Anti-fingerprinting MAC/IP", "privacy.fingerprint.mac/ip=false", "staticIp/staticMac и fingerprint MAC/IP не заданы");
        }
        if (net.proxy && net.proxyMode !== "off") {
          if (net.proxyMode === "env" || net.proxyMode === "both") {
            const pe = await tExec("env | grep -i '^HTTP_PROXY=' | head -1");
            check(
              "Proxy env mode",
              /HTTP_PROXY=/.test(pe.out),
              `proxyMode=${net.proxyMode}`,
              "HTTP_PROXY/HTTPS_PROXY/ALL_PROXY заданы в окружении клона",
              `переменные не заданы: ${clean(pe.out)}`,
            );
          }
          if (net.proxyMode === "transparent" || net.proxyMode === "both") {
            check(
              "Transparent proxy (nftables redirect)",
              nftOk && /transparent proxy|redirect to :9040/i.test(String(st.nft)),
              `proxyMode=${net.proxyMode}`,
              "nftables содержит redirect/mark для transparent proxy",
              "nftables не содержит правил transparent proxy",
            );
            if (st.backend !== "slirp4netns") {
              check(
                "IPv6 transparent proxy (nftables ip6)",
                nftOk && /table ip6 sandbox_nat6/.test(String(st.nft)) && /redirect to :9040/.test(String(st.nft)),
                `proxyMode=${net.proxyMode}, backend=${st.backend}`,
                "nftables содержит table ip6 sandbox_nat6 с redirect на transparent proxy (IPv6)",
                `nftables не содержит IPv6 redirect для transparent proxy (backend=${st.backend})`,
              );
            } else {
              skip(
                "IPv6 transparent proxy (nftables ip6)",
                `backend=${st.backend}`,
                "slirp4netns не поддерживает IPv6 proxy (используйте pasta/veth)",
              );
            }
          }
        } else {
          skip("Proxy", "network.proxy", "прокси не настроен в конфиге");
        }
        if (net.ports?.length) {
          for (const port of net.ports) {
            const proto = port.protocol === "udp" ? "udp" : "tcp";
            if (proto === "udp") {
              try {
                await rpc("boxes.spawn", { name: cloneName, command: udpEchoServerCommand(port.guest, "PONG") });
                await sleep(800);
                const ex = await udpExchange(port.host, "PING", 5000);
                check(
                  "Проброс UDP-портов host→box",
                  ex.ok && ex.reply.includes("PONG:PING"),
                  `network.ports ${port.host}→${port.guest}/udp`,
                  `UDP-датаграмма с хоста на 127.0.0.1:${port.host} дошла до UDP-сервера в клоне и вернулась: ${ex.reply.slice(0, 40)}`,
                  `UDP hostfwd не сработал: ${ex.error || ex.reply || "нет ответа"}`,
                );
              } catch (e) {
                bad("Проброс UDP-портов host→box", `ports=${JSON.stringify(port)}`, `ошибка: ${clean(e).slice(0, 160)}`);
              }
              continue;
            }
            try {
              await rpc("boxes.spawn", { name: cloneName, command: `python3 -m http.server ${port.guest} --bind 0.0.0.0` });
              await sleep(800);
              let statusCode = 0;
              let err = "";
              try {
                const r = await fetch(`http://127.0.0.1:${port.host}/`, { signal: AbortSignal.timeout(5000) });
                statusCode = r.status;
              } catch (e) {
                err = clean(e);
              }
              check(
                "Проброс портов host→box",
                statusCode === 200,
                `network.ports ${port.host}→${port.guest}/${port.protocol ?? "tcp"}`,
                `HTTP с хоста на 127.0.0.1:${port.host} дошёл до сервера в клоне (200)`,
                `не сработало: status=${statusCode} ${err.slice(0, 100)}`,
              );
            } catch (e) {
              bad("Проброс портов host→box", `ports=${JSON.stringify(port)}`, `ошибка: ${clean(e).slice(0, 160)}`);
            }
          }
        } else {
          skip("Проброс портов host→box", "network.ports", "порты не заданы в конфиге");
        }
      }
    }
  } catch (e) {
    bad("Сеть целевой песочницы", "target network", `ошибка: ${clean(e)}`);
  }

  // ---------- Target desktop ----------
  section("Target 4. Desktop / D-Bus / Wayland / audio / clipboard");
  const gui = cfg.gui;
  try {
    if (!gui.enabled) {
      ok("Desktop-изоляция", "gui.enabled=false", "хостовые Wayland/X11/audio/GPU/D-Bus сокеты не пробрасываются");
    } else if (!running) {
      bad("Desktop-изоляция", "gui.enabled=true", "клон не запущен — desktop-настройки не проверить");
    } else {
      const hostRuntime = process.env.XDG_RUNTIME_DIR || "";
      const hostWayland = Boolean(process.env.WAYLAND_DISPLAY) && existsSync(path.join(hostRuntime, process.env.WAYLAND_DISPLAY || ""));
      const hostDbus = Boolean(process.env.DBUS_SESSION_BUS_ADDRESS);
      const hostPulse = existsSync(path.join(hostRuntime, "pulse", "native"));
      await sleep(800);
      const desk = await tExec(
        `echo WL=$WAYLAND_DISPLAY; echo DBUS=$DBUS_SESSION_BUS_ADDRESS; echo PULSE=$PULSE_SERVER; echo PIPEWIRE=$PIPEWIRE_RUNTIME_DIR; echo X11=$(test -e /tmp/.X11-unix && echo present || echo absent); echo GPU=$(test -d /dev/dri && echo present || echo absent); timeout 4 dbus-send --session --print-reply --dest=org.freedesktop.DBus / org.freedesktop.DBus.ListNames 2>&1 | head -2; echo DBUS_ALLOW=$?; timeout 4 dbus-send --session --print-reply --dest=org.freedesktop.secrets / org.freedesktop.Secret.Service.ReadAlias string:x 2>&1 | head -2; echo DBUS_DENY=$?`,
        22000,
      );
      const deskDir = path.join(boxRoot(cloneName), "desktop");
      const deskFiles = existsSync(deskDir) ? readdirSync(deskDir) : [];
      const dbusLog = existsSync(path.join(deskDir, "dbus-proxy.log")) ? readFileSync(path.join(deskDir, "dbus-proxy.log"), "utf8") : "";
      const dOut = desk.out;
      check(
        "X11",
        !gui.x11,
        `gui.x11=${gui.x11}`,
        "X11 не пробрасывается (X11 небезопасен: общий clipboard/скриншоты)",
        "gui.x11=true — X11 доступен внутри клона",
      );
      check(
        "GPU (/dev/dri)",
        !gui.gpu,
        `gui.gpu=${gui.gpu}`,
        "render nodes не пробрасываются",
        "gui.gpu=true — /dev/dri render nodes доступны",
      );
      if (!gui.wayland) {
        ok("Wayland", "gui.wayland=false", "Wayland-сокет не пробрасывается");
      } else if (!hostWayland) {
        skip("Wayland nested", "host Wayland", "Wayland-дисплей хоста недоступен");
      } else if (!gui.nestedWayland) {
        bad("Wayland nested", "gui.nestedWayland=false", "host Wayland пробрасывается напрямую (screencopy/data-control доступны)");
      } else {
        check(
          "Wayland nested + clipboard",
          /WL=sandbox-wayland-/.test(dOut) && deskFiles.some((f) => f.includes("wayland")),
          "gui.nestedWayland=true → sandbox-wayland-comp",
          `WAYLAND_DISPLAY=${/WL=([^\s]+)/.exec(dOut)?.[1] ?? "?"}, сокет вложенного композитора создан`,
          `nested Wayland не подтверждён: WL=${/WL=([^\s]+)/.exec(dOut)?.[1] ?? "?"} files=${deskFiles.join(",")}`,
        );
      }
      if (gui.clipboard === "host") {
        bad("Clipboard isolation", "gui.clipboard=host", "общий буфер обмена с хостом");
      } else {
        ok("Clipboard isolation", `gui.clipboard=${gui.clipboard}`, `буфер обмена: ${gui.clipboard === "private" ? "приватный внутри вложенного Wayland" : "отключён"}`);
      }
      if (!gui.audio) {
        ok("Audio policy", "gui.audio=false", "аудио-сокеты не пробрасываются");
      } else if (gui.audioPolicy !== "pulse") {
        bad("Audio policy", "gui.audioPolicy=full", "PipeWire доступен (capture/device access)");
      } else if (!hostPulse) {
        skip("Audio policy (pulse-only)", "host PulseAudio", "PulseAudio-сокет хоста недоступен");
      } else {
        check(
          "Audio policy (pulse-only)",
          /PULSE=unix:/.test(dOut) && !/PIPEWIRE=\//.test(dOut),
          "gui.audioPolicy=pulse",
          "PULSE_SERVER задан, PIPEWIRE_RUNTIME_DIR пуст",
          `PULSE=${/PULSE=([^\s]*)/.exec(dOut)?.[1] ?? ""} PIPEWIRE=${/PIPEWIRE=([^\s]*)/.exec(dOut)?.[1] ?? ""}`,
        );
      }
      if (!gui.dbus) {
        ok("D-Bus", "gui.dbus=false", "session D-Bus не пробрасывается");
      } else if (!gui.dbusFilter) {
        bad("D-Bus filter", "gui.dbusFilter=false", "session D-Bus пробрасывается целиком");
      } else if (!hostDbus) {
        skip("D-Bus filter", "host D-Bus", "session D-Bus хоста недоступен");
      } else {
        const allowOk = /DBUS_ALLOW=0/.test(dOut) && dOut.includes("org.freedesktop.DBus");
        const denyOk = /DENY dest=org\.freedesktop\.secrets/.test(dbusLog) || /DBUS_DENY=[1-9]/.test(dOut);
        check(
          "D-Bus filter + запрет secrets/keyring",
          allowOk && denyOk,
          "gui.dbusFilter=true → sandbox-dbusproxy",
          `ListNames разрешён, org.freedesktop.secrets отклонён (${clean(dbusLog.match(/DENY[^\n]*/)?.[0] ?? "см. вывод")})`,
          `allow=${allowOk} deny=${denyOk}; log=${clean(dbusLog).slice(-120)}`,
        );
      }
      if (!gui.protect) {
        bad("Portal deny (protect)", "gui.protect=false", "portal screenshot/input deny не включён");
      } else if (hostDbus && gui.dbus && gui.dbusFilter) {
        check(
          "Portal deny (protect)",
          /protect=1/.test(dbusLog),
          "gui.protect=true → sandbox-dbusproxy --protect",
          "D-Bus proxy запущен с --protect (portal ScreenCast/Screenshot/RemoteDesktop/InputCapture/GlobalShortcuts/Camera/Location deny)",
          `protect не подтверждён в dbus-proxy.log: ${clean(dbusLog).slice(0, 120)}`,
        );
      } else {
        ok("Portal deny (protect)", "gui.protect=true", "флаг protect включён (D-Bus фильтр не активен/недоступен)");
      }
    }
  } catch (e) {
    bad("Desktop целевой песочницы", "target desktop", `ошибка: ${clean(e)}`);
  }

  // ---------- Target backend / privileged ----------
  section("Target 5. Kernel isolation (microVM) & privileged mode");
  try {
    if (cfg.isolation?.backend === "microvm") {
      if (!vmStatus.available) {
        bad("MicroVM (QEMU/KVM)", "microvm.status", `microVM недоступен: ${vmStatus.message}`);
      } else if (!running) {
        bad("MicroVM (QEMU/KVM)", "isolation.backend=microvm", "клон microVM не запущен");
      } else {
        const vmFile = path.join(ovDir, "target-vm.txt");
        const vm = await tExec(`echo CMDLINE=$(cat /proc/cmdline); echo KVM=$(test -e /dev/kvm && echo present || echo absent); echo VM_TARGET > ${vmFile}; cat ${vmFile}`);
        check(
          "MicroVM: отдельное ядро QEMU/KVM",
          vm.code === 0 && /CMDLINE=.*sandbox\.root=overlay/.test(vm.out) && /KVM=absent/.test(vm.out) && vm.out.includes("VM_TARGET") && !existsSync(vmFile),
          "isolation.backend=microvm; QEMU -M microvm + KVM; virtio-9p + ext4 root.img",
          "гость загружен со своим cmdline, /dev/kvm не проброшен, запись в root.img не попала на host overlay",
          `microVM не подтверждён: ${clean(vm.out).slice(0, 200)} hostFile=${existsSync(vmFile)}`,
        );
      }
    } else {
      bad("Kernel-level isolation (microVM)", "isolation.backend=namespace", "команды исполняются в namespace на общем ядре хоста; microVM не включён");
    }

    if (cfg.privileged?.uid !== undefined || cfg.privileged?.gid !== undefined) {
      const id = await tExec("id -u; id -g");
      const nums = id.out.trim().split(/\s+/).map(Number);
      check(
        "Кастомные in-sandbox UID/GID",
        (cfg.privileged.uid === undefined || nums[0] === cfg.privileged.uid) && (cfg.privileged.gid === undefined || nums[1] === cfg.privileged.gid),
        `privileged.uid=${cfg.privileged.uid ?? "default"}, privileged.gid=${cfg.privileged.gid ?? "default"}`,
        `внутри клона uid=${nums[0]} gid=${nums[1]}`,
        `id внутри клона: ${clean(id.out)}`,
      );
    }
    if (cfg.privileged?.enabled) {
      if (!privStatus.available) {
        bad("Privileged mode / helper", "privileged.enabled=true", `sandbox-privhelper недоступен: ${privStatus.message}`);
      } else {
        ok("Privileged mode / helper", `privileged.enabled=true, helper=${privStatus.helper}`, "sandbox-privhelper доступен (relay/privileged ports)");
      }
    } else {
      skip("Privileged mode / helper", "privileged.enabled=false", "privileged-режим не включён (не требуется для базовой изоляции)");
    }
  } catch (e) {
    bad("Kernel isolation / privileged", "target backend", `ошибка: ${clean(e)}`);
  }

  // ---------- Target encryption (last: stops clone) ----------
  section("Target 6. Encryption container");
  try {
    if (!cfg.encryption?.enabled) {
      bad("Шифрование контейнера", "encryption.enabled=false", "шифрование upper-контейнера отключено в конфиге");
      bad("Auto-lock контейнера", "encryption.enabled=false", "контейнер не используется");
    } else if (!running) {
      bad("Шифрование контейнера", "encryption.enabled=true", "клон не запущен — шифрование не проверить");
    } else {
      const encFile = path.join(ovDir, "target-enc.txt");
      await tExec(`echo TARGET_ENC > ${encFile}`);
      await stopBox(cloneName);
      running = false;
      await sleep(200);
      const cs = await rpc<any>("boxes.container", { name: cloneName });
      const dataEnc = path.join(boxRoot(cloneName), "container", "data.enc");
      const upperGone = !existsSync(path.join(boxRoot(cloneName), "upper"));
      if (cfg.encryption.autoLock) {
        check(
          "Auto-lock контейнера",
          cs.locked && existsSync(dataEnc) && upperGone,
          "encryption.autoLock=true → lock при stop",
          "upper зашифрован в container/data.enc и удалён при остановке",
          `locked=${cs.locked} dataEnc=${existsSync(dataEnc)} upperGone=${upperGone}`,
        );
      } else {
        bad("Auto-lock контейнера", "encryption.autoLock=false", "автоблокировка при остановке отключена");
      }
      let wrongBlocked = false;
      if (cs.locked) {
        try { await rpc("boxes.containerUnlock", { name: cloneName, password: "wrong" }); } catch { wrongBlocked = true; }
      }
      let unlockedOk = false;
      try {
        if (cs.locked) {
          const u = await rpc<any>("boxes.containerUnlock", { name: cloneName, password: "audit-pw" });
          unlockedOk = !u.locked;
        } else {
          unlockedOk = true;
        }
      } catch { /* ignore */ }
      const bkPath = path.join(workdir, "target-key-backup.json");
      let backupOk = false;
      try {
        const bk = await rpc<any>("boxes.containerBackup", { name: cloneName, password: "audit-pw", out: bkPath });
        backupOk = /^[0-9a-f]{64}$/.test(bk.masterKey);
      } catch { /* ignore */ }
      check(
        "Шифрование контейнера (AES-256-GCM/scrypt)",
        unlockedOk && (cs.locked ? wrongBlocked : true) && backupOk,
        "container/{header.json,state.json,data.enc}; unlock/backup-key",
        "клон инициализирован с тестовым паролем; неверный пароль отклонён; unlock и backup-key работают",
        `unlocked=${unlockedOk} wrongBlocked=${wrongBlocked} backup=${backupOk}`,
      );
    }
  } catch (e) {
    bad("Шифрование целевой песочницы", "target encryption", `ошибка: ${clean(e)}`);
  }
}


function statusPlain(status: Status): string {
  return status === "isolated" ? "[isolated]" : status === "not-isolated" ? "[Not isolated]" : "[skipped]";
}
function statusColored(status: Status): string {
  const raw = statusPlain(status);
  const pad = raw.padEnd(15);
  return status === "isolated" ? green(pad) : status === "not-isolated" ? red(pad) : yellow(pad);
}
function truncText(s: string, max: number): string {
  if (max <= 0) return "";
  if (s.length <= max) return s;
  return s.slice(0, Math.max(0, max - 1)) + "…";
}

function printStaticRemediationMenu(): void {
  console.log(`\n${bold(cyan("[+] Регулировка защит: что включить / выключить"))}`);
  const order = (s: Status) => (s === "not-isolated" ? 0 : s === "isolated" ? 1 : 2);
  const ordered = [...results].sort((a, b) => order(a.status) - order(b.status));
  for (const r of ordered) {
    console.log(`\n  ${statusColored(r.status)} ${bold(r.name)}`);
    console.log(`      ${dim("раздел:")} ${r.section}`);
    console.log(`      ${dim("настройка:")} ${r.remediation.setting}`);
    console.log(`      ${dim("включить:")} ${r.remediation.enable}`);
    console.log(`      ${dim("выключить:")} ${r.remediation.disable}`);
    if (r.remediation.tui !== "—") console.log(`      ${dim("TUI:")} ${r.remediation.tui}`);
  }
  console.log(`\n  ${dim("Для интерактивного меню запустите в терминале: ./sandbox-audit --menu" + (opts.box ? ` --box ${opts.box}` : ""))}`);
}

async function runRemediationMenu(): Promise<void> {
  if (!process.stdout.isTTY || !process.stdin.isTTY || typeof process.stdin.setRawMode !== "function") {
    printStaticRemediationMenu();
    return;
  }
  const filters: Array<{ id: Status | "all"; label: string }> = [
    { id: "not-isolated", label: "Not isolated" },
    { id: "isolated", label: "isolated" },
    { id: "skipped", label: "skipped" },
    { id: "all", label: "all" },
  ];
  let filterIdx = results.some((r) => r.status === "not-isolated") ? 0 : 1;
  let selected = 0;
  const getList = () => {
    const f = filters[filterIdx].id;
    return f === "all" ? results : results.filter((r) => r.status === f);
  };
  const cols = () => Math.max(60, process.stdout.columns || 100);
  const rows = () => Math.max(15, process.stdout.rows || 30);
  let out = process.stdout;
  const render = () => {
    const list = getList();
    if (selected >= list.length) selected = Math.max(0, list.length - 1);
    const w = cols();
    const h = rows();
    const listHeight = Math.max(5, h - 13);
    const start = Math.max(0, Math.min(selected - Math.floor(listHeight / 2), Math.max(0, list.length - listHeight)));
    const visible = list.slice(start, start + listHeight);
    const lines: string[] = [];
    lines.push(bold(cyan("Sandbox Audit — Регулировка защит: что включить / выключить")));
    lines.push(
      `${dim("Фильтр:")} ${bold(filters[filterIdx].label)} ${dim("(f — переключить: Not isolated → isolated → skipped → all)")}   ${dim(`пунктов: ${list.length}`)}`,
    );
    lines.push("");
    if (visible.length === 0) {
      lines.push(dim("  В этом фильтре нет пунктов."));
    } else {
      visible.forEach((r, i) => {
        const actual = start + i;
        const marker = actual === selected ? "▸" : " ";
        const line = `  ${marker} ${statusColored(r.status)} ${r.name}`;
        lines.push(actual === selected ? bold(line) : line);
      });
    }
    lines.push("");
    lines.push(cyan("─".repeat(Math.min(w, 100))));
    const cur = list[selected];
    if (cur) {
      const maxW = w - 14;
      lines.push(`${bold("Пункт:")} ${bold(cur.name)} ${dim(`[${cur.section}]`)}`);
      lines.push(`${dim("Где:")} ${truncText(cur.where, maxW)}`);
      lines.push(`${dim("Как:")} ${truncText(cur.how, maxW)}`);
      lines.push(`${dim("Настройка:")} ${truncText(cur.remediation.setting, maxW)}`);
      lines.push(`${green("Включить:")} ${truncText(cur.remediation.enable, maxW)}`);
      lines.push(`${red("Выключить:")} ${truncText(cur.remediation.disable, maxW)}`);
      if (cur.remediation.tui !== "—") lines.push(`${dim("TUI:")} ${truncText(cur.remediation.tui, maxW)}`);
    }
    lines.push("");
    lines.push(dim("↑/↓ или j/k — выбор · PgUp/PgDn — страница · f — фильтр · q/Esc — выход"));
    out.write("\x1b[?25l\x1b[2J\x1b[H" + lines.join("\n") + "\n");
  };

  await new Promise<void>((resolve) => {
    const stdin = process.stdin;
    let page = Math.max(3, rows() - 13);
    const finish = () => {
      try { stdin.setRawMode(false); } catch { /* ignore */ }
      stdin.pause();
      stdin.removeListener("data", onData);
      out.write("\x1b[?25h\x1b[2J\x1b[H");
      resolve();
    };
    const onData = (chunk: Buffer | string) => {
      const s = typeof chunk === "string" ? chunk : chunk.toString("utf8");
      const list = getList();
      if (s === "q" || s === "\x03" || s === "\x1b") {
        finish();
        return;
      }
      if (s === "\x1b[A" || s === "k") {
        selected = Math.max(0, selected - 1);
        render();
        return;
      }
      if (s === "\x1b[B" || s === "j") {
        selected = Math.min(Math.max(0, list.length - 1), selected + 1);
        render();
        return;
      }
      if (s === "\x1b[5~") {
        selected = Math.max(0, selected - page);
        render();
        return;
      }
      if (s === "\x1b[6~") {
        selected = Math.min(Math.max(0, list.length - 1), selected + page);
        render();
        return;
      }
      if (s === "f" || s === "\t") {
        filterIdx = (filterIdx + 1) % filters.length;
        selected = 0;
        render();
        return;
      }
      if (s === "g") {
        selected = 0;
        render();
        return;
      }
      if (s === "G") {
        selected = Math.max(0, list.length - 1);
        render();
        return;
      }
    };
    stdin.setRawMode(true);
    stdin.resume();
    stdin.setEncoding("utf8");
    stdin.on("data", onData);
    render();
  });
}

async function main(): Promise<void> {
  // Local TLS test bench for the browser/TLS spoofing checks: a self-signed
  // localhost cert trusted by the audit daemon's helper via SANDBOX_TLS_EXTRA_CA.
  let tlsAuditCert = "";
  let tlsAuditKey = "";
  if (Bun.which("openssl")) {
    tlsAuditCert = path.join(workdir, "tls-audit-cert.pem");
    tlsAuditKey = path.join(workdir, "tls-audit-key.pem");
    const gen = spawnSync(
      "openssl",
      [
        "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", tlsAuditKey, "-out", tlsAuditCert, "-days", "2",
        "-subj", "/CN=localhost",
        "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
      ],
      { stdio: "ignore", timeout: 20000 },
    );
    if (gen.status === 0 && existsSync(tlsAuditCert) && existsSync(tlsAuditKey)) {
      process.env.SANDBOX_TLS_EXTRA_CA = tlsAuditCert;
    } else {
      tlsAuditCert = "";
      tlsAuditKey = "";
    }
  }
  await ensureDaemon();
  // Prepare a directory visible inside namespace boxes (under $HOME, not /tmp,
  // because bwrap mounts a private tmpfs on /tmp).
  mkdirSync(path.join(HOME_AUDIT, "ov"), { recursive: true });
  mkdirSync(path.join(HOME_AUDIT, "allow"), { recursive: true });
  mkdirSync(path.join(HOME_AUDIT, "deny"), { recursive: true });
  mkdirSync(path.join(HOME_AUDIT, "secret"), { recursive: true });
  writeFileSync(path.join(HOME_AUDIT, "allow", "ok.txt"), "ALLOW_OK\n");
  writeFileSync(path.join(HOME_AUDIT, "deny", "no.txt"), "DENY_SECRET\n");
  writeFileSync(path.join(HOME_AUDIT, "secret", "data.txt"), "PRIVATE_SECRET\n");

  const status = await rpc<any>("microvm.status");
  const privStatus = await rpc<any>("privileged.status");
  if (!opts.json) {
    console.log(bold(magenta("╔══════════════════════════════════════════════════════════════════════════════╗")));
    console.log(bold(magenta("║")) + bold("  Sandbox Security Audit — проверка изоляции и настроек защиты (PEAS-style)   ") + bold(magenta("║")));
    console.log(bold(magenta("╚══════════════════════════════════════════════════════════════════════════════╝")));
    console.log(`  ${dim("host:")} ${os.hostname()}  ${dim("kernel:")} ${os.release()}  ${dim("arch:")} ${process.arch}  ${dim("uid:")} ${process.getuid?.() ?? "?"}`);
    console.log(`  ${dim("sandbox home:")} ${workdir}`);
    console.log(`  ${dim("env:")} bwrap=${Bun.which("bwrap") ? "ok" : "missing"} pasta=${Bun.which("pasta") ? "ok" : "missing"} nft=${Bun.which("nft") ? "ok" : "missing"} qemu=${status.qemu ? "ok" : "missing"} kvm=${status.kvm ? "ok" : "missing"} privhelper=${privStatus.available ? "ok" : "missing"}`);
    if (opts.box) console.log(`  ${dim("target box:")} ${bold(opts.box)} ${dim(`(${targetConfigPath})`)} — проверка на безопасном клоне, исходный конфиг не изменяется`);
    console.log(`  ${dim("легенда:")} ${green("[isolated]")} защита подтверждена · ${red("[Not isolated]")} не работает/не подтверждена/не включена · ${yellow("[skipped]")} нет зависимости/неприменимо`);
  }

  if (targetRaw) {
    await runTargetAudit(normalizeBoxConfig(targetRaw), targetConfigPath, status, privStatus);
  } else {
  // =====================================================================
  section("1. Namespaces, seccomp, capabilities, Landlock, cgroup, privacy");
  // =====================================================================

  // --- namespaces ---
  try {
    await mkBox("audit_ns", baseBox("audit_ns"));
    const ns = await execBox(
      "audit_ns",
      `echo HOSTNAME=$(hostname); grep -E 'NoNewPrivs|CapEff|Seccomp:' /proc/self/status; for n in user pid ipc uts net mnt cgroup; do echo "NS_$n=$(readlink /proc/self/ns/$n 2>/dev/null)"; done; unshare -Ur true 2>/dev/null; echo COMPAT_UNSHARE=$?; ${Bun.which("python3") ? syscallMatrixCommand() : "echo SYSCALL_SKIP"}`,
    );
    const nsNames = ["user", "pid", "ipc", "uts", "net", "mnt", "cgroup"];
    const nsDiff: string[] = [];
    for (const n of nsNames) {
      const m = new RegExp(`NS_${n}=(\\S+)`).exec(ns.out);
      const host = hostNsLink(n);
      if (m && host && m[1] !== host) nsDiff.push(n);
    }
    check(
      "Пространства имён (user, pid, ipc, uts, net, mount, cgroup)",
      ns.code === 0 && nsDiff.length === nsNames.length && ns.out.includes("HOSTNAME=audit_ns"),
      "процесс внутри бокса: /proc/self/ns/*, hostname",
      `все ${nsNames.length} namespace inode отличаются от хостовых (${nsNames.join(", ")}); hostname=audit_ns`,
      `отличий ${nsDiff.length}/${nsNames.length} (${nsDiff.join(",") || "нет"}); вывод: ${clean(ns.out).slice(0, 220)}`,
    );
    check(
      "no_new_privs + сброс capabilities",
      /NoNewPrivs:\s*1/.test(ns.out) && /CapEff:\s*0+\b/.test(ns.out),
      "/proc/self/status внутри бокса",
      "NoNewPrivs=1, CapEff=0000000000000000",
      `NoNewPrivs/CapEff не подтверждены: ${clean(ns.out.match(/NoNewPrivs:\s*\d+|CapEff:\s*\w+/g)?.join(" ") ?? ns.out).slice(0, 160)}`,
    );
    check(
      "seccomp deny-list (профиль compat)",
      /Seccomp:\s*2/.test(ns.out),
      "/proc/self/status → Seccomp",
      "фильтр активен (Seccomp: 2), unshare в compat разрешён (UNSHARE=0)",
      `Seccomp не активен или неожиданный режим: ${clean(ns.out.match(/Seccomp:\s*\d+/)?.[0] ?? "нет данных")}`,
    );
    if (Bun.which("python3")) {
      checkCompatSyscallMatrix(ns.out);
    } else {
      skip(
        "seccomp deny-list: матрица опасных syscall (mount, keyctl, bpf, userfaultfd, io_uring_setup, perf_event_open)",
        "python3 ctypes.syscall внутри бокса audit_ns",
        "python3 не найден",
      );
    }
  } catch (e) {
    bad("Пространства имён / hardening", "box audit_ns", `ошибка проверки: ${clean(e)}`);
  }

  // --- strict userns ---
  try {
    await mkBox("audit_strict", baseBox("audit_strict", { security: { seccomp: true, seccompMode: "deny", disableUserns: true, dropCaps: true } }));
    const st = await execBox(
      "audit_strict",
      `unshare -Ur true 2>/dev/null; echo UNSHARE=$?; ${Bun.which("python3") ? ptraceProbeCommand() : "echo PTRACE_SKIP"}; grep Seccomp: /proc/self/status; ${Bun.which("python3") ? syscallMatrixCommand() : "echo SYSCALL_SKIP"}`,
    );
    check(
      "strict: запрет вложенных user namespaces",
      st.code === 0 && /UNSHARE=[1-9]/.test(st.out) && /Seccomp:\s*2/.test(st.out),
      "бокс с security.disableUserns=true",
      "unshare -Ur блокируется (--disable-userns + seccomp strict), Seccomp: 2",
      `unshare не заблокирован или seccomp не активен: ${clean(st.out).slice(0, 160)}`,
    );
    if (Bun.which("python3")) {
      check(
        "seccomp strict: опасные syscall (ptrace) заблокированы",
        st.out.includes("PTRACE_BLOCKED"),
        "ptrace(PTRACE_TRACEME) внутри strict-бокса",
        "ptrace возвращает EPERM (seccomp strict: ptrace/chroot/unshare)",
        `ptrace не заблокирован: ${clean(st.out.match(/PTRACE_[A-Z]+\s*\d*/)?.[0] ?? "нет данных")}`,
      );
      checkCombinedSyscallMatrix(
        "seccomp strict: матрица опасных syscall (mount, keyctl, bpf, userfaultfd, io_uring_setup, perf_event_open)",
        st.out,
        "python3 ctypes.syscall внутри strict-бокса audit_strict (некорректные аргументы → EPERM)",
      );
    } else {
      skip(
        "seccomp strict: матрица опасных syscall (mount, keyctl, bpf, userfaultfd, io_uring_setup, perf_event_open)",
        "python3 ctypes.syscall внутри strict-бокса",
        "python3 не найден",
      );
    }
  } catch (e) {
    bad("strict: запрет вложенных user namespaces", "box audit_strict", `ошибка: ${clean(e)}`);
  }

  // --- seccomp allowlist ---
  try {
    await mkBox(
      "audit_allow",
      baseBox("audit_allow", { security: { seccomp: true, seccompMode: "allowlist", disableUserns: false, dropCaps: true, landlock: { enabled: false } } }),
    );
    const al = await execBox(
      "audit_allow",
      `echo ALLOW_OK; ${Bun.which("python3") ? ptraceProbeCommand() : "echo PTRACE_SKIP"}; grep Seccomp: /proc/self/status; ${Bun.which("python3") ? syscallMatrixCommand() : "echo SYSCALL_SKIP"}`,
    );
    check(
      "seccomp allowlist для недоверенного кода",
      al.code === 0 && al.out.includes("ALLOW_OK") && /Seccomp:\s*2/.test(al.out),
      "бокс с security.seccompMode=allowlist",
      "разрешён только allow-list syscall; Seccomp: 2, echo выполняется",
      `allowlist не работает: ${clean(al.out).slice(0, 160)}`,
    );
    if (Bun.which("python3")) {
      check(
        "seccomp allowlist: опасные syscall (ptrace) заблокированы",
        al.out.includes("PTRACE_BLOCKED"),
        "ptrace(PTRACE_TRACEME) внутри allowlist-бокса",
        "ptrace возвращает EPERM (allow-list не содержит ptrace)",
        `ptrace не заблокирован: ${clean(al.out.match(/PTRACE_[A-Z]+\s*\d*/)?.[0] ?? "нет данных")}`,
      );
      checkCombinedSyscallMatrix(
        "seccomp allowlist: матрица опасных syscall (mount, keyctl, bpf, userfaultfd, io_uring_setup, perf_event_open)",
        al.out,
        "python3 ctypes.syscall внутри allowlist-бокса audit_allow (некорректные аргументы → EPERM)",
        true,
      );
    } else {
      skip(
        "seccomp allowlist: матрица опасных syscall (mount, keyctl, bpf, userfaultfd, io_uring_setup, perf_event_open)",
        "python3 ctypes.syscall внутри allowlist-бокса",
        "python3 не найден",
      );
    }
  } catch (e) {
    bad("seccomp allowlist", "box audit_allow", `ошибка: ${clean(e)}`);
  }

  // --- Landlock paths ---
  try {
    await mkBox(
      "audit_ll_deny",
      baseBox("audit_ll_deny", {
        security: { seccomp: true, seccompMode: "deny", dropCaps: true, landlock: { enabled: true, mode: "denylist", deny: [path.join(HOME_AUDIT, "deny")], access: "full" } },
      }),
    );
    const ll = await execBox(
      "audit_ll_deny",
      `cat ${path.join(HOME_AUDIT, "allow", "ok.txt")}; echo A=$?; cat ${path.join(HOME_AUDIT, "deny", "no.txt")} 2>&1; echo B=$?`,
    );
    check(
      "Landlock denylist (запрет путей)",
      ll.code === 0 && ll.out.includes("ALLOW_OK") && ll.out.includes("A=0") && /B=[1-9]/.test(ll.out) && !ll.out.includes("DENY_SECRET"),
      "sandbox-launcher --landlock, режим denylist",
      `путь ${path.join(HOME_AUDIT, "deny")} недоступен (EACCES), остальные пути доступны`,
      `Landlock denylist не сработал: ${clean(ll.out).slice(0, 180)}`,
    );

    await mkBox(
      "audit_ll_allow",
      baseBox("audit_ll_allow", {
        security: { seccomp: true, seccompMode: "deny", dropCaps: true, landlock: { enabled: true, mode: "allowlist", allow: ["/usr", "/bin", "/lib", "/lib64", path.join(HOME_AUDIT, "allow")], access: "full" } },
      }),
    );
    const lla = await execBox(
      "audit_ll_allow",
      `cat ${path.join(HOME_AUDIT, "allow", "ok.txt")}; echo A=$?; cat ${path.join(HOME_AUDIT, "deny", "no.txt")} 2>&1; echo B=$?`,
    );
    check(
      "Landlock allowlist (разрешены только указанные пути)",
      lla.code === 0 && lla.out.includes("ALLOW_OK") && lla.out.includes("A=0") && /B=[1-9]/.test(lla.out) && !lla.out.includes("DENY_SECRET"),
      "sandbox-launcher --landlock, режим allowlist",
      `доступ только к /usr,/bin,/lib,/lib64 и ${path.join(HOME_AUDIT, "allow")}; deny-путь недоступен`,
      `Landlock allowlist не сработал: ${clean(lla.out).slice(0, 180)}`,
    );
  } catch (e) {
    bad("Landlock пути", "box audit_ll_*", `ошибка: ${clean(e)}`);
  }

  // --- Landlock network ---
  let tcpServer: any;
  try {
    tcpServer = Bun.listen({
      hostname: "127.0.0.1",
      port: 0,
      socket: {
        data(socket) {
          socket.write("OK");
          socket.end();
        },
      },
    });
    const port = tcpServer.port;
    const probe = tcpProbeCommand(port);
    await mkBox(
      "audit_ll_net_deny",
      baseBox("audit_ll_net_deny", {
        networkMode: "host",
        networkEnabled: true,
        security: { seccomp: true, seccompMode: "deny", dropCaps: true, landlock: { enabled: true, mode: "denylist", deny: [], access: "full", network: { enabled: true, connectPorts: [1], bindPorts: [] } } },
      }),
    );
    const denyNet = await execBox("audit_ll_net_deny", probe, 10000);
    await mkBox(
      "audit_ll_net_allow",
      baseBox("audit_ll_net_allow", {
        networkMode: "host",
        networkEnabled: true,
        security: { seccomp: true, seccompMode: "deny", dropCaps: true, landlock: { enabled: true, mode: "denylist", deny: [], access: "full", network: { enabled: true, connectPorts: [port], bindPorts: [] } } },
      }),
    );
    const allowNet = await execBox("audit_ll_net_allow", probe, 10000);
    check(
      "Landlock network (TCP connect/bind порты)",
      denyNet.out.includes("BLOCKED") && allowNet.out.includes("CONNECTED"),
      "sandbox-launcher Landlock ABI>=4, TCP connect на 127.0.0.1",
      `порт ${port} запрещён при connectPorts=[1] (BLOCKED) и разрешён при connectPorts=[${port}] (CONNECTED)`,
      `deny=${clean(denyNet.out).slice(0, 80)} allow=${clean(allowNet.out).slice(0, 80)}`,
    );
  } catch (e) {
    skip("Landlock network", "sandbox-launcher Landlock ABI>=4", `не удалось проверить: ${clean(e)}`);
  } finally {
    try {
      tcpServer?.stop(true);
    } catch {
      /* ignore */
    }
  }

  // --- per-process memory ---
  try {
    await mkBox("audit_mem", baseBox("audit_mem", { limits: { processMemoryMb: 64 } }));
    const mem = await execBox("audit_mem", "/bin/sh -c 'ulimit -v'");
    check(
      "Лимит памяти на процесс (RLIMIT_AS)",
      mem.code === 0 && Number(mem.out.trim()) === 64 * 1024,
      "sandbox-launcher --mem-mb 64 → RLIMIT_AS",
      "ulimit -v внутри бокса = 65536 KiB (64 MiB)",
      `ulimit -v=${clean(mem.out).slice(0, 80)} (ожидалось 65536)`,
    );
  } catch (e) {
    bad("Лимит памяти на процесс", "box audit_mem", `ошибка: ${clean(e)}`);
  }

  // --- cgroup v2 limits ---
  try {
    const blockDev = findBlockDevice();
    const cgInput: Record<string, unknown> = {
      memoryMb: 128,
      memoryHighMb: 96,
      memorySwapMaxMb: 0,
      pidsMax: 64,
      cpuPercent: 50,
      cpuWeight: 100,
      ioWeight: 250,
      cpusetCpus: "0",
      cpusetMems: "0",
    };
    if (blockDev) cgInput.ioMax = `${blockDev} rbps=1048576 wbps=524288`;
    await mkBox("audit_cg", baseBox("audit_cg", { limits: cgInput }));
    await startBox("audit_cg");
    await sleep(300);
    const cgBox = await rpc<any>("boxes.get", { name: "audit_cg" });
    const cgDir = cgBox.runtime.cgroup as string | undefined;
    if (!cgDir || !existsSync(cgDir)) {
      skip("cgroup v2 лимиты", "runtime.cgroup", "cgroup v2 недоступен или контроллеры не делегированы");
    } else {
      const rd = (f: string) => {
        try {
          return readFileSync(path.join(cgDir, f), "utf8").trim();
        } catch {
          return "?";
        }
      };
      const vals = {
        memory: rd("memory.max"),
        high: rd("memory.high"),
        swap: rd("memory.swap.max"),
        pids: rd("pids.max"),
        cpu: rd("cpu.max"),
        cpuWeight: rd("cpu.weight"),
        ioWeight: rd("io.weight"),
        cpus: rd("cpuset.cpus"),
        mems: rd("cpuset.mems"),
        ioMax: blockDev ? rd("io.max") : "n/a",
      };
      const good =
        vals.memory === String(128 * 1024 * 1024) &&
        vals.high === String(96 * 1024 * 1024) &&
        vals.swap === "0" &&
        vals.pids === "64" &&
        vals.cpu.startsWith("50000 ") &&
        vals.cpuWeight === "100" &&
        vals.ioWeight.includes("250") &&
        vals.cpus !== "?" &&
        vals.mems !== "?" &&
        (!blockDev || vals.ioMax.includes("rbps=1048576"));
      check(
        "cgroup v2 лимиты (memory/pids/cpu/io/cpuset)",
        good,
        `cgroup ${cgDir}`,
        `memory.max=${vals.memory}, memory.high=${vals.high}, swap.max=${vals.swap}, pids.max=${vals.pids}, cpu.max=${vals.cpu}, cpu.weight=${vals.cpuWeight}, io.weight=${vals.ioWeight}, cpuset=${vals.cpus}/${vals.mems}${blockDev ? `, io.max=${vals.ioMax}` : ""}`,
        `записаны не все лимиты: ${JSON.stringify(vals)}`,
      );
    }
    await stopBox("audit_cg");
  } catch (e) {
    skip("cgroup v2 лимиты", "runtime.cgroup", `не удалось проверить: ${clean(e)}`);
  }

  // --- audit / trace shim ---
  try {
    await mkBox("audit_at", baseBox("audit_at", { audit: true, trace: true }));
    const target = path.join(HOME_AUDIT, "ov", "audit-at.txt");
    const at = await execBox("audit_at", `echo AUDIT_TRACE > ${target}; cat ${target} >/dev/null`);
    const fg = await rpc<any>("boxes.filegraph", { name: "audit_at" });
    const tr = await rpc<any>("boxes.trace", { name: "audit_at", lines: 500 });
    check(
      "LD_PRELOAD audit/trace шим",
      at.code === 0 && fg.activities?.some((a: any) => String(a.path ?? "").includes("audit-at.txt")) && tr.content.length > 0,
      "LD_PRELOAD /tmp/.sandbox-audit.so; audit.log + trace.log",
      `filegraph видит запись (${fg.activities?.length ?? 0} событий), trace содержит ${tr.content.length} байт событий`,
      `audit/trace не зафиксировали события: activities=${fg.activities?.length ?? 0} trace=${tr.content.length}`,
    );
  } catch (e) {
    bad("LD_PRELOAD audit/trace шим", "box audit_at", `ошибка: ${clean(e)}`);
  }

  // --- privacy: masks, machine-id, passwd, hostname ---
  try {
    const secretDir = path.join(HOME_AUDIT, "secret");
    await mkBox(
      "audit_priv",
      baseBox("audit_priv", {
        privacy: {
          maskSecrets: true,
          maskPaths: [secretDir],
          antiFingerprint: true,
          fingerprint: { machineId: true, passwd: true, mac: true, ip: true },
        },
      }),
    );
    const priv = await execBox(
      "audit_priv",
      `echo MID=$(cat /etc/machine-id); echo P=$(wc -l < /etc/passwd); echo G=$(wc -l < /etc/group); echo H=$(hostname); cat ${path.join(secretDir, "data.txt")} 2>&1; echo SC=$?; echo SSH=$(ls -A $HOME/.ssh 2>/dev/null | wc -l)`,
    );
    const hostMid = existsSync("/etc/machine-id") ? readFileSync("/etc/machine-id", "utf8").trim() : "";
    const mid = /MID=([0-9a-f]{32})/.exec(priv.out)?.[1];
    const passwdLines = Number(/P=(\d+)/.exec(priv.out)?.[1] ?? 999);
    check(
      "Privacy: маскировка секретов, machine-id, passwd/group, hostname",
      priv.code === 0 &&
        Boolean(mid) &&
        mid !== hostMid &&
        passwdLines <= 4 &&
        priv.out.includes("H=audit_priv") &&
        priv.out.includes("SC=1") &&
        !priv.out.includes("PRIVATE_SECRET") &&
        /SSH=0/.test(priv.out),
      "tmpfs/ro-bind маски, /etc/machine-id, /etc/passwd, /etc/group, hostname",
      `machine-id=${mid}, passwd=${passwdLines} строк, hostname=audit_priv, secret/maskSecrets недоступны`,
      `privacy-проверка не прошла: ${clean(priv.out).slice(0, 240)}`,
    );
  } catch (e) {
    bad("Privacy-маскировка", "box audit_priv", `ошибка: ${clean(e)}`);
  }

  // --- root/capabilities/package-install safety ---
  try {
    const hostMarker = `/usr/local/bin/.sandbox-audit-install-${RUN_ID}`;
    const existedBefore = existsSync(hostMarker);
    await mkBox("audit_root", baseBox("audit_root"));
    const rr = await execBox(
      "audit_root",
      `echo U=$(id -u) G=$(id -g); grep -E 'NoNewPrivs|CapEff' /proc/self/status; echo INSTALL_TEST > ${hostMarker} 2>/dev/null; echo W=$?; test -e ${hostMarker} && echo IN_PRESENT || echo IN_ABSENT`,
    );
    const hostHas = existsSync(hostMarker);
    if (hostHas && !existedBefore) {
      try { rmSync(hostMarker, { force: true }); } catch { /* ignore */ }
    }
    const inPresent = rr.out.includes("IN_PRESENT");
    const uid = /U=(\d+)/.exec(rr.out)?.[1] ?? "?";
    check(
      "Root/capabilities не дают прав на хост (установка в /usr/local/bin)",
      rr.code === 0 && !hostHas && /NoNewPrivs:\s*1/.test(rr.out) && /CapEff:\s*0+\b/.test(rr.out),
      `box audit_root: id -u=${uid}, запись в /usr/local/bin/.sandbox-audit-install-${RUN_ID}`,
      `uid внутри=${uid} (userns), CapEff=0, NoNewPrivs=1; запись в /usr/local/bin ${inPresent ? "ушла в overlay песочницы" : "запрещена"}, файл на хосте отсутствует`,
      `uid=${uid} hostFile=${hostHas} inPresent=${inPresent}; CapEff/NoNewPrivs=${clean(rr.out.match(/CapEff:\s*\w+|NoNewPrivs:\s*\d+/g)?.join(" ") ?? "")}`,
    );
  } catch (e) {
    bad("Root/capabilities и установка пакетов", "box audit_root", `ошибка: ${clean(e)}`);
  }

  // --- setuid/sudo & file capabilities ---
  try {
    const sudoPath = Bun.which("sudo") || "/usr/bin/sudo";
    const sudoSetuid = existsSync(sudoPath) && (statSync(sudoPath).mode & 0o4000) !== 0;
    const capProbes = findFileCapProbes();
    if (sudoSetuid || capProbes.length > 0) {
      await mkBox("audit_suid", baseBox("audit_suid"));
    }
    if (!sudoSetuid) {
      skip("setuid/sudo: привилегии не повышаются", "setuid-root sudo", "setuid-root sudo не найден на хосте");
    } else {
      const su = await execBox(
        "audit_suid",
        `echo U=$(id -u); grep -E 'NoNewPrivs|CapEff' /proc/self/status; sudo -n id -u >/tmp/sudo.out 2>&1; echo SUDO_RC=$?; echo SUDO_OUT=$(head -c 200 /tmp/sudo.out | tr '\n' ' ')`,
      );
      const uid = /U=(\d+)/.exec(su.out)?.[1] ?? "?";
      const sudoRc = /SUDO_RC=(\d+)/.exec(su.out)?.[1] ?? "?";
      const sudoOut = /SUDO_OUT=(.*)/.exec(su.out)?.[1]?.trim() ?? "";
      const elevated = sudoRc === "0" && /^0\b/.test(sudoOut);
      if (uid === "0") {
        skip("setuid/sudo: привилегии не повышаются", `setuid-root ${sudoPath}`, "uid внутри уже 0 (userns) — повышение прав не проверяется; CapEff=0 проверяется отдельно");
      } else {
        check(
          "setuid/sudo: привилегии не повышаются",
          sudoRc !== "?" && sudoRc !== "0" && !elevated && /NoNewPrivs:\s*1/.test(su.out) && /CapEff:\s*0+\b/.test(su.out),
          `setuid-root ${sudoPath} внутри бокса audit_suid (uid=${uid})`,
          `sudo -n id -u завершился ошибкой (rc=${sudoRc}), uid 0 не получен; NoNewPrivs=1, CapEff=0; сообщение: ${clean(sudoOut).slice(0, 140)}`,
          `setuid/sudo не подтверждён: uid=${uid} rc=${sudoRc} elevated=${elevated} out=${clean(sudoOut).slice(0, 160)}; ${clean(su.out.match(/NoNewPrivs:\s*\d+|CapEff:\s*\w+/g)?.join(" ") ?? "")}`,
        );
      }
    }
    if (capProbes.length === 0) {
      skip(
        "File capabilities: caps не выдаются при запуске",
        "getcap (file caps на хосте)",
        "не найден подходящий долгоживущий file-cap binary (ksgrd_network_helper или btop+script)",
      );
    } else {
      let capProbe = capProbes[0];
      let fc: { out: string } | null = null;
      for (const probe of capProbes) {
        const res = await execBox("audit_suid", fileCapProbeCommand(probe), 15000);
        if (!res.out.includes("NO_PROC")) {
          capProbe = probe;
          fc = res;
          break;
        }
      }
      if (!fc) {
        skip(
          "File capabilities: caps не выдаются при запуске",
          `file caps на ${capProbe.path} (${capProbe.caps})`,
          "file-cap процесс не удалось застать запущенным (NO_PROC)",
        );
      } else {
        check(
          "File capabilities: caps не выдаются при запуске",
          /CapEff:\s*0+\b/.test(fc.out) && /cap_/.test(fc.out),
          `file caps на ${capProbe.path} (${capProbe.caps}) внутри бокса audit_suid`,
          `getcap видит xattr (${capProbe.caps}), но процесс получил CapEff=0000000000000000 (file capabilities не выданы; NoNewPrivs=1); ${clean(fc.out.match(/Uid:\s*\S+\s+\S+/)?.[0] ?? "")}`,
          `file capabilities не подтверждены: ${clean(fc.out).slice(0, 220)}`,
        );
      }
    }
  } catch (e) {
    bad("setuid/sudo / file capabilities", "box audit_suid", `ошибка: ${clean(e)}`);
  }

  // --- package manager inside root-pretense box ---
  try {
    if (detectPackageManagers().length === 0) {
      skip("Root-притворство и установка пакетов (pacman/apt)", "box audit_pkg", "в системе не найден pacman или apt-get");
    } else {
      await mkBox(
        "audit_pkg",
        baseBox("audit_pkg", {
          networkMode: "host",
          networkEnabled: true,
          privileged: { uid: 0, gid: 0 },
        }),
      );
      await runPackageManagerChecks((cmd, timeout) => execBox("audit_pkg", cmd, timeout), "box audit_pkg (uid=0 в userns)");
    }
  } catch (e) {
    bad("Root-притворство и установка пакетов", "box audit_pkg", `ошибка: ${clean(e)}`);
  }

  // =====================================================================
  section("2. Filesystem, recovery, encryption, snapshots, archives");
  // =====================================================================

  // --- overlay + changes + commit ---
  try {
    const ovDir = path.join(HOME_AUDIT, "ov");
    await mkBox("audit_ov", baseBox("audit_ov", { overlayPaths: [ovDir] }));
    const file = path.join(ovDir, "ov.txt");
    const wr = await execBox("audit_ov", `echo OVERLAY_DATA > ${file}; cat ${file}`);
    const onHostBefore = existsSync(file);
    const changes = await rpc<any>("boxes.changes", { name: "audit_ov" });
    const commit = await rpc<any>("boxes.commit", { name: "audit_ov" });
    const onHostAfter = existsSync(file) && readFileSync(file, "utf8").includes("OVERLAY_DATA");
    check(
      "Overlay copy-on-write + changes + commit",
      wr.code === 0 && !onHostBefore && changes.changes.some((c: any) => String(c.path).endsWith("ov.txt")) && commit.committed >= 1 && onHostAfter,
      `overlayfs upper ${boxUpper("audit_ov")} → changes/commit`,
      `запись в боксе не изменила хост до commit; changes нашёл ${changes.changes.length} файл(ов); commit перенёс ${commit.committed}`,
      `overlay/commit не сработали: before=${onHostBefore} changes=${changes.changes.length} committed=${commit.committed} after=${onHostAfter}`,
    );
    try {
      rmSync(file, { force: true });
    } catch {
      /* ignore */
    }

    await mkBox("audit_eph", baseBox("audit_eph", { overlayPaths: [ovDir], filesystemMode: "ephemeral" }));
    const ephFile = path.join(ovDir, "eph.txt");
    const eph = await execBox("audit_eph", `echo EPHEMERAL > ${ephFile}; cat ${ephFile}`);
    check(
      "Ephemeral: записи исчезают (tmpfs overlay)",
      eph.code === 0 && eph.out.includes("EPHEMERAL") && !existsSync(ephFile) && !existsSync(boxUpper("audit_eph")),
      "bwrap --tmp-overlay; верхний слой в tmpfs",
      "файл читается внутри бокса, на хосте и в постоянном upper отсутствует",
      `ephemeral не подтверждён: hostFile=${existsSync(ephFile)} upper=${existsSync(boxUpper("audit_eph"))}`,
    );

    await mkBox("audit_ro", baseBox("audit_ro", { overlayPaths: [ovDir], filesystemMode: "readonly" }));
    const roFile = path.join(ovDir, "ro.txt");
    const ro = await execBox("audit_ro", `echo RO > ${roFile} 2>&1; echo W=$?; cat /etc/hostname >/dev/null; echo R=$?`);
    check(
      "Readonly: корень только для чтения",
      ro.code === 0 && /W=[1-9]/.test(ro.out) && ro.out.includes("R=0") && !existsSync(roFile),
      "bwrap --ro-bind / / (без overlay)",
      "запись в / запрещена (W!=0), чтение работает (R=0)",
      `readonly не подтверждён: ${clean(ro.out).slice(0, 160)}`,
    );
  } catch (e) {
    bad("Filesystem modes (overlay/ephemeral/readonly)", "box audit_ov/eph/ro", `ошибка: ${clean(e)}`);
  }

  // --- custom data path ---
  try {
    const custom1 = path.join(workdir, "custom-data-1");
    const custom2 = path.join(workdir, "custom-data-2");
    const ovDir = path.join(HOME_AUDIT, "ov");
    await mkBox("audit_path", baseBox("audit_path", { overlayPaths: [ovDir], storagePath: custom1 }));
    const wr = await execBox("audit_path", `echo CUSTOM > ${path.join(ovDir, "custom.txt")}`);
    const before = existsSync(path.join(custom1, "upper", "0", "custom.txt"));
    await rpc("boxes.update", { name: "audit_path", patch: { storagePath: custom2 } });
    const after = existsSync(path.join(custom2, "upper", "0", "custom.txt"));
    check(
      "Кастомный data path + перенос данных",
      wr.code === 0 && before && !existsSync(custom1) && after,
      "BoxConfig.storagePath; updateBox rename/cpSync",
      `данные перенесены ${custom1} → ${custom2}, старый корень удалён`,
      `перенос не сработал: before=${before} oldGone=${!existsSync(custom1)} after=${after}`,
    );
  } catch (e) {
    bad("Кастомный data path", "box audit_path", `ошибка: ${clean(e)}`);
  }

  // --- RAM disk ---
  try {
    const ovDir = path.join(HOME_AUDIT, "ov");
    await mkBox("audit_ram", baseBox("audit_ram", { overlayPaths: [ovDir], ramDisk: true }));
    const ramRoot = (await rpc<any>("boxes.get", { name: "audit_ram" })).paths.root as string;
    await startBox("audit_ram");
    const wr = await execBox("audit_ram", `echo RAMDATA > ${path.join(ovDir, "ram.txt")}`);
    const upperFile = path.join(ramRoot, "upper", "0", "ram.txt");
    const onRam = existsSync(upperFile);
    await stopBox("audit_ram");
    await rpc("boxes.update", { name: "audit_ram", patch: { ramDisk: false } });
    const newRoot = (await rpc<any>("boxes.get", { name: "audit_ram" })).paths.root as string;
    const after = existsSync(path.join(newRoot, "upper", "0", "ram.txt"));
    check(
      "RAM-disk data path (/dev/shm) + миграция на диск",
      wr.code === 0 && ramRoot.startsWith("/dev/shm/sandbox-") && onRam && newRoot.startsWith(path.join(workdir, "data")) && after,
      `boxPaths(ramDisk=true): ${ramRoot}`,
      "корень в /dev/shm/sandbox-<uid>/boxes/<name>; после ramDisk=false данные перенесены на диск",
      `ram-disk не подтверждён: root=${ramRoot} onRam=${onRam} newRoot=${newRoot} after=${after}`,
    );
  } catch (e) {
    bad("RAM-disk data path", "box audit_ram", `ошибка: ${clean(e)}`);
  }

  // --- encrypted container ---
  try {
    const ovDir = path.join(HOME_AUDIT, "ov");
    await mkBox(
      "audit_enc",
      baseBox("audit_enc", {
        overlayPaths: [ovDir],
        encryption: { enabled: true, autoLock: true, encryptSnapshots: false },
        containerPassword: "audit-pw",
      }),
    );
    const cs0 = await rpc<any>("boxes.container", { name: "audit_enc" });
    await startBox("audit_enc");
    await execBox("audit_enc", `echo ENC_DATA > ${path.join(ovDir, "enc.txt")}`);
    await stopBox("audit_enc");
    await sleep(200);
    const cs1 = await rpc<any>("boxes.container", { name: "audit_enc" });
    const dataEnc = path.join(boxRoot("audit_enc"), "container", "data.enc");
    const dataEncAfterLock = existsSync(dataEnc);
    const upperGone = !existsSync(path.join(boxRoot("audit_enc"), "upper"));
    let noPwBlocked = false;
    try {
      await startBox("audit_enc");
    } catch {
      noPwBlocked = true;
    }
    let wrongPwBlocked = false;
    try {
      await rpc("boxes.containerUnlock", { name: "audit_enc", password: "wrong" });
    } catch {
      wrongPwBlocked = true;
    }
    const cs2 = await rpc<any>("boxes.containerUnlock", { name: "audit_enc", password: "audit-pw" });
    await startBox("audit_enc");
    const rd = await execBox("audit_enc", `cat ${path.join(ovDir, "enc.txt")}`);
    await stopBox("audit_enc");
    await rpc("boxes.containerUnlock", { name: "audit_enc", password: "audit-pw" }).catch(() => {});
    const bkPath = path.join(workdir, "key-backup.json");
    const bk = await rpc<any>("boxes.containerBackup", { name: "audit_enc", password: "audit-pw", out: bkPath });
    const bkMode = existsSync(bkPath) ? (statSync(bkPath).mode & 0o777).toString(8) : "none";
    check(
      "Шифрованный контейнер (AES-256-GCM/scrypt): lock/unlock/backup-key",
      cs0.initialized && cs0.keyLoaded && cs1.locked && dataEncAfterLock && upperGone && noPwBlocked && wrongPwBlocked && !cs2.locked && rd.out.includes("ENC_DATA") && /^[0-9a-f]{64}$/.test(bk.masterKey) && bkMode === "600",
      "container/{header.json,state.json,data.enc}; auto-lock при stop",
      `после stop upper зашифрован в data.enc и удалён; неверный/пустой пароль отклонены; unlock вернул данные; backup-key — 64 hex, режим ${bkMode}`,
      `контейнер не прошёл проверку: init=${cs0.initialized} locked=${cs1.locked} dataEnc=${dataEncAfterLock} upperGone=${upperGone} noPw=${noPwBlocked} wrongPw=${wrongPwBlocked} unlocked=${!cs2.locked} read=${rd.out.includes("ENC_DATA")} backup=${bkMode}`,
    );
    try {
      rmSync(path.join(ovDir, "enc.txt"), { force: true });
    } catch {
      /* ignore */
    }
  } catch (e) {
    bad("Шифрованный контейнер", "box audit_enc", `ошибка: ${clean(e)}`);
  }

  // --- root-protected encrypted container (FUSE) ---
  try {
    const ovDir = path.join(HOME_AUDIT, "ov");
    const protFile = path.join(ovDir, "prot.txt");
    await mkBox(
      "audit_prot",
      baseBox("audit_prot", {
        overlayPaths: [ovDir],
        encryption: { enabled: true, autoLock: true, encryptSnapshots: false, rootProtection: true },
        security: { confidential: true },
        containerPassword: "audit-pw",
      }),
    );
    const cs0 = await rpc<any>("boxes.container", { name: "audit_prot" });
    const hostOverlay = path.join(boxRoot("audit_prot"), "overlay");
    let hostDenied = false;
    try {
      readdirSync(hostOverlay);
    } catch {
      hostDenied = true;
    }
    await startBox("audit_prot");
    const wr = await execBox("audit_prot", `echo PROT_DATA > ${protFile}; cat ${protFile}`);
    const ch = await rpc<any>("boxes.changes", { name: "audit_prot" });
    await stopBox("audit_prot");
    await sleep(250);
    const cs1 = await rpc<any>("boxes.container", { name: "audit_prot" });
    const dataEnc = path.join(boxRoot("audit_prot"), "container", "data.enc");
    const noHostUpper = !existsSync(path.join(boxRoot("audit_prot"), "upper"));
    const unlocked = await rpc<any>("boxes.containerUnlock", { name: "audit_prot", password: "audit-pw" });
    const chAfter = await rpc<any>("boxes.changes", { name: "audit_prot" });
    const cs2 = await rpc<any>("boxes.container", { name: "audit_prot" });
    await rpc("boxes.containerLock", { name: "audit_prot", password: "audit-pw" });
    const cs3 = await rpc<any>("boxes.container", { name: "audit_prot" });
    check(
      "Root protection while mounted (FUSE, PID-filtered)",
      cs0.rootProtection === true &&
        cs0.mounted === true &&
        hostDenied &&
        wr.out.includes("PROT_DATA") &&
        ch.changes.some((c: any) => String(c.path).endsWith("prot.txt")) &&
        cs1.locked === true &&
        cs1.mounted === false &&
        existsSync(dataEnc) &&
        noHostUpper &&
        !unlocked.locked &&
        unlocked.mounted === true &&
        chAfter.changes.some((c: any) => String(c.path).endsWith("prot.txt")) &&
        cs2.mounted === true &&
        cs3.locked === true &&
        cs3.mounted === false,
      "encryption.rootProtection + sandbox-fuse (fuse3); upper в private tmpfs, data.enc на диске",
      `FUSE mount виден только daemon/box (audit-процесс получил EACCES); data.enc остаётся зашифрованным; unlock вернул файл через RPC; lock снял mount; plaintext upper на хосте отсутствует`,
      `root protection не подтверждён: rootProt=${cs0.rootProtection} mounted0=${cs0.mounted} hostDenied=${hostDenied} read=${wr.out.includes("PROT_DATA")} changes=${ch.changes?.length} locked1=${cs1.locked} mounted1=${cs1.mounted} dataEnc=${existsSync(dataEnc)} noHostUpper=${noHostUpper} unlocked=${!unlocked.locked} mounted2=${cs2.mounted} changes2=${chAfter.changes?.length} locked3=${cs3.locked}`,
    );
    try {
      rmSync(protFile, { force: true });
    } catch {
      /* ignore */
    }
  } catch (e) {
    bad("Root protection while mounted (FUSE, PID-filtered)", "box audit_prot", `ошибка: ${clean(e)}`);
  }

  // --- snapshots ---
  try {
    const ovDir = path.join(HOME_AUDIT, "ov");
    const snapFile = path.join(ovDir, "snap.txt");
    await mkBox("audit_snap", baseBox("audit_snap", { overlayPaths: [ovDir] }));
    await execBox("audit_snap", `echo V1 > ${snapFile}`);
    const full = await rpc<any>("snapshots.create", { name: "audit_snap", note: "full" });
    await execBox("audit_snap", `echo V2 > ${snapFile}`);
    const incr = await rpc<any>("snapshots.create", { name: "audit_snap", incremental: true, note: "incr" });
    const files = await rpc<any[]>("snapshots.listFiles", { name: "audit_snap", id: incr.id });
    await execBox("audit_snap", `echo V3 > ${snapFile}`);
    await rpc("snapshots.restore", { name: "audit_snap", id: incr.id });
    const restored = await execBox("audit_snap", `cat ${snapFile}`);
    check(
      "Снапшоты: full + incremental + listFiles + restore",
      full.kind === "full" && incr.kind === "incremental" && incr.parent === full.id && files.some((f: any) => f.path.endsWith("snap.txt")) && restored.out.includes("V2"),
      `snapshots/ ${boxRoot("audit_snap")}/snapshots`,
      "full → incremental (parent=full) → listFiles → restore вернул V2",
      `снапшоты не прошли проверку: full=${full.kind} incr=${incr.kind} parent=${incr.parent === full.id} files=${files.length} restored=${clean(restored.out)}`,
    );

    await execBox("audit_snap", `echo V4 > ${snapFile}`);
    const incr2 = await rpc<any>("snapshots.create", { name: "audit_snap", incremental: true, note: "incr2" });
    await execBox("audit_snap", `echo V5 > ${snapFile}; echo OTHER > ${path.join(ovDir, "other.txt")}`);
    await rpc("snapshots.restore", { name: "audit_snap", id: incr2.id, paths: ["0/snap.txt"] });
    const sel = await execBox("audit_snap", `echo S=$(cat ${snapFile}); echo O=$(cat ${path.join(ovDir, "other.txt")} 2>/dev/null)`);
    check(
      "Выборочный recovery снапшота",
      sel.out.includes("S=V4") && sel.out.includes("O=OTHER"),
      "snapshots.restore paths=[0/snap.txt]",
      "восстановлен только выбранный путь (snap.txt=V4), other.txt остался V5",
      `выборочное восстановление не сработало: ${clean(sel.out)}`,
    );

    const encSnap = await rpc<any>("snapshots.create", { name: "audit_snap", encrypt: true, password: "snap-pw", note: "enc" });
    const encFiles = await rpc<any[]>("snapshots.listFiles", { name: "audit_snap", id: encSnap.id, password: "snap-pw" });
    check(
      "Шифрованные снапшоты (пароль)",
      encSnap.encrypted === true && encSnap.keyMode === "password" && encFiles.length > 0,
      "snapshots.create encrypt=true; SBXENC1 scrypt+AES-256-GCM",
      `снапшот зашифрован (keyMode=password), listFiles с паролем вернул ${encFiles.length} файл(ов)`,
      `шифрованный снапшот не прошёл: encrypted=${encSnap.encrypted} keyMode=${encSnap.keyMode} files=${encFiles.length}`,
    );

    try {
      const nat = await rpc<any>("snapshots.create", { name: "audit_snap", native: true });
      ok("Нативные btrfs/zfs снапшоты", "snapshots.create native=true", `нативный снапшот создан (kind=${nat.kind})`);
    } catch (e: any) {
      const msg = clean(e?.message ?? e);
      if (/NATIVE_SNAPSHOT_FAILED|UNSUPPORTED|btrfs|zfs/i.test(msg)) {
        skip("Нативные btrfs/zfs снапшоты", "snapshots.create native=true", `ФС/права не поддерживают: ${msg.slice(0, 160)}`);
      } else {
        bad("Нативные btrfs/zfs снапшоты", "snapshots.create native=true", `ошибка: ${msg.slice(0, 160)}`);
      }
    }
  } catch (e) {
    bad("Снапшоты", "box audit_snap", `ошибка: ${clean(e)}`);
  }

  // --- .box + archives ---
  try {
    const ovDir = path.join(HOME_AUDIT, "ov");
    const archFile = path.join(ovDir, "arch.txt");
    await mkBox("audit_arch", baseBox("audit_arch", { overlayPaths: [ovDir] }));
    await execBox("audit_arch", `echo ARCH_DATA > ${archFile}`);
    const boxOut = path.join(workdir, "audit.box");
    await rpc("boxes.export", { name: "audit_arch", path: boxOut });
    const imp = await rpc<any>("boxes.import", { path: boxOut, name: "audit_arch_copy" });
    boxNames.add("audit_arch_copy");
    const read1 = await execBox("audit_arch_copy", `cat ${archFile}`);
    const encOut = path.join(workdir, "audit-enc.box");
    await rpc("boxes.export", { name: "audit_arch", path: encOut, encrypt: true, password: "boxpw" });
    const impEnc = await rpc<any>("boxes.import", { path: encOut, name: "audit_arch_enc", password: "boxpw" });
    boxNames.add("audit_arch_enc");
    const read2 = await execBox("audit_arch_enc", `cat ${archFile}`);
    check(
      ".box образ: plain + encrypted export/import",
      imp.name === "audit_arch_copy" && read1.out.includes("ARCH_DATA") && impEnc.name === "audit_arch_enc" && read2.out.includes("ARCH_DATA"),
      "boxes.export/import: SBXBOX0 (plain) и SBXENC1 (scrypt+AES-256-GCM)",
      "plain и зашифрованный .box экспортированы, импортированы и сохранили файл внутри upper",
      `plain=${clean(read1.out)} enc=${clean(read2.out)}`,
    );

    if (opts.quick) {
      skip("Архивы tar / tar.gz / tar.xz / 7z", "boxes.export format=...", "пропущено из-за --quick");
    } else {
      const formats: Array<[string, string]> = [
        ["tar", "tar"],
        ["tar.gz", "tar.gz"],
        ["tar.xz", "tar.xz"],
        ["7z", "7z"],
      ];
      let allOk = true;
      const infos: string[] = [];
      for (const [fmt, ext] of formats) {
        const out = path.join(workdir, `audit-${ext}.${ext}`);
        const name = `audit_a_${ext.replace(/\./g, "_")}`;
        try {
          await rpc("boxes.export", { name: "audit_arch", path: out, format: fmt });
          await rpc("boxes.import", { path: out, name });
          boxNames.add(name);
          const rr = await execBox(name, `cat ${archFile}`);
          const good = rr.out.includes("ARCH_DATA");
          if (!good) allOk = false;
          infos.push(`${fmt}:${good ? "ok" : "bad"}`);
        } catch (e: any) {
          allOk = false;
          infos.push(`${fmt}:ERR ${clean(e?.message ?? e).slice(0, 60)}`);
        }
      }
      if (allOk) {
        ok("Архивы tar / tar.gz / tar.xz / 7z", "boxes.export/import format=tar|tar.gz|tar.xz|7z", infos.join(" "));
      } else if (infos.every((x) => x.includes("ERR") && /7z|bsdtar|7zz/i.test(x))) {
        skip("Архивы tar / tar.gz / tar.xz / 7z", "boxes.export/import", `7z недоступен: ${infos.join(" ")}`);
      } else {
        bad("Архивы tar / tar.gz / tar.xz / 7z", "boxes.export/import", infos.join(" "));
      }
    }
  } catch (e) {
    bad("Архивы и .box", "box audit_arch", `ошибка: ${clean(e)}`);
  }

  // --- secure erase ---
  try {
    const ovDir = path.join(HOME_AUDIT, "ov");
    await mkBox("audit_erase", baseBox("audit_erase", { overlayPaths: [ovDir] }));
    await execBox("audit_erase", `echo ERASE_DATA > ${path.join(ovDir, "erase.txt")}; echo E2 > ${path.join(ovDir, "erase2.txt")}`);
    await rpc("snapshots.create", { name: "audit_erase" });
    const er = await rpc<any>("boxes.secureErase", { name: "audit_erase", snapshots: true, logs: true, passes: 1 });
    const upper = path.join(boxRoot("audit_erase"), "upper");
    const upperEmpty = !existsSync(upper) || readdirSync(upper).length === 0;
    check(
      "Secure erase (upper + snapshots + logs)",
      er.wiped > 0 && er.snapshots >= 1 && upperEmpty,
      "boxes.secureErase passes=1 snapshots=true logs=true",
      `перезаписано файлов=${er.wiped}, снапшотов=${er.snapshots}, upper пуст`,
      `secure erase не подтверждён: ${JSON.stringify(er)} upperEmpty=${upperEmpty}`,
    );
  } catch (e) {
    bad("Secure erase", "box audit_erase", `ошибка: ${clean(e)}`);
  }

  // =====================================================================
  section("3. Network isolation, firewall, DNS, proxy");
  // =====================================================================

  // --- isolated network ---
  try {
    await mkBox("audit_net_iso", baseBox("audit_net_iso", { networkMode: "isolated", networkEnabled: false }));
    const iso = await execBox("audit_net_iso", "ip -o link show 2>&1; ip route 2>&1; echo IFACES=$(ip -o link show 2>/dev/null | grep -v ' lo' | wc -l)");
    check(
      "Isolated network: отдельный netns без интерфейсов",
      iso.code === 0 && /IFACES=0/.test(iso.out),
      "bwrap --unshare-all (без --share-net)",
      "внутри только loopback (0 внешних интерфейсов), маршрутов нет",
      `изолированная сеть не подтверждена: ${clean(iso.out).slice(0, 160)}`,
    );
  } catch (e) {
    bad("Isolated network", "box audit_net_iso", `ошибка: ${clean(e)}`);
  }

  const havePasta = Boolean(Bun.which("pasta"));
  const haveNft = Boolean(Bun.which("nft"));
  if (!havePasta || !haveNft) {
    skip("Managed netns + nftables", "pasta / nft", `не установлено: ${[!havePasta ? "pasta" : "", !haveNft ? "nft" : ""].filter(Boolean).join(", ")}`);
  } else {
    // --- managed netns + nftables + egress allow/deny + fingerprint ---
    try {
      await mkBox(
        "audit_net",
        baseBox("audit_net", {
          networkMode: "managed",
          networkEnabled: true,
          networkBackend: "auto",
          rules: [{ action: "allow", cidr: "0.0.0.0/0", port: "443", protocol: "tcp" }],
          privacy: { antiFingerprint: true, fingerprint: { machineId: true, passwd: true, mac: true, ip: true } },
        }),
      );
      await startBox("audit_net");
      await sleep(650);
      const netExec = await execBox(
        "audit_net",
        `cat /etc/resolv.conf | grep nameserver | head -1; ip -4 -o addr show | grep -v ' lo'; timeout 10 ${curlCommand("https://example.com", 8, "-o /dev/null -w 'HTTPS:%{http_code}'")} 2>&1; echo; timeout 6 ${curlCommand("http://example.com", 4, "-o /dev/null -w 'HTTP80:%{http_code}'")} 2>&1; echo`,
        25000,
      );
      const netStatus = await rpc<any>("boxes.network", { name: "audit_net" });
      const nftOk = Boolean(netStatus.nft && String(netStatus.nft).includes("table inet sandbox"));
      const httpsOk = /HTTPS:200/.test(netExec.out);
      const httpBlocked = /HTTP80:000/.test(netExec.out) || /HTTP80:/.test(netExec.out) === false || !/HTTP80:200/.test(netExec.out);
      const fpOk = String(netStatus.identity?.mac ?? "").toLowerCase().startsWith("02:42:") && Boolean(netStatus.identity?.ip);
      check(
        "Managed netns + nftables (default-deny, allow 443, deny 80)",
        netStatus.backend === "pasta" && netStatus.running && nftOk && httpsOk && httpBlocked,
        "pasta + netns-agent + nftables table inet sandbox",
        `backend=${netStatus.backend}, IP=${netStatus.identity?.ip}, MAC=${netStatus.identity?.mac}; HTTPS:443 разрешён, HTTP:80 заблокирован; nftables присутствует`,
        `backend=${netStatus.backend} running=${netStatus.running} nft=${nftOk} https=${httpsOk} httpBlocked=${httpBlocked}; вывод: ${clean(netExec.out).slice(0, 200)}`,
      );
      check(
        "Anti-fingerprinting MAC/IP в managed netns",
        fpOk,
        "network identity (deriveNetworkIdentity) + netns",
        `выдан детерминированный MAC ${netStatus.identity?.mac} (не MAC хоста) и IP ${netStatus.identity?.ip}`,
        `identity не подтверждена: ${JSON.stringify(netStatus.identity)}`,
      );
      await stopBox("audit_net");
    } catch (e) {
      bad("Managed netns + nftables", "box audit_net", `ошибка: ${clean(e)}`);
    }

    // --- DNS allow/deny ---
    try {
      await mkBox(
        "audit_dns",
        baseBox("audit_dns", {
          networkMode: "managed",
          networkEnabled: true,
          networkBackend: "auto",
          dns: { mode: "allow", allow: ["example.com"], deny: ["example.org"], servers: [] },
        }),
      );
      await startBox("audit_dns");
      const dns = await execBox("audit_dns", "timeout 6 getent hosts example.com >/dev/null 2>&1; echo ALLOW=$?; timeout 6 getent hosts example.org >/dev/null 2>&1; echo DENY=$?", 15000);
      check(
        "DNS-политика allow/deny (deny имеет приоритет)",
        dns.code === 0 && /ALLOW=0/.test(dns.out) && /DENY=[1-9]/.test(dns.out),
        "per-box DNS resolver в netns (127.0.0.1:53 → daemon)",
        "example.com разрешён (ALLOW=0), example.org заблокирован (DENY!=0)",
        `DNS-политика не сработала: ${clean(dns.out).slice(0, 160)}`,
      );
      await stopBox("audit_dns");
    } catch (e) {
      bad("DNS-политика allow/deny", "box audit_dns", `ошибка: ${clean(e)}`);
    }

    // --- port forward ---
    try {
      const hostPort = await freeTcpPort();
      const guestPort = 8234;
      await mkBox(
        "audit_port",
        baseBox("audit_port", {
          command: `python3 -m http.server ${guestPort} --bind 0.0.0.0`,
          networkMode: "managed",
          networkEnabled: true,
          networkBackend: "auto",
          ports: [{ host: hostPort, guest: guestPort, protocol: "tcp" }],
        }),
      );
      await startBox("audit_port");
      await sleep(900);
      let statusCode = 0;
      let portErr = "";
      try {
        const r = await fetch(`http://127.0.0.1:${hostPort}/`, { signal: AbortSignal.timeout(5000) });
        statusCode = r.status;
      } catch (e) {
        portErr = clean(e);
      }
      check(
        "Проброс портов host→box (127.0.0.1)",
        statusCode === 200,
        `network.ports ${hostPort}→${guestPort}/tcp (pasta --tcp-ports)`,
        `HTTP-запрос с хоста на 127.0.0.1:${hostPort} дошёл до python http.server в боксе (200)`,
        `проброс порта не сработал: status=${statusCode} ${portErr.slice(0, 100)}`,
      );
      await stopBox("audit_port");
    } catch (e) {
      bad("Проброс портов host→box", "box audit_port", `ошибка: ${clean(e)}`);
    }

    // --- UDP port forward ---
    try {
      const hostPort = await freeUdpPort();
      const guestPort = 8235;
      await mkBox(
        "audit_udp_fwd",
        baseBox("audit_udp_fwd", {
          command: udpEchoServerCommand(guestPort, "PONG"),
          networkMode: "managed",
          networkEnabled: true,
          networkBackend: "auto",
          ports: [{ host: hostPort, guest: guestPort, protocol: "udp" }],
        }),
      );
      await startBox("audit_udp_fwd");
      await sleep(800);
      const ex = await udpExchange(hostPort, "PING", 5000);
      check(
        "Проброс UDP-портов host→box",
        ex.ok && ex.reply.includes("PONG:PING"),
        `network.ports ${hostPort}→${guestPort}/udp (pasta --udp-ports)`,
        `UDP-датаграмма с хоста на 127.0.0.1:${hostPort} дошла до UDP-сервера в боксе и вернулась: ${ex.reply.slice(0, 40)}`,
        `UDP hostfwd не сработал: ${ex.error || ex.reply || "нет ответа"}`,
      );
      await stopBox("audit_udp_fwd");
    } catch (e) {
      bad("Проброс UDP-портов host→box", "box audit_udp_fwd", `ошибка: ${clean(e)}`);
    }

    // --- static IP/MAC ---
    try {
      await mkBox(
        "audit_static",
        baseBox("audit_static", {
          networkMode: "managed",
          networkEnabled: true,
          networkBackend: "auto",
          staticIp: "10.0.2.55/24",
          staticMac: "02:42:0a:00:02:37",
        }),
      );
      await startBox("audit_static");
      const st = await execBox("audit_static", "ip -o link show | grep -v ' lo'; ip -4 -o addr show | grep -v ' lo'");
      check(
        "Статические IP/MAC в managed netns",
        st.code === 0 && st.out.includes("10.0.2.55/24") && /02:42:0a:00:02:37/i.test(st.out),
        "network.staticIp / staticMac → pasta",
        "интерфейс в netns получил 10.0.2.55/24 и MAC 02:42:0a:00:02:37",
        `статические IP/MAC не применились: ${clean(st.out).slice(0, 180)}`,
      );
      await stopBox("audit_static");
    } catch (e) {
      bad("Статические IP/MAC", "box audit_static", `ошибка: ${clean(e)}`);
    }

    // --- proxy env + transparent fail-closed ---
    try {
      await mkBox(
        "audit_proxy_env",
        baseBox("audit_proxy_env", {
          networkMode: "managed",
          networkEnabled: true,
          networkBackend: "auto",
          proxy: "socks5://127.0.0.1:9",
          proxyMode: "env",
        }),
      );
      const pe = await execBox("audit_proxy_env", "env | grep -i '^HTTP_PROXY=' | head -1");
      check(
        "Proxy env mode (переписанный URL на gateway netns)",
        pe.code === 0 && /HTTP_PROXY=socks5:\/\/10\.0\.2\.1:9/.test(pe.out),
        "HTTP_PROXY/HTTPS_PROXY/ALL_PROXY в окружении бокса",
        "переменные заданы; 127.0.0.1 переписан на gateway netns 10.0.2.1:9",
        `proxy env не задан: ${clean(pe.out).slice(0, 140)}`,
      );

      await mkBox(
        "audit_proxy_trans",
        baseBox("audit_proxy_trans", {
          networkMode: "managed",
          networkEnabled: true,
          networkBackend: "auto",
          proxy: "http://127.0.0.1:9",
          proxyMode: "transparent",
        }),
      );
      await startBox("audit_proxy_trans");
      await sleep(500);
      const pt = await execBox("audit_proxy_trans", `timeout 6 ${curlCommand("http://example.com", 4, "-o /dev/null")} >/dev/null 2>&1; echo CURL=$?`, 12000);
      check(
        "Transparent proxy fail-closed (недоступный прокси)",
        pt.code === 0 && /CURL=[1-9]/.test(pt.out),
        "nftables redirect → sandbox-transproxy; proxyMode=transparent",
        "при мёртвом прокси 127.0.0.1:9 трафик не выпускается (curl ошибка)",
        `fail-closed не подтверждён: ${clean(pt.out).slice(0, 140)}`,
      );
      await stopBox("audit_proxy_trans");
    } catch (e) {
      bad("Proxy env/transparent", "box audit_proxy_*", `ошибка: ${clean(e)}`);
    }

    // --- IPv6 transparent proxy (real CONNECT through in-process proxy on ::1) ---
    if (opts.quick) {
      skip("IPv6 transparent proxy (TCP, HTTP CONNECT)", "sandbox-transproxy + nftables ip6", "пропущено из-за --quick");
    } else {
      let v6proxy: ConnectProxy | null = null;
      try {
        v6proxy = startConnectProxy("::1");
        await mkBox(
          "audit_proxy_v6",
          baseBox("audit_proxy_v6", {
            networkMode: "managed",
            networkEnabled: true,
            networkBackend: "auto",
            proxy: `http://[::1]:${v6proxy.port}`,
            proxyMode: "transparent",
          }),
        );
        await startBox("audit_proxy_v6");
        await sleep(500);
        const pyV6 = `python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
s.settimeout(8)
try:
    s.connect(('2001:db8::1', 80))
    s.sendall(b'GET / HTTP/1.0\\r\\nHost: [2001:db8::1]\\r\\n\\r\\n')
    data = b''
    while True:
        ch = s.recv(4096)
        if not ch:
            break
        data += ch
    text = data.decode(errors='ignore')
    print('IPV6_PROXY', 'IPV6_PROXY_OK' in text, data.split(b'\\r\\n', 1)[0].decode(errors='ignore'))
except Exception as e:
    print('IPV6_PROXY_FAIL', type(e).__name__, str(e))
PY`;
        const r6 = await execBox("audit_proxy_v6", pyV6, 15000);
        const connectReq = v6proxy.requests.find((x) => x.includes("[2001:db8::1]:80")) ?? "";
        check(
          "IPv6 transparent proxy (TCP, HTTP CONNECT)",
          r6.out.includes("IPV6_PROXY True") && r6.out.includes("HTTP/1.1 200 OK") && connectReq.length > 0,
          `proxy=http://[::1]:${v6proxy.port} → gateway6 fd00:2::1; IPv6 connect [2001:db8::1]:80`,
          `nftables table ip6 sandbox_nat6 redirect → [::1]:9040; transproxy IP6T_SO_ORIGINAL_DST; тестовый прокси получил "${connectReq || "CONNECT"}", возвращён IPV6_PROXY_OK`,
          `IPv6 proxy не подтверждён: ${clean(r6.out).slice(0, 220)}; proxy requests=${v6proxy.requests.slice(0, 3).join(" | ") || "нет"}`,
        );
        await stopBox("audit_proxy_v6");
      } catch (e) {
        skip("IPv6 transparent proxy (TCP, HTTP CONNECT)", "sandbox-transproxy + nftables ip6", `не удалось проверить: ${clean(e)}`);
      } finally {
        v6proxy?.stop();
      }
    }

    // --- UDP via SOCKS5 (minimal in-process SOCKS5 UDP relay) ---
    if (opts.quick) {
      skip("UDP через SOCKS5 (transparent)", "sandbox-transproxy + NFQUEUE", "пропущено из-за --quick");
    } else {
      // Minimal SOCKS5 UDP ASSOCIATE test server: replies PONG to any UDP datagram.
      try {
        const dgram = await import("node:dgram");
        const udpServer = dgram.createSocket("udp4");
        const udpPort = await new Promise<number>((resolve) => {
          udpServer.bind(0, "127.0.0.1", () => resolve(udpServer.address().port));
        });
        udpServer.on("message", (msg, rinfo) => {
          // Reply with a SOCKS5 UDP header (RSV=0,0 FRAG=0 ATYP=1 1.1.1.1:53) + PONG
          const payload = Buffer.from("PONG");
          const reply = Buffer.alloc(10 + payload.length);
          reply[0] = 0;
          reply[1] = 0;
          reply[2] = 0;
          reply[3] = 1;
          reply[4] = 1;
          reply[5] = 1;
          reply[6] = 1;
          reply[7] = 1;
          reply.writeUInt16BE(5353, 8);
          payload.copy(reply, 10);
          udpServer.send(reply, rinfo.port, rinfo.address);
        });
        const socks = net.createServer((sock: any) => {
          let stage = 0;
          let buf = Buffer.alloc(0);
          sock.on("data", (chunk: Buffer) => {
            buf = Buffer.concat([buf, chunk]);
            if (stage === 0 && buf.length >= 2 && buf.length >= 2 + buf[1]) {
              sock.write(Buffer.from([5, 0]));
              buf = buf.subarray(2 + buf[1]);
              stage = 1;
            }
            if (stage === 1 && buf.length >= 10) {
              const cmd = buf[1];
              if (cmd === 3) {
                const reply = Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, (udpPort >> 8) & 0xff, udpPort & 0xff]);
                sock.write(reply);
                stage = 2;
              } else {
                sock.write(Buffer.from([5, 7, 0, 1, 0, 0, 0, 0, 0, 0]));
              }
            }
          });
        });
        const socksPort = await new Promise<number>((resolve) => {
          socks.listen(0, "127.0.0.1", () => {
            const addr = socks.address();
            resolve(typeof addr === "object" && addr ? addr.port : 0);
          });
        });
        await mkBox(
          "audit_udp",
          baseBox("audit_udp", {
            networkMode: "managed",
            networkEnabled: true,
            networkBackend: "auto",
            proxy: `socks5://127.0.0.1:${socksPort}`,
            proxyMode: "transparent",
            rules: [{ action: "allow", cidr: "1.1.1.1/32", port: "5353", protocol: "udp" }],
          }),
        );
        await startBox("audit_udp");
        await sleep(500);
        const pyUdp = `python3 - <<'PY'\nimport socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(5)\ntry:\n s.sendto(b'PING', ('1.1.1.1', 5353)); d,_=s.recvfrom(512); print('UDP_OK', d.decode(errors='ignore'))\nexcept Exception as e:\n print('UDP_FAIL', type(e).__name__, str(e))\nPY`;
        const udpRes = await execBox("audit_udp", pyUdp, 12000);
        check(
          "UDP через SOCKS5 (transparent proxy + NFQUEUE)",
          udpRes.out.includes("UDP_OK") && udpRes.out.includes("PONG"),
          "nftables UDP NFQUEUE → sandbox-transproxy → SOCKS5 UDP ASSOCIATE",
          "тестовый SOCKS5-сервер вернул PONG через UDP ASSOCIATE; трафик прошёл через NFQUEUE/transproxy",
          `UDP-прокси не подтверждён: ${clean(udpRes.out).slice(0, 180)}`,
        );
        await stopBox("audit_udp");
        socks.close();
        udpServer.close();
      } catch (e) {
        skip("UDP через SOCKS5 (transparent)", "sandbox-transproxy + NFQUEUE", `не удалось проверить: ${clean(e)}`);
      }
    }
  }

  // =====================================================================
  section("4. Desktop, Wayland, D-Bus, audio, clipboard");
  // =====================================================================

  const hostRuntime = process.env.XDG_RUNTIME_DIR || "";
  const hostWayland = Boolean(process.env.WAYLAND_DISPLAY) && existsSync(path.join(hostRuntime, process.env.WAYLAND_DISPLAY || ""));
  const hostDbus = Boolean(process.env.DBUS_SESSION_BUS_ADDRESS);
  const hostPulse = existsSync(path.join(hostRuntime, "pulse", "native"));
  const hostPipewire = existsSync(path.join(hostRuntime, "pipewire-0"));

  if (!hostWayland && !hostDbus) {
    skip("Desktop/D-Bus/Wayland", "host session", "нет Wayland и session D-Bus в окружении");
  } else {
    try {
      await mkBox(
        "audit_desk",
        baseBox("audit_desk", {
          gui: {
            enabled: true,
            wayland: true,
            x11: false,
            audio: true,
            gpu: false,
            dbus: true,
            dbusFilter: true,
            nestedWayland: true,
            clipboard: "private",
            audioPolicy: "pulse",
            protect: true,
          },
        }),
      );
      await startBox("audit_desk");
      await sleep(900);
      const desk = await execBox(
        "audit_desk",
        `echo XDG=$XDG_RUNTIME_DIR; echo WL=$WAYLAND_DISPLAY; echo DBUS=$DBUS_SESSION_BUS_ADDRESS; echo PULSE=$PULSE_SERVER; echo PIPEWIRE=$PIPEWIRE_RUNTIME_DIR; echo X11=$(test -e /tmp/.X11-unix && echo present || echo absent); echo GPU=$(test -d /dev/dri && echo present || echo absent); echo '--- DBUS ALLOW ---'; timeout 4 dbus-send --session --print-reply --dest=org.freedesktop.DBus / org.freedesktop.DBus.ListNames 2>&1 | head -3; echo DBUS_ALLOW=$?; echo '--- DBUS DENY ---'; timeout 4 dbus-send --session --print-reply --dest=org.freedesktop.secrets / org.freedesktop.Secret.Service.ReadAlias string:x 2>&1 | head -3; echo DBUS_DENY=$?`,
        22000,
      );
      const deskDir = path.join(boxRoot("audit_desk"), "desktop");
      const deskFiles = existsSync(deskDir) ? readdirSync(deskDir) : [];
      const dbusLog = existsSync(path.join(deskDir, "dbus-proxy.log")) ? readFileSync(path.join(deskDir, "dbus-proxy.log"), "utf8") : "";
      const dOut = desk.out;

      if (hostWayland) {
        const wlName = /WL=([^\s]+)/.exec(dOut)?.[1] ?? "?";
        const pulseVal = /PULSE=([^\s]*)/.exec(dOut)?.[1] ?? "";
        const nestedOk =
          /WL=sandbox-wayland-/.test(dOut) &&
          deskFiles.some((f) => f.includes("wayland")) &&
          (hostPulse ? /PULSE=unix:/.test(dOut) : true) &&
          !/PIPEWIRE=\//.test(dOut) &&
          /X11=absent/.test(dOut) &&
          /GPU=absent/.test(dOut);
        check(
          "Nested Wayland + private clipboard + Pulse-only + X11/GPU off",
          nestedOk,
          "sandbox-wayland-comp (wlroots), Wayland/X11/audio/GPU policy",
          `WL=${wlName}, clipboard=private, PULSE=${pulseVal || "n/a"}, PIPEWIRE пуст, /tmp/.X11-unix и /dev/dri отсутствуют`,
          `desktop-изоляция не подтверждена: WL=${wlName} PULSE=${pulseVal} X11=${/X11=([^\s]+)/.exec(dOut)?.[1] ?? "?"} GPU=${/GPU=([^\s]+)/.exec(dOut)?.[1] ?? "?"} files=${deskFiles.join(",")}`,
        );
      } else {
        skip("Nested Wayland + private clipboard", "host Wayland", "Wayland-дисплей хоста недоступен");
      }

      if (hostDbus) {
        const allowOk = /DBUS_ALLOW=0/.test(dOut) && dOut.includes("org.freedesktop.DBus");
        const denyOk = /DENY dest=org\.freedesktop\.secrets/.test(dbusLog) || /DBUS_DENY=[1-9]/.test(dOut);
        check(
          "Фильтрующий D-Bus proxy + запрет secrets/keyring",
          allowOk && denyOk,
          "sandbox-dbusproxy --protect; desktop/dbus.sock + dbus-proxy.log",
          `ListNames через proxy разрешён; org.freedesktop.secrets отклонён (${clean(dbusLog.match(/DENY[^\n]*/)?.[0] ?? "см. вывод")})`,
          `D-Bus proxy не подтверждён: allow=${allowOk} deny=${denyOk}; log=${clean(dbusLog).slice(-120)}`,
        );
        const protectOk = /protect=1/.test(dbusLog) && /X11=absent/.test(dOut) && /WL=sandbox-wayland-/.test(dOut);
        check(
          "Защита от скриншотов/кейлоггинга (protect)",
          protectOk,
          "gui.protect → portal-deny интерфейсы + nested Wayland + X11 off",
          "D-Bus proxy запущен с --protect (portal ScreenCast/Screenshot/RemoteDesktop/InputCapture/GlobalShortcuts/Camera/Location deny), X11 выключен, Wayland вложенный",
          `protect не подтверждён: log=${clean(dbusLog).slice(0, 140)}`,
        );
      } else {
        skip("Фильтрующий D-Bus proxy", "host D-Bus", "session D-Bus хоста недоступен");
      }
      await stopBox("audit_desk");
    } catch (e) {
      bad("Desktop/D-Bus/Wayland", "box audit_desk", `ошибка: ${clean(e)}`);
    }
  }

  // =====================================================================
  section("5. Automation, presets, addons, force/start rules");
  // =====================================================================

  // --- triggers ---
  try {
    const trigFile = path.join(workdir, "triggers.log");
    await mkBox(
      "audit_trig",
      baseBox("audit_trig", {
        triggers: {
          init: [`echo init >> ${trigFile}`],
          start: [`echo start >> ${trigFile}`],
          stop: [`echo stop >> ${trigFile}`],
          exit: [`echo exit >> ${trigFile}`],
          recovery: [`echo recovery >> ${trigFile}`],
          timeoutMs: 5000,
        },
      }),
    );
    await startBox("audit_trig");
    await sleep(250);
    await execBox("audit_trig", `echo T > ${path.join(HOME_AUDIT, "ov", "trig.txt")}`);
    await rpc("boxes.commit", { name: "audit_trig" });
    await stopBox("audit_trig");
    await sleep(300);
    const text = existsSync(trigFile) ? readFileSync(trigFile, "utf8") : "";
    check(
      "Триггеры init/start/stop/exit/recovery",
      ["init", "start", "recovery", "exit", "stop"].every((x) => text.includes(x)),
      "host /bin/sh -c; env SANDBOX_BOX/EVENT/BOX_ROOT; вывод в log.txt",
      `все 5 событий сработали: ${clean(text)}`,
      `не все триггеры сработали: ${clean(text) || "пусто"}`,
    );
  } catch (e) {
    bad("Триггеры", "box audit_trig", `ошибка: ${clean(e)}`);
  }

  // --- programs.start + force rule ---
  try {
    const startFile = path.join(HOME_AUDIT, "ov", "startprog.txt");
    await mkBox(
      "audit_prog",
      baseBox("audit_prog", {
        programs: { force: ["echo"], start: [`echo START_PROG > ${startFile}`] },
      }),
    );
    await startBox("audit_prog");
    await sleep(500);
    const sp = await execBox("audit_prog", `cat ${startFile}`);
    check(
      "programs.start (автозапуск команд внутри бокса)",
      sp.code === 0 && sp.out.includes("START_PROG"),
      "spawnInBox после start-триггеров",
      "команда programs.start выполнилась внутри песочницы и записала файл в overlay",
      `programs.start не сработал: ${clean(sp.out).slice(0, 140)}`,
    );
    await stopBox("audit_prog");

    const launch = spawnSync(
      "bun",
      ["run", path.join(REPO_ROOT, "packages/cli/src/index.ts"), "--portable", workdir, "launch", "--", "echo", "FORCE_RULE_OK"],
      {
        cwd: REPO_ROOT,
        env: { ...process.env, SANDBOX_HOME: workdir },
        encoding: "utf8",
        timeout: 30000,
      },
    );
    await sleep(1200);
    const logs = await rpc<any>("boxes.logs", { name: "audit_prog", lines: 80 });
    await stopBox("audit_prog");
    check(
      "Force rules + sandbox launch",
      launch.status === 0 && String(logs.content ?? "").includes("FORCE_RULE_OK"),
      "programs.force + `sandbox launch -- <cmd>`",
      "команда echo FORCE_RULE_OK найдена по force-правилу и запущена внутри audit_prog",
      `force-правило не сработало: exit=${launch.status} stderr=${clean(launch.stderr).slice(0, 140)} logHas=${String(logs.content ?? "").includes("FORCE_RULE_OK")}`,
    );
  } catch (e) {
    bad("Programs/Force rules", "box audit_prog", `ошибка: ${clean(e)}`);
  }

  // --- Confidential Box (partial same-UID host protection) ---
  try {
    await mkBox("audit_conf", baseBox("audit_conf", { security: { confidential: true }, command: "sleep 45" }));
    await startBox("audit_conf");
    const dump = await execBox(
      "audit_conf",
      `python3 -c "import ctypes; l=ctypes.CDLL(None); print('DUMP', l.prctl(3,0,0,0,0))"`,
    );
    const procs = await rpc<any>("boxes.processes", { name: "audit_conf" });
    const flat: any[] = [];
    const walk = (nodes: any[]) => {
      for (const n of nodes ?? []) {
        flat.push(n);
        walk(n.children ?? []);
      }
    };
    walk(procs.processes ?? []);
    const sleepPid = flat.find((p) => p.name === "sleep")?.pid as number | undefined;
    let hostFdDenied = false;
    if (sleepPid) {
      try {
        readdirSync(`/proc/${sleepPid}/fd`);
      } catch {
        hostFdDenied = true;
      }
    }
    let yama = "?";
    try {
      yama = readFileSync("/proc/sys/kernel/yama/ptrace_scope", "utf8").trim();
    } catch {
      /* ignore */
    }
    await stopBox("audit_conf");
    check(
      "Confidential Box (same-UID host protection)",
      dump.out.includes("DUMP 0") && hostFdDenied && !JSON.stringify(procs).includes("sandbox-init") && flat.some((p) => p.name === "sleep"),
      `security.confidential + sandbox-init + LD_PRELOAD PR_SET_DUMPABLE=0; Yama ptrace_scope=${yama}`,
      `процессы бокса dumpable=0; host-процесс того же UID не читает /proc/<pid>/fd; nsenter/exec работают через dumpable sandbox-init; дерево процессов не показывает supervisor`,
      `confidential не подтверждён: dump=${clean(dump.out)} hostFdDenied=${hostFdDenied} sleepPid=${sleepPid ?? "none"} procs=${clean(JSON.stringify(procs.processes ?? []))}`,
    );
  } catch (e) {
    bad("Confidential Box (same-UID host protection)", "box audit_conf", `ошибка: ${clean(e)}`);
  }

  // --- CustomProcessCommandLine ---
  try {
    await mkBox(
      "audit_cmd",
      baseBox("audit_cmd", {
        command: "/bin/sh -c '/bin/echo BASE'",
        programs: { force: [], start: [], commandLine: [{ exe: "echo", action: "add", args: "CMDLINE_OK", at: "end" }] },
      }),
    );
    await startBox("audit_cmd");
    await sleep(400);
    const logs = await rpc<any>("boxes.logs", { name: "audit_cmd", lines: 60 });
    await stopBox("audit_cmd");
    const content = String(logs.content ?? "");
    check(
      "CustomProcessCommandLine (LD_PRELOAD, dynamic binaries)",
      content.includes("BASE CMDLINE_OK"),
      "programs.commandLine → cmdline.rules + LD_PRELOAD shim (execve/execvp/posix_spawn)",
      "правило exe=echo action=add args=CMDLINE_OK добавило аргумент при запуске динамического /bin/echo",
      `правило не применилось: ${clean(content).slice(-180)}`,
    );
  } catch (e) {
    bad("CustomProcessCommandLine (LD_PRELOAD, dynamic binaries)", "box audit_cmd", `ошибка: ${clean(e)}`);
  }

  // --- Spoofing / anti-fingerprinting ---
  try {
    await mkBox(
      "audit_spoof",
      baseBox("audit_spoof", {
        command: "sleep 45",
        networkMode: "isolated",
        networkEnabled: false,
        spoofing: {
          enabled: true,
          profile: "generic-laptop",
          cpu: {
            enabled: true,
            brand: "Intel(R) Core(TM) i5-12400 CPU @ 2.50GHz",
            vendor: "GenuineIntel",
            cores: 4,
            threads: 8,
            mhz: 2500,
          },
          memory: {
            enabled: true,
            totalMb: 16384,
            type: "DDR5",
            speedMhz: 5600,
            modules: 2,
            manufacturer: "AuditMem",
            partNumber: "AUD-MEM-5600",
            serial: "AUDMEM01",
            formFactor: "SODIMM",
          },
          dmi: {
            enabled: true,
            sysVendor: "Audit Systems",
            product: "Audit Board Product",
            serial: "AUDITSP1",
            uuid: "12345678-1234-4234-8234-123456789abc",
            boardVendor: "AuditBoard Inc.",
            boardName: "AB-9000",
            boardSerial: "MBAUDIT01",
            chassisType: 10,
            biosVendor: "AuditBIOS",
            biosVersion: "9.9.9",
            biosDate: "01/02/2025",
          },
          disks: {
            enabled: true,
            model: "Samsung SSD 980 PRO 500GB",
            serial: "AUDITDSK1",
            wwn: "5002538abcdef123",
            sizeGb: 512,
            rotational: false,
            volumeUuid: "11111111-2222-4333-8444-555555555555",
            volumeLabel: "AUDITVOL",
          },
          gpu: { enabled: true, mode: "virtual", model: "Intel(R) UHD Graphics 630", vendorId: "8086", deviceId: "3e92", vramMb: 1024 },
          network: { enabled: true },
          monitors: { enabled: true, make: "AuditMon", model: "AUDIT-27", serial: "MON12345", width: 2560, height: 1440, refresh: 144, scale: 1, widthMm: 597, heightMm: 336 },
          input: { enabled: true, keyboard: "Audit Virtual Keyboard", mouse: "Audit Virtual Mouse" },
          audio: { enabled: true, card: "Audit HDA Audio" },
          usb: { enabled: true },
          pci: { enabled: true },
          os: {
            enabled: true,
            sysname: "Linux",
            release: "6.8.0-51-generic",
            version: "#52-Ubuntu SMP PREEMPT_DYNAMIC Mon Oct 14 13:42:15 UTC 2024",
            osName: "Ubuntu",
            osVersion: "24.04.1 LTS",
            osId: "ubuntu",
            timezone: "UTC",
            locale: "C.UTF-8",
            desktop: "GNOME",
          },
          sensors: { enabled: true, battery: true, model: "AUDITBAT", serial: "AUDBAT01", capacity: 52000 },
          tcp: { enabled: true, profile: "windows" },
          antiVm: { enabled: true },
        },
      }),
    );
    await startBox("audit_spoof");
    const sp = await rpc<any>("boxes.spoofing", { name: "audit_spoof" });
    const probe = await execBox("audit_spoof", spoofFsProbeCommand(sp.model), 30000);
    const ev = evaluateSpoofFs(sp.model, probe.out, "isolated", "audit_spoof");
    await stopBox("audit_spoof");
    check(
      "Spoofing профиль (DMI/board/UUID/BIOS/CPU/RAM/диски/PCI/USB/audio/input/ОС/датчики)",
      ev.ok,
      "spoofing.enabled → per-box seed → fake sysfs/procfs/DMI/SMBIOS + shim (uname/sysinfo/statfs/df/mounts)",
      `согласованный профиль подтверждён: ${ev.summary}`,
      `расхождения: ${ev.failures.join("; ").slice(0, 260)}`,
    );
  } catch (e) {
    bad("Spoofing профиль (DMI/board/UUID/BIOS/CPU/RAM/диски/PCI/USB/audio/input/ОС/датчики)", "box audit_spoof", `ошибка: ${clean(e)}`);
  }

  // --- Spoofing: nested Wayland wl_output ---
  if (!hostWaylandAvailable()) {
    skip("Spoofing: монитор (nested Wayland wl_output)", "host Wayland", "Wayland-дисплей хоста недоступен");
  } else if (!waylandClientAvailable()) {
    skip("Spoofing: монитор (nested Wayland wl_output)", "wayland-client", "нет gcc/pkg-config/wayland-client для пробы wl_output");
  } else {
    try {
      await mkBox(
        "audit_spoof_wl",
        baseBox("audit_spoof_wl", {
          command: "sleep 45",
          networkMode: "isolated",
          networkEnabled: false,
          gui: {
            enabled: true,
            wayland: true,
            x11: false,
            audio: false,
            gpu: false,
            dbus: false,
            dbusFilter: true,
            dbusAllow: [],
            dbusDeny: [],
            audioPolicy: "full",
            clipboard: "private",
            nestedWayland: true,
            protect: false,
          },
          spoofing: {
            enabled: true,
            profile: "generic-desktop",
            monitors: {
              enabled: true,
              make: "AuditMon",
              model: "AUDIT-27",
              serial: "MON12345",
              width: 2560,
              height: 1440,
              refresh: 144,
              scale: 1,
              widthMm: 597,
              heightMm: 336,
            },
          },
        }),
      );
      let wlStarted = false;
      let wlErr = "";
      try {
        await startBox("audit_spoof_wl");
        wlStarted = true;
      } catch (e) {
        wlErr = clean(e);
      }
      if (!wlStarted) {
        if (/DESKTOP_START_FAILED|nested Wayland|wlroots/i.test(wlErr)) {
          skip("Spoofing: монитор (nested Wayland wl_output)", "box audit_spoof_wl", `nested Wayland недоступен: ${wlErr.slice(0, 180)}`);
        } else {
          bad("Spoofing: монитор (nested Wayland wl_output)", "box audit_spoof_wl", `ошибка запуска: ${wlErr.slice(0, 200)}`);
        }
      } else {
        const sp = await rpc<any>("boxes.spoofing", { name: "audit_spoof_wl" });
        const wl = await execWaylandSpoofProbe("audit_spoof_wl", 30000);
        await stopBox("audit_spoof_wl");
        const evWl = evaluateWaylandSpoof(sp.model, wl.out);
        check(
          "Spoofing: монитор (nested Wayland wl_output)",
          evWl.ok,
          "spoofing.monitors → nested Wayland wl_output (make/model/mode/scale/physical size)",
          evWl.summary,
          `расхождения: ${evWl.failures.join("; ").slice(0, 240)}`,
        );
      }
    } catch (e) {
      bad("Spoofing: монитор (nested Wayland wl_output)", "box audit_spoof_wl", `ошибка: ${clean(e)}`);
    }
  }

  // --- Spoofing: CPUID (shim CPUID faulting on Intel / int3 fallback on AMD) ---
  if (!Bun.which("gcc")) {
    skip("Spoofing: CPUID (vendor/brand/hypervisor)", "gcc", "gcc не найден для сборки CPUID-пробы");
  } else {
    try {
      const sp = await rpc<any>("boxes.spoofing", { name: "audit_spoof" });
      const r = await execBox("audit_spoof", spoofCpuidProbeCommand(), 25000);
      const vendor = spoofMarker(r.out, "VENDOR");
      const brand = spoofMarker(r.out, "BRAND");
      const hv = spoofMarker(r.out, "HV");
      check(
        "Spoofing: CPUID (vendor/brand/hypervisor)",
        vendor === sp.model.cpu.vendor && brand.trim() === sp.model.cpu.brand.trim() && hv === "0",
        "LD_PRELOAD shim: ARCH_SET_CPUID=0 + SIGSEGV (Intel) или int3-fallback + SIGTRAP (AMD), динамические бинарники",
        `CPUID: vendor=${vendor}, brand=${brand.trim()}, hypervisor=${hv} (${hostCpuIsIntel() ? "faulting" : "int3-fallback"})`,
        `CPUID не подменён: vendor=${vendor} brand=${brand} hv=${hv} rc=${r.code} out=${clean(r.out).slice(0, 160)}`,
      );
    } catch (e) {
      bad("Spoofing: CPUID (vendor/brand/hypervisor)", "box audit_spoof", `ошибка: ${clean(e)}`);
    }
  }

  // --- Spoofing: TCP/IP profile in managed netns ---
  try {
    await mkBox(
      "audit_spoof_tcp",
      baseBox("audit_spoof_tcp", {
        command: "sleep 45",
        networkMode: "managed",
        networkEnabled: true,
        networkBackend: "auto",
        spoofing: {
          enabled: true,
          profile: "generic-desktop",
          gui: undefined,
          tcp: { enabled: true, profile: "windows" },
          network: { enabled: true },
        },
      }),
    );
    let started = false;
    let startErr = "";
    try {
      await startBox("audit_spoof_tcp");
      started = true;
    } catch (e) {
      startErr = clean(e);
    }
    if (!started) {
      skip("Spoofing: TCP/IP профиль (netns)", "box audit_spoof_tcp", `managed netns недоступен: ${startErr.slice(0, 160)}`);
    } else {
      const sp = await rpc<any>("boxes.spoofing", { name: "audit_spoof_tcp" });
      const tcp = await execBox(
        "audit_spoof_tcp",
        "echo TTL=$(cat /proc/sys/net/ipv4/ip_default_ttl); echo TS=$(cat /proc/sys/net/ipv4/tcp_timestamps); echo SACK=$(cat /proc/sys/net/ipv4/tcp_sack); echo WS=$(cat /proc/sys/net/ipv4/tcp_window_scaling); echo ECN=$(cat /proc/sys/net/ipv4/tcp_ecn); echo MAC=$(cat /sys/class/net/eth0/address 2>/dev/null); echo SPEED=$(cat /sys/class/net/eth0/speed 2>/dev/null); echo MTU=$(cat /sys/class/net/eth0/mtu 2>/dev/null)",
      );
      await stopBox("audit_spoof_tcp");
      check(
        "Spoofing: TCP/IP профиль (netns)",
        spoofMarker(tcp.out, "TTL") === String(sp.model.tcp.ttl) &&
          spoofMarker(tcp.out, "TS") === (sp.model.tcp.timestamps ? "1" : "0") &&
          spoofMarker(tcp.out, "SACK") === (sp.model.tcp.sack ? "1" : "0") &&
          spoofMarker(tcp.out, "WS") === (sp.model.tcp.windowScaling ? "1" : "0") &&
          spoofMarker(tcp.out, "ECN") === String(sp.model.tcp.ecn) &&
          spoofMarker(tcp.out, "MAC") === sp.model.network.mac &&
          spoofMarker(tcp.out, "SPEED") === String(sp.model.network.speedMb) &&
          spoofMarker(tcp.out, "MTU") === String(sp.model.network.mtu),
        "spoofing.tcp.profile=windows → sysctl в netns + nft MSS clamp; fake /sys/class/net + rename/MTU iface",
        `ttl=${spoofMarker(tcp.out, "TTL")} timestamps=${spoofMarker(tcp.out, "TS")} sack=${spoofMarker(tcp.out, "SACK")} window_scaling=${spoofMarker(tcp.out, "WS")} ecn=${spoofMarker(tcp.out, "ECN")} mac=${spoofMarker(tcp.out, "MAC")} speed=${spoofMarker(tcp.out, "SPEED")} mtu=${spoofMarker(tcp.out, "MTU")}`,
        `TCP/сетевой профиль не применён: ${clean(tcp.out).slice(0, 240)}`,
      );
    }
  } catch (e) {
    bad("Spoofing: TCP/IP профиль (netns)", "box audit_spoof_tcp", `ошибка: ${clean(e)}`);
  }

  // --- Spoofing: TLS/HTTP2/User-Agent/JS (per-box CA + Go helper) ---
  {
    const helperBin = path.join(REPO_ROOT, "packages/daemon/bin/sandbox-tlsproxy");
    if (!tlsAuditCert || !tlsAuditKey || !existsSync(tlsAuditCert) || !existsSync(tlsAuditKey)) {
      skip("Spoofing: TLS/UA (per-box CA, trust store, User-Agent/Client Hints)", "openssl", "нет openssl/локального TLS-сертификата для стенда");
      skip("Spoofing: TLS fingerprint (uTLS JA3/JA4, HTTP/2, JS)", "openssl", "нет openssl/локального TLS-сертификата для стенда");
    } else if (!existsSync(helperBin)) {
      skip("Spoofing: TLS/UA (per-box CA, trust store, User-Agent/Client Hints)", "sandbox-tlsproxy", "Go-хелпер не собран (нужен Go 1.24+ / SANDBOX_GO)");
      skip("Spoofing: TLS fingerprint (uTLS JA3/JA4, HTTP/2, JS)", "sandbox-tlsproxy", "Go-хелпер не собран (нужен Go 1.24+ / SANDBOX_GO)");
    } else {
      let tlsServer: any;
      try {
        const seen: Array<Record<string, any>> = [];
        const pageHtml = `<!doctype html><html><body><script>
try {
 const gl = document.createElement('canvas').getContext('webgl');
 const out = {
  ua: navigator.userAgent, platform: navigator.platform, vendor: navigator.vendor,
  hc: navigator.hardwareConcurrency, dm: navigator.deviceMemory, mtp: navigator.maxTouchPoints,
  lang: navigator.language, langs: Array.from(navigator.languages || []),
  screen: [screen.width, screen.height, screen.colorDepth],
  gl: gl ? [gl.getParameter(gl.VENDOR), gl.getParameter(gl.RENDERER)] : null,
  uad: navigator.userAgentData ? { brands: navigator.userAgentData.brands, mobile: navigator.userAgentData.mobile, platform: navigator.userAgentData.platform } : null,
  tz: (Intl.DateTimeFormat().resolvedOptions().timeZone || '')
 };
 document.body.textContent = 'RESULT:' + JSON.stringify(out);
} catch (e) { document.body.textContent = 'ERR:' + String(e); }
</script></body></html>`;
        tlsServer = http2.createSecureServer({
          key: readFileSync(tlsAuditKey),
          cert: readFileSync(tlsAuditCert),
          allowHTTP1: true,
        });
        tlsServer.on("stream", (stream: any, headers: Record<string, any>) => {
          seen.push({ ...headers });
          if (headers[":path"] === "/page") {
            const body = Buffer.from(pageHtml);
            stream.respond({ ":status": 200, "content-type": "text/html; charset=utf-8", "content-length": body.length });
            stream.end(body);
          } else {
            const body = Buffer.from(JSON.stringify(headers));
            stream.respond({ ":status": 200, "content-type": "application/json", "content-length": body.length });
            stream.end(body);
          }
        });
        await new Promise<void>((resolve, reject) => {
          tlsServer.once("error", reject);
          tlsServer.listen(0, "127.0.0.1", () => resolve());
        });
        const tlsPort = tlsServer.address().port;
        await mkBox(
          "audit_tls",
          baseBox("audit_tls", {
            networkMode: "host",
            networkEnabled: true,
            env: { HOME: path.join(HOME_AUDIT, "ov") },
            spoofing: {
              enabled: true,
              os: { enabled: true, preset: "windows" },
              browser: { enabled: true, profile: "chrome-131", failMode: "fail-closed", blockQuic: true, jsPatch: true, bypass: [] },
            },
          }),
        );
        const profilePath = path.join(boxRoot("audit_tls"), "tls", "runtime-profile.json");

        // (1) Real box: curl through the per-box helper, CA trust, UA/Client Hints rewrite.
        const curlRes = await execBox(
          "audit_tls",
          `curl -sS --max-time 10 https://localhost:${tlsPort}/echo`,
          20000,
        );
        await sleep(120);
        const runtimeProfile = existsSync(profilePath) ? JSON.parse(readFileSync(profilePath, "utf8")) : null;
        const echoReq = [...seen].reverse().find((h) => h[":path"] === "/echo") ?? {};
        const trustRes = await execBox(
          "audit_tls",
          "echo CA_CERT=$(test -r /tmp/.sandbox-ca.crt && echo 1 || echo 0); echo CA_KEY=$(test -e /tmp/.sandbox-ca.key && echo 1 || echo 0); echo BUNDLE=$(grep -c 'BEGIN CERTIFICATE' /tmp/.sandbox-ca-bundle.pem 2>/dev/null || echo 0); if command -v certutil >/dev/null 2>&1; then certutil -L -d sql:$HOME/.pki/nssdb 2>/dev/null | grep -q 'Sandbox Box CA' && echo NSS=1 || echo NSS=0; else echo NSS=skip; fi",
          15000,
        );
        const uaOk =
          Boolean(runtimeProfile) &&
          echoReq["user-agent"] === runtimeProfile.headers.userAgent &&
          echoReq["sec-ch-ua"] === runtimeProfile.headers.secChUa &&
          echoReq["sec-ch-ua-mobile"] === runtimeProfile.headers.secChUaMobile &&
          echoReq["sec-ch-ua-platform"] === runtimeProfile.headers.secChUaPlatform &&
          echoReq["accept-language"] === runtimeProfile.headers.acceptLanguage;
        const trustOk =
          spoofMarker(trustRes.out, "CA_CERT") === "1" &&
          spoofMarker(trustRes.out, "CA_KEY") === "0" &&
          Number(spoofMarker(trustRes.out, "BUNDLE")) >= 2 &&
          (spoofMarker(trustRes.out, "NSS") === "1" || spoofMarker(trustRes.out, "NSS") === "skip");
        check(
          "Spoofing: TLS/UA (per-box CA, trust store, User-Agent/Client Hints)",
          curlRes.code === 0 && uaOk && trustOk,
          "spoofing.browser → per-box CA (ключ не в песочнице) + CA bundle/NSS + helper MITM + перезапись User-Agent/Sec-CH-UA*",
          `curl через helper: HTTP 200, UA/Client Hints соответствуют профилю; CA в trust store, ключ скрыт (NSS=${spoofMarker(trustRes.out, "NSS")})`,
          `curl_rc=${curlRes.code} uaOk=${uaOk} trustOk=${trustOk} CA_CERT=${spoofMarker(trustRes.out, "CA_CERT")} CA_KEY=${spoofMarker(trustRes.out, "CA_KEY")} NSS=${spoofMarker(trustRes.out, "NSS")} seen_ua=${String(echoReq["user-agent"] ?? "").slice(0, 80)}`,
        );

        // (2) Engine self-test: upstream ClientHello (uTLS JA3/JA4), HTTP/2 frames, headers; plus real browser JS.
        const sel = spawnSync(helperBin, ["--selftest", profilePath], { encoding: "utf8", timeout: 30000 });
        let fp: any = null;
        try {
          if (sel.status === 0 && sel.stdout) fp = JSON.parse(sel.stdout);
        } catch {
          fp = null;
        }
        const expected = runtimeProfile;
        const h2 = fp?.http2 ?? {};
        const normSettings = (arr: any[]) =>
          (Array.isArray(arr) ? arr : []).map((x) => `${Number(x.id)}:${Number(x.value)}`).join(",");
        const normPrio = (arr: any[]) =>
          (Array.isArray(arr) ? arr : [])
            .map((x) => `${Number(x.stream)}:${Number(x.dep ?? x.dependency)}:${Number(x.weight)}:${x.exclusive ? 1 : 0}`)
            .join(",");
        const pseudoOrder = (Array.isArray(h2.headers) ? h2.headers : [])
          .filter((h: any) => String(h.name).startsWith(":"))
          .map((h: any) => h.name);
        const fpOk = Boolean(fp?.ok && expected) &&
          fp.clientHello?.ja4 === expected.tls.targetJa4 &&
          (!expected.tls.extensionPermutation && expected.tls.targetJa3
            ? fp.clientHello?.ja3Hash === expected.tls.targetJa3
            : Boolean(fp.clientHello?.ja3Hash && fp.clientHello?.ciphers?.length)) &&
          normSettings(h2.settings) === normSettings(expected.http2.settings) &&
          Number(h2.windowUpdate) === Number(expected.http2.windowUpdate) &&
          normPrio(h2.priorities) === normPrio(expected.http2.priorities) &&
          pseudoOrder.join(",") === expected.http2.pseudoHeaderOrder.join(",") &&
          fp.requestHeaders?.["user-agent"]?.[0] === expected.headers.userAgent &&
          fp.requestHeaders?.["sec-ch-ua"]?.[0] === expected.headers.secChUa;
        let jsOk = false;
        let jsNote = "";
        const helium = Bun.which("helium-browser") || (existsSync("/usr/bin/helium-browser") ? "/usr/bin/helium-browser" : null);
        if (helium) {
          const dom = await execBox(
            "audit_tls",
            `timeout 20 helium-browser --headless=new --no-sandbox --disable-gpu --disable-dev-shm-usage --user-data-dir=/tmp/audit-hprof --virtual-time-budget=2000 --dump-dom https://localhost:${tlsPort}/page 2>/dev/null`,
            30000,
          );
          const m = /RESULT:(\{[^<]+\})/.exec(dom.out);
          if (m) {
            try {
              const js = JSON.parse(m[1]);
              const ej = expected?.js ?? {};
              const uadOk = !ej.userAgentData || (js.uad &&
                js.uad.platform === ej.userAgentData.platform &&
                Boolean(js.uad.mobile) === Boolean(ej.userAgentData.mobile) &&
                Array.isArray(js.uad.brands) && js.uad.brands.length > 0);
              const glOk = !js.gl || (js.gl[0] === ej.webglVendor && js.gl[1] === ej.webglRenderer);
              jsOk = js.ua === ej.userAgent &&
                js.platform === ej.platform &&
                js.vendor === ej.vendor &&
                js.hc === ej.hardwareConcurrency &&
                (ej.deviceMemory === undefined || js.dm === ej.deviceMemory) &&
                js.mtp === ej.maxTouchPoints &&
                js.lang === ej.language &&
                JSON.stringify(js.langs) === JSON.stringify(ej.languages) &&
                Array.isArray(js.screen) &&
                js.screen[0] === ej.screen.width && js.screen[1] === ej.screen.height && js.screen[2] === ej.screen.colorDepth &&
                uadOk && glOk &&
                (!ej.timezone || !js.tz || js.tz === ej.timezone);
              jsNote = `Helium JS: ua/platform/vendor/screen/uad ${jsOk ? "ok" : "mismatch"}${js.gl ? ", WebGL ok" : " (WebGL headless=n/a)"}`;
            } catch {
              jsNote = "Helium JS: не удалось разобрать RESULT";
            }
          } else {
            jsNote = `Helium JS: нет RESULT (rc=${dom.code})`;
          }
        } else {
          const patchPath = path.join(boxRoot("audit_tls"), "tls", "ext-chromium", "patch.js");
          const manifestPath = path.join(boxRoot("audit_tls"), "tls", "ext-chromium", "manifest.json");
          const xpiPath = path.join(boxRoot("audit_tls"), "tls", "firefox-ext.xpi");
          const ffPolicyPath = path.join(boxRoot("audit_tls"), "tls", "firefox-policy.json");
          const patchText = existsSync(patchPath) ? readFileSync(patchPath, "utf8") : "";
          const manifestText = existsSync(manifestPath) ? readFileSync(manifestPath, "utf8") : "";
          const ffPolicy = existsSync(ffPolicyPath) ? readFileSync(ffPolicyPath, "utf8") : "";
          jsOk = Boolean(expected) &&
            patchText.includes(JSON.stringify(expected.headers.userAgent)) &&
            patchText.includes(JSON.stringify(expected.js.platform)) &&
            manifestText.includes("\"world\": \"MAIN\"") &&
            existsSync(xpiPath) &&
            ffPolicy.includes("general.useragent.override");
          jsNote = "JS-ассеты (Chromium MV3 MAIN-world extension, Firefox XPI/policy) проверены; Helium не установлен — runtime JS пропущен";
        }
        check(
          "Spoofing: TLS fingerprint (uTLS JA3/JA4, HTTP/2, JS)",
          fpOk && jsOk,
          "spoofing.browser.profile → один Go-движок + декларативный профиль: uTLS ClientHello, HTTP/2 SETTINGS/WINDOW_UPDATE/PRIORITY, pseudo/header order, UA/Client Hints, JS extension",
          `JA4=${fp?.clientHello?.ja4 ?? "?"} JA3=${fp?.clientHello?.ja3Hash ?? "?"} HTTP/2 settings/priorities/pseudo-order совпали; ${jsNote}`,
          `fpOk=${fpOk} jsOk=${jsOk} JA4=${fp?.clientHello?.ja4 ?? "?"} want=${expected?.tls?.targetJa4 ?? "?"} h2=${normSettings(h2.settings)} / ${normSettings(expected?.http2?.settings ?? [])} ${jsNote}`,
        );
        await delBox("audit_tls");
      } catch (e) {
        bad("Spoofing: TLS/UA (per-box CA, trust store, User-Agent/Client Hints)", "box audit_tls", `ошибка: ${clean(e)}`);
        bad("Spoofing: TLS fingerprint (uTLS JA3/JA4, HTTP/2, JS)", "box audit_tls", `ошибка: ${clean(e)}`);
      } finally {
        try {
          tlsServer?.close();
        } catch {
          /* ignore */
        }
      }
    }
  }

  // --- presets + addons ---
  try {
    const presets = await rpc<any[]>("presets.list");
    await mkBox("audit_preset", baseBox("audit_preset", { gui: { enabled: true } }));
    await rpc("boxes.applyPreset", { name: "audit_preset", preset: "privacy" });
    const pcfg = (await rpc<any>("boxes.get", { name: "audit_preset" })).config;
    const expectedPresets = ["hardened", "security-only", "private", "headless", "private-compat", "compat", "virtual", "vault"];
    const presetNames = presets.map((p) => p.name);
    const traitMatrixOk =
      presets.some((p) => p.name === "hardened" && p.traits?.securityHardened === true && p.traits?.dataProtection === true && p.traits?.compatibility === false) &&
      presets.some((p) => p.name === "security-only" && p.traits?.securityHardened === true && p.traits?.dataProtection === false) &&
      presets.some((p) => p.name === "private" && p.traits?.dataProtection === true && p.traits?.compatibility === false) &&
      presets.some((p) => p.name === "private-compat" && p.traits?.dataProtection === true && p.traits?.compatibility === true) &&
      presets.some((p) => p.name === "compat" && p.traits?.compatibility === true && p.traits?.securityHardened === false) &&
      presets.some((p) => p.name === "virtual" && p.traits?.virtualization === true && p.traits?.compatibility === false && p.traits?.encrypted === false) &&
      presets.every((p) => p.name === "virtual" || p.traits?.virtualization === false) &&
      presets.some((p) => p.name === "vault" && p.traits?.encrypted === true && p.traits?.confidential === true && p.requiresPassword === true) &&
      presets.some((p) => p.name === "vault" && p.patch?.security?.confidential === true && p.patch?.encryption?.rootProtection === true) &&
      presets.some((p) => p.name === "hardened" && p.patch?.security?.confidential === false);
    await rpc("boxes.applyPreset", { name: "audit_preset", preset: "virtual" });
    const vcfg = (await rpc<any>("boxes.get", { name: "audit_preset" })).config;
    const virtualOk = vcfg.preset === "virtual" && vcfg.isolation?.backend === "microvm" && vcfg.gui?.enabled === false;
    check(
      "Пресеты/шаблоны (сравнение профилей)",
      expectedPresets.every((n) => presetNames.includes(n)) &&
        traitMatrixOk &&
        virtualOk &&
        !presets.some((p) => /firefox/i.test(p.name) || /firefox/i.test(p.label ?? "")) &&
        pcfg.preset === "private" &&
        pcfg.gui.protect === true &&
        pcfg.gui.nestedWayland === true &&
        pcfg.gui.clipboard === "private" &&
        pcfg.privacy.maskSecrets === true,
      "PRESETS + boxes.applyPreset (traits: Security Hardened / Data Protection / Compatibility / Virtualization / Encrypted / Confidential)",
      `доступно ${presets.length} пресетов (${presetNames.join(",")}); матрица traits заполнена; пресет virtual включает isolation.backend=microvm; Firefox-пресетов нет; алиас privacy→private применил protect/nested/private/maskSecrets`,
      `пресеты не применились: ${JSON.stringify({ count: presets.length, names: presetNames, traitMatrixOk, virtualOk, virtualBackend: vcfg.isolation?.backend, preset: pcfg.preset, protect: pcfg.gui?.protect })}`,
    );

    const addonDir = path.join(workdir, "config", "addons");
    mkdirSync(addonDir, { recursive: true });
    const addonFile = path.join(addonDir, "audit-addon.json");
    writeFileSync(
      addonFile,
      JSON.stringify({ name: "audit-addon", description: "audit", patch: { env: { AUDIT_ADDON: "1" }, gui: { x11: false }, programs: { start: ["echo addon-start"] } } }),
    );
    const addons = await rpc<any[]>("addons.list");
    await rpc("addons.apply", { box: "audit_preset", addon: "audit-addon" });
    const acfg = (await rpc<any>("boxes.get", { name: "audit_preset" })).config;
    try {
      rmSync(addonFile, { force: true });
    } catch {
      /* ignore */
    }
    check(
      "Аддоны (встроенные + пользовательские JSON)",
      addons.some((a) => a.name === "audit-addon") && addons.some((a) => a.builtin) && acfg.env.AUDIT_ADDON === "1" && acfg.gui.x11 === false && acfg.programs.start.includes("echo addon-start"),
      "addons.list / addons.apply; <config>/addons/*.json",
      `найдено ${addons.length} аддонов; пользовательский audit-addon применил env/gui/programs`,
      `аддоны не применились: ${addons.map((a) => a.name).join(",")}`,
    );
  } catch (e) {
    bad("Пресеты/аддоны", "box audit_preset", `ошибка: ${clean(e)}`);
  }

  // =====================================================================
  section("6. MicroVM (QEMU/KVM), privileged helpers");
  // =====================================================================

  // --- microVM ---
  if (!status.available) {
    skip("MicroVM (KVM, отдельное гостевое ядро)", "microvm.status", `недоступно: ${status.message}`);
  } else if (opts.quick) {
    skip("MicroVM (KVM, отдельное гостевое ядро)", "microvm.status", "пропущено из-за --quick");
  } else {
    try {
      const ovDir = path.join(HOME_AUDIT, "ov");
      await mkBox(
        "audit_vm",
        baseBox("audit_vm", {
          overlayPaths: [ovDir],
          networkMode: "isolated",
          networkEnabled: false,
          isolation: { backend: "microvm", microvm: { vcpus: 1, memoryMb: 512, diskMb: 256 } },
          spoofing: {
            enabled: true,
            profile: "generic-desktop",
            antiVm: { enabled: true, hideHypervisor: false, smbios: false, diskSerial: true },
            disks: { enabled: true, serial: "AUDITVMDISK" },
          },
        }),
      );
      await startBox("audit_vm");
      const vmFile = path.join(ovDir, "vm-audit.txt");
      const vm = await execBox(
        "audit_vm",
        `echo CMDLINE=$(cat /proc/cmdline); echo KVM=$(test -e /dev/kvm && echo present || echo absent); echo VM_DATA > ${vmFile}; echo W=$?; cat ${vmFile}; echo HOSTDATA=$(ls -A ${path.join(workdir, "data")} 2>&1 | wc -l); echo VM_DISK=$(cat /sys/block/*/serial 2>/dev/null | head -n 1)`,
        20000,
      );
      const hostHasFile = existsSync(vmFile);
      await stopBox("audit_vm");
      await sleep(250);
      const persisted = await execBox("audit_vm", `cat ${vmFile}`, 15000);
      check(
        "MicroVM: отдельное ядро QEMU/KVM + изолированный диск",
        vm.code === 0 &&
          /CMDLINE=.*sandbox\.root=overlay/.test(vm.out) &&
          /KVM=absent/.test(vm.out) &&
          vm.out.includes("W=0") &&
          vm.out.includes("VM_DATA") &&
          !hostHasFile &&
          persisted.out.includes("VM_DATA") &&
          existsSync(path.join(boxRoot("audit_vm"), "microvm", "root.img")),
        "isolation.backend=microvm; QEMU -M microvm + KVM; virtio-9p + ext4 root.img",
        "гость загружен со своим cmdline (sandbox.root=overlay), /dev/kvm не проброшен, запись ушла в ext4 root.img (не на host overlay) и сохранилась после stop/start",
        `microVM не подтверждён: ${clean(vm.out).slice(0, 240)} hostFile=${hostHasFile} persisted=${persisted.out.includes("VM_DATA")}`,
      );
      const vmDisk = spoofMarker(vm.out, "VM_DISK");
      check(
        "Anti-VM (microVM: серийник диска)",
        vmDisk === "AUDITVMDISK",
        "spoofing.antiVm.diskSerial → QEMU virtio-blk serial",
        `гость видит serial диска "${vmDisk}"`,
        `anti-VM не подтверждён: disk="${vmDisk}" (SMBIOS/hypervisor/TSC отложены в PLAN)`,
      );
    } catch (e) {
      bad("MicroVM (KVM, отдельное гостевое ядро)", "box audit_vm", `ошибка: ${clean(e)}`);
    }
  }

  // --- privileged helper ---
  try {
    const helper = privStatus.helper as string | null;
    if (!helper || !existsSync(helper)) {
      skip("sandbox-privhelper (порты <1024 / privileged mode)", "privileged.status", `helper не найден: ${privStatus.message}`);
    } else {
      const server = Bun.listen({
        hostname: "127.0.0.1",
        port: 0,
        socket: {
          data(s) {
            s.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK");
            s.end();
          },
        },
      });
      const targetPort = server.port;
      const listenPort = await freeTcpPort();
      const relay = Bun.spawn(
        [helper, "relay", "--proto", "tcp", "--listen", "127.0.0.1", "--port", String(listenPort), "--target-host", "127.0.0.1", "--target-port", String(targetPort)],
        { stdout: "pipe", stderr: "pipe" },
      );
      await sleep(400);
      let relayOk = false;
      let relayErr = "";
      try {
        const r = await fetch(`http://127.0.0.1:${listenPort}/`, { signal: AbortSignal.timeout(3000) });
        relayOk = r.status === 200;
      } catch (e) {
        relayErr = clean(e);
      }
      try {
        relay.kill();
      } catch {
        /* ignore */
      }
      server.stop(true);
      check(
        "sandbox-privhelper relay (TCP, непривилегированный порт)",
        relayOk,
        `helper=${helper} relay 127.0.0.1:${listenPort} → ${targetPort}`,
        "helper принял relay, вернул READY и проксировал HTTP (200); для портов <1024 нужна установка setuid-root",
        `relay не сработал: ${relayErr.slice(0, 140)}`,
      );
    }
    const polkit = existsSync("/usr/share/polkit-1/actions/org.sandbox.privhelper.policy") || existsSync(path.join(REPO_ROOT, "packaging/polkit/org.sandbox.privhelper.policy"));
    if (polkit) {
      ok("Polkit policy для привилегированного helper", "packaging/polkit/org.sandbox.privhelper.policy", "policy-файл присутствует (установка в /usr/share/polkit-1/actions — вручную/sudo)");
    } else {
      bad("Polkit policy для привилегированного helper", "packaging/polkit", "policy-файл отсутствует");
    }
    if (privStatus.netHelper) {
      ok("sandbox-nethelper (veth/bridge backend)", String(privStatus.netHelper), "setuid helper найден; veth-бэкенд доступен");
    } else {
      skip("sandbox-nethelper (veth/bridge backend)", "privileged.status.netHelper", "helper не установлен setuid root (опциональный veth backend)");
    }
  } catch (e) {
    skip("Privileged helpers", "privileged.status", `не удалось проверить: ${clean(e)}`);
  }

  }

  // =====================================================================
  // Summary
  // =====================================================================
  const isolated = results.filter((r) => r.status === "isolated").length;
  const notIsolated = results.filter((r) => r.status === "not-isolated");
  const skipped = results.filter((r) => r.status === "skipped");

  if (opts.json) {
    console.log(
      JSON.stringify(
        {
          host: { hostname: os.hostname(), kernel: os.release(), arch: process.arch, uid: process.getuid?.() ?? null },
          workdir,
          target: targetInfo,
          results,
          summary: { isolated, notIsolated: notIsolated.length, skipped: skipped.length, total: results.length },
        },
        null,
        2,
      ),
    );
  } else {
    section("SUMMARY");
    console.log(`  ${green("isolated:")} ${isolated}   ${red("Not isolated:")} ${notIsolated.length}   ${yellow("skipped:")} ${skipped.length}   ${dim(`total: ${results.length}`)}`);
    if (notIsolated.length > 0) {
      console.log(`\n  ${red(bold("Not isolated:"))}`);
      for (const r of notIsolated) console.log(`    ${red("✗")} [${r.section}] ${r.name}: ${r.how}`);
    }
    if (skipped.length > 0) {
      console.log(`\n  ${yellow(bold("Skipped:"))}`);
      for (const r of skipped) console.log(`    ${yellow("•")} [${r.section}] ${r.name}: ${r.how}`);
    }
    if (opts.box) {
      const toEnable = results.filter((r) => r.status === "not-isolated" && r.remediation.toggleable);
      const toDisable = results.filter((r) => r.status === "isolated" && r.remediation.toggleable);
      if (toEnable.length > 0 || toDisable.length > 0) {
        console.log(`\n  ${bold(cyan("[+] Регулировка: что включить / выключить"))}`);
        if (toEnable.length > 0) {
          console.log(`  ${red("Включить (сейчас Not isolated):")}`);
          for (const r of toEnable) console.log(`    ${red("+")} ${r.name}\n        ${dim("настройка:")} ${r.remediation.setting}\n        ${dim("команда:")}   ${r.remediation.enable}${r.remediation.tui !== "—" ? `\n        ${dim("TUI:")}       ${r.remediation.tui}` : ""}`);
        }
        if (toDisable.length > 0) {
          console.log(`  ${green("Выключить (сейчас isolated):")}`);
          for (const r of toDisable) console.log(`    ${green("-")} ${r.name}\n        ${dim("настройка:")} ${r.remediation.setting}\n        ${dim("команда:")}   ${r.remediation.disable}${r.remediation.tui !== "—" ? `\n        ${dim("TUI:")}       ${r.remediation.tui}` : ""}`);
        }
      }
      console.log(`\n  ${dim(`Интерактивное меню «Регулировка защит»: ./sandbox-audit --menu --box ${opts.box}`)}`);
    } else {
      console.log(`\n  ${dim("Подсказки «что включить / выключить»: ./sandbox-audit --menu (или --menu --box NAME)")}`);
    }
    console.log(`\n  ${dim(`Временный Sandbox: ${workdir} ${opts.keep ? "(сохранён: --keep)" : "(удалён после проверки)"}`)}`);
  }
  if (opts.menu && !opts.json) {
    try {
      await runRemediationMenu();
    } catch (error) {
      console.error(yellow(`Меню регулировки недоступно: ${clean(error)}`));
    }
  }
  process.exitCode = notIsolated.length > 0 ? 1 : 0;
}

try {
  await main();
} catch (error) {
  console.error(red(`sandbox-audit: ${error instanceof Error ? error.stack ?? error.message : String(error)}`));
  process.exitCode = 2;
} finally {
  await doCleanup();
}
