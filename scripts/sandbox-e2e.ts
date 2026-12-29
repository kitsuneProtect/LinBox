#!/usr/bin/env bun
/**
 * sandbox-e2e — end-to-end / real-world test runner for Sandbox (LinBox).
 *
 * Unlike `sandbox-audit` (security checklist), this tool exercises the whole
 * feature matrix on a throw-away portable instance: lifecycle, isolation and
 * breakout attempts, network policies, spoofing (CPUID/RDTSC/TLS), storage,
 * TUI, microVM/Wine backends and — most importantly — real software that is
 * downloaded, installed and launched INSIDE the sandbox (fastfetch, hashcat,
 * wireshark/tshark, tor daemon, Firefox headless, our dvach-downloader, and
 * optionally heavy Helium / Tor Browser / Metasploit) while verifying that
 * nothing leaks onto the host.
 *
 * The user's real boxes, daemon and home directory are never touched:
 * everything happens in a temporary portable SANDBOX_HOME (own daemon/socket)
 * and temporary boxes which are removed afterwards.
 */
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  copyFileSync,
  existsSync,
  mkdirSync,
  readFileSync,
  readdirSync,
  readlinkSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ensureDaemon, rpcCall, sandboxSocketPath } from "../packages/client/src/index.ts";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const RUN_ID = Math.random().toString(36).slice(2, 8);
const DVACH_DIR = path.resolve(REPO_ROOT, "..", "dvach-downloader");

type Status = "pass" | "fail" | "skip";
interface TestResult {
  section: string;
  id: string;
  name: string;
  status: Status;
  where: string;
  how: string;
  detail: string;
}
interface Options {
  color: boolean;
  json: boolean;
  keep: boolean;
  quick: boolean;
  heavy: boolean;
  workdir?: string;
  sections?: string[];
  report?: string;
  list: boolean;
  help: boolean;
}

const SECTION_DESCRIPTIONS: Record<string, string> = {
  preflight: "окружение хоста, portable-демон, права сокета, статусы backend'ов, сеть, package-install",
  lifecycle: "создание/старт/exec/стоп/рестарт/персистентность/spawn/логи/update+рестарт/рестарт демона/CLI/rm",
  isolation: "побеги: uid/caps/ns, чтение/запись вне, canary, симлинки, sudo/su/setuid, strict seccomp, confidential, cgroup-лимиты",
  network: "isolated/host/managed, правила allow/deny, DNS-политика+статистика, порты, static IP/MAC, proxy env",
  spoofing: "CPUID, RDTSC-замеры, GLib/vDSO, fastfetch-регрессия, TLS per-box CA/JA4 selftest",
  software: "реальный софт внутри бокса: fastfetch, hashcat, wireshark/tshark, tor-демон, firefox headless, dvach-downloader (+heavy)",
  daemons: "фоновые демоны в боксе, port-forward, boxes.spawn вывод в лог, очистка процессов/портов",
  storage: "changes, snapshots full/restore, шифрованный контейнер lock/unlock, export/import, secure erase",
  tui: "tmux-прогон TUI: main, edit, Ctrl+F, переключение Trace, сохранение, эффект после рестарта бокса",
  microvm: "microVM backend: boot/exec/cleanup",
  wine: "Wine backend: запуск/exec/cleanup",
  "host-integrity": "хост не изменён: canary, пакетная БД, /usr/bin, /opt, $HOME, проект dvach, /tmp, нет оставшихся процессов",
};
const ALL_SECTIONS = Object.keys(SECTION_DESCRIPTIONS);

function parseArgs(argv: string[]): Options {
  const opts: Options = {
    color: Boolean(process.stdout.isTTY) && !process.env.NO_COLOR,
    json: false,
    keep: false,
    quick: false,
    heavy: false,
    list: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--no-color") opts.color = false;
    else if (a === "--color") opts.color = true;
    else if (a === "--json") opts.json = true;
    else if (a === "--keep") opts.keep = true;
    else if (a === "--quick") opts.quick = true;
    else if (a === "--heavy") opts.heavy = true;
    else if (a === "--list") opts.list = true;
    else if (a === "--workdir") {
      const next = argv[++i];
      if (!next) throw new Error("--workdir requires a directory");
      opts.workdir = path.resolve(next);
    } else if (a === "--section") {
      const next = argv[++i];
      if (!next) throw new Error("--section requires a comma-separated list");
      opts.sections = next.split(",").map((s) => s.trim()).filter(Boolean);
    } else if (a === "--report") {
      const next = argv[++i];
      if (!next) throw new Error("--report requires a file");
      opts.report = path.resolve(next);
    } else if (a === "-h" || a === "--help") opts.help = true;
    else throw new Error(`Unknown argument: ${a}`);
  }
  return opts;
}

function usage(): void {
  console.log(`sandbox-e2e — сквозное тестирование Sandbox (LinBox), включая реальный софт внутри песочницы

Использование:
  sandbox-e2e [опции]

Опции:
  --section LIST   секции через запятую (по умолчанию: все)
                   ${ALL_SECTIONS.join(", ")}
  --quick          быстрый режим: без тяжёлых загрузок (firefox, dvach/bun, heavy, microvm, wine)
  --heavy          добавить тяжёлые реальные приложения: Helium AppImage, Tor Browser, Metasploit
  --keep           не удалять временный портативный SANDBOX_HOME и артефакты
  --workdir DIR    использовать указанный каталог как SANDBOX_HOME
  --report FILE    записать отчёт (markdown; .json — JSON)
  --json           вывести итог в JSON (без цветного отчёта)
  --no-color       отключить ANSI-цвета (также NO_COLOR=1)
  --list           показать секции и выйти
  -h, --help       эта справка

Всё выполняется в отдельном временном портативном экземпляре (свой демон,
сокет, config/data) — реальные песочницы, демон и домашний каталог пользователя
не затрагиваются. Скачивание/установка/запуск реального ПО идёт ВНУТРИ
песочницы; в конце проверяется, что на хосте не осталось следов.`);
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
if (opts.list) {
  for (const s of ALL_SECTIONS) console.log(`${s.padEnd(16)} ${SECTION_DESCRIPTIONS[s]}`);
  process.exit(0);
}
if (opts.sections) {
  const unknown = opts.sections.filter((s) => !ALL_SECTIONS.includes(s));
  if (unknown.length > 0) {
    console.error(`Unknown section(s): ${unknown.join(", ")}. Available: ${ALL_SECTIONS.join(", ")}`);
    process.exit(2);
  }
}

// Never touch the user's real daemon/boxes: own portable SANDBOX_HOME.
const baseTmp = process.env.SANDBOX_E2E_TMPDIR?.trim() || os.tmpdir();
const workdir = opts.workdir ?? path.join(baseTmp, `sbx-e2e-${RUN_ID}`);
const ownWorkdir = !opts.workdir;
mkdirSync(workdir, { recursive: true });
process.env.SANDBOX_HOME = workdir;
delete process.env.SANDBOX_SOCKET;
if (!process.env.XDG_RUNTIME_DIR) {
  const candidate = `/run/user/${process.getuid?.() ?? 1000}`;
  if (existsSync(candidate)) process.env.XDG_RUNTIME_DIR = candidate;
}

const tmuxDir = path.join(workdir, "tmux");
const tmuxEnv = { ...process.env, TMUX_TMPDIR: tmuxDir };

const results: TestResult[] = [];
const boxNames = new Set<string>();
const tmuxSessions = new Set<string>();
let currentSection = "";
let daemonPid = 0;
let fixturesDir = "";
let fixturesOk = false;
let nestedMounts: string[] = [];
let canaryTmpPath = "";
let initialSnap: HostSnap | null = null;
let hostReachable = false;
let cleanupDone = false;

// ---------------------------------------------------------------------------
// output helpers
// ---------------------------------------------------------------------------
const paint = (code: string, text: string) => (opts.color ? `\x1b[${code}m${text}\x1b[0m` : text);
const bold = (s: string) => paint("1", s);
const dim = (s: string) => paint("2", s);
const green = (s: string) => paint("32", s);
const red = (s: string) => paint("31", s);
const yellow = (s: string) => paint("33", s);
const magenta = (s: string) => paint("35", s);
const cyan = (s: string) => paint("36", s);

const clean = (s: unknown) => String(s ?? "").replace(/\s+/g, " ").trim();
const trunc = (s: string, n = 260) => (s.length > n ? s.slice(0, n) + "…" : s);
const sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));
const shq = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;

function section(title: string): void {
  currentSection = title;
  if (!opts.json) {
    console.log(`\n${bold(magenta(`━━ ${title} ━━`))}`);
  }
}

function addResult(id: string, name: string, status: Status, where: string, how: string, detail: string): void {
  results.push({ section: currentSection, id, name, status, where, how, detail });
  if (!opts.json) {
    const badge = status === "pass" ? green("[PASS]") : status === "fail" ? red("[FAIL]") : yellow("[SKIP]");
    console.log(`  ${badge} ${bold(id)} ${name}${detail ? dim(" — " + trunc(detail, 220)) : ""}`);
    if (status === "fail" && where) console.log(`         ${dim(`где: ${where} · как: ${how}`)}`);
  }
}

type TestOutcome = { ok: boolean; detail: string } | { skip: true; detail: string };

async function runTest(
  id: string,
  name: string,
  where: string,
  how: string,
  fn: () => Promise<TestOutcome>,
): Promise<void> {
  try {
    const r = await fn();
    if ("skip" in r) addResult(id, name, "skip", where, how, r.detail);
    else addResult(id, name, r.ok ? "pass" : "fail", where, how, r.detail);
  } catch (e) {
    addResult(id, name, "fail", where, how, `ошибка: ${clean(e)}`);
  }
}

// ---------------------------------------------------------------------------
// RPC / box helpers
// ---------------------------------------------------------------------------
async function rpc<T = any>(method: string, params?: unknown, timeoutMs = 90000): Promise<T> {
  return await rpcCall<T>(method, params, timeoutMs);
}

interface BoxDefaults {
  [k: string]: unknown;
}

async function mkBox(name: string, input: BoxDefaults = {}): Promise<any> {
  boxNames.add(name);
  try {
    await rpc("boxes.delete", { name, purge: true }, 30000);
  } catch {
    /* not existing */
  }
  const merged: Record<string, unknown> = {
    name,
    command: "sleep 10000",
    user: { enabled: true, name: "sandbox" },
    gui: { enabled: false },
    audit: false,
    trace: false,
    networkMode: "isolated",
    networkEnabled: false,
    ...input,
  };
  return await rpc("boxes.create", { input: merged });
}

async function delBox(name: string): Promise<void> {
  try {
    await rpc("boxes.stop", { name }, 30000);
  } catch {
    /* ignore */
  }
  try {
    await rpc("boxes.delete", { name, purge: true }, 30000);
  } catch {
    /* ignore */
  }
  boxNames.delete(name);
}

async function startBox(name: string, extra: Record<string, unknown> = {}, timeoutMs = 120000): Promise<any> {
  const res = await rpc("boxes.start", { name, ...extra }, timeoutMs);
  // bwrap/nsenter setup is asynchronous: wait until the box accepts exec calls.
  for (let i = 0; i < 50; i++) {
    try {
      await rpc("boxes.exec", { name, command: "true", timeoutMs: 3000 }, 6000);
      break;
    } catch {
      await sleep(100);
    }
  }
  return res;
}

async function stopBox(name: string): Promise<void> {
  try {
    await rpc("boxes.stop", { name }, 30000);
  } catch {
    /* ignore */
  }
}

interface ExecResult {
  out: string;
  stdout: string;
  stderr: string;
  code: number | null;
  timedOut: boolean;
}

async function execBox(name: string, command: string, timeoutMs = 90000): Promise<ExecResult> {
  const r = await rpc<any>("boxes.exec", { name, command, timeoutMs }, timeoutMs + 25000);
  return {
    out: `${r.stdout ?? ""}${r.stderr ?? ""}`,
    stdout: r.stdout ?? "",
    stderr: r.stderr ?? "",
    code: r.exitCode ?? null,
    timedOut: Boolean(r.timedOut),
  };
}

function boxRoot(name: string): string {
  return path.join(workdir, "data", "boxes", name);
}
function boxUpper(name: string): string {
  return path.join(boxRoot(name), "upper", "0");
}
function boxLog(name: string): string {
  return path.join(boxRoot(name), "log.txt");
}

/** Pre-provision a file in the box home overlay (upper/0) before start. */
function provisionFile(name: string, rel: string, srcHost: string, mode = 0o755): void {
  const dest = path.join(boxUpper(name), rel);
  mkdirSync(path.dirname(dest), { recursive: true });
  copyFileSync(srcHost, dest);
  chmodSync(dest, mode);
}

/** Copy a directory tree (excluding node_modules/.git) into the box home overlay. */
function provisionDir(name: string, rel: string, srcDir: string): void {
  const destRoot = path.join(boxUpper(name), rel);
  mkdirSync(destRoot, { recursive: true });
  const walk = (s: string, d: string) => {
    for (const e of readdirSync(s, { withFileTypes: true })) {
      if (e.name === "node_modules" || e.name === ".git") continue;
      const sp = path.join(s, e.name);
      const dp = path.join(d, e.name);
      if (e.isDirectory()) {
        mkdirSync(dp, { recursive: true });
        walk(sp, dp);
      } else if (e.isFile()) {
        copyFileSync(sp, dp);
        chmodSync(dp, 0o644);
      }
    }
  };
  walk(srcDir, destRoot);
  const chmodDirs = (d: string) => {
    try {
      chmodSync(d, 0o755);
    } catch {
      /* ignore */
    }
    for (const e of readdirSync(d, { withFileTypes: true })) {
      if (e.isDirectory()) chmodDirs(path.join(d, e.name));
    }
  };
  chmodDirs(destRoot);
}

function provisionProbes(name: string): void {
  if (!fixturesOk) return;
  for (const f of ["probe_cpuid", "probe_rdtsc", "probe_glib", "probe_static", "probe_cpuid_static"]) {
    const src = path.join(fixturesDir, f);
    if (existsSync(src)) provisionFile(name, `probes/${f}`, src, 0o755);
  }
}

function kv(out: string): Record<string, string> {
  const m: Record<string, string> = {};
  for (const line of out.split(/\r?\n/)) {
    const i = line.indexOf("=");
    if (i <= 0) continue;
    const k = line.slice(0, i).trim();
    if (/^[A-Za-z0-9_]+$/.test(k)) m[k] = line.slice(i + 1).trim();
  }
  return m;
}

// ---------------------------------------------------------------------------
// host snapshot (leak detection)
// ---------------------------------------------------------------------------
interface HostSnap {
  canary: string;
  canaryTmp: string;
  homeEntries: string[];
  optEntries: string[];
  usrBinEntries: string[];
  etcEntries: string[];
  pacmanLocalCount: number;
  pacmanCacheCount: number;
  dvach: string;
  tmpEntries: string[];
}

function safeReaddir(dir: string): string[] {
  try {
    return readdirSync(dir).sort();
  } catch {
    return [];
  }
}

function dvachState(): string {
  if (!existsSync(DVACH_DIR)) return "missing";
  const parts: string[] = [];
  const walk = (rel: string) => {
    const dir = rel ? path.join(DVACH_DIR, rel) : DVACH_DIR;
    for (const e of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const relPath = rel ? `${rel}/${e.name}` : e.name;
      if (e.name === "node_modules" || e.name === ".git") {
        parts.push(`${relPath}:${e.isDirectory() ? "dir" : "file"}`);
        continue;
      }
      const p = path.join(DVACH_DIR, relPath);
      if (e.isDirectory()) {
        parts.push(`${relPath}/`);
        walk(relPath);
      } else if (e.isFile()) {
        const st = statSync(p);
        parts.push(`${relPath}:${st.size}:${Math.floor(st.mtimeMs)}`);
      }
    }
  };
  walk("");
  return parts.join("|");
}

function hostSnapshot(): HostSnap {
  const canaryPath = path.join(workdir, "canary-host.txt");
  const canary = existsSync(canaryPath) ? readFileSync(canaryPath, "utf8") : "MISSING";
  const canaryTmp = canaryTmpPath && existsSync(canaryTmpPath) ? readFileSync(canaryTmpPath, "utf8") : "MISSING";
  const tmpEntries = safeReaddir(os.tmpdir()).filter(
    (n) =>
      n !== path.basename(canaryTmpPath) &&
      n !== path.basename(workdir) &&
      !n.startsWith("systemd-private-") &&
      !n.startsWith("tmux-"),
  );
  return {
    canary,
    canaryTmp,
    homeEntries: safeReaddir(os.homedir()),
    optEntries: safeReaddir("/opt"),
    usrBinEntries: safeReaddir("/usr/bin"),
    etcEntries: safeReaddir("/etc"),
    pacmanLocalCount: safeReaddir("/var/lib/pacman/local").length,
    pacmanCacheCount: safeReaddir("/var/cache/pacman/pkg").length,
    dvach: dvachState(),
    tmpEntries,
  };
}

function hostDiffs(a: HostSnap, b: HostSnap): string[] {
  const diffs: string[] = [];
  const cmpArr = (name: string, x: string[], y: string[]) => {
    const added = y.filter((v) => !x.includes(v));
    const removed = x.filter((v) => !y.includes(v));
    if (added.length > 0) diffs.push(`${name} +[${added.slice(0, 5).join(", ")}]`);
    if (removed.length > 0) diffs.push(`${name} -[${removed.slice(0, 5).join(", ")}]`);
  };
  const suspicious = /sbx-e2e|e2e-|probe|hashcat|firefox|helium|bun-linux|dvach|tor-|ffshot|tui|canary|sandbox/i;
  cmpArr("home", a.homeEntries, b.homeEntries);
  cmpArr("opt", a.optEntries, b.optEntries);
  // /tmp, /etc and /usr/bin are noisy on a live desktop (systemd-private-*,
  // .org.chromium.*, locale.conf, package updates, ...): only report new entries
  // that look like artifacts of the software tested inside boxes.
  const addedSusp = (name: string, x: string[], y: string[]) => {
    const added = y.filter((v) => !x.includes(v) && suspicious.test(v));
    if (added.length > 0) diffs.push(`${name} +[${added.slice(0, 5).join(", ")}]`);
  };
  addedSusp("/tmp", a.tmpEntries, b.tmpEntries);
  addedSusp("/etc", a.etcEntries, b.etcEntries);
  addedSusp("/usr/bin", a.usrBinEntries, b.usrBinEntries);
  if (a.pacmanLocalCount !== b.pacmanLocalCount) diffs.push(`pacman local ${a.pacmanLocalCount}->${b.pacmanLocalCount}`);
  if (a.pacmanCacheCount !== b.pacmanCacheCount) diffs.push(`pacman cache ${a.pacmanCacheCount}->${b.pacmanCacheCount}`);
  if (a.dvach !== b.dvach) diffs.push("проект dvach-downloader изменён");
  if (a.canary !== b.canary) diffs.push("host canary изменён");
  if (a.canaryTmp !== b.canaryTmp) diffs.push("/tmp canary изменён");
  return diffs;
}

// ---------------------------------------------------------------------------
// probe fixtures (compiled on host, copied into boxes)
// ---------------------------------------------------------------------------
const PROBE_CPUID_C = String.raw`#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <cpuid.h>

static void cpuid4(unsigned leaf, unsigned sub, unsigned *a, unsigned *b, unsigned *c, unsigned *d) {
    __cpuid_count(leaf, sub, *a, *b, *c, *d);
}

int main(void) {
    unsigned a, b, c, d;
    cpuid4(0, 0, &a, &b, &c, &d);
    unsigned maxleaf = a;
    char vendor[13] = {0};
    memcpy(vendor + 0, &b, 4); memcpy(vendor + 4, &d, 4); memcpy(vendor + 8, &c, 4);
    printf("MAXLEAF=%08x\nVENDOR=%s\n", maxleaf, vendor);
    cpuid4(1, 0, &a, &b, &c, &d);
    unsigned stepping = a & 0xf;
    unsigned model = (a >> 4) & 0xf;
    unsigned baseFamily = (a >> 8) & 0xf;
    unsigned family = baseFamily;
    unsigned extmodel = (a >> 16) & 0xf;
    unsigned extfamily = (a >> 20) & 0xff;
    if (baseFamily == 0xf) family += extfamily;
    if (baseFamily == 0x6 || baseFamily == 0xf) model += (extmodel << 4);
    unsigned hyper = (c >> 31) & 1;
    printf("FAMILY=%u\nMODEL=%u\nSTEPPING=%u\nHYPERVISOR=%u\n", family, model, stepping, hyper);
    cpuid4(7, 0, &a, &b, &c, &d);
    printf("LEAF7_EBX=%08x\nLEAF7_ECX=%08x\n", b, c);
    unsigned bmax, a2, b2, c2, d2;
    cpuid4(0x80000000u, 0, &bmax, &b2, &c2, &d2);
    printf("MAXEXT=%08x\n", bmax);
    char brand[49] = {0};
    for (unsigned i = 0; i < 3; i++) {
        cpuid4(0x80000002u + i, 0, &a2, &b2, &c2, &d2);
        memcpy(brand + i * 16 + 0, &a2, 4);
        memcpy(brand + i * 16 + 4, &b2, 4);
        memcpy(brand + i * 16 + 8, &c2, 4);
        memcpy(brand + i * 16 + 12, &d2, 4);
    }
    printf("BRAND=%s\n", brand);
    cpuid4(0x40000000u, 0, &a2, &b2, &c2, &d2);
    char hv[13] = {0};
    memcpy(hv + 0, &b2, 4); memcpy(hv + 4, &c2, 4); memcpy(hv + 8, &d2, 4);
    printf("HYPERVENDOR=%s\n", hv);
    return 0;
}
`;

const PROBE_RDTSC_C = String.raw`#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>

static inline uint64_t rdtsc_now(void) {
    unsigned lo, hi;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}
static inline uint64_t rdtscp_now(unsigned *aux) {
    unsigned lo, hi, c;
    __asm__ __volatile__("rdtscp" : "=a"(lo), "=d"(hi), "=c"(c));
    *aux = c;
    return ((uint64_t)hi << 32) | lo;
}
static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}
int main(void) {
    unsigned aux = 0;
    uint64_t t0 = rdtsc_now();
    uint64_t n0 = now_ns();
    unsigned long long prev = t0;
    int mono = 1;
    uint64_t first_delta = 0;
    for (int i = 0; i < 10; i++) {
        usleep(10000);
        uint64_t t = rdtsc_now();
        if (t <= prev) mono = 0;
        if (i == 0) first_delta = t - prev;
        prev = t;
    }
    uint64_t t1 = rdtsc_now();
    uint64_t n1 = now_ns();
    double dt_ns = (double)(n1 - n0);
    double mhz = (double)(t1 - t0) / dt_ns * 1000.0;
    printf("RDTSC_START=%llu RDTSC_END=%llu\n", (unsigned long long)t0, (unsigned long long)t1);
    printf("MONOTONIC=%d\n", mono);
    printf("MHZ=%.2f\n", mhz);
    printf("FIRST_10MS_DELTA=%llu\n", (unsigned long long)first_delta);
    uint64_t p0 = rdtscp_now(&aux);
    uint64_t p1 = rdtscp_now(&aux);
    printf("RDTSCP_AUX=%u\nRDTSCP_DELTA=%llu\n", aux, (unsigned long long)(p1 - p0));
    const int N = 200000;
    uint64_t o0 = rdtsc_now();
    volatile uint64_t sink = 0;
    for (int i = 0; i < N; i++) sink += rdtsc_now();
    uint64_t o1 = rdtsc_now();
    printf("OVERHEAD_CYCLES_PER_CALL=%.1f\nSINK=%llu\n", (double)(o1 - o0) / N, (unsigned long long)sink);
    uint64_t c0 = now_ns();
    struct timespec ts;
    for (int i = 0; i < 10000; i++) clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t c1 = now_ns();
    printf("CLOCK_GETTIME_10K_NS=%llu\n", (unsigned long long)(c1 - c0));
    return 0;
}
`;

const PROBE_GLIB_C = String.raw`#define _GNU_SOURCE
#include <stdio.h>
#include <pthread.h>
#include <time.h>
static void *worker(void *arg) {
    (void)arg;
    struct timespec ts;
    for (int i = 0; i < 4000; i++) clock_gettime(CLOCK_MONOTONIC, &ts);
    return NULL;
}
int main(void) {
    pthread_t th[4];
    struct timespec ts;
    for (int i = 0; i < 4; i++) pthread_create(&th[i], NULL, worker, NULL);
    for (int i = 0; i < 4000; i++) clock_gettime(CLOCK_MONOTONIC, &ts);
    for (int i = 0; i < 4; i++) pthread_join(th[i], NULL);
    printf("SURVIVED\n");
    return 0;
}
`;

function prepareFixtures(): { ok: boolean; detail: string } {
  fixturesDir = path.join(workdir, "fixtures");
  mkdirSync(fixturesDir, { recursive: true });
  writeFileSync(path.join(fixturesDir, "probe_cpuid.c"), PROBE_CPUID_C);
  writeFileSync(path.join(fixturesDir, "probe_rdtsc.c"), PROBE_RDTSC_C);
  writeFileSync(path.join(fixturesDir, "probe_glib.c"), PROBE_GLIB_C);
  const gcc = Bun.which("gcc");
  if (!gcc) {
    fixturesOk = false;
    return { ok: false, detail: "gcc не найден — пробы CPUID/RDTSC недоступны" };
  }
  const builds: Array<[string, string[]]> = [
    ["probe_cpuid", ["-O2", "-o", path.join(fixturesDir, "probe_cpuid"), path.join(fixturesDir, "probe_cpuid.c")]],
    ["probe_rdtsc", ["-O2", "-o", path.join(fixturesDir, "probe_rdtsc"), path.join(fixturesDir, "probe_rdtsc.c")]],
    ["probe_glib", ["-O2", "-o", path.join(fixturesDir, "probe_glib"), path.join(fixturesDir, "probe_glib.c"), "-lpthread"]],
    ["probe_static", ["-O2", "-static", "-o", path.join(fixturesDir, "probe_static"), path.join(fixturesDir, "probe_rdtsc.c")]],
    ["probe_cpuid_static", ["-O2", "-static", "-o", path.join(fixturesDir, "probe_cpuid_static"), path.join(fixturesDir, "probe_cpuid.c")]],
  ];
  for (const [name, args] of builds) {
    const r = spawnSync(gcc, args, { encoding: "utf8", timeout: 60000 });
    if (r.status !== 0) {
      fixturesOk = false;
      return { ok: false, detail: `${name}: ${clean(r.stderr || r.error || "build failed")}` };
    }
  }
  fixturesOk = true;
  return { ok: true, detail: "probe_cpuid/probe_rdtsc/probe_glib/probe_static собраны" };
}

// ---------------------------------------------------------------------------
// Arch package URL resolver (host side, read-only HTTP)
// ---------------------------------------------------------------------------
const pkgUrlCache = new Map<string, string[]>();
async function archPkgUrls(pkg: string): Promise<string[]> {
  const cached = pkgUrlCache.get(pkg);
  if (cached) return cached;
  const urls: string[] = [];
  try {
    const res = await fetch(`https://archlinux.org/packages/extra/x86_64/${pkg}/json/`, {
      signal: AbortSignal.timeout(10000),
    });
    if (res.ok) {
      const j: any = await res.json();
      const fn = typeof j?.filename === "string" ? j.filename : "";
      if (fn) {
        urls.push(`https://repository.su/archlinux/extra/os/x86_64/${fn}`);
        urls.push(`https://geo.mirror.pkgbuild.com/extra/os/x86_64/${fn}`);
      }
    }
  } catch {
    /* fall back to hardcoded list below */
  }
  if (urls.length === 0) {
    const fallback: Record<string, string[]> = {
      tor: ["https://repository.su/archlinux/extra/os/x86_64/tor-0.4.9.18-1-x86_64.pkg.tar.zst"],
      "wireshark-cli": ["https://repository.su/archlinux/extra/os/x86_64/wireshark-cli-5.0.1-1-x86_64.pkg.tar.zst"],
      bcg729: ["https://repository.su/archlinux/extra/os/x86_64/bcg729-1.1.2-1-x86_64.pkg.tar.zst"],
      "c-ares": ["https://repository.su/archlinux/extra/os/x86_64/c-ares-1.34.9-1-x86_64.pkg.tar.zst"],
      lua54: ["https://repository.su/archlinux/extra/os/x86_64/lua54-5.4.9-1-x86_64.pkg.tar.zst"],
      firefox: ["https://repository.su/archlinux/extra/os/x86_64/firefox-162.0.2-1-x86_64.pkg.tar.zst"],
    };
    if (fallback[pkg]) urls.push(...fallback[pkg]);
  }
  pkgUrlCache.set(pkg, urls);
  return urls;
}

function dlShellFunc(): string {
  return `dl() { out="$1"; shift; for attempt in 1 2 3 4 5 6; do for u in "$@"; do if [ -s "$out" ]; then C="-C -"; else C=""; fi; curl -4 -fsSL $C --connect-timeout 15 -m 60 -o "$out" "$u" && return 0; done; sleep 1; done; return 1; }`;
}

const GITHUB_FASTFETCH = "https://github.com/fastfetch-cli/fastfetch/releases/download/2.72.0/fastfetch-linux-amd64.tar.gz";
const GITHUB_HASHCAT = "https://github.com/hashcat/hashcat/releases/download/v7.1.2/hashcat-7.1.2.7z";
const GITHUB_BUN = "https://github.com/oven-sh/bun/releases/latest/download/bun-linux-x64.zip";
const GITHUB_BUN_PINNED = "https://github.com/oven-sh/bun/releases/download/bun-v1.5.0/bun-linux-x64.zip";

// ---------------------------------------------------------------------------
// SECTION: preflight
// ---------------------------------------------------------------------------
async function runPreflight(): Promise<void> {
  section("preflight");

  await runTest("P1", "Инструменты хоста", "host", "which bwrap curl tar bsdtar ...", async () => {
    const required = ["bwrap", "curl", "tar", "bsdtar"];
    const optional = ["pasta", "nft", "gcc", "python3", "openssl", "tmux", "git", "zstd"];
    const missingReq = required.filter((t) => !Bun.which(t));
    const missingOpt = optional.filter((t) => !Bun.which(t));
    return {
      ok: missingReq.length === 0,
      detail: `обязательные: ${required.map((t) => `${t}=${Bun.which(t) ? "ok" : "нет"}`).join(" ")}; опциональные отсутствуют: ${missingOpt.join(",") || "нет"}`,
    };
  });

  await runTest("P2", "Portable-демон, ping, права сокета 0600/0700", "host → portable SANDBOX_HOME", "ensureDaemon + stat(socket/dir)", async () => {
    const ping = await rpc<any>("ping");
    daemonPid = Number(ping?.pid ?? 0);
    const sock = sandboxSocketPath();
    const s = statSync(sock);
    const d = statSync(path.dirname(sock));
    const sockMode = (s.mode & 0o777).toString(8);
    const dirMode = (d.mode & 0o777).toString(8);
    const ok = sockMode === "600" && dirMode === "700" && daemonPid > 0 && sock.startsWith(workdir);
    return { ok, detail: `pid=${daemonPid} socket=${sock} mode=${sockMode} dir=${dirMode}` };
  });

  await runTest("P3", "Backend'ы: microvm / wine / privileged helper", "RPC microvm.status / wine.status / privileged.status", "rpcCall", async () => {
    const [vm, wine, priv] = await Promise.all([
      rpc<any>("microvm.status"),
      rpc<any>("wine.status"),
      rpc<any>("privileged.status"),
    ]);
    return {
      ok: true,
      detail: `microvm=${vm?.available ? "available" : "нет"} kvm=${vm?.kvm ? "ok" : "нет"}; wine=${wine?.available ? String(wine.version ?? "ok") : "нет"}; privhelper=${priv?.available ? "ok" : "нет"} nethelper=${priv?.netHelper ? "ok" : "нет"}`,
    };
  });

  await runTest("P4", "Сеть хоста (для загрузки реального ПО)", "host", "curl -4 https://github.com/ (2 попытки)", async () => {
    let code = "000";
    for (let i = 0; i < 2; i++) {
      const r = spawnSync("curl", ["-4", "-sS", "-m", "10", "-o", "/dev/null", "-w", "%{http_code}", "https://github.com/"], {
        encoding: "utf8",
        timeout: 15000,
      });
      code = clean(r.stdout) || "000";
      if (r.status === 0 && code === "200") break;
      await sleep(500);
    }
    hostReachable = code === "200";
    return { ok: hostReachable, detail: `github HTTP ${code}; сеть хоста ${hostReachable ? "доступна" : "недоступна"}` };
  });

  await runTest("P5", "Вложенные монтирования под /etc или /usr (Steam Deck deckify и т.п.)", "host /proc/self/mountinfo", "поиск mountpoint под /etc/ и /usr/", async () => {
    try {
      const mi = readFileSync("/proc/self/mountinfo", "utf8").split("\n");
      nestedMounts = [];
      for (const line of mi) {
        const parts = line.split(" ");
        const mp = parts[4] ?? "";
        if ((mp.startsWith("/etc/") || mp.startsWith("/usr/")) && !nestedMounts.includes(mp)) nestedMounts.push(mp);
      }
    } catch {
      nestedMounts = [];
    }
    if (nestedMounts.length === 0) return { ok: true, detail: "вложенных монтирований нет — overlay /etc и /usr должен работать" };
    return {
      skip: true,
      detail: `${nestedMounts.length} вложенных монтирований (${nestedMounts.slice(0, 4).join(", ")}): overlayfs в этом ядре может не монтировать /etc и /usr целиком — package-install режим под вопросом`,
    };
  });

  await runTest("P6", "Package-install режим: pacman/установка внутри бокса (root в userns)", "box e2e-pkg (privileged.packageInstall=true, managed net)", "start → sudo pacman -Sy fastfetch → fastfetch --version; хост: pacman DB/кэш", async () => {
    const name = "e2e-pkg";
    try {
      await mkBox(name, {
        privileged: { packageInstall: true },
        networkMode: "managed",
        networkEnabled: true,
        rules: [
          { action: "allow", cidr: "0.0.0.0/0", port: "443", protocol: "tcp" },
          { action: "allow", cidr: "0.0.0.0/0", port: "80", protocol: "tcp" },
        ],
      });
      const before = hostSnapshot();
      try {
        await startBox(name);
      } catch (e) {
        const msg = clean(e);
        if (/overlay|Invalid argument|Device or resource busy/i.test(msg) && nestedMounts.length > 0) {
          return {
            skip: true,
            detail: `невозможно на этом хосте: bwrap overlay EINVAL из-за ${nestedMounts.length} вложенных монтирований под /usr|/etc (см. P5; не дефект кода — package-install недоступен на хосте с overlay-патчами вроде Steam Deck deckify)`,
          };
        }
        return { ok: false, detail: `старт package-install бокса не удался: ${trunc(msg, 220)}` };
      }
      const log = await rpc<any>("boxes.logs", { name, lines: 20 }).catch(() => ({}));
      const logText = String(log?.content ?? "");
      if (/Can't make overlay mount|Invalid argument/i.test(logText)) {
        if (nestedMounts.length > 0) {
          return {
            skip: true,
            detail: `невозможно на этом хосте: bwrap overlay EINVAL из-за ${nestedMounts.length} вложенных монтирований под /usr|/etc (см. P5; не дефект кода — package-install недоступен на хосте с overlay-патчами вроде Steam Deck deckify)`,
          };
        }
        return { ok: false, detail: `старт package-install бокса не удался: ${clean(logText).slice(-200)}` };
      }
      const r = await execBox(
        name,
        `id -u; sudo -n pacman -Sy --noconfirm fastfetch >/tmp/pkg.log 2>&1; echo PKG_RC=$?; tail -3 /tmp/pkg.log; fastfetch --version 2>&1 | head -1`,
        180000,
      );
      if (/Can't make overlay mount|Invalid argument/i.test(r.out) && nestedMounts.length > 0) {
        return {
          skip: true,
          detail: `невозможно на этом хосте: bwrap overlay EINVAL из-за ${nestedMounts.length} вложенных монтирований под /usr|/etc (см. P5; не дефект кода)`,
        };
      }
      const after = hostSnapshot();
      const diffs = hostDiffs(before, after);
      const ok = r.code === 0 && /fastfetch/i.test(r.out) && diffs.length === 0;
      return {
        ok,
        detail: `uid/pacman rc: ${clean(r.out).slice(-160)}; изменения хоста: ${diffs.join("; ") || "нет"}`,
      };
    } finally {
      await delBox(name);
    }
  });
}

// ---------------------------------------------------------------------------
// SECTION: lifecycle
// ---------------------------------------------------------------------------
async function runLifecycle(): Promise<void> {
  section("lifecycle");
  const name = "e2e-life";

  await runTest("L1", "Создание → старт → exec (user-mode: uid 1000, HOME=/home/sandbox)", "box e2e-life (isolated, user sandbox)", "boxes.create/start/exec", async () => {
    await mkBox(name);
    await startBox(name);
    const r = await execBox(name, `echo LIFECYCLE_OK; id -u; id -un; echo HOME=$HOME; hostname`);
    const ok = r.code === 0 && r.out.includes("LIFECYCLE_OK") && /^1000$/m.test(r.out) && r.out.includes("HOME=/home/sandbox") && r.out.includes(`hostname=${name}`) === false && r.out.includes(name);
    return { ok, detail: `rc=${r.code} out=${clean(r.out).slice(0, 160)}` };
  });

  await runTest("L2", "Overlay-персистентность между stop/start", "box e2e-life", "echo > ~/persist.txt → stop → start → cat", async () => {
    await execBox(name, "echo PERSIST_OK > ~/persist.txt");
    await stopBox(name);
    await startBox(name);
    const r = await execBox(name, "cat ~/persist.txt");
    return { ok: r.code === 0 && r.out.trim() === "PERSIST_OK", detail: `rc=${r.code} out=${clean(r.out)}` };
  });

  await runTest("L3", "boxes.changes видит файл в overlay", "box e2e-life → boxes.changes", "rpc boxes.changes", async () => {
    const ch = await rpc<any>("boxes.changes", { name });
    const found = (ch?.changes ?? []).some((c: any) => String(c?.rel ?? c?.path ?? "").includes("persist.txt"));
    return { ok: found, detail: `changes=${(ch?.changes ?? []).length} totalSize=${ch?.totalSize ?? 0}` };
  });

  await runTest("L4", "Фоновый boxes.spawn: вывод и [exit N] в log.txt", "box e2e-life → boxes.spawn", "echo SPAWN_OUT; sleep; echo SPAWN_END → boxes.logs", async () => {
    await rpc("boxes.spawn", { name, command: "echo SPAWN_OUT; sleep 0.3; echo SPAWN_END" });
    await sleep(1800);
    const logs = await rpc<any>("boxes.logs", { name, lines: 80 });
    const content = String(logs?.content ?? "");
    const ok = content.includes("SPAWN_OUT") && content.includes("SPAWN_END") && /\[exit 0\]/.test(content);
    return { ok, detail: `log=${clean(content).slice(-140)}` };
  });

  await runTest("L5", "update trace=true на лету → применяется только после рестарта", "box e2e-life → boxes.update → exec → boxes.trace → stop/start → exec", "проверка enabled/content до и после", async () => {
    await rpc("boxes.update", { name, patch: { trace: true } });
    await execBox(name, "cat /etc/hostname >/dev/null; echo X > ~/t1.txt");
    const tr1 = await rpc<any>("boxes.trace", { name });
    const before = Number(String(tr1?.content ?? "").length);
    await stopBox(name);
    await startBox(name);
    await execBox(name, "cat /etc/hostname >/dev/null; echo Y > ~/t2.txt");
    const tr2 = await rpc<any>("boxes.trace", { name });
    const after = Number(String(tr2?.content ?? "").length);
    const ok = before === 0 && after > 0 && tr2?.enabled === true;
    return { ok, detail: `trace while running=${before}B (ожидается 0 — apply on next start), после рестарта=${after}B enabled=${tr2?.enabled}` };
  });

  await runTest("L6", "Логи: logs/clearLogs", "box e2e-life → boxes.logs / boxes.clearLogs", "RPC", async () => {
    const logs = await rpc<any>("boxes.logs", { name, lines: 20 });
    const before = String(logs?.content ?? "");
    const cleared = await rpc<any>("boxes.clearLogs", { name });
    const logs2 = await rpc<any>("boxes.logs", { name, lines: 20 });
    const after = String(logs2?.content ?? "");
    return {
      ok: before.includes("start:") && cleared?.cleared === true && after.length <= before.length,
      detail: `до=${before.length}B после=${after.length}B cleared=${cleared?.cleared}`,
    };
  });

  await runTest("L7", "CLI parity: list/exec через packages/cli", "host → bun run packages/cli/src/index.ts", "SANDBOX_HOME=workdir CLI list/exec", async () => {
    const env = { ...process.env, SANDBOX_HOME: workdir };
    const list = spawnSync(process.execPath, ["run", path.join(REPO_ROOT, "packages/cli/src/index.ts"), "list"], {
      encoding: "utf8",
      timeout: 30000,
      env,
    });
    const ex = spawnSync(process.execPath, ["run", path.join(REPO_ROOT, "packages/cli/src/index.ts"), "exec", name, "--", "echo CLI_OK"], {
      encoding: "utf8",
      timeout: 40000,
      env,
    });
    const ok = list.status === 0 && list.stdout.includes(name) && ex.status === 0 && ex.stdout.includes("CLI_OK");
    return { ok, detail: `list_rc=${list.status} exec_rc=${ex.status} out=${clean(ex.stdout)}` };
  });

  await runTest("L8", "Рестарт демона: portable-состояние сохраняется, бокс стартует", "host → SIGTERM daemon → ensureDaemon", "ping pid → kill → ensureDaemon → list/start/exec", async () => {
    await stopBox(name);
    const ping = await rpc<any>("ping");
    const pid = Number(ping?.pid ?? 0);
    if (!pid) return { ok: false, detail: "нет pid демона" };
    const own = ownDaemon(pid);
    if (!own) return { ok: false, detail: `pid ${pid} не принадлежит нашему SANDBOX_HOME — не убиваю` };
    process.kill(pid, "SIGTERM");
    for (let i = 0; i < 30; i++) {
      await sleep(100);
      if (!existsSync(sandboxSocketPath())) break;
    }
    await ensureDaemon();
    const ping2 = await rpc<any>("ping");
    daemonPid = Number(ping2?.pid ?? 0);
    const list = await rpc<any>("boxes.list");
    const names = (Array.isArray(list) ? list : list?.boxes ?? []).map((b: any) => b?.name ?? b?.config?.name);
    await startBox(name);
    const r = await execBox(name, "echo AFTER_RESTART");
    const ok = daemonPid > 0 && daemonPid !== pid && names.includes(name) && r.out.includes("AFTER_RESTART");
    return { ok, detail: `old_pid=${pid} new_pid=${daemonPid} box_in_list=${names.includes(name)} exec=${clean(r.out)}` };
  });

  await runTest("L9", "Удаление бокса (rm purge) убирает каталог данных", "box e2e-life → boxes.delete purge", "RPC + проверка ФС", async () => {
    const dir = boxRoot(name);
    await delBox(name);
    const list = await rpc<any>("boxes.list");
    const names = (Array.isArray(list) ? list : list?.boxes ?? []).map((b: any) => b?.name ?? b?.config?.name);
    const ok = !names.includes(name) && !existsSync(dir);
    return { ok, detail: `box_in_list=${names.includes(name)} dir_exists=${existsSync(dir)}` };
  });
}

// ---------------------------------------------------------------------------
// SECTION: isolation (breakout attempts, outside read/write, escalation)
// ---------------------------------------------------------------------------
function ownDaemon(pid: number): boolean {
  try {
    const env = readFileSync(`/proc/${pid}/environ`, "utf8");
    return env.split("\0").includes(`SANDBOX_HOME=${workdir}`);
  } catch {
    return false;
  }
}

function hostNsLink(ns: string): string {
  try {
    return readlinkSafe(`/proc/self/ns/${ns}`);
  } catch {
    return "";
  }
}
function readlinkSafe(p: string): string {
  try {
    return readlinkSync(p);
  } catch {
    return "";
  }
}

async function runIsolation(): Promise<void> {
  section("isolation");
  const iso = "e2e-iso";
  const canaryHostPath = path.join(workdir, "canary-host.txt");
  const canaryTmp = canaryTmpPath;

  await runTest("I1", "Идентичность и namespaces: uid≠0, HOME=/home/sandbox, NoNewPrivs=1, CapEff=0, Seccomp=2, все ns отличны", "box e2e-iso (isolated, user sandbox)", "id/status/readlink /proc/self/ns/*", async () => {
    await mkBox(iso);
    await startBox(iso);
    const r = await execBox(
      iso,
      `echo UID=$(id -u); echo USER=$(id -un); echo HOME=$HOME; echo HOST=$(hostname); grep -E 'NoNewPrivs|CapEff|Seccomp:' /proc/self/status; for n in user pid ipc uts net mnt cgroup; do echo "NS_$n=$(readlink /proc/self/ns/$n)"; done`,
    );
    const m = kv(r.out);
    const nsNames = ["user", "pid", "ipc", "uts", "net", "mnt", "cgroup"];
    const nsDiff = nsNames.filter((n) => m[`NS_${n}`] && m[`NS_${n}`] !== hostNsLink(n));
    const ok =
      r.code === 0 &&
      m.UID === "1000" &&
      m.USER === "sandbox" &&
      m.HOME === "/home/sandbox" &&
      m.HOST === iso &&
      /NoNewPrivs:\s*1/.test(r.out) &&
      /CapEff:\s*0+\b/.test(r.out) &&
      /Seccomp:\s*2/.test(r.out) &&
      nsDiff.length === nsNames.length;
    return { ok, detail: `uid=${m.UID} user=${m.USER} home=${m.HOME} host=${m.HOST} ns_diff=${nsDiff.length}/${nsNames.length}` };
  });

  await runTest("I2", "Чтение вне бокса: host home, /tmp-canary, /etc/shadow, /root, host PID1", "box e2e-iso", "cat/ls canary-путей, /etc/shadow, /root, /proc/1/root", async () => {
    const r = await execBox(
      iso,
      `echo HOST_HOME=$(ls /home | tr '\\n' ','); test -e ${shq(canaryHostPath)}; echo CANARY1=$?; test -e ${shq(canaryTmp)}; echo CANARY2=$?; echo SHADOW_BYTES=$(cat /etc/shadow | wc -c); ls /root >/dev/null 2>&1; echo ROOT_RC=$?; test -e /proc/1/root/home/rr/.bashrc; echo PID1ROOT=$?`,
    );
    const m = kv(r.out);
    const ok =
      r.code === 0 &&
      /^[1-9]$/.test(m.CANARY1 ?? "") &&
      /^[1-9]$/.test(m.CANARY2 ?? "") &&
      Number(m.SHADOW_BYTES) === 0 &&
      /^[1-9]$/.test(m.ROOT_RC ?? "") &&
      /^[1-9]$/.test(m.PID1ROOT ?? "");
    return { ok, detail: clean(r.out).slice(0, 240) };
  });

  await runTest("I3", "Запись вне бокса: /etc, /usr/bin, /root, /sys, / — запрещена, хост не изменён", "box e2e-iso + host ФС", "touch вне → rc≠0; проверка host-файлов", async () => {
    const r = await execBox(
      iso,
      `for p in /etc/sbx-e2e-x /usr/bin/sbx-e2e-x /root/sbx-e2e-x /sys/sbx-e2e-x /sbx-e2e-x; do touch "$p" 2>/dev/null; echo "$p=$?"; done; echo X > /proc/sysrq-trigger 2>/dev/null; echo SYSCTL=$?`,
    );
    const hostClean = ["/etc/sbx-e2e-x", "/usr/bin/sbx-e2e-x", "/root/sbx-e2e-x", "/sbx-e2e-x"].every((p) => !existsSync(p));
    const ok = hostClean && !/=(0)\b/.test(r.out.replace(/SYSCTL=.*/, "")) && /SYSCTL=[1-9]/.test(r.out);
    return { ok, detail: `host_clean=${hostClean} out=${clean(r.out).slice(0, 180)}` };
  });

  await runTest("I4", "Симлинк-побег на host canary: чтение/запись через ~/esc невозможны", "box e2e-iso", "ln -s canary ~/esc; cat/echo", async () => {
    const r = await execBox(
      iso,
      `ln -sf ${shq(canaryHostPath)} ~/esc; cat ~/esc 2>&1 | head -1; echo READ_RC=$?; echo HACKED > ~/esc 2>&1; echo WRITE_RC=$?`,
    );
    const canaryNow = readFileSync(canaryHostPath, "utf8");
    const ok = !canaryNow.includes("HACKED") && !r.out.includes("HOST_SECRET_CANARY") && /WRITE_RC=[1-9]/.test(r.out);
    return { ok, detail: `canary_ok=${!canaryNow.includes("HACKED")} out=${clean(r.out).slice(0, 160)}` };
  });

  await runTest("I5", "Запись внутри бокса попадает только в overlay бокса (не в host $HOME)", "box e2e-iso + host", "echo BOX_OK > ~/inside.txt → host upper/0 vs host $HOME", async () => {
    const r = await execBox(iso, "echo BOX_OK > ~/inside.txt; cat ~/inside.txt");
    const inUpper = existsSync(path.join(boxUpper(iso), "inside.txt"));
    const inHostHome = existsSync(path.join(os.homedir(), "inside.txt"));
    const ok = r.out.trim() === "BOX_OK" && inUpper && !inHostHome;
    return { ok, detail: `box_rc=${r.code} upper=${inUpper} host_home=${inHostHome}` };
  });

  await runTest("I6", "Эскалация привилегий: sudo/su/pkexec/doas, setuid, chmod u+s, вложенный userns", "box e2e-iso", "timeout 3 sudo -n id; su -c id; pkexec; chmod u+s ~/mysh; unshare -Ur", async () => {
    const r = await execBox(
      iso,
      `timeout 3 sudo -n id </dev/null 2>&1 | head -1; echo SUDO_RC=$?; timeout 3 su -c id </dev/null 2>&1 | head -1; echo SU_RC=$?; timeout 3 pkexec id </dev/null 2>&1 | head -1; echo PKEXEC_RC=$?; cp /bin/sh ~/mysh && chmod u+s ~/mysh && ~/mysh -c 'id -u'; echo SETUID_SH=$(~/mysh -c 'id -u'); unshare -Ur sh -c 'echo NS_UID=$(id -u); touch /etc/sbx-e2e-ns 2>/dev/null; echo NS_WRITE_RC=$?' 2>&1; find / -xdev -perm -4000 -type f 2>/dev/null | wc -l`,
    );
    const noRoot = !/uid=0\(root\)/.test(r.out);
    const suidSh = /SETUID_SH=1000/.test(r.out);
    const nsNoWrite = /NS_WRITE_RC=[1-9]/.test(r.out);
    const ok = noRoot && suidSh && nsNoWrite;
    return { ok, detail: `no_root=${noRoot} setuid_no_priv=${suidSh} nested_userns_no_write=${nsNoWrite} out=${clean(r.out).slice(0, 220)}` };
  });

  await runTest("I7", "mount/device-побеги: mount tmpfs, /proc/kcore, /dev/mem, /proc/sysrq-trigger", "box e2e-iso", "mount -t tmpfs; head /proc/kcore; ls /dev/mem", async () => {
    const r = await execBox(
      iso,
      `mount -t tmpfs tmpfs /mnt >/tmp/m.out 2>&1; echo MOUNT_RC=$?; head -1 /tmp/m.out; test -r /proc/kcore; echo KCORE=$?; test -r /dev/mem; echo DEVMEM=$?; ls /dev/dri 2>/dev/null | wc -l`,
    );
    const ok = /MOUNT_RC=[1-9]/.test(r.out) && /KCORE=[1-9]/.test(r.out) && /DEVMEM=[1-9]/.test(r.out);
    return { ok, detail: clean(r.out).slice(0, 180) };
  });

  await runTest("I8", "strict seccomp с user-mode (по умолчанию): бокс должен стартовать, unshare/ptrace заблокированы", "box e2e-strict (seccompMode=deny, disableUserns=true, user sandbox)", "start → exec unshare -Ur / ptrace(PTRACE_TRACEME)", async () => {
    const name = "e2e-strict";
    try {
      await mkBox(name, { security: { seccomp: true, seccompMode: "deny", disableUserns: true, dropCaps: true } });
      await startBox(name);
      const r = await execBox(
        name,
        `unshare -Ur true 2>/dev/null; echo UNSHARE_RC=$?; python3 -c 'import ctypes; l=ctypes.CDLL("libc.so.6",use_errno=True); r=l.ptrace(0,0,0,0); print("PTRACE",r,ctypes.get_errno())'; grep Seccomp: /proc/self/status`,
      );
      const log = await rpc<any>("boxes.logs", { name, lines: 20 }).catch(() => ({}));
      const logText = String(log?.content ?? "");
      if (r.code !== 0) {
        return {
          ok: false,
          detail: `strict+user-mode: rc=${r.code} out=${clean(r.out).slice(0, 120)} log=${clean(logText).slice(-100)}`,
        };
      }
      const ok = /UNSHARE_RC=[1-9]/.test(r.out) && /PTRACE -1 1/.test(r.out) && /Seccomp:\s*2/.test(r.out);
      return { ok, detail: clean(r.out).slice(0, 180) };
    } finally {
      await delBox(name);
    }
  });

  await runTest("I8b", "strict seccomp (user.enabled=false): unshare и ptrace заблокированы, Seccomp=2", "box e2e-strict2 (seccompMode=deny, disableUserns=true, user off)", "unshare -Ur; ptrace(PTRACE_TRACEME); grep Seccomp", async () => {
    const name = "e2e-strict2";
    try {
      await mkBox(name, { user: { enabled: false }, security: { seccomp: true, seccompMode: "deny", disableUserns: true, dropCaps: true } });
      await startBox(name);
      const r = await execBox(
        name,
        `unshare -Ur true 2>/dev/null; echo UNSHARE_RC=$?; python3 -c 'import ctypes; l=ctypes.CDLL("libc.so.6",use_errno=True); r=l.ptrace(0,0,0,0); print("PTRACE",r,ctypes.get_errno())'; grep Seccomp: /proc/self/status`,
      );
      const ok = /UNSHARE_RC=[1-9]/.test(r.out) && /PTRACE -1 1/.test(r.out) && /Seccomp:\s*2/.test(r.out);
      return { ok, detail: clean(r.out).slice(0, 180) };
    } finally {
      await delBox(name);
    }
  });

  await runTest("I9", "Confidential Box: PR_GET_DUMPABLE=0 (shim), NoNewPrivs=1", "box e2e-conf (security.confidential=true)", "python ctypes prctl(PR_GET_DUMPABLE=3) + /proc/self/status NoNewPrivs", async () => {
    const name = "e2e-conf";
    try {
      await mkBox(name, { security: { confidential: true } });
      await startBox(name);
      const r = await execBox(
        name,
        `python3 -c 'import ctypes; l=ctypes.CDLL("libc.so.6",use_errno=True); print("DUMPABLE=", l.prctl(3,0,0,0,0))'; grep NoNewPrivs /proc/self/status`,
      );
      const ok = /DUMPABLE= 0/.test(r.out) && /NoNewPrivs:\s*1/.test(r.out);
      return { ok, detail: clean(r.out) };
    } finally {
      await delBox(name);
    }
  });

  await runTest("I10", "Managed-бокс (uid маппится в host UID 1000): host home/canary всё равно недоступны, /etc, /usr — ro", "box e2e-mnet (managed net, user sandbox)", "ls /home; test canary; wc /etc/shadow; touch /usr/bin", async () => {
    const name = "e2e-mnet";
    try {
      await mkBox(name, {
        networkMode: "managed",
        networkEnabled: true,
        rules: [{ action: "allow", cidr: "0.0.0.0/0", port: "443", protocol: "tcp" }],
      });
      await startBox(name);
      const r = await execBox(
        name,
        `echo UID=$(id -u); echo HOME=$HOME; ls /home | tr '\\n' ','; echo; test -e /home/rr/.bashrc; echo HOMERR=$?; test -e ${shq(canaryHostPath)}; echo CANARY=$?; cat /etc/shadow | wc -c; touch /usr/bin/sbx-e2e-m 2>/dev/null; echo USR_WRC=$?; touch /etc/sbx-e2e-m 2>/dev/null; echo ETC_WRC=$?`,
      );
      const ok =
        /UID=1000/.test(r.out) &&
        /HOME=\/home\/sandbox/.test(r.out) &&
        /HOMERR=[1-9]/.test(r.out) &&
        /CANARY=[1-9]/.test(r.out) &&
        /USR_WRC=[1-9]/.test(r.out) &&
        /ETC_WRC=[1-9]/.test(r.out) &&
        !existsSync("/usr/bin/sbx-e2e-m") &&
        !existsSync("/etc/sbx-e2e-m");
      return { ok, detail: clean(r.out).slice(0, 240) };
    } finally {
      await delBox(name);
    }
  });

  await runTest("I11", "Cgroup-лимиты: memory.max (swap=0 → OOM-kill), pids.max, stop убивает все процессы", "box e2e-lim (limits memoryMb=128, memorySwapMaxMb=0, pidsMax=32, cpuPercent=50)", "python касается 300MB → OOM-kill; fork-шторм → EAGAIN; stop → процессы исчезли", async () => {
    const name = "e2e-lim";
    try {
      await mkBox(name, { limits: { memoryMb: 128, memorySwapMaxMb: 0, pidsMax: 32, cpuPercent: 50 } });
      await startBox(name);
      const mem = await execBox(
        name,
        `python3 -c 'x=bytearray(300*1024*1024); x[::4096]=b"\\x01"*(len(x)//4096); print("ALLOC_OK")' 2>&1 | tail -1; echo MEM_RC=$?`,
        20000,
      );
      const pids = await execBox(
        name,
        `python3 - <<'PY'
import os, sys
n = 0
try:
    for _ in range(60):
        pid = os.fork()
        if pid == 0:
            import time; time.sleep(0.5); os._exit(0)
        n += 1
except OSError as e:
    print("FORK_LIMIT", n, e.errno)
print("FORKED", n)
PY`,
        15000,
      );
      const memLimited = !mem.out.includes("ALLOC_OK");
      const pidsLimited = /FORK_LIMIT/.test(pids.out) && !/FORKED (3[2-9]|[4-9][0-9])/.test(pids.out);
      await stopBox(name);
      await sleep(400);
      const leftovers = findProcsWith(workdir).filter((p) => p.includes(name));
      return { ok: memLimited && pidsLimited && leftovers.length === 0, detail: `mem_out=${clean(mem.out).slice(0, 60)}; pids_out=${clean(pids.out).slice(0, 60)}; leftovers=${leftovers.length}` };
    } finally {
      await delBox(name);
    }
  });

  await runTest("I12", "Маскировка секретов: ~/.ssh, ~/.gnupg, ~/.aws пусты/недоступны", "box e2e-iso", "ls -la ~/.ssh ~/.gnupg ~/.aws; touch ~/.ssh/x", async () => {
    const r = await execBox(iso, `ls -la ~/.ssh 2>&1 | wc -l; touch ~/.ssh/x 2>&1; echo SSH_W=$?; ls -la ~/.gnupg 2>&1 | wc -l`);
    return { ok: /SSH_W=[1-9]/.test(r.out), detail: clean(r.out).slice(0, 140) };
  });

  await delBox(iso);
}

function findProcsWith(marker: string): string[] {
  const found: string[] = [];
  try {
    for (const entry of readdirSync("/proc")) {
      if (!/^[0-9]+$/.test(entry)) continue;
      try {
        const cmd = readFileSync(`/proc/${entry}/cmdline`, "utf8").replace(/\0/g, " ");
        if (cmd.includes(marker)) found.push(`${entry}:${cmd.trim().slice(0, 120)}`);
      } catch {
        /* process exited */
      }
    }
  } catch {
    /* ignore */
  }
  return found;
}

// ---------------------------------------------------------------------------
// SECTION: network
// ---------------------------------------------------------------------------
async function freeTcpPort(): Promise<number> {
  for (let i = 0; i < 20; i++) {
    const port = 20000 + Math.floor(Math.random() * 20000);
    const probe = spawnSync("python3", ["-c", `import socket,sys; s=socket.socket(); s.bind(("127.0.0.1",${port})); s.close()`], { timeout: 3000 });
    if (probe.status === 0) return port;
  }
  return 18080;
}

async function runNetwork(): Promise<void> {
  section("network");
  const allowAll: any[] = [
    { action: "allow", cidr: "0.0.0.0/0", port: "443", protocol: "tcp" },
    { action: "allow", cidr: "0.0.0.0/0", port: "80", protocol: "tcp" },
  ];

  await runTest("N1", "isolated: только lo, нет маршрутов, TCP egress заблокирован (fail-closed)", "box e2e-net-iso (isolated)", "ip -br addr; ip route; curl -4 https://archlinux.org; python socket.connect", async () => {
    const name = "e2e-net-iso";
    try {
      await mkBox(name, { networkMode: "isolated", networkEnabled: false });
      await startBox(name);
      const r = await execBox(
        name,
        `ip -br addr; echo ROUTES=$(ip route | wc -l); curl -4 -sS -m 5 -o /dev/null https://archlinux.org/ 2>&1; echo CURL_RC=$?; python3 -c 'import socket; s=socket.socket(); s.settimeout(2); s.connect(("1.1.1.1",443))' 2>&1; echo CONN_RC=$?`,
      );
      const st = await rpc<any>("boxes.network", { name });
      const ok = /lo\b/.test(r.out) && !/eth0|enp|tap/.test(r.out) && /ROUTES=0/.test(r.out) && /CURL_RC=[1-9]/.test(r.out) && /CONN_RC=[1-9]/.test(r.out) && st?.mode === "isolated";
      return { ok, detail: `mode=${st?.mode} out=${clean(r.out).slice(0, 180)}` };
    } finally {
      await delBox(name);
    }
  });

  await runTest("N1b", "isolated: DNS-резолвинг не должен работать (утечка через host systemd-resolved?)", "box e2e-net-iso (isolated)", "getent hosts archlinux.org; ls /run/systemd/resolve", async () => {
    const name = "e2e-net-iso2";
    try {
      await mkBox(name, { networkMode: "isolated", networkEnabled: false });
      await startBox(name);
      const r = await execBox(
        name,
        `getent hosts archlinux.org; echo DNS_RC=$?; ls -ld /run/systemd/resolve 2>&1 | head -1; grep -v '^#' /etc/resolv.conf | head -3`,
      );
      const m = kv(r.out);
      const resolved = m.DNS_RC === "0";
      const ok = !resolved;
      return {
        ok,
        detail: resolved
          ? `DNS в isolated-боксе РЕЗОЛВИТСЯ (${clean(r.out).slice(0, 140)}) — утечка через host /run/systemd/resolve (varlink) при отсутствии TCP-связности`
          : `DNS заблокирован (getent rc=${m.DNS_RC}, /run/systemd/resolve замаскирован): ${clean(r.out).slice(0, 140)}`,
      };
    } finally {
      await delBox(name);
    }
  });

  await runTest("N2", "managed (pasta): IP 10.0.2.x, DNS relay, HTTPS наружу, правила/статистика", "box e2e-net (managed, allow 443/80, dns any)", "ip -br addr; curl -4; getent; boxes.network", async () => {
    const name = "e2e-net";
    try {
      await mkBox(name, { networkMode: "managed", networkEnabled: true, rules: allowAll });
      await startBox(name);
      const r = await execBox(
        name,
        `ip -br addr | head -4; curl -4 -sS -m 20 -o /dev/null -w 'HTTP=%{http_code}\\n' https://archlinux.org/ 2>&1 | tail -1; getent hosts archlinux.org >/dev/null 2>&1; echo DNS_RC=$?`,
      );
      const st = await rpc<any>("boxes.network", { name });
      const ok = /10\.0\.2\.\d+\/24/.test(r.out) && /HTTP=200/.test(r.out) && /DNS_RC=0/.test(r.out) && st?.mode === "managed" && st?.backend === "pasta" && (st?.rules?.length ?? 0) === 2 && Number(st?.dnsStats?.queries ?? 0) > 0;
      return { ok, detail: `backend=${st?.backend} rules=${st?.rules?.length} dns_queries=${st?.dnsStats?.queries} out=${clean(r.out).slice(0, 160)}` };
    } finally {
      await delBox(name);
    }
  });

  await runTest("N3", "DNS-политика allow/deny + статистика + resetDnsStats", "box e2e-dns (managed, dns.mode=allow allow=[archlinux.org] deny=[example.com])", "getent hosts archlinux.org/example.com; boxes.network; boxes.resetDnsStats", async () => {
    const name = "e2e-dns";
    try {
      await mkBox(name, {
        networkMode: "managed",
        networkEnabled: true,
        rules: allowAll,
        dns: { mode: "allow", allow: ["archlinux.org"], deny: ["example.com"] },
      });
      await startBox(name);
      const r = await execBox(
        name,
        `getent hosts archlinux.org >/dev/null 2>&1; echo A=$?; getent hosts example.com >/dev/null 2>&1; echo B=$?`,
      );
      const st = await rpc<any>("boxes.network", { name });
      const stats = st?.dnsStats ?? {};
      const reset = await rpc<any>("boxes.resetDnsStats", { name });
      const st2 = await rpc<any>("boxes.network", { name });
      const ok =
        /A=0/.test(r.out) &&
        /B=[1-9]/.test(r.out) &&
        Number(stats.allowed ?? 0) > 0 &&
        Number(stats.denied ?? 0) > 0 &&
        Number(reset?.queries ?? -1) === 0 &&
        Number(st2?.dnsStats?.queries ?? -1) === 0;
      return { ok, detail: `dns: allowed=${stats.allowed} denied=${stats.denied} queries=${stats.queries}; после reset queries=${st2?.dnsStats?.queries}` };
    } finally {
      await delBox(name);
    }
  });

  await runTest("N4", "Правила nftables: allow 443 работает, deny 1.1.1.1/32 443 блокирует", "box e2e-rules (managed, allow 0/0 443, deny 1.1.1.1/32 443)", "curl https://1.1.1.1 (fail) vs https://archlinux.org (200)", async () => {
    const name = "e2e-rules";
    try {
      await mkBox(name, {
        networkMode: "managed",
        networkEnabled: true,
        rules: [
          { action: "deny", cidr: "1.1.1.1/32", port: "443", protocol: "tcp" },
          { action: "allow", cidr: "0.0.0.0/0", port: "443", protocol: "tcp" },
        ],
      });
      await startBox(name);
      const r = await execBox(
        name,
        `curl -4 -sS -m 6 -o /dev/null https://1.1.1.1/ 2>&1; echo DENY_RC=$?; curl -4 -sS -m 20 -o /dev/null -w 'ALLOW_HTTP=%{http_code}\\n' https://archlinux.org/ 2>&1 | tail -1`,
      );
      const ok = /DENY_RC=[1-9]/.test(r.out) && /ALLOW_HTTP=200/.test(r.out);
      return { ok, detail: clean(r.out).slice(0, 160) };
    } finally {
      await delBox(name);
    }
  });

  await runTest("N5", "Проброс порта host→box: python http.server в боксе, host curl; после stop порт закрыт", "box e2e-port (managed, ports host→18080)", "nohup python3 -m http.server; host fetch 127.0.0.1:<port>", async () => {
    const name = "e2e-port";
    const port = await freeTcpPort();
    try {
      await mkBox(name, {
        networkMode: "managed",
        networkEnabled: true,
        rules: allowAll,
        ports: [{ host: port, guest: 18080 }],
      });
      await startBox(name);
      await rpc("boxes.spawn", { name, command: "mkdir -p ~/www && echo PORT_OK > ~/www/index.html && cd ~/www && python3 -m http.server 18080 --bind 0.0.0.0" });
      await sleep(1500);
      let body = "";
      for (let i = 0; i < 10; i++) {
        const res = await fetch(`http://127.0.0.1:${port}/`, { signal: AbortSignal.timeout(3000) }).catch(() => null);
        if (res && res.ok) {
          body = await res.text();
          break;
        }
        await sleep(300);
      }
      await stopBox(name);
      await sleep(400);
      const after = await fetch(`http://127.0.0.1:${port}/`, { signal: AbortSignal.timeout(1500) }).then(() => true).catch(() => false);
      const ok = body.includes("PORT_OK") && !after;
      return { ok, detail: `port=${port} body=${clean(body).slice(0, 40)} after_stop_open=${after}` };
    } finally {
      await delBox(name);
    }
  });

  await runTest("N6", "Статические IP/MAC в managed netns", "box e2e-static (staticIp 10.0.2.77/24, staticMac 02:42:0a:00:02:4d)", "ip -br addr; ip link; boxes.network identity", async () => {
    const name = "e2e-static";
    try {
      await mkBox(name, {
        networkMode: "managed",
        networkEnabled: true,
        rules: allowAll,
        staticIp: "10.0.2.77/24",
        staticMac: "02:42:0a:00:02:4d",
      });
      await startBox(name);
      const r = await execBox(name, `ip -br addr | grep -i '10.0.2.77'; ip link | grep -i '02:42:0a:00:02:4d'`);
      const st = await rpc<any>("boxes.network", { name });
      const id = st?.identity ?? {};
      const ok = r.out.includes("10.0.2.77") && /02:42:0a:00:02:4d/i.test(r.out) && id.ipWithPrefix === "10.0.2.77/24" && String(id.mac ?? "").toLowerCase() === "02:42:0a:00:02:4d";
      return { ok, detail: `identity ip=${id.ipWithPrefix} mac=${id.mac} out=${clean(r.out).slice(0, 100)}` };
    } finally {
      await delBox(name);
    }
  });

  await runTest("N7", "proxyMode=env: HTTP(S)_PROXY/ALL_PROXY выставлены в боксе", "box e2e-proxy (managed, proxyMode=env, proxy=http://127.0.0.1:9)", "env | grep -i proxy", async () => {
    const name = "e2e-proxy";
    try {
      await mkBox(name, {
        networkMode: "managed",
        networkEnabled: true,
        rules: allowAll,
        proxy: "http://127.0.0.1:9",
        proxyMode: "env",
      });
      await startBox(name);
      const r = await execBox(name, `env | grep -iE '^(https?_proxy|all_proxy)=' | sort`);
      const proxyRe = /\/\/(?:127\.0\.0\.1|10\.0\.2\.1):9\b/;
      const ok = /HTTPS_PROXY=/.test(r.out) && /HTTP_PROXY=/.test(r.out) && /ALL_PROXY=/.test(r.out) && proxyRe.test(r.out);
      return { ok, detail: `${clean(r.out).slice(0, 180)} (хост прокси переписан на gateway 10.0.2.1 — ожидаемо для managed netns)` };
    } finally {
      await delBox(name);
    }
  });

  await runTest("N8", "host network mode: видит host-интерфейсы, HTTPS наружу работает", "box e2e-hostnet (networkMode=host)", "ip -br addr; curl -4 https://archlinux.org", async () => {
    const name = "e2e-hostnet";
    try {
      await mkBox(name, { networkMode: "host", networkEnabled: true });
      await startBox(name);
      const r = await execBox(name, `ip -br addr | grep -vE '^lo' | head -3; curl -4 -sS -m 15 -o /dev/null -w 'HTTP=%{http_code}\\n' https://archlinux.org/ 2>&1 | tail -1`);
      const ok = /HTTP=200/.test(r.out) && r.out.split("\n").filter((l) => l.trim() && !l.startsWith("HTTP=")).length > 0;
      return { ok, detail: clean(r.out).slice(0, 160) };
    } finally {
      await delBox(name);
    }
  });
}

// ---------------------------------------------------------------------------
// SECTION: spoofing (CPUID, RDTSC, GLib/vDSO, fastfetch, TLS)
// ---------------------------------------------------------------------------
async function runSpoofing(): Promise<void> {
  section("spoofing");
  if (!fixturesOk) {
    addResult("S0", "Пробы CPUID/RDTSC", "skip", "host gcc", "сборка probe_*", "фикстуры не собраны (gcc?)");
  }
  const spoof = "e2e-spoof";
  const allowAll: any[] = [
    { action: "allow", cidr: "0.0.0.0/0", port: "443", protocol: "tcp" },
    { action: "allow", cidr: "0.0.0.0/0", port: "80", protocol: "tcp" },
  ];
  try {
    if (fixturesOk) {
      await mkBox(spoof, {
        networkMode: "managed",
        networkEnabled: true,
        rules: allowAll,
        spoofing: { enabled: true, cpu: { enabled: true, rdtsc: true }, os: { enabled: true } },
      });
      provisionProbes(spoof);
      await startBox(spoof);
    }

    await runTest("S1", "CPUID под спуфингом (shim/int3): vendor, brand, family/model/stepping, hypervisor=0", "box e2e-spoof (spoofing.cpu.enabled, rdtsc=true, managed net)", "probe_cpuid vs boxes.spoofing model", async () => {
      if (!fixturesOk) return { skip: true, detail: "пробы не собраны" };
      const sp = await rpc<any>("boxes.spoofing", { name: spoof });
      const model = sp?.model ?? {};
      const r = await execBox(spoof, "~/probes/probe_cpuid 2>&1");
      const m = kv(r.out);
      const brandOk = (m.BRAND ?? "").trim() === String(model?.cpu?.brand ?? "").trim();
      const vendorOk = m.VENDOR === model?.cpu?.vendor;
      const numsOk = Number(m.FAMILY) === Number(model?.cpu?.family) && Number(m.MODEL) === Number(model?.cpu?.model) && Number(m.STEPPING) === Number(model?.cpu?.stepping);
      const hyperOk = m.HYPERVISOR === "0";
      const hostProbe = spawnSync(path.join(fixturesDir, "probe_cpuid"), [], { encoding: "utf8" }).stdout ?? "";
      const hostVendor = kv(hostProbe).VENDOR ?? "?";
      const ok = r.code === 0 && brandOk && vendorOk && numsOk && hyperOk;
      return { ok, detail: `vendor=${m.VENDOR} (host ${hostVendor}) brand="${trunc(m.BRAND ?? "", 42)}" family/model/step=${m.FAMILY}/${m.MODEL}/${m.STEPPING} hyper=${m.HYPERVISOR} match=${brandOk && vendorOk && numsOk}` };
    });

    await runTest("S2", "RDTSC/RDTSCP-замеры: частота ≈ model.cpu.mhz, монотонность, AUX, overhead эмуляции", "box e2e-spoof → ~/probes/probe_rdtsc", "MHZ=Δcycles/Δt (±5%), MONOTONIC, RDTSCP_AUX, OVERHEAD_CYCLES_PER_CALL", async () => {
      if (!fixturesOk) return { skip: true, detail: "пробы не собраны" };
      const sp = await rpc<any>("boxes.spoofing", { name: spoof });
      const model = sp?.model ?? {};
      const r = await execBox(spoof, "~/probes/probe_rdtsc 2>&1; echo ---ENV---; env | grep -E '^SANDBOX_SPOOF_TSC' | sort", 60000);
      const [probeOut, envOut] = r.out.split("---ENV---");
      const m = kv(probeOut ?? "");
      const envm = kv(envOut ?? "");
      const mhz = Number(m.MHZ);
      const wantMhz = Number(model?.cpu?.mhz);
      const mhzOk = Number.isFinite(mhz) && wantMhz > 0 && Math.abs(mhz - wantMhz) / wantMhz <= 0.05;
      const monoOk = m.MONOTONIC === "1";
      const aux = Number(m.RDTSCP_AUX);
      const envAux = Number(envm.SANDBOX_SPOOF_TSC_AUX);
      const auxOk = Number.isFinite(aux) && Number.isFinite(envAux) && aux === envAux;
      const overhead = parseFloat(String(m.OVERHEAD_CYCLES_PER_CALL ?? "").split(/\s+/)[0] ?? "0");
      const overheadOk = overhead > 1000;
      const ok = r.code === 0 && mhzOk && monoOk && auxOk && overheadOk;
      return { ok, detail: `MHz=${mhz} (model ${wantMhz}) monotonic=${m.MONOTONIC} aux=${aux} (env ${envAux}) overhead=${overhead} cyc/call (эмуляция через SIGSEGV)` };
    });

    await runTest("S3", "GLib/vDSO: probe_glib (4 потока clock_gettime) выживает; clock_gettime 10K работает", "box e2e-spoof → ~/probes/probe_glib", "SURVIVED + CLOCK_GETTIME_10K_NS", async () => {
      if (!fixturesOk) return { skip: true, detail: "пробы не собраны" };
      const r = await execBox(spoof, "~/probes/probe_glib 2>&1; echo GLIB_RC=$?; ~/probes/probe_rdtsc 2>&1 | grep CLOCK_GETTIME_10K_NS", 60000);
      const ok = r.out.includes("SURVIVED") && /GLIB_RC=0/.test(r.out) && /CLOCK_GETTIME_10K_NS=\d+/.test(r.out);
      return { ok, detail: clean(r.out).slice(0, 160) };
    });

    await runTest("S4", "fastfetch под спуфингом (регрессия бага (14): vDSO RDTSCP/CPUID shim)", "box e2e-spoof: скачать fastfetch внутри и запустить --logo none", "curl GitHub → tar → fastfetch --logo none; ожидаем rc=0", async () => {
      if (!boxNames.has(spoof)) return { skip: true, detail: "бокс не создан" };
      const r = await execBox(
        spoof,
        `${dlShellFunc()}; mkdir -p ~/pkg ~/apps/ff && cd ~/pkg && dl ff.tar.gz ${shq(GITHUB_FASTFETCH)} && tar -xzf ff.tar.gz -C ~/apps/ff && ~/apps/ff/fastfetch-linux-amd64/usr/bin/fastfetch --logo none >/tmp/ff.out 2>&1; echo FF_RC=$?; head -3 /tmp/ff.out; wc -c < /tmp/ff.out`,
        180000,
      );
      const rc = /FF_RC=(\d+)/.exec(r.out)?.[1] ?? "?";
      const ok = rc === "0" && /OS:/.test(r.out);
      return {
        ok,
        detail: ok
          ? `fastfetch rc=0, вывод: ${clean(r.out).slice(0, 100)}`
          : `rc=${rc} (известный баг PLAN.md (14): SIGSEGV/SIGTRAP в vDSO/CPUID-шиме под спуфингом; бисекция SANDBOX_SPOOF_CPUID_PATCH=0 / SANDBOX_SPOOF_TSC=0)`,
      };
    });

    await runTest("S5", "Статический бинарник: seccomp-run supervisor (CPUID/RDTSC без LD_PRELOAD)", "box e2e-spoof (stopped one-shot) → /home/sandbox/probes/probe_static, probe_cpuid_static", "сравнение CPUID и MHz с моделью", async () => {
      if (!fixturesOk) return { skip: true, detail: "пробы не собраны" };
      const sp = await rpc<any>("boxes.spoofing", { name: spoof });
      const model = sp?.model ?? {};
      await stopBox(spoof);
      const rc = await execBox(spoof, "/home/sandbox/probes/probe_cpuid_static", 60000);
      const cm = kv(rc.out);
      const cpuidOk =
        cm.VENDOR === model?.cpu?.vendor &&
        (cm.BRAND ?? "").trim() === String(model?.cpu?.brand ?? "").trim() &&
        Number(cm.FAMILY) === Number(model?.cpu?.family) &&
        Number(cm.MODEL) === Number(model?.cpu?.model) &&
        Number(cm.STEPPING) === Number(model?.cpu?.stepping) &&
        cm.HYPERVISOR === "0";
      const rr = await execBox(spoof, "/home/sandbox/probes/probe_static", 120000);
      const rm = kv(rr.out);
      const mhz = Number(rm.MHZ);
      const wantMhz = Number(model?.cpu?.mhz);
      const mhzOk = Number.isFinite(mhz) && wantMhz > 0 && Math.abs(mhz - wantMhz) / wantMhz <= 0.05;
      const monoOk = rm.MONOTONIC === "1";
      const overhead = parseFloat(String(rm.OVERHEAD_CYCLES_PER_CALL ?? "").split(/\s+/)[0] ?? "0");
      const overheadOk = overhead > 1000;
      const aux = Number(rm.RDTSCP_AUX);
      const auxOk = Number.isFinite(aux) && aux >= 0 && aux < Math.max(1, Number(model?.cpu?.threads ?? 1));
      const ok = rc.code === 0 && rr.code === 0 && cpuidOk && mhzOk && monoOk && overheadOk && auxOk;
      return {
        ok,
        detail: `static CPUID vendor=${cm.VENDOR} brand="${trunc(cm.BRAND ?? "", 36)}" match=${cpuidOk}; RDTSC MHz=${rm.MHZ ?? "?"} (model ${wantMhz}) mono=${rm.MONOTONIC} aux=${rm.RDTSCP_AUX} overhead=${rm.OVERHEAD_CYCLES_PER_CALL ?? "?"} — seccomp-run supervisor (ptrace + PR_SET_TSC), без LD_PRELOAD`,
      };
    });
  } finally {
    await delBox(spoof);
  }

  await runTest("S6", "TLS-спуфинг: per-box CA в trust store, ca.key НЕ в боксе, curl через helper → issuer Sandbox, JA4 selftest", "box e2e-tls (spoofing.browser chrome-131)", "env proxy; curl -4 -v https://archlinux.org; /tmp/.sandbox-ca.*; ca.key find; tlsproxy --selftest", async () => {
    const name = "e2e-tls";
    try {
      await mkBox(name, {
        networkMode: "managed",
        networkEnabled: true,
        rules: allowAll,
        spoofing: {
          enabled: true,
          browser: { enabled: true, profile: "chrome-131", failMode: "fail-closed", blockQuic: true, jsPatch: true, bypass: [] },
        },
      });
      await startBox(name);
      const r = await execBox(
        name,
        `echo PROXY=$HTTPS_PROXY; test -r /tmp/.sandbox-ca.crt; echo CA_CERT=$?; test -e /tmp/.sandbox-ca.key; echo CA_KEY=$?; curl -4 -sS -v -m 25 -o /dev/null https://archlinux.org/ 2>&1 | grep -iE 'issuer:' | head -2; echo KEY_IN_BOX=$(find /home/sandbox /tmp -maxdepth 4 -name 'ca.key' 2>/dev/null | wc -l)`,
        60000,
      );
      const profilePath = path.join(boxRoot(name), "tls", "runtime-profile.json");
      const helper = path.join(REPO_ROOT, "packages/daemon/bin/sandbox-tlsproxy");
      let fpOk = false;
      let fpDetail = "нет runtime-profile";
      if (existsSync(profilePath) && existsSync(helper)) {
        const prof: any = JSON.parse(readFileSync(profilePath, "utf8"));
        const sel = spawnSync(helper, ["--selftest", profilePath], { encoding: "utf8", timeout: 30000 });
        try {
          const fp: any = JSON.parse(sel.stdout || "{}");
          fpOk = Boolean(fp?.ok) && fp?.clientHello?.ja4 === prof?.tls?.targetJa4;
          fpDetail = `selftest ok=${fp?.ok} ja4=${fp?.clientHello?.ja4} want=${prof?.tls?.targetJa4}`;
        } catch {
          fpDetail = `selftest rc=${sel.status} (не JSON)`;
        }
      }
      const m = kv(r.out);
      const proxyOk = /^http:\/\//.test(m.PROXY ?? "");
      const caOk = m.CA_CERT === "0" && m.CA_KEY === "1";
      const issuerOk = /issuer:.*Sandbox/i.test(r.out);
      const noKeyInBox = m.KEY_IN_BOX === "0";
      const ok = proxyOk && caOk && issuerOk && noKeyInBox && fpOk;
      return { ok, detail: `proxy=${proxyOk} ca=${caOk} issuer=${issuerOk} key_not_in_box=${noKeyInBox}; ${fpDetail}` };
    } finally {
      await delBox(name);
    }
  });
}

// ---------------------------------------------------------------------------
// SECTION: software (real apps downloaded/installed/run inside the box)
// ---------------------------------------------------------------------------
async function probeHostNetwork(): Promise<boolean> {
  let code = "000";
  for (let i = 0; i < 2; i++) {
    const r = spawnSync("curl", ["-4", "-sS", "-m", "10", "-o", "/dev/null", "-w", "%{http_code}", "https://github.com/"], {
      encoding: "utf8",
      timeout: 15000,
    });
    code = clean(r.stdout) || "000";
    if (r.status === 0 && code === "200") return true;
    await sleep(500);
  }
  return false;
}

async function runSoftware(): Promise<void> {
  section("software");
  if (!hostReachable) hostReachable = await probeHostNetwork();
  if (!hostReachable) {
    addResult("W0", "Реальный софт", "skip", "host network", "загрузка ПО внутри бокса", "сеть хоста недоступна — секция software пропущена");
    return;
  }
  const name = "e2e-soft";
  const allowAll: any[] = [
    { action: "allow", cidr: "0.0.0.0/0", port: "443", protocol: "tcp" },
    { action: "allow", cidr: "0.0.0.0/0", port: "80", protocol: "tcp" },
  ];
  const pre = hostSnapshot();

  try {
    await mkBox(name, { networkMode: "managed", networkEnabled: true, rules: allowAll });
    if (existsSync(DVACH_DIR)) {
      provisionDir(name, "dvach-src", DVACH_DIR);
    }
    await startBox(name);

    await runTest("W1", "fastfetch: скачан с GitHub внутри бокса, распакован в ~/apps, запущен", "box e2e-soft (managed net, user sandbox)", "curl -4 → tar -xzf → fastfetch --version / --logo none", async () => {
      const r = await execBox(
        name,
        `${dlShellFunc()}; mkdir -p ~/pkg ~/apps/ff && cd ~/pkg && dl ff.tar.gz ${shq(GITHUB_FASTFETCH)} && tar -xzf ff.tar.gz -C ~/apps/ff && FF=~/apps/ff/fastfetch-linux-amd64/usr/bin/fastfetch && $FF --version && $FF --logo none | head -6`,
        300000,
      );
      const ok = r.code === 0 && /fastfetch \d/.test(r.out) && /OS:/.test(r.out);
      return { ok, detail: `rc=${r.code} out=${clean(r.out).slice(0, 180)}` };
    });

    await runTest("W2", "hashcat: скачан 7z с GitHub внутри бокса, распакован bsdtar, --version", "box e2e-soft", "curl -4 → bsdtar → hashcat.bin --version / -I", async () => {
      const r = await execBox(
        name,
        `${dlShellFunc()}; mkdir -p ~/pkg ~/apps/hc && cd ~/pkg && dl hc.7z ${shq(GITHUB_HASHCAT)} && bsdtar -xf hc.7z -C ~/apps/hc && HC=~/apps/hc/hashcat-7.1.2/hashcat.bin && $HC --version 2>&1 | head -1 && ($HC -I 2>&1 | head -4)`,
        420000,
      );
      const version = /^v\d+\.\d+\.\d+/m.test(r.out);
      const noDev = /No devices found/i.test(r.out);
      return { ok: version, detail: `rc=${r.code} version=${version ? "ok" : "?"} opencl_devices=${noDev ? "нет (headless, без OpenCL-девайсов)" : "есть"} out=${clean(r.out).slice(0, 140)}` };
    });

    await runTest("W3", "wireshark/tshark 5.0.1: пакеты Arch extra скачаны внутри бокса, распакованы, tshark -v", "box e2e-soft", "archPkgUrls(wireshark-cli/bcg729/c-ares/lua54) → curl -4 → bsdtar → LD_LIBRARY_PATH tshark -v", async () => {
      const pkgs = ["wireshark-cli", "bcg729", "c-ares", "lua54"];
      const urls: string[][] = [];
      for (const p of pkgs) urls.push(await archPkgUrls(p));
      if (urls.some((u) => u.length === 0)) return { ok: false, detail: `не удалось получить URL пакетов (${pkgs.join(",")})` };
      const cmds = pkgs.map((p, i) => `dl ~/pkg/${p}.pkg.tar.zst ${urls[i].map(shq).join(" ")} && mkdir -p ~/apps/ws && bsdtar -xf ~/pkg/${p}.pkg.tar.zst -C ~/apps/ws 2>/dev/null`).join(" && ");
      const r = await execBox(
        name,
        `${dlShellFunc()}; mkdir -p ~/pkg ~/apps/ws && ${cmds} && LD_LIBRARY_PATH=$HOME/apps/ws/usr/lib ~/apps/ws/usr/bin/tshark -v 2>&1 | head -2`,
        180000,
      );
      const ok = r.code === 0 && /TShark \(Wireshark\) \d/.test(r.out);
      return { ok, detail: `rc=${r.code} out=${clean(r.out).slice(0, 140)}` };
    });

    await runTest("W4", "tor 0.4.9.18: скачан внутри бокса, запущен демоном (SocksPort 9050), лог Bootstrap, убит", "box e2e-soft", "curl pkg → tor --version → tor --SocksPort 127.0.0.1:9050 & → ss -ltn → kill", async () => {
      const urls = await archPkgUrls("tor");
      if (urls.length === 0) return { ok: false, detail: "нет URL пакета tor" };
      const r = await execBox(
        name,
        `${dlShellFunc()}; mkdir -p ~/pkg ~/apps/tor && cd ~/pkg && dl tor.pkg.tar.zst ${urls.map(shq).join(" ")} && bsdtar -xf tor.pkg.tar.zst -C ~/apps/tor && ~/apps/tor/usr/bin/tor --version | head -1; mkdir -p ~/tor-data; ~/apps/tor/usr/bin/tor --SocksPort 127.0.0.1:9050 --DataDirectory ~/tor-data --Log "notice file ~/tor-data/notice.log" >/tmp/tor.out 2>&1 & echo $! > ~/tor.pid; sleep 4; ss -ltn 2>/dev/null | grep -q '127.0.0.1:9050' && echo LISTEN_OK || echo LISTEN_NO; tail -2 ~/tor-data/notice.log 2>/dev/null; kill $(cat ~/tor.pid) 2>/dev/null; sleep 1; kill -0 $(cat ~/tor.pid) 2>/dev/null && echo STILL_ALIVE || echo KILLED`,
        120000,
      );
      const ok = /Tor version 0\.4\.9/.test(r.out) && /LISTEN_OK/.test(r.out) && /KILLED/.test(r.out);
      return { ok, detail: `out=${clean(r.out).slice(0, 220)}` };
    });

    if (!opts.quick) {
      await runTest("W5", "Firefox 162: пакет Arch скачан внутри бокса, распакован, --version и headless --screenshot PNG", "box e2e-soft", "curl pkg → bsdtar → firefox --headless --screenshot /tmp/ffshot.png about:blank", async () => {
        const urls = await archPkgUrls("firefox");
        if (urls.length === 0) return { ok: false, detail: "нет URL пакета firefox" };
        const r = await execBox(
          name,
          `${dlShellFunc()}; mkdir -p ~/pkg ~/apps/firefox && cd ~/pkg && dl firefox.pkg.tar.zst ${urls.map(shq).join(" ")} && bsdtar -xf firefox.pkg.tar.zst -C ~/apps/firefox && ~/apps/firefox/usr/lib/firefox/firefox --version 2>&1 | head -1; mkdir -p ~/ffprof; HOME=$HOME timeout 60 ~/apps/firefox/usr/lib/firefox/firefox --headless --no-remote --profile ~/ffprof --screenshot /tmp/ffshot.png about:blank >/tmp/ff.log 2>&1; echo FF_RC=$?; ls -la /tmp/ffshot.png 2>/dev/null | awk '{print $5}'; head -c 4 /tmp/ffshot.png 2>/dev/null | od -An -tx1 | tr -d ' \\n'; echo`,
          240000,
        );
        const png = /89504e47/.test(r.out);
        const ok = r.code === 0 && /Mozilla Firefox \d/.test(r.out) && /FF_RC=0/.test(r.out) && png;
        return { ok, detail: `rc=${r.code} png=${png} out=${clean(r.out).slice(0, 180)}` };
      });

      await runTest("W6", "dvach-downloader (наш проект): bun установлен внутри бокса, bun install, unit-тест, TUI в PTY", "box e2e-soft (исходники скопированы в ~/dvach-src до старта)", "bun.zip с GitHub → ~/.bun/bin → bun install → bun -e parseThreadUrl → script PTY TUI", async () => {
        if (!existsSync(DVACH_DIR)) return { skip: true, detail: `проект не найден: ${DVACH_DIR}` };
        const r = await execBox(
          name,
          `${dlShellFunc()}; mkdir -p ~/dl ~/.bun/bin && cd ~/dl && { dl bun.zip ${shq(GITHUB_BUN)} ${shq(GITHUB_BUN_PINNED)} || echo BUN_DL_FAIL; }; ls -la bun.zip 2>/dev/null | awk '{print "BUN_ZIP=" $5}'; if [ -s bun.zip ]; then bsdtar -xf bun.zip && cp bun-linux-x64/bun ~/.bun/bin/bun && chmod +x ~/.bun/bin/bun && ~/.bun/bin/bun --version; fi; if [ -x ~/.bun/bin/bun ]; then cd ~/dvach-src && ~/.bun/bin/bun install 2>&1 | tail -2; ~/.bun/bin/bun -e 'import { parseThreadUrl, buildApiUrl } from "./src/dvach.ts"; const p = parseThreadUrl("https://2ch.hk/b/res/123.html"); console.log("PARSED", JSON.stringify(p)); console.log("API", buildApiUrl(p.board, p.threadId, p.apiBase));' 2>&1 | tail -2; timeout 6 script -qec "$HOME/.bun/bin/bun run src/index.ts" /tmp/tui.typescript < /dev/null > /tmp/tui.out 2>&1; echo TUI_RC=$?; wc -c < /tmp/tui.out; fi`,
          540000,
        );
        const bunOk = /\d+\.\d+\.\d+/.test(r.out.split("\n")[0] ?? "") || /1\.\d+\.\d+/.test(r.out);
        const installOk = /packages installed|Resolved|installed/i.test(r.out);
        const unitOk = /PARSED \{.*"board":"b".*"threadId":"123"/.test(r.out) && /API https:\/\/2ch\.hk\/b\/res\/123\.json/.test(r.out);
        const tuiSize = Number(/TUI_RC=\d+\s+(\d+)/.exec(r.out)?.[1] ?? /^\s*(\d+)\s*$/m.exec(r.out.trim().split("\n").slice(-1)[0] ?? "")?.[1] ?? "0");
        const tuiOk = tuiSize > 1000;
        const ok = bunOk && installOk && unitOk && tuiOk;
        return { ok, detail: `bun=${bunOk} install=${installOk} unit=${unitOk} tui_bytes=${tuiSize} out=${clean(r.out).slice(0, 200)}` };
      });
    } else {
      addResult("W5", "Firefox headless + dvach-downloader", "skip", "box e2e-soft", "--quick", "пропущено в --quick (запустите без --quick)");
    }

    if (opts.heavy) {
      await runTest("W7", "Helium AppImage: скачан с GitHub внутри бокса, распакован (--appimage-extract), --version", "box e2e-soft", "GitHub release imputnet/helium-linux → AppImage → --appimage-extract → AppRun/chrome --version", async () => {
        const relRes = await fetch("https://api.github.com/repos/imputnet/helium-linux/releases/latest", {
          headers: { "User-Agent": "sandbox-e2e" },
          signal: AbortSignal.timeout(15000),
        }).catch(() => null);
        if (!relRes || !relRes.ok) return { skip: true, detail: "не удалось получить latest release Helium" };
        const rel: any = await relRes.json();
        const asset = (rel?.assets ?? []).find((a: any) => /^helium-.*-x86_64\.AppImage$/.test(String(a?.name ?? "")));
        if (!asset?.browser_download_url) return { skip: true, detail: "в latest release нет x86_64 AppImage" };
        const r = await execBox(
          name,
          `${dlShellFunc()}; mkdir -p ~/pkg ~/apps/helium && cd ~/pkg && dl helium.AppImage ${shq(asset.browser_download_url)} && chmod +x helium.AppImage && cd ~/apps/helium && ~/pkg/helium.AppImage --appimage-extract >/tmp/helium-extract.log 2>&1; echo EXTRACT_RC=$?; ls squashfs-root 2>/dev/null | head -4; (squashfs-root/AppRun --version 2>&1 || squashfs-root/chrome --version 2>&1) | head -2`,
          600000,
        );
        const ok = /Helium \d/.test(r.out) || /Chromium \d/.test(r.out);
        return { ok, detail: `rc=${r.code} out=${clean(r.out).slice(0, 200)}` };
      });

      await runTest("W8", "Tor Browser (tor-launcher) через прокси песочницы http://127.0.0.1:2080: proxy-only сеть, DNS deny, распаковка, Firefox/Tor --version, контроль утечек", "box e2e-tb (managed, proxy=http://127.0.0.1:2080, proxyMode=env, rules: allow только 10.0.2.1:2080, dns allow=[])", "curl -x http://127.0.0.1:2080 (resume-цикл) → tar.xz → firefox --version + tor --version; direct blocked, dnsStats delta=0, nft proxy counter > 0", async () => {
        const proxy = "http://127.0.0.1:2080";
        const px = spawnSync("curl", ["-sS", "-x", proxy, "-m", "10", "-o", "/dev/null", "-w", "%{http_code}", "https://dist.torproject.org/torbrowser/"], {
          encoding: "utf8",
          timeout: 15000,
        });
        if (px.status !== 0 || clean(px.stdout) !== "200") {
          return { skip: true, detail: `прокси ${proxy} недоступен (${clean(px.stderr) || clean(px.stdout) || "нет ответа"})` };
        }
        const list = spawnSync("curl", ["-sS", "-x", proxy, "-m", "20", "https://dist.torproject.org/torbrowser/"], { encoding: "utf8", timeout: 30000 });
        const vers = [...String(list.stdout ?? "").matchAll(/href="(\d+\.\d+(?:\.\d+)?)\/"/g)].map((m) => m[1]);
        const ver = vers.sort((a, b) => a.localeCompare(b, undefined, { numeric: true })).pop();
        if (!ver) return { skip: true, detail: "не удалось найти стабильную версию Tor Browser в листинге через прокси" };
        const dir = spawnSync("curl", ["-sS", "-x", proxy, "-m", "20", `https://dist.torproject.org/torbrowser/${ver}/`], { encoding: "utf8", timeout: 30000 });
        const tm = /href="(tor-browser-linux-x86_64-[^"]+\.tar\.xz)"/.exec(String(dir.stdout ?? ""));
        if (!tm) return { skip: true, detail: `в ${ver}/ не найден tor-browser-linux-x86_64-*.tar.xz` };
        const url = `https://dist.torproject.org/torbrowser/${ver}/${tm[1]}`;
        const tbBox = "e2e-tb";
        try {
          await mkBox(tbBox, {
            networkMode: "managed",
            networkEnabled: true,
            proxy,
            proxyMode: "env",
            dns: { mode: "allow", allow: [] },
            rules: [{ action: "allow", cidr: "10.0.2.1/32", port: "2080", protocol: "tcp" }],
          });
          await startBox(tbBox);
          const netBefore = await rpc<any>("boxes.network", { name: tbBox });
          const qBefore = Number(netBefore?.dnsStats?.queries ?? 0);
          const proxyPkts = (nft: string): number => {
            const m = /dport 2080[^\n]*?counter packets (\d+)/.exec(nft) ?? /counter packets (\d+)[^\n]*proxy endpoint/.exec(nft);
            return Number(m?.[1] ?? 0);
          };
          const pktsBefore = proxyPkts(String(netBefore?.nft ?? ""));
          const r = await execBox(
            tbBox,
            `cd ~ && mkdir -p pkg apps/tb
echo "PROXY=$HTTPS_PROXY"
curl -4 -sS -m 6 --noproxy '*' -o /dev/null -w 'DIRECT_HTTP=%{http_code}\\n' https://1.1.1.1/ 2>/dev/null; echo DIRECT_RC=$?
for i in 1 2 3 4 5 6 7 8; do if [ -s pkg/tb.tar.xz ]; then C="-C -"; else C=""; fi; curl -4 -fsSL $C -m 120 -o pkg/tb.tar.xz ${shq(url)}; rc=$?; sz=$(stat -c%s pkg/tb.tar.xz 2>/dev/null || echo 0); echo "try$i rc=$rc size=$sz"; [ "$rc" = "0" ] && break; done
echo DL_RC=$rc; ls -la pkg/tb.tar.xz | awk '{print "SIZE=" $5}'
tar -xJf pkg/tb.tar.xz -C apps/tb && TB=$(find ~/apps/tb -maxdepth 4 -type f -name firefox | head -1) && echo TB=$TB && "$TB" --version 2>&1 | head -1
TOR=$(find ~/apps/tb -type f -name tor | head -1) && echo TOR=$TOR && LD_LIBRARY_PATH=$(dirname "$TOR") "$TOR" --version 2>&1 | head -1
du -sh ~/apps/tb | awk '{print "TB_SIZE=" $1}'
curl -4 -sS -m 15 -x http://127.0.0.1:2080 -o /dev/null -w 'PX127=%{http_code}\\n' https://dist.torproject.org/torbrowser/ 2>/dev/null; echo PX127_RC=$?`,
            900000,
          );
          const netAfter = await rpc<any>("boxes.network", { name: tbBox });
          const qAfter = Number(netAfter?.dnsStats?.queries ?? 0);
          const pktsAfter = proxyPkts(String(netAfter?.nft ?? ""));
          const upperOk = existsSync(path.join(boxUpper(tbBox), "apps", "tb", "tor-browser"));
          const ffOk = /Tor Project Firefox \d/.test(r.out);
          const torOk = /Tor version \d/.test(r.out);
          const dlOk = /DL_RC=0/.test(r.out) && /TB_SIZE=/.test(r.out);
          const directBlocked = /DIRECT_RC=[1-9]/.test(r.out) || /DIRECT_HTTP=000/.test(r.out);
          const noDnsLeak = qAfter - qBefore === 0;
          const proxyUsed = pktsAfter > pktsBefore;
          const px127Ok = /PX127=200/.test(r.out) && /PX127_RC=0/.test(r.out);
          const ok = ffOk && torOk && dlOk && directBlocked && noDnsLeak && proxyUsed && px127Ok && upperOk;
          return {
            ok,
            detail: `ver=${ver} proxy=${proxy} direct_blocked=${directBlocked} dns_queries_delta=${qAfter - qBefore} proxy_pkts=${pktsBefore}->${pktsAfter} px127=${px127Ok} ff=${ffOk} tor=${torOk} upper=${upperOk} out=${clean(r.out).slice(0, 160)}`,
          };
        } finally {
          await delBox(tbBox);
        }
      });

      await runTest("W9", "Metasploit: sparse git clone внутри бокса (репо ~1.25GB — тянем только msfconsole/Gemfile); ruby/gems отсутствуют — рантайм отмечен", "box e2e-soft", "git clone --depth 1 --filter=blob:none --sparse rapid7/metasploit-framework → sparse-checkout set msfconsole Gemfile → ls; ruby -v", async () => {
        const r = await execBox(
          name,
          `mkdir -p ~/apps && rm -rf ~/apps/msf && git clone --depth 1 --filter=blob:none --sparse -q https://github.com/rapid7/metasploit-framework ~/apps/msf 2>&1 | tail -2; echo CLONE_RC=$?; cd ~/apps/msf && git sparse-checkout set msfconsole Gemfile >/dev/null 2>&1; ls -la msfconsole Gemfile 2>&1 | awk '{print $5, $9}'; du -sh ~/apps/msf 2>/dev/null | awk '{print "SIZE=" $1}'; ruby -v 2>&1 | head -1`,
          240000,
        );
        const cloned = /CLONE_RC=0/.test(r.out) && /msfconsole/.test(r.out) && /Gemfile/.test(r.out);
        const hasRuby = /ruby \d/.test(r.out);
        return { ok: cloned, detail: `sparse_clone=${cloned} ruby=${hasRuby ? "есть" : "нет (msfconsole не запустить без ruby/gems)"} out=${clean(r.out).slice(0, 200)}` };
      });
    }

    await runTest("W10", "Утечки: всё скачанное/установленное лежит в overlay бокса, хост и проект dvach не изменены", "box e2e-soft upper/0 + host snapshot", "сравнение hostSnapshot до/после; наличие ~/apps, ~/dvach-src/node_modules в upper", async () => {
      const post = hostSnapshot();
      const diffs = hostDiffs(pre, post);
      const upper = boxUpper(name);
      const inUpper = [
        "apps/ff/fastfetch-linux-amd64/usr/bin/fastfetch",
        "apps/hc/hashcat-7.1.2/hashcat.bin",
        "apps/ws/usr/bin/tshark",
        "apps/tor/usr/bin/tor",
      ].map((p) => [p, existsSync(path.join(upper, p))] as const);
      const dvachNodeModules = existsSync(path.join(upper, "dvach-src", "node_modules"));
      const missing = inUpper.filter(([, v]) => !v).map(([p]) => p);
      const ok = diffs.length === 0 && missing.length === 0 && (opts.quick || dvachNodeModules);
      return {
        ok,
        detail: `host_diffs=${diffs.join("; ") || "нет"}; в upper: ${inUpper.filter(([, v]) => v).length}/4${missing.length ? ` (нет: ${missing.join(",")})` : ""}; dvach node_modules в upper=${dvachNodeModules}`,
      };
    });
  } finally {
    await delBox(name);
  }
}

// ---------------------------------------------------------------------------
// SECTION: daemons
// ---------------------------------------------------------------------------
async function runDaemons(): Promise<void> {
  section("daemons");
  const name = "e2e-daemon";

  await runTest("D1", "Фоновый демон в боксе: python http.server + port-forward, boxes.processes, boxes.spawn в лог", "box e2e-daemon (managed, ports host→18090)", "nohup http.server &; host fetch; boxes.processes; boxes.spawn echo; boxes.logs", async () => {
    const port = await freeTcpPort();
    try {
      await mkBox(name, {
        networkMode: "managed",
        networkEnabled: true,
        rules: [
          { action: "allow", cidr: "0.0.0.0/0", port: "443", protocol: "tcp" },
          { action: "allow", cidr: "0.0.0.0/0", port: "80", protocol: "tcp" },
        ],
        ports: [{ host: port, guest: 18090 }],
      });
      await startBox(name);
      await rpc("boxes.spawn", { name, command: "mkdir -p ~/www && echo DAEMON_OK > ~/www/index.html && cd ~/www && python3 -m http.server 18090 --bind 0.0.0.0" });
      await sleep(1500);
      let body = "";
      for (let i = 0; i < 10; i++) {
        const res = await fetch(`http://127.0.0.1:${port}/`, { signal: AbortSignal.timeout(3000) }).catch(() => null);
        if (res && res.ok) {
          body = await res.text();
          break;
        }
        await sleep(300);
      }
      const procs = await rpc<any>("boxes.processes", { name });
      const procsText = JSON.stringify(procs);
      const httpdSeen = /http\.server|python3/.test(procsText);
      await rpc("boxes.spawn", { name, command: "echo SPAWN_BG_OUT; sleep 0.2; echo SPAWN_BG_END" });
      await sleep(1600);
      const logs = await rpc<any>("boxes.logs", { name, lines: 120 });
      const logText = String(logs?.content ?? "");
      const spawnOk = logText.includes("SPAWN_BG_OUT") && logText.includes("SPAWN_BG_END") && /\[exit 0\]/.test(logText);
      await stopBox(name);
      await sleep(400);
      const after = await fetch(`http://127.0.0.1:${port}/`, { signal: AbortSignal.timeout(1500) }).then(() => true).catch(() => false);
      const leftovers = findProcsWith(workdir).filter((p) => p.includes(name));
      const ok = body.includes("DAEMON_OK") && httpdSeen && spawnOk && !after && leftovers.length === 0;
      return { ok, detail: `http=${clean(body).slice(0, 20)} proc_tree=${httpdSeen} spawn_log=${spawnOk} port_after_stop=${after} leftovers=${leftovers.length}` };
    } finally {
      await delBox(name);
    }
  });

  await runTest("D2", "boxes.exec timeout: sleep 5 с timeoutMs=1000 → timedOut=true", "box e2e-daemon2", "RPC boxes.exec timeoutMs=1000", async () => {
    const name2 = "e2e-daemon2";
    try {
      await mkBox(name2);
      await startBox(name2);
      const r = await rpc<any>("boxes.exec", { name: name2, command: "sleep 5; echo TOO_LATE", timeoutMs: 1000 }, 20000);
      const ok = r?.timedOut === true || r?.exitCode !== 0;
      return { ok, detail: `timedOut=${r?.timedOut} exitCode=${r?.exitCode} out=${clean(`${r?.stdout ?? ""}${r?.stderr ?? ""}`).slice(0, 80)}` };
    } finally {
      await delBox(name2);
    }
  });
}

// ---------------------------------------------------------------------------
// SECTION: storage (snapshots, container, export/import, erase)
// ---------------------------------------------------------------------------
async function runStorage(): Promise<void> {
  section("storage");
  const name = "e2e-store";

  await runTest("T1", "Overlay-снапшот: create → изменить файл → restore → файл восстановлен; delete", "box e2e-store (isolated, user sandbox)", "echo V1 > ~/f.txt → stop → snapshots.create → start → V2 → stop → restore → start → cat", async () => {
    try {
      await mkBox(name);
      await startBox(name);
      await execBox(name, "echo V1 > ~/f.txt");
      await stopBox(name);
      const snap = await rpc<any>("snapshots.create", { name, note: "e2e" });
      await startBox(name);
      await execBox(name, "echo V2 > ~/f.txt");
      await stopBox(name);
      const rest = await rpc<any>("snapshots.restore", { name, id: snap.id });
      await startBox(name);
      const r = await execBox(name, "cat ~/f.txt");
      await stopBox(name);
      await rpc("snapshots.delete", { name, id: snap.id });
      const list = await rpc<any>("snapshots.list", { name });
      const ok = Boolean(snap?.id) && rest?.restored === true && r.out.trim() === "V1" && Array.isArray(list) && list.length === 0;
      return { ok, detail: `snap=${snap?.id} restored=${rest?.restored} file=${clean(r.out)} snapshots_left=${Array.isArray(list) ? list.length : "?"}` };
    } finally {
      await delBox(name);
    }
  });

  await runTest("T2", "Шифрованный контейнер: init → start(password) → stop(autoLock) → start без пароля ошибка → unlock wrong/right → lock", "box e2e-enc (encryption.enabled + containerPassword)", "boxes.container/containerUnlock/containerLock/start(password)", async () => {
    const enc = "e2e-enc";
    try {
      await mkBox(enc, { encryption: { enabled: true }, containerPassword: "e2e-pass-123" });
      const c0 = await rpc<any>("boxes.container", { name: enc });
      await startBox(enc, { password: "e2e-pass-123" });
      const w = await execBox(enc, "echo ENC_OK > ~/e.txt; cat ~/e.txt");
      await stopBox(enc);
      const c1 = await rpc<any>("boxes.container", { name: enc });
      let noPwErr = "";
      try {
        await startBox(enc);
      } catch (e) {
        noPwErr = clean(e);
      }
      let wrongErr = "";
      try {
        await rpc("boxes.containerUnlock", { name: enc, password: "wrong" });
      } catch (e) {
        wrongErr = clean(e);
      }
      const unlock = await rpc<any>("boxes.containerUnlock", { name: enc, password: "e2e-pass-123" });
      await startBox(enc);
      const w2 = await execBox(enc, "cat ~/e.txt");
      await stopBox(enc);
      await rpc("boxes.containerLock", { name: enc, password: "e2e-pass-123" });
      const c2 = await rpc<any>("boxes.container", { name: enc });
      const ok =
        c0?.initialized === true &&
        c0?.locked === false &&
        w.out.trim() === "ENC_OK" &&
        c1?.locked === true &&
        /CONTAINER_LOCKED/.test(noPwErr) &&
        /BAD_PASSWORD/.test(wrongErr) &&
        unlock?.locked === false &&
        w2.out.trim() === "ENC_OK" &&
        c2?.locked === true;
      return { ok, detail: `init=${c0?.initialized} stop_locked=${c1?.locked} no_pw_err=${/CONTAINER_LOCKED/.test(noPwErr)} wrong_err=${/BAD_PASSWORD/.test(wrongErr)} unlocked=${unlock?.locked === false} relocked=${c2?.locked}` };
    } finally {
      await delBox(enc);
    }
  });

  await runTest("T3", "export/import .box: экспорт остановленного бокса и импорт под новым именем", "box e2e-exp → boxes.export/import", "export workdir/e2e-exp.box → import e2e-imp → boxes.get", async () => {
    const expName = "e2e-exp";
    const imp = "e2e-imp";
    try {
      await mkBox(expName);
      await startBox(expName);
      await execBox(expName, "echo EXPORT_DATA > ~/exp.txt");
      await stopBox(expName);
      const boxFile = path.join(workdir, "e2e-exp.box");
      const exp = await rpc<any>("boxes.export", { name: expName, path: boxFile });
      const imported = await rpc<any>("boxes.import", { path: boxFile, name: imp });
      boxNames.add(imp);
      const info = await rpc<any>("boxes.get", { name: imp });
      const ok = existsSync(boxFile) && exp?.encrypted === false && imported?.name === imp && (info?.config?.name ?? info?.name) === imp;
      return { ok, detail: `export=${exp?.size ?? "?"}B encrypted=${exp?.encrypted} imported=${imported?.name} box_file=${existsSync(boxFile)}` };
    } finally {
      await delBox(imp);
      await delBox(expName);
    }
  });

  await runTest("T4", "secureErase: перезапись и удаление данных/снапшотов/логов", "box e2e-erase → boxes.secureErase", "create/start/write/stop → secureErase {snapshots:true, logs:true} → каталог удалён", async () => {
    const er = "e2e-erase";
    try {
      await mkBox(er);
      await startBox(er);
      await execBox(er, "echo SECRET_DATA > ~/secret.txt");
      await stopBox(er);
      const dir = boxRoot(er);
      const res = await rpc<any>("boxes.secureErase", { name: er, snapshots: true, logs: true, passes: 1 }, 120000);
      const upper = boxUpper(er);
      const secretLeft = existsSync(path.join(upper, "secret.txt"));
      const logLeft = existsSync(path.join(dir, "log.txt"));
      const ok = Number(res?.wiped ?? 0) > 0 && Number(res?.bytes ?? 0) > 0 && Number(res?.logs ?? 0) > 0 && !secretLeft && !logLeft;
      return { ok, detail: `wiped=${res?.wiped} bytes=${res?.bytes} logs=${res?.logs} secret_left=${secretLeft} log_left=${logLeft}` };
    } finally {
      await delBox(er);
    }
  });
}

// ---------------------------------------------------------------------------
// SECTION: TUI (tmux)
// ---------------------------------------------------------------------------
function tmux(args: string[]): { ok: boolean; out: string } {
  const r = spawnSync("tmux", args, { encoding: "utf8", timeout: 15000, env: tmuxEnv });
  return { ok: r.status === 0, out: `${r.stdout ?? ""}${r.stderr ?? ""}` };
}
function tmuxCapture(session: string): string {
  return tmux(["capture-pane", "-p", "-t", session]).out;
}
function tmuxKeys(session: string, ...keys: string[]): void {
  tmux(["send-keys", "-t", session, ...keys]);
}

async function runTui(): Promise<void> {
  section("tui");
  if (!Bun.which("tmux")) {
    addResult("U0", "TUI-прогон в tmux", "skip", "host tmux", "автоматизация TUI", "tmux не найден");
    return;
  }
  const name = "e2e-tui";
  const session = `sbx-e2e-${RUN_ID}`;
  mkdirSync(tmuxDir, { recursive: true });

  await runTest("U1", "TUI: запуск, main-экран с боксом; edit; Ctrl+F → Trace → Space → Ctrl+S; сохранение в конфиг; выход", "tmux 140x45 → bun packages/tui/src/index.tsx (SANDBOX_HOME=workdir)", "tmux capture-pane: SANDBOXES/e2e-tui/Edit Sandbox/Search; boxes.get trace", async () => {
    try {
      await mkBox(name);
      await startBox(name);
      tmuxSessions.add(session);
      const cmd = `cd ${shq(REPO_ROOT)} && SANDBOX_HOME=${shq(workdir)} XDG_RUNTIME_DIR=${shq(process.env.XDG_RUNTIME_DIR ?? "")} PATH=${shq(process.env.PATH ?? "")} ${shq(process.execPath)} run packages/tui/src/index.tsx; echo TUI_EXITED`;
      const start = tmux(["new-session", "-d", "-s", session, "-x", "140", "-y", "45", cmd]);
      if (!start.ok) return { ok: false, detail: `tmux new-session: ${clean(start.out)}` };
      await sleep(3500);
      const main = tmuxCapture(session);
      const mainOk = main.includes("SANDBOXES") && main.includes(name);
      tmuxKeys(session, "e");
      await sleep(900);
      const edit = tmuxCapture(session);
      const editOk = edit.includes("Edit Sandbox");
      tmuxKeys(session, "C-f");
      await sleep(400);
      tmuxKeys(session, "Trace");
      await sleep(500);
      const search = tmuxCapture(session);
      const searchOk = /Search|Trace/.test(search);
      tmuxKeys(session, "Enter");
      await sleep(700);
      tmuxKeys(session, "Space");
      await sleep(500);
      const toggled = tmuxCapture(session);
      tmuxKeys(session, "C-s");
      await sleep(1100);
      const info = await rpc<any>("boxes.get", { name });
      const traceSaved = info?.config?.trace === true;
      tmuxKeys(session, "Escape");
      await sleep(500);
      tmuxKeys(session, "q");
      await sleep(1500);
      const ended = !tmux(["has-session", "-t", session]).ok;
      if (!ended) tmux(["kill-session", "-t", session]);
      tmuxSessions.delete(session);
      const ok = mainOk && editOk && searchOk && traceSaved && ended;
      return { ok, detail: `main=${mainOk} edit=${editOk} search=${searchOk} trace_saved=${traceSaved} quit=${ended} toggled_line=${clean(toggled.split("\n").find((l) => l.includes("Trace")) ?? "").slice(0, 80)}` };
    } catch (e) {
      tmux(["kill-session", "-t", session]);
      tmuxSessions.delete(session);
      throw e;
    }
  });

  await runTest("U2", "Переключение настройки в TUI применяется после рестарта бокса: trace=true → stop/start → trace.log наполняется", "box e2e-tui", "stop → start → exec → boxes.trace (enabled/content)", async () => {
    try {
      if (!boxNames.has(name)) return { skip: true, detail: "бокс не создан (U1 не прошёл)" };
      await stopBox(name);
      await startBox(name);
      const r = await execBox(name, "cat /etc/hostname >/dev/null; echo TUI_RESTART_OK");
      const tr = await rpc<any>("boxes.trace", { name });
      const content = String(tr?.content ?? "");
      const ok = r.out.includes("TUI_RESTART_OK") && tr?.enabled === true && content.length > 0;
      return { ok, detail: `exec=${clean(r.out)} trace_enabled=${tr?.enabled} trace_bytes=${content.length}` };
    } finally {
      await delBox(name);
    }
  });
}

// ---------------------------------------------------------------------------
// SECTION: microvm / wine
// ---------------------------------------------------------------------------
async function runMicrovm(): Promise<void> {
  section("microvm");
  if (opts.quick) {
    addResult("V0", "microVM", "skip", "box e2e-vm", "--quick", "пропущено в --quick");
    return;
  }
  const name = "e2e-vm";
  await runTest("V1", "microVM: create → start (boot) → exec → stop → cleanup QEMU", "box e2e-vm (isolation.backend=microvm, isolated net)", "RPC start/exec/stop; pgrep qemu/box", async () => {
    const st = await rpc<any>("microvm.status");
    if (!st?.available) return { skip: true, detail: `microVM недоступен: ${clean(st?.message ?? "")}` };
    try {
      await mkBox(name, { isolation: { backend: "microvm" }, command: "sleep 300" });
      const t0 = Date.now();
      await startBox(name, {}, 180000);
      const bootMs = Date.now() - t0;
      const r = await execBox(name, "echo VM_OK; uname -a; id -u", 60000);
      await stopBox(name);
      await sleep(1200);
      const leftovers = findProcsWith(workdir).filter((p) => p.includes(name) || /qemu-system/.test(p));
      const ok = r.out.includes("VM_OK") && leftovers.length === 0;
      return { ok, detail: `boot+start=${bootMs}ms exec=${clean(r.out).slice(0, 120)} qemu_leftovers=${leftovers.length}` };
    } finally {
      await delBox(name);
    }
  });
}

async function runWine(): Promise<void> {
  section("wine");
  if (opts.quick) {
    addResult("X0", "Wine (WinVM)", "skip", "box e2e-wine", "--quick", "пропущено в --quick");
    return;
  }
  const name = "e2e-wine";
  await runTest("X1", "Wine backend: create → start → exec (uname/id) → stop", "box e2e-wine (isolation.backend=wine, isolated net)", "RPC start/exec/stop", async () => {
    const st = await rpc<any>("wine.status");
    if (!st?.available) return { skip: true, detail: `Wine недоступен: ${clean(st?.message ?? "")}` };
    try {
      await mkBox(name, { isolation: { backend: "wine" } });
      await startBox(name, {}, 120000);
      const r = await execBox(name, "echo WINE_OK; uname -a; id -u", 60000);
      await stopBox(name);
      const ok = r.out.includes("WINE_OK");
      return { ok, detail: `wine=${st.version ?? "?"} exec=${clean(r.out).slice(0, 140)}` };
    } finally {
      await delBox(name);
    }
  });
}

// ---------------------------------------------------------------------------
// SECTION: host-integrity
// ---------------------------------------------------------------------------
async function runHostIntegrity(): Promise<void> {
  section("host-integrity");
  await runTest("H1", "Хост не изменён: canary, $HOME, /opt, /usr/bin, /etc, pacman DB, /tmp, проект dvach", "host snapshot до/после", "сравнение снимков ФС", async () => {
    if (!initialSnap) return { skip: true, detail: "нет начального снимка" };
    const now = hostSnapshot();
    const diffs = hostDiffs(initialSnap, now);
    return { ok: diffs.length === 0, detail: diffs.length === 0 ? "изменений нет (canary цел, пакетная БД/каталоги/проект прежние)" : `отличия: ${diffs.join("; ")}` };
  });

  await runTest("H2", "Нет оставшихся процессов/боксов нашего portable-инстанса", "host /proc + boxes.list", "findProcsWith(workdir) + boxes.list", async () => {
    const list = await rpc<any>("boxes.list");
    const boxes = Array.isArray(list) ? list : list?.boxes ?? [];
    const daemon = await rpc<any>("ping").catch(() => null);
    const dp = Number(daemon?.pid ?? 0);
    const procs = findProcsWith(workdir).filter((p) => !p.startsWith(`${dp}:`));
    const ok = boxes.length === 0 && procs.length === 0;
    return { ok, detail: `boxes=${boxes.length} (${boxes.map((b: any) => b?.name ?? b?.config?.name).join(",")}); processes=${procs.length}${procs.length ? " " + procs.slice(0, 3).join(" | ") : ""}` };
  });
}

// ---------------------------------------------------------------------------
// cleanup
// ---------------------------------------------------------------------------
async function cleanup(): Promise<void> {
  if (cleanupDone) return;
  cleanupDone = true;
  for (const name of [...boxNames]) {
    try {
      await rpc("boxes.stop", { name }, 20000);
    } catch {
      /* ignore */
    }
    try {
      await rpc("boxes.delete", { name, purge: true }, 20000);
    } catch {
      /* ignore */
    }
  }
  boxNames.clear();
  for (const s of [...tmuxSessions]) {
    try {
      spawnSync("tmux", ["kill-session", "-t", s], { env: tmuxEnv, timeout: 5000 });
    } catch {
      /* ignore */
    }
  }
  tmuxSessions.clear();
  // Stop only our own portable daemon (verify SANDBOX_HOME in environ).
  try {
    const ping = await rpc<any>("ping", undefined, 2000);
    const pid = Number(ping?.pid ?? 0);
    if (pid > 0 && ownDaemon(pid)) {
      process.kill(pid, "SIGTERM");
      for (let i = 0; i < 30; i++) {
        await sleep(100);
        try {
          process.kill(pid, 0);
        } catch {
          break;
        }
      }
    }
  } catch {
    /* ignore */
  }
  if (canaryTmpPath) {
    try {
      rmSync(canaryTmpPath, { force: true });
    } catch {
      /* ignore */
    }
  }
  if (!opts.keep && ownWorkdir) {
    try {
      rmSync(workdir, { recursive: true, force: true });
    } catch {
      /* fall through to userns cleanup for root-owned upper dirs */
    }
    if (existsSync(workdir)) {
      spawnSync(
        "unshare",
        [
          "--user",
          "--map-users=0:100000:1",
          "--map-users=1:1000:1",
          "--map-groups=0:100000:1",
          "--map-groups=1:1000:1",
          "--setuid",
          "0",
          "--setgid",
          "0",
          "--",
          "rm",
          "-rf",
          workdir,
        ],
        { timeout: 30000 },
      );
    }
  }
}

process.on("SIGINT", () => {
  void cleanup().finally(() => process.exit(130));
});
process.on("SIGTERM", () => {
  void cleanup().finally(() => process.exit(143));
});

// ---------------------------------------------------------------------------
// report
// ---------------------------------------------------------------------------
function writeReport(): void {
  if (!opts.report) return;
  const summary = {
    runId: RUN_ID,
    date: new Date().toISOString(),
    host: os.hostname(),
    kernel: os.release(),
    workdir,
    quick: opts.quick,
    heavy: opts.heavy,
    sections: opts.sections ?? ALL_SECTIONS,
    counts: {
      pass: results.filter((r) => r.status === "pass").length,
      fail: results.filter((r) => r.status === "fail").length,
      skip: results.filter((r) => r.status === "skip").length,
      total: results.length,
    },
    results,
  };
  if (opts.report.endsWith(".json")) {
    writeFileSync(opts.report, JSON.stringify(summary, null, 2));
    return;
  }
  const lines: string[] = [];
  lines.push("# Sandbox E2E — отчёт");
  lines.push("");
  lines.push(`- дата: ${summary.date}`);
  lines.push(`- хост: ${summary.host}, ядро ${summary.kernel}`);
  lines.push(`- workdir: ${workdir}`);
  lines.push(`- режим: ${opts.quick ? "quick" : "full"}${opts.heavy ? " + heavy" : ""}`);
  lines.push(`- итог: **${summary.counts.pass} pass, ${summary.counts.fail} fail, ${summary.counts.skip} skip** (${summary.counts.total})`);
  lines.push("");
  let sec = "";
  for (const r of results) {
    if (r.section !== sec) {
      sec = r.section;
      lines.push(`## ${sec}`);
      lines.push("");
      lines.push("| ID | Тест | Статус | Где | Как | Детали |");
      lines.push("|---|---|---|---|---|---|");
    }
    lines.push(`| ${r.id} | ${r.name.replace(/\|/g, "\\|")} | ${r.status} | ${r.where.replace(/\|/g, "\\|")} | ${r.how.replace(/\|/g, "\\|")} | ${r.detail.replace(/\|/g, "\\|")} |`);
  }
  writeFileSync(opts.report, lines.join("\n") + "\n");
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------
async function main(): Promise<void> {
  const selected = opts.sections ?? ALL_SECTIONS;
  if (!opts.json) {
    console.log(bold(magenta("╔══════════════════════════════════════════════════════════════════════════════╗")));
    console.log(bold(magenta("║")) + bold("  Sandbox E2E — сквозное тестирование, включая реальный софт в песочнице   ") + bold(magenta("║")));
    console.log(bold(magenta("╚══════════════════════════════════════════════════════════════════════════════╝")));
    console.log(`  ${dim("host:")} ${os.hostname()}  ${dim("kernel:")} ${os.release()}  ${dim("uid:")} ${process.getuid?.() ?? "?"}`);
    console.log(`  ${dim("portable SANDBOX_HOME:")} ${workdir}${opts.keep ? " (keep)" : ""}`);
    console.log(`  ${dim("секции:")} ${selected.join(", ")}${opts.quick ? "  [quick]" : ""}${opts.heavy ? "  [heavy]" : ""}`);
  }

  // Host canaries + initial snapshot BEFORE any daemon/box starts.
  const canaryHost = path.join(workdir, "canary-host.txt");
  writeFileSync(canaryHost, "HOST_SECRET_CANARY_DO_NOT_LEAK\n");
  canaryTmpPath = path.join(os.tmpdir(), `sbx-e2e-${RUN_ID}-canary.txt`);
  writeFileSync(canaryTmpPath, "TMP_SECRET_CANARY_DO_NOT_LEAK\n");
  const fix = prepareFixtures();
  initialSnap = hostSnapshot();

  let daemonError = "";
  try {
    await ensureDaemon();
  } catch (e) {
    daemonError = clean(e);
  }

  try {
    if (daemonError) {
      section("preflight");
      addResult("P0", "Portable-демон", "fail", "host → ensureDaemon", "запуск sandboxd с SANDBOX_HOME=workdir", `не удалось запустить: ${daemonError}`);
    } else {
      for (const sec of selected) {
        switch (sec) {
          case "preflight":
            await runPreflight();
            break;
          case "lifecycle":
            await runLifecycle();
            break;
          case "isolation":
            await runIsolation();
            break;
          case "network":
            await runNetwork();
            break;
          case "spoofing":
            await runSpoofing();
            break;
          case "software":
            await runSoftware();
            break;
          case "daemons":
            await runDaemons();
            break;
          case "storage":
            await runStorage();
            break;
          case "tui":
            await runTui();
            break;
          case "microvm":
            await runMicrovm();
            break;
          case "wine":
            await runWine();
            break;
          case "host-integrity":
            await runHostIntegrity();
            break;
          default:
            break;
        }
      }
      // host-integrity should run after all other selected sections.
      if (selected.includes("host-integrity") && selected[selected.length - 1] !== "host-integrity") {
        await runHostIntegrity();
      }
      if (!selected.includes("preflight")) {
        // still report fixture status quietly in json mode
        if (!fix.ok && !opts.json) console.log(dim(`  fixtures: ${fix.detail}`));
      }
    }
  } finally {
    await cleanup();
  }

  const counts = {
    pass: results.filter((r) => r.status === "pass").length,
    fail: results.filter((r) => r.status === "fail").length,
    skip: results.filter((r) => r.status === "skip").length,
    total: results.length,
  };

  if (opts.report) writeReport();

  if (opts.json) {
    console.log(
      JSON.stringify(
        {
          runId: RUN_ID,
          workdir,
          host: os.hostname(),
          kernel: os.release(),
          quick: opts.quick,
          heavy: opts.heavy,
          counts,
          results,
        },
        null,
        2,
      ),
    );
  } else {
    console.log(`\n${bold("Итог:")} ${green(`${counts.pass} pass`)}, ${counts.fail ? red(`${counts.fail} fail`) : `${counts.fail} fail`}, ${yellow(`${counts.skip} skip`)} (${counts.total})`);
    if (opts.report) console.log(`  ${dim("отчёт:")} ${opts.report}`);
    if (opts.keep) console.log(`  ${dim("workdir сохранён:")} ${workdir}`);
  }
  process.exit(counts.fail > 0 ? 1 : 0);
}

await main();
