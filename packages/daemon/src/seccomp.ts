/**
 * Minimal seccomp-bpf deny-list filter generator.
 *
 * The filter is a raw struct sock_filter[] array consumed by bwrap --seccomp
 * (and by setpriv --seccomp-filter for commands joining a running box).
 */

const BPF_LD = 0x00;
const BPF_W = 0x00;
const BPF_ABS = 0x20;
const BPF_JMP = 0x05;
const BPF_JEQ = 0x10;
const BPF_K = 0x00;
const BPF_RET = 0x06;

const SECCOMP_RET_KILL_PROCESS = 0x80000000;
const SECCOMP_RET_ERRNO = 0x00050000;
const SECCOMP_RET_ALLOW = 0x7fff0000;
const EPERM = 1;

const AUDIT_ARCH_X86_64 = 0xc000003e;
const AUDIT_ARCH_AARCH64 = 0xc00000b7;

const OFFSET_NR = 0;
const OFFSET_ARCH = 4;

const DENY_X86_64 = [
  "syslog",
  "uselib",
  "ustat",
  "modify_ldt",
  "pivot_root",
  "adjtimex",
  "acct",
  "settimeofday",
  "mount",
  "umount2",
  "swapon",
  "swapoff",
  "reboot",
  "sethostname",
  "setdomainname",
  "iopl",
  "ioperm",
  "init_module",
  "delete_module",
  "quotactl",
  "nfsservctl",
  "lookup_dcookie",
  "clock_settime",
  "kexec_load",
  "add_key",
  "request_key",
  "keyctl",
  "perf_event_open",
  "fanotify_init",
  "fanotify_mark",
  "name_to_handle_at",
  "open_by_handle_at",
  "clock_adjtime",
  "setns",
  "process_vm_readv",
  "process_vm_writev",
  "finit_module",
  "kexec_file_load",
  "bpf",
  "userfaultfd",
  "io_uring_setup",
  "io_uring_enter",
  "io_uring_register",
  "memfd_secret",
] as const;

const DENY_AARCH64 = [
  "lookup_dcookie",
  "umount2",
  "mount",
  "pivot_root",
  "quotactl",
  "acct",
  "kexec_load",
  "init_module",
  "delete_module",
  "clock_settime",
  "syslog",
  "reboot",
  "sethostname",
  "setdomainname",
  "settimeofday",
  "adjtimex",
  "add_key",
  "request_key",
  "keyctl",
  "swapon",
  "swapoff",
  "perf_event_open",
  "fanotify_init",
  "fanotify_mark",
  "name_to_handle_at",
  "open_by_handle_at",
  "clock_adjtime",
  "setns",
  "process_vm_readv",
  "process_vm_writev",
  "finit_module",
  "kexec_file_load",
  "bpf",
  "userfaultfd",
  "io_uring_setup",
  "io_uring_enter",
  "io_uring_register",
  "memfd_secret",
] as const;

const NR_X86_64: Record<string, number> = {
  ptrace: 101,
  syslog: 103,
  uselib: 134,
  ustat: 136,
  modify_ldt: 154,
  pivot_root: 155,
  adjtimex: 159,
  chroot: 161,
  acct: 163,
  settimeofday: 164,
  mount: 165,
  umount2: 166,
  swapon: 167,
  swapoff: 168,
  reboot: 169,
  sethostname: 170,
  setdomainname: 171,
  iopl: 172,
  ioperm: 173,
  init_module: 175,
  delete_module: 176,
  quotactl: 179,
  nfsservctl: 180,
  lookup_dcookie: 212,
  clock_settime: 227,
  kexec_load: 246,
  add_key: 248,
  request_key: 249,
  keyctl: 250,
  unshare: 272,
  perf_event_open: 298,
  fanotify_init: 300,
  fanotify_mark: 301,
  name_to_handle_at: 303,
  open_by_handle_at: 304,
  clock_adjtime: 305,
  setns: 308,
  process_vm_readv: 310,
  process_vm_writev: 311,
  finit_module: 313,
  kexec_file_load: 320,
  bpf: 321,
  userfaultfd: 323,
  io_uring_setup: 425,
  io_uring_enter: 426,
  io_uring_register: 427,
  memfd_secret: 447,
};

const NR_AARCH64: Record<string, number> = {
  lookup_dcookie: 18,
  umount2: 39,
  mount: 40,
  pivot_root: 41,
  chroot: 51,
  quotactl: 60,
  acct: 89,
  unshare: 97,
  kexec_load: 104,
  init_module: 105,
  delete_module: 106,
  clock_settime: 112,
  syslog: 116,
  ptrace: 117,
  reboot: 142,
  sethostname: 161,
  setdomainname: 162,
  settimeofday: 170,
  adjtimex: 171,
  add_key: 217,
  request_key: 218,
  keyctl: 219,
  swapon: 224,
  swapoff: 225,
  perf_event_open: 241,
  fanotify_init: 262,
  fanotify_mark: 263,
  name_to_handle_at: 264,
  open_by_handle_at: 265,
  clock_adjtime: 266,
  setns: 268,
  process_vm_readv: 270,
  process_vm_writev: 271,
  finit_module: 273,
  bpf: 280,
  userfaultfd: 282,
  kexec_file_load: 294,
  io_uring_setup: 425,
  io_uring_enter: 426,
  io_uring_register: 427,
  memfd_secret: 447,
};

interface Insn {
  code: number;
  jt: number;
  jf: number;
  k: number;
}

function assemble(insns: Insn[]): Uint8Array {
  const buf = new Uint8Array(insns.length * 8);
  const view = new DataView(buf.buffer);
  insns.forEach((insn, i) => {
    const off = i * 8;
    view.setUint16(off, insn.code, true);
    view.setUint8(off + 2, insn.jt);
    view.setUint8(off + 3, insn.jf);
    view.setUint32(off + 4, insn.k >>> 0, true);
  });
  return buf;
}

/** Syscalls blocked only in strict mode (disableUserns). Chromium's namespace sandbox needs them. */
const STRICT_ONLY = ["ptrace", "chroot", "unshare"] as const;

let cached: { strict: boolean; filter: Uint8Array } | null = null;

export function buildSeccompFilter(strict = false): Uint8Array {
  if (cached && cached.strict === strict) return cached.filter;
  const arch = process.arch;
  const isArm = arch === "arm64";
  const auditArch = isArm ? AUDIT_ARCH_AARCH64 : AUDIT_ARCH_X86_64;
  const names = isArm ? DENY_AARCH64 : DENY_X86_64;
  const numbers = isArm ? NR_AARCH64 : NR_X86_64;

  const insns: Insn[] = [];
  // Load seccomp_data.arch; kill on mismatch.
  insns.push({ code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: OFFSET_ARCH });
  insns.push({ code: BPF_JMP | BPF_JEQ | BPF_K, jt: 1, jf: 0, k: auditArch });
  insns.push({ code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_KILL_PROCESS });
  // Load seccomp_data.nr.
  insns.push({ code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: OFFSET_NR });

  const denied = new Set<number>();
  for (const name of names) {
    const nr = numbers[name];
    if (typeof nr === "number") denied.add(nr);
  }
  if (strict) {
    for (const name of STRICT_ONLY) {
      const nr = numbers[name];
      if (typeof nr === "number") denied.add(nr);
    }
  }
  for (const nr of [...denied].sort((a, b) => a - b)) {
    insns.push({ code: BPF_JMP | BPF_JEQ | BPF_K, jt: 0, jf: 1, k: nr });
    insns.push({ code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO | EPERM });
  }
  insns.push({ code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW });

  cached = { strict, filter: assemble(insns) };
  return cached.filter;
}

export function seccompSyscallCount(strict = false): number {
  const base = process.arch === "arm64" ? DENY_AARCH64 : DENY_X86_64;
  return base.length + (strict ? STRICT_ONLY.length : 0);
}
