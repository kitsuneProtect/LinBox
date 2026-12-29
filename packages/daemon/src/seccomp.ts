/**
 * Minimal seccomp-bpf deny-list filter generator.
 *
 * The filter is a raw struct sock_filter[] array consumed by bwrap --seccomp
 * (and by setpriv --seccomp-filter for commands joining a running box).
 */

const BPF_LD = 0x00;
const BPF_W = 0x00;
const BPF_ABS = 0x20;
const BPF_ALU = 0x04;
const BPF_AND = 0x50;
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
  "adjtimex",
  "acct",
  "settimeofday",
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
  ioctl: 16,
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
  ioctl: 29,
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
const STRICT_ONLY = ["ptrace", "chroot", "unshare", "mount", "umount2", "pivot_root"] as const;

/** Syscalls needed by nested user-namespace tools (e.g. Firefox/GTK glycin bwrap) when userns is allowed. */
const USERNS_NESTED = ["mount", "umount2", "pivot_root"] as const;

// Allow-list for untrusted code (default action: EPERM). Numbers generated from Linux headers
// (x86_64 asm/unistd_64.h and asm-generic/unistd.h); dangerous/admin syscalls are excluded.
const ALLOW_X86_64_NRS = [
  0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
  30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57,
  58, 59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85,
  86, 87, 88, 89, 90, 91, 92, 93, 94, 95, 96, 97, 98, 99, 100, 102, 104, 105, 106, 107, 108, 109, 110, 111, 112,
  113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133, 135,
  137, 138, 139, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 157, 158, 160, 162, 186,
  187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 200, 201, 202, 203, 204, 205, 211, 213, 214,
  215, 216, 217, 218, 219, 220, 221, 222, 223, 224, 225, 226, 228, 229, 230, 231, 232, 233, 234, 235, 236, 240,
  241, 242, 243, 244, 245, 247, 251, 252, 253, 254, 255, 257, 258, 259, 260, 261, 262, 263, 264, 265, 266, 267,
  268, 269, 270, 271, 273, 274, 275, 276, 277, 278, 280, 281, 282, 283, 284, 285, 286, 287, 288, 289, 290, 291,
  292, 293, 294, 295, 296, 297, 299, 302, 306, 307, 309, 314, 315, 316, 317, 318, 319, 322, 324, 325, 326, 327,
  328, 329, 330, 331, 332, 333, 334, 335, 336, 424, 434, 435, 436, 437, 439, 441, 444, 445, 446, 449, 451, 452,
  453, 454, 455, 456, 462, 463, 464, 465, 466, 467, 468, 469, 470, 471,
] as const;

const ALLOW_AARCH64_NRS = [
  5, 6, 7, 8, 9, 10, 11, 12, 13, 14,
  15, 16, 17, 19, 20, 21, 22, 23, 24, 25,
  26, 27, 28, 29, 30, 31, 32, 33, 34, 35,
  36, 37, 38, 43, 44, 45, 46, 47, 48, 49,
  50, 52, 53, 54, 55, 56, 57, 58, 59, 61,
  62, 63, 64, 65, 66, 67, 68, 69, 70, 71,
  72, 73, 74, 75, 76, 77, 78, 79, 80, 81,
  82, 83, 84, 85, 86, 87, 88, 90, 91, 92,
  93, 94, 95, 96, 98, 99, 100, 101, 102, 103,
  107, 108, 109, 110, 111, 113, 114, 115, 118, 119,
  120, 121, 122, 123, 124, 125, 126, 127, 128, 129,
  130, 131, 132, 133, 134, 135, 136, 137, 138, 139,
  140, 141, 143, 144, 145, 146, 147, 148, 149, 150,
  151, 152, 153, 154, 155, 156, 157, 158, 159, 160,
  163, 164, 165, 166, 167, 168, 169, 172, 173, 174,
  175, 176, 177, 178, 179, 180, 181, 182, 183, 184,
  185, 186, 187, 188, 189, 190, 191, 192, 193, 194,
  195, 196, 197, 198, 199, 200, 201, 202, 203, 204,
  205, 206, 207, 208, 209, 210, 211, 212, 213, 214,
  215, 216, 220, 221, 222, 223, 226, 227, 228, 229,
  230, 231, 232, 233, 234, 240, 242, 243, 244, 260,
  261, 267, 269, 274, 275, 276, 277, 278, 279, 281,
  283, 284, 285, 286, 287, 288, 289, 290, 291, 292,
  293, 403, 406, 407, 408, 410, 412, 413, 414, 416,
  417, 418, 419, 420, 421, 422, 423, 424, 434, 435,
  436, 437, 439, 441, 444, 445, 446, 449, 451, 452,
  453, 454, 455, 456, 462, 463, 464, 465, 466, 467,
  468, 469, 470, 471, 472,
] as const;

let cached: { key: string; filter: Uint8Array } | null = null;

export function buildSeccompFilter(
  strict = false,
  allowlist = false,
  blockSgIo = false,
  allowProcessVm = false,
): Uint8Array {
  const key = `${strict ? 1 : 0}:${allowlist ? 1 : 0}:${blockSgIo ? 1 : 0}:${allowProcessVm ? 1 : 0}:${process.arch}`;
  if (cached && cached.key === key) return cached.filter;
  const arch = process.arch;
  const isArm = arch === "arm64";
  const auditArch = isArm ? AUDIT_ARCH_AARCH64 : AUDIT_ARCH_X86_64;
  const base = isArm ? DENY_AARCH64 : DENY_X86_64;
  /* sandbox-seccomp-run needs process_vm_* for its user-notif supervisor. */
  const skip = allowProcessVm ? new Set(["process_vm_readv", "process_vm_writev"]) : null;
  const names = skip ? base.filter((n) => !skip.has(n)) : base;
  const numbers = isArm ? NR_AARCH64 : NR_X86_64;

  const insns: Insn[] = [];
  // Load seccomp_data.arch; kill on mismatch.
  insns.push({ code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: OFFSET_ARCH });
  insns.push({ code: BPF_JMP | BPF_JEQ | BPF_K, jt: 1, jf: 0, k: auditArch });
  insns.push({ code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_KILL_PROCESS });
  // Load seccomp_data.nr.
  insns.push({ code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: OFFSET_NR });
  // Reject the x32 ABI (nr | 0x40000000): it shares AUDIT_ARCH_X86_64 and
  // would otherwise bypass the exact-number deny/allow comparisons. The
  // kernel's seccomp validator only whitelists word loads, so mask the nr
  // with ALU/AND instead of loading a byte.
  if (auditArch === AUDIT_ARCH_X86_64) {
    insns.push({ code: BPF_ALU | BPF_AND | BPF_K, jt: 0, jf: 0, k: 0x40000000 });
    insns.push({ code: BPF_JMP | BPF_JEQ | BPF_K, jt: 0, jf: 1, k: 0x40000000 });
    insns.push({ code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO | EPERM });
    insns.push({ code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: OFFSET_NR });
  }

  if (blockSgIo) {
    const ioctlNr = numbers.ioctl;
    // Block SCSI generic passthrough ioctl (SG_IO = 0x2285) with EPERM.
    // seccomp_data.args[1] (request) low 32 bits live at offset 24 on little-endian.
    insns.push({ code: BPF_JMP | BPF_JEQ | BPF_K, jt: 0, jf: 3, k: ioctlNr });
    insns.push({ code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: 24 });
    insns.push({ code: BPF_JMP | BPF_JEQ | BPF_K, jt: 0, jf: 1, k: 0x2285 });
    insns.push({ code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO | EPERM });
    insns.push({ code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: OFFSET_NR });
  }

  if (allowlist) {
    const allowed = new Set<number>(isArm ? ALLOW_AARCH64_NRS : ALLOW_X86_64_NRS);
    if (!strict) {
      // Mirror the deny-list behavior: non-strict allowlist keeps the
      // Chromium/namespace-sandbox and nested-bwrap syscalls available.
      // ptrace is never part of the untrusted-code allowlist (only the
      // compat deny-list intentionally leaves it available for browsers).
      for (const name of STRICT_ONLY) {
        if (name === "ptrace") continue;
        const nr = numbers[name];
        if (typeof nr === "number") allowed.add(nr);
      }
      for (const name of USERNS_NESTED) {
        const nr = numbers[name];
        if (typeof nr === "number") allowed.add(nr);
      }
    }
    for (const nr of [...allowed].sort((a, b) => a - b)) {
      insns.push({ code: BPF_JMP | BPF_JEQ | BPF_K, jt: 0, jf: 1, k: nr });
      insns.push({ code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW });
    }
    insns.push({ code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO | EPERM });
    cached = { key, filter: assemble(insns) };
    return cached.filter;
  }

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

  cached = { key, filter: assemble(insns) };
  return cached.filter;
}

export function seccompSyscallCount(strict = false, allowlist = false): number {
  if (allowlist) {
    return process.arch === "arm64" ? ALLOW_AARCH64_NRS.length : ALLOW_X86_64_NRS.length;
  }
  const base = process.arch === "arm64" ? DENY_AARCH64 : DENY_X86_64;
  return base.length + (strict ? STRICT_ONLY.length : 0);
}
