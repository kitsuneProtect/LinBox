/*
 * sandbox-seccomp-run — seccomp user-notif supervisor for static binaries.
 *
 * Statically linked programs bypass the LD_PRELOAD spoofing shim. This
 * launcher closes that gap without patching the kernel:
 *   - open/openat/openat2 of selected absolute paths (fake /proc files) are
 *     redirected: the supervisor opens the replacement and injects the fd via
 *     SECCOMP_IOCTL_NOTIF_ADDFD, so the target never sees the real path data;
 *   - uname/sysinfo/statfs/fstatfs/sched_getaffinity are answered by the
 *     supervisor (real syscall done locally, spoofed result written into the
 *     target's buffer with process_vm_writev, syscall never executed there);
 *   - CPUID instructions are int3-patched in the target's executable mappings
 *     and emulated via ptrace with the same spoof table as the shim
 *     (SANDBOX_SPOOF_CPUID_* env); RDTSC/RDTSCP are trapped with
 *     PR_SET_TSC=PR_TSC_SIGSEGV and emulated on SIGSEGV (SANDBOX_SPOOF_TSC_*).
 *     Tracees are followed across fork/vfork/clone/exec so descendants keep
 *     working (and are killed if we die).
 * The seccomp filter's default verdict is ALLOW — everything else runs
 * unmodified. SANDBOX_SECCOMP_NOTIF=0 disables the whole wrapper.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include <sys/capability.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/resource.h>
#include <sys/user.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "cpuid-decode.h"

#ifndef SECCOMP_USER_NOTIF_FLAG_CONTINUE
#define SECCOMP_USER_NOTIF_FLAG_CONTINUE (1UL << 0)
#endif
#ifndef PR_SET_TSC
#define PR_SET_TSC 26
#endif
#ifndef PR_TSC_SIGSEGV
#define PR_TSC_SIGSEGV 2
#endif
#ifndef SECCOMP_IOCTL_NOTIF_ADDFD
#define SECCOMP_IOCTL_NOTIF_ADDFD _IOW('!', 3, struct seccomp_notif_addfd)
struct seccomp_notif_addfd {
  __u64 id;
  __u32 flags;
  __u32 srcfd;
  __u32 newfd;
  __u32 newfd_flags;
};
#endif
#ifndef SECCOMP_ADDFD_FLAG_SEND
#define SECCOMP_ADDFD_FLAG_SEND (1 << 0)
#endif
#ifndef SECCOMP_IOCTL_NOTIF_ID_VALID
#define SECCOMP_IOCTL_NOTIF_ID_VALID _IOR('!', 2, __u64)
#endif

#define NR_NOTIFY_MAX 16

static const long notify_nrs[NR_NOTIFY_MAX] = {
  SYS_open, SYS_openat, SYS_openat2, SYS_uname, SYS_sysinfo,
  SYS_statfs, SYS_fstatfs, SYS_sched_getaffinity,
};

struct Redirect {
  char path[256];
  char repl[256];
};

static struct Redirect g_redirects[32];
static int g_redirect_count = 0;
static int g_listener = -1;
static pid_t g_child = -1;
static long g_drop_uid = -1;
static long g_drop_gid = -1;
static long g_mem_mb = 0;

static void die(const char *m) {
  perror(m);
  exit(2);
}

static const char *env_val(const char *name) {
  const char *v = getenv(name);
  return v && v[0] ? v : NULL;
}

static int env_on(const char *name) {
  const char *v = env_val(name);
  return v && strcmp(v, "0") != 0;
}

static int g_debug = 0;

static void dbg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void dbg(const char *fmt, ...) {
  if (!g_debug) return;
  va_list ap;
  va_start(ap, fmt);
  fprintf(stderr, "sandbox-seccomp-run: ");
  vfprintf(stderr, fmt, ap);
  fprintf(stderr, "\n");
  va_end(ap);
}

static int add_redirect(const char *spec) {
  const char *eq = strchr(spec, '=');
  if (!eq || eq == spec || eq[1] == '\0') return -1;
  if (g_redirect_count >= 32) return -1;
  struct Redirect *r = &g_redirects[g_redirect_count++];
  size_t plen = (size_t)(eq - spec);
  if (plen >= sizeof(r->path) || strlen(eq + 1) >= sizeof(r->repl)) return -1;
  memcpy(r->path, spec, plen);
  r->path[plen] = '\0';
  snprintf(r->repl, sizeof(r->repl), "%s", eq + 1);
  return 0;
}

static const struct Redirect *match_redirect(const char *path) {
  for (int i = 0; i < g_redirect_count; i++) {
    if (strcmp(g_redirects[i].path, path) == 0) return &g_redirects[i];
  }
  return NULL;
}

static void fill_redirects_from_env(void) {
  const char *m = env_val("SANDBOX_SPOOF_MOUNTS");
  if (m) {
    char spec[512];
    snprintf(spec, sizeof(spec), "/proc/mounts=%s", m);
    add_redirect(spec);
    snprintf(spec, sizeof(spec), "/proc/self/mounts=%s", m);
    add_redirect(spec);
  }
  const char *mi = env_val("SANDBOX_SPOOF_MOUNTINFO");
  if (mi) {
    char spec[512];
    snprintf(spec, sizeof(spec), "/proc/self/mountinfo=%s", mi);
    add_redirect(spec);
    snprintf(spec, sizeof(spec), "/proc/mountinfo=%s", mi);
    add_redirect(spec);
  }
}

/* ------------------------------------------------------------------ */
/* CPUID emulation (same table as the LD_PRELOAD shim)                 */
/* ------------------------------------------------------------------ */

static int g_cpuid_active = 0;
static int g_cpuid_hide_hv = 0;
static unsigned g_cpuid_family = 0, g_cpuid_model = 0, g_cpuid_stepping = 0;
static char g_cpuid_vendor[13] = "GenuineIntel";
static char g_cpuid_brand[49] = "";

static void cpuid_raw(unsigned leaf, unsigned sub, unsigned *a, unsigned *b, unsigned *c, unsigned *d) {
  __asm__ __volatile__("cpuid" : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d) : "a"(leaf), "c"(sub));
}

static void cpuid_load_env(void) {
  if (!env_on("SANDBOX_SPOOF_CPUID")) return;
  const char *v = env_val("SANDBOX_SPOOF_CPUID_VENDOR");
  if (v) snprintf(g_cpuid_vendor, sizeof(g_cpuid_vendor), "%-12.12s", v);
  const char *b = env_val("SANDBOX_SPOOF_CPUID_BRAND");
  if (b) {
    memset(g_cpuid_brand, 0, sizeof(g_cpuid_brand));
    snprintf(g_cpuid_brand, sizeof(g_cpuid_brand), "%-48.48s", b);
  }
  const char *fam = env_val("SANDBOX_SPOOF_CPUID_FAMILY");
  const char *mod = env_val("SANDBOX_SPOOF_CPUID_MODEL");
  const char *stp = env_val("SANDBOX_SPOOF_CPUID_STEPPING");
  if (fam) g_cpuid_family = (unsigned)strtoul(fam, NULL, 10);
  if (mod) g_cpuid_model = (unsigned)strtoul(mod, NULL, 10);
  if (stp) g_cpuid_stepping = (unsigned)strtoul(stp, NULL, 10);
  if (env_val("SANDBOX_SPOOF_CPUID_HYPERVISOR") && strcmp(env_val("SANDBOX_SPOOF_CPUID_HYPERVISOR"), "0") == 0) {
    g_cpuid_hide_hv = 1;
  }
  g_cpuid_active = 1;
}

/* Spoofed CPUID for (leaf, sub) — returns 1 if the leaf is covered. */
static int cpuid_emulate_regs(unsigned leaf, unsigned sub, unsigned *a, unsigned *b, unsigned *c, unsigned *d) {
  cpuid_raw(leaf, sub, a, b, c, d);
  if (leaf == 0) {
    *a = 0x16;
    memcpy(b, g_cpuid_vendor, 4);
    memcpy(d, g_cpuid_vendor + 4, 4);
    memcpy(c, g_cpuid_vendor + 8, 4);
    return 1;
  }
  if (leaf == 1) {
    unsigned base = g_cpuid_family & 0xf, ext = (g_cpuid_family >> 4) & 0xff;
    if (memcmp(g_cpuid_vendor, "AuthenticAMD", 12) == 0 && g_cpuid_family >= 16) {
      base = 0xf;
      ext = g_cpuid_family - 15;
    }
    *a = (g_cpuid_stepping & 0xf) | ((g_cpuid_model & 0xf) << 4) | (base << 8) |
         (3u << 12) | (((g_cpuid_model >> 4) & 0xf) << 16) | (ext << 20);
    if (g_cpuid_hide_hv) *c &= ~(1u << 31);
    return 1;
  }
  if (leaf >= 0x40000000u && leaf <= 0x400000ffu) {
    if (g_cpuid_hide_hv) { *a = *b = *c = *d = 0; }
    return 1;
  }
  if (leaf == 0x80000000u) {
    if (*a < 0x80000004u) *a = 0x80000004u;
    return 1;
  }
  if (leaf >= 0x80000002u && leaf <= 0x80000004u) {
    size_t off = (size_t)(leaf - 0x80000002u) * 16u;
    char tmp[64];
    memset(tmp, 0, sizeof(tmp));
    memcpy(tmp, g_cpuid_brand, sizeof(g_cpuid_brand) - 1);
    memcpy(a, tmp + off, 4);
    memcpy(b, tmp + off + 4, 4);
    memcpy(c, tmp + off + 8, 4);
    memcpy(d, tmp + off + 12, 4);
    return 1;
  }
  return 0;
}

/* Patch every "0F A2" (CPUID) in the tracee's private file-backed executable
 * mappings with "CC 90" (int3 + nop). Writes go through /proc/pid/mem and are
 * COW copies — files on disk are untouched. */
/* ------------------------------------------------------------------ */
/* RDTSC/RDTSCP emulation (PR_SET_TSC + SIGSEGV via ptrace)            */
/* ------------------------------------------------------------------ */

static int g_tsc_active = 0;
static unsigned long long g_tsc_freq_mhz = 0, g_tsc_offset = 0, g_tsc_aux = 0;
static unsigned long long g_tsc_start_ns = 0, g_tsc_fake_base = 0;

static unsigned long long tsc_raw(void) {
  unsigned lo = 0, hi = 0;
  __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
  return ((unsigned long long)hi << 32) | lo;
}

static unsigned long long tsc_now_ns(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
  return (unsigned long long)ts.tv_sec * 1000000000ULL + (unsigned long long)ts.tv_nsec;
}

static void tsc_load_env(void) {
  if (!env_on("SANDBOX_SPOOF_TSC")) return;
  const char *mhz = env_val("SANDBOX_SPOOF_TSC_MHZ");
  const char *off = env_val("SANDBOX_SPOOF_TSC_OFFSET");
  const char *aux = env_val("SANDBOX_SPOOF_TSC_AUX");
  if (mhz) g_tsc_freq_mhz = strtoull(mhz, NULL, 10);
  if (off) g_tsc_offset = strtoull(off, NULL, 0);
  if (aux) g_tsc_aux = strtoull(aux, NULL, 10);
  g_tsc_start_ns = tsc_now_ns();
  g_tsc_fake_base = tsc_raw() + g_tsc_offset;
  g_tsc_active = 1;
}

static unsigned long long tsc_fake_value(void) {
  if (g_tsc_freq_mhz > 0 && g_tsc_start_ns > 0) {
    unsigned long long now = tsc_now_ns();
    if (now >= g_tsc_start_ns) {
      unsigned long long elapsed = now - g_tsc_start_ns;
      return g_tsc_fake_base + (unsigned long long)(((__uint128_t)elapsed * g_tsc_freq_mhz) / 1000ULL);
    }
  }
  return tsc_raw() + g_tsc_offset;
}

static struct { pid_t pid; unsigned long s, e; } g_vdso_cache[16];
static int g_vdso_ncache = 0;

static void invalidate_vdso_cache(pid_t pid) {
  for (int i = 0; i < g_vdso_ncache; i++) {
    if (g_vdso_cache[i].pid == pid) {
      g_vdso_cache[i].s = g_vdso_cache[i].e = 0;
      break;
    }
  }
}

static int is_vdso_rip(pid_t pid, unsigned long rip) {
  int slot = -1;
  for (int i = 0; i < g_vdso_ncache; i++) {
    if (g_vdso_cache[i].pid == pid) { slot = i; break; }
  }
  if (slot < 0 || g_vdso_cache[slot].s == 0) {
    unsigned long s = 0, e = 0;
    char path[64], line[512];
    snprintf(path, sizeof(path), "/proc/%d/maps", pid);
    FILE *f = fopen(path, "r");
    if (f) {
      while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "[vdso]") && sscanf(line, "%lx-%lx", &s, &e) == 2) break;
      }
      fclose(f);
    }
    if (slot < 0) {
      if (g_vdso_ncache < 16) slot = g_vdso_ncache++;
      else {
        slot = 0;
        for (int i = 1; i < g_vdso_ncache; i++) if (g_vdso_cache[i].pid < g_vdso_cache[slot].pid) slot = i;
      }
      g_vdso_cache[slot].pid = pid;
    }
    g_vdso_cache[slot].s = s;
    g_vdso_cache[slot].e = e;
  }
  return g_vdso_cache[slot].s && rip >= g_vdso_cache[slot].s && rip < g_vdso_cache[slot].e;
}

static void emulate_rdtsc_stop(pid_t pid) {
  struct user_regs_struct regs;
  unsigned char bytes[3] = {0, 0, 0};
  if (ptrace(PTRACE_GETREGS, pid, 0, &regs) != 0) return;
  struct iovec local = { .iov_base = bytes, .iov_len = sizeof(bytes) };
  struct iovec remote = { .iov_base = (void *)regs.rip, .iov_len = sizeof(bytes) };
  ssize_t got = process_vm_readv(pid, &local, 1, &remote, 1, 0);
  int len = 0, is_rdtscp = 0;
  if (got >= 2 && bytes[0] == 0x0f && bytes[1] == 0x31) {
    len = 2;
  } else if (got >= 3 && bytes[0] == 0x0f && bytes[1] == 0x01 && bytes[2] == 0xf9) {
    len = 3;
    is_rdtscp = 1;
  }
  if (len == 0) {
    ptrace(PTRACE_CONT, pid, 0, (void *)(long)SIGSEGV);
    return;
  }
  int in_vdso = is_vdso_rip(pid, (unsigned long)regs.rip);
  unsigned long long v = in_vdso ? tsc_raw() : tsc_fake_value();
  regs.rax = (unsigned)v;
  regs.rdx = (unsigned)(v >> 32);
  if (is_rdtscp) regs.rcx = in_vdso ? 0u : (unsigned)g_tsc_aux;
  regs.rip += (unsigned long long)len;
  ptrace(PTRACE_SETREGS, pid, 0, &regs);
  ptrace(PTRACE_CONT, pid, 0, 0);
}

static void patch_cpuid(pid_t pid) {
  invalidate_vdso_cache(pid);
  if (!g_cpuid_active) return;
  if (env_val("SANDBOX_SPOOF_CPUID_PATCH") && strcmp(env_val("SANDBOX_SPOOF_CPUID_PATCH"), "0") == 0) return;
  char path[128];
  snprintf(path, sizeof(path), "/proc/%d/maps", pid);
  FILE *f = fopen(path, "r");
  if (!f) return;
  char line[512];
  char mempath[64];
  snprintf(mempath, sizeof(mempath), "/proc/%d/mem", pid);
  int mem = open(mempath, O_RDWR);
  if (mem < 0) { fclose(f); return; }
  while (fgets(line, sizeof(line), f)) {
    unsigned long start = 0, end = 0;
    char perms[8] = {0};
    int pathoff = 0;
    if (sscanf(line, "%lx-%lx %7s %*x %*s %*lu %n", &start, &end, perms, &pathoff) < 3) continue;
    if (!strchr(perms, 'x')) continue;
    const char *map_path = line + pathoff;
    if (pathoff == 0 || map_path[0] == '\0' || map_path[0] == '\n') continue;
    if (strncmp(map_path, "[v", 2) == 0) continue; /* vdso/vvar */
    if (strstr(map_path, "sandbox-seccomp-run")) continue;
    size_t len = end - start;
    if (len > (64u << 20)) continue;
    size_t cap = len;
    unsigned char *buf = malloc(cap);
    if (!buf) break;
    struct iovec local = { .iov_base = buf, .iov_len = cap };
    struct iovec remote = { .iov_base = (void *)start, .iov_len = cap };
    ssize_t got = process_vm_readv(pid, &local, 1, &remote, 1, 0);
    if (got <= 0) { free(buf); continue; }
    remote.iov_len = (size_t)got; /* iov arrays must match in length */
    size_t patched = 0;
    cpuid_init_tables();
    for (ssize_t pos = 0; pos < got; ) {
      int is_cpuid = 0;
      int ilen = cpuid_decode_insn(buf + pos, (int)(got - pos), &is_cpuid);
      if (ilen <= 0) break;
      if (is_cpuid) {
        buf[pos] = 0xcc;
        buf[pos + 1] = 0x90;
        patched++;
      }
      pos += ilen;
    }
    if (patched > 0) {
      /* Write back word-by-word via ptrace (POKE works on r-x COW mappings). */
      size_t words = (got + sizeof(long) - 1) / sizeof(long);
      long *words_buf = (long *)buf;
      size_t poke_ok = 0, poke_fail = 0;
      for (size_t w = 0; w < words; w++) {
        errno = 0;
        long word = ptrace(PTRACE_PEEKDATA, pid, (void *)(start + w * sizeof(long)), 0);
        if (errno != 0) { poke_fail++; continue; }
        long orig = word;
        unsigned char *wb = (unsigned char *)&word;
        const unsigned char *ob = (const unsigned char *)buf + w * sizeof(long);
        size_t inword = got - w * sizeof(long);
        if (inword > sizeof(long)) inword = sizeof(long);
        int changed = 0;
        for (size_t k = 0; k < inword; k++) {
          if (wb[k] != ob[k]) { wb[k] = ob[k]; changed = 1; }
        }
        if (changed && ptrace(PTRACE_POKEDATA, pid, (void *)(start + w * sizeof(long)), (void *)word) == 0) poke_ok++;
        else if (changed) poke_fail++;
      }
      char trimmed[256];
      snprintf(trimmed, sizeof(trimmed), "%s", map_path);
      size_t tl = strlen(trimmed);
      while (tl > 0 && (trimmed[tl - 1] == '\n' || trimmed[tl - 1] == ' ')) trimmed[--tl] = '\0';
      dbg("patch %s: %zu instr, poke ok=%zu fail=%zu", trimmed, patched, poke_ok, poke_fail);
    }
    free(buf);
  }
  close(mem);
  fclose(f);
}

static void emulate_cpuid_stop(pid_t pid) {
  struct user_regs_struct regs;
  if (ptrace(PTRACE_GETREGS, pid, 0, &regs) != 0) return;
  /* INT3 reports RIP *after* the instruction: our pattern is [CC][90],
   * so the trap RIP points at the 0x90 and the int3 is at RIP-1. */
  unsigned char bytes[2] = {0, 0};
  struct iovec local = { .iov_base = bytes, .iov_len = 2 };
  struct iovec remote = { .iov_base = (void *)(regs.rip - 1), .iov_len = 2 };
  if (regs.rip < 2 || process_vm_readv(pid, &local, 1, &remote, 1, 0) != 2 ||
      bytes[0] != 0xcc || bytes[1] != 0x90) {
    /* Not our int3: deliver the signal unchanged. */
    ptrace(PTRACE_CONT, pid, 0, SIGTRAP);
    return;
  }
  unsigned a = (unsigned)regs.rax, b = (unsigned)regs.rbx;
  unsigned c = (unsigned)regs.rcx, d = (unsigned)regs.rdx;
  dbg("SIGTRAP pid=%d rip=%llx leaf=%u", pid, (unsigned long long)regs.rip, a);
  cpuid_emulate_regs(a, c, &a, &b, &c, &d);
  regs.rax = a;
  regs.rbx = b;
  regs.rcx = c;
  regs.rdx = d;
  regs.rip += 1; /* back to the int3 address, then past the 2-byte patch */
  ptrace(PTRACE_SETREGS, pid, 0, &regs);
  ptrace(PTRACE_CONT, pid, 0, 0);
}

/* ------------------------------------------------------------------ */
/* Remote memory helpers                                               */
/* ------------------------------------------------------------------ */

static ssize_t read_remote(pid_t pid, unsigned long addr, void *buf, size_t len) {
  struct iovec local = { .iov_base = buf, .iov_len = len };
  struct iovec remote = { .iov_base = (void *)addr, .iov_len = len };
  return process_vm_readv(pid, &local, 1, &remote, 1, 0);
}

static ssize_t write_remote(pid_t pid, unsigned long addr, const void *buf, size_t len) {
  struct iovec local = { .iov_base = (void *)buf, .iov_len = len };
  struct iovec remote = { .iov_base = (void *)addr, .iov_len = len };
  return process_vm_writev(pid, &local, 1, &remote, 1, 0);
}

static int notif_id_valid(unsigned long long id) {
  __u64 check = id;
  return ioctl(g_listener, SECCOMP_IOCTL_NOTIF_ID_VALID, &check) == 0;
}

static int target_getfd(pid_t pid, int fd) {
  long pfd = syscall(SYS_pidfd_open, pid, 0);
  if (pfd < 0) return -1;
  int dup = (int)syscall(SYS_pidfd_getfd, pfd, fd, 0);
  close(pfd);
  return dup;
}

/* ------------------------------------------------------------------ */
/* Spoofed syscall answers                                             */
/* ------------------------------------------------------------------ */

static void fill_statfs(void *buf, size_t len) {
  struct statfs s;
  memset(&s, 0, sizeof(s));
  /* Mirror the shim's statfs spoofing values. */
  const char *kb = env_val("SANDBOX_SPOOF_DISK_TOTAL_KB");
  if (!kb) return;
  unsigned long long total_kb = strtoull(kb, NULL, 10);
  if (total_kb < 1024) return;
  unsigned long long blocks = total_kb / 4;
  s.f_type = 0xEF53; /* EXT4_SUPER_MAGIC */
  const char *fs_type = env_val("SANDBOX_SPOOF_FS_TYPE");
  if (fs_type && strcmp(fs_type, "ntfs") == 0) s.f_type = 0x5346544e; /* NTFS_SUPER_MAGIC */
  s.f_bsize = 4096;
  s.f_blocks = (fsblkcnt_t)blocks;
  s.f_bfree = (fsblkcnt_t)(blocks * 38 / 100);
  s.f_bavail = s.f_bfree;
  s.f_files = (fsfilcnt_t)(blocks / 16);
  s.f_ffree = (fsfilcnt_t)(s.f_files * 85 / 100);
  s.f_namelen = 255;
  size_t copy = len < sizeof(s) ? len : sizeof(s);
  memcpy(buf, &s, copy);
}

static void handle_statfs(pid_t pid, const struct seccomp_notif *req, int is_fstatfs) {
  char *sbuf = malloc(256);
  if (!sbuf) goto fail;
  if (is_fstatfs) {
    int fd = (int)req->data.args[0];
    int dup = target_getfd(pid, fd);
    if (dup < 0) goto fail;
    if (fstatfs(dup, (struct statfs *)sbuf) != 0) { close(dup); goto fail; }
    close(dup);
  } else {
    char path[4096];
    ssize_t n = read_remote(pid, req->data.args[0], path, sizeof(path) - 1);
    if (n <= 0) goto fail;
    path[sizeof(path) - 1] = '\0';
    if (statfs(path, (struct statfs *)sbuf) != 0) {
      /* Preserve the real error for the target. */
      struct seccomp_notif_resp resp;
      memset(&resp, 0, sizeof(resp));
      resp.id = req->id;
      resp.error = -errno;
      ioctl(g_listener, SECCOMP_IOCTL_NOTIF_SEND, &resp);
      free(sbuf);
      return;
    }
  }
  fill_statfs(sbuf, 256);
  if (notif_id_valid(req->id) && write_remote(pid, req->data.args[1], sbuf, 256) > 0) {
    struct seccomp_notif_resp resp;
    memset(&resp, 0, sizeof(resp));
    resp.id = req->id;
    resp.val = 0;
    ioctl(g_listener, SECCOMP_IOCTL_NOTIF_SEND, &resp);
    free(sbuf);
    return;
  }
fail:
  free(sbuf);
  /* Cannot handle: let the kernel run the real syscall. */
  struct seccomp_notif_resp resp;
  memset(&resp, 0, sizeof(resp));
  resp.id = req->id;
  resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
  ioctl(g_listener, SECCOMP_IOCTL_NOTIF_SEND, &resp);
}

static void handle_uname(pid_t pid, const struct seccomp_notif *req) {
  struct utsname u;
  if (uname(&u) != 0) goto fail;
  if (env_on("SANDBOX_SPOOF_UNAME")) {
    const char *v;
    if ((v = env_val("SANDBOX_SPOOF_SYSNAME"))) snprintf(u.sysname, sizeof(u.sysname), "%s", v);
    if ((v = env_val("SANDBOX_SPOOF_RELEASE"))) snprintf(u.release, sizeof(u.release), "%s", v);
    if ((v = env_val("SANDBOX_SPOOF_VERSION"))) snprintf(u.version, sizeof(u.version), "%s", v);
    if ((v = env_val("SANDBOX_SPOOF_MACHINE"))) snprintf(u.machine, sizeof(u.machine), "%s", v);
    if ((v = env_val("SANDBOX_SPOOF_NODENAME"))) snprintf(u.nodename, sizeof(u.nodename), "%s", v);
  }
  {
    int valid = notif_id_valid(req->id);
    ssize_t wr = valid ? write_remote(pid, req->data.args[0], &u, sizeof(u)) : -1;
    dbg("uname: valid=%d write=%zd errno=%d", valid, wr, wr < 0 ? errno : 0);
    if (wr > 0) {
      struct seccomp_notif_resp resp;
      memset(&resp, 0, sizeof(resp));
      resp.id = req->id;
      resp.val = 0;
      ioctl(g_listener, SECCOMP_IOCTL_NOTIF_SEND, &resp);
      return;
    }
  }
fail:
  struct seccomp_notif_resp resp;
  memset(&resp, 0, sizeof(resp));
  resp.id = req->id;
  resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
  ioctl(g_listener, SECCOMP_IOCTL_NOTIF_SEND, &resp);
}

static void handle_sysinfo(pid_t pid, const struct seccomp_notif *req) {
  struct sysinfo s;
  memset(&s, 0, sizeof(s));
  if (syscall(SYS_sysinfo, &s) != 0) goto fail;
  if (env_on("SANDBOX_SPOOF_SYSINFO")) {
    const char *kb = env_val("SANDBOX_SPOOF_TOTALRAM_KB");
    if (kb) {
      unsigned long long bytes = strtoull(kb, NULL, 10) * 1024ULL;
      s.totalram = (unsigned long)bytes;
      s.freeram = (unsigned long)(bytes * 38 / 100);
      s.sharedram = (unsigned long)(bytes * 2 / 100);
      s.bufferram = (unsigned long)(bytes * 15 / 100);
    }
    const char *skb = env_val("SANDBOX_SPOOF_TOTALSWAP_KB");
    if (skb) {
      unsigned long long bytes = strtoull(skb, NULL, 10) * 1024ULL;
      s.totalswap = (unsigned long)bytes;
      s.freeswap = (unsigned long)bytes;
    }
    s.procs = 420;
  }
  if (notif_id_valid(req->id) && write_remote(pid, req->data.args[0], &s, sizeof(s)) > 0) {
    struct seccomp_notif_resp resp;
    memset(&resp, 0, sizeof(resp));
    resp.id = req->id;
    resp.val = 0;
    ioctl(g_listener, SECCOMP_IOCTL_NOTIF_SEND, &resp);
    return;
  }
fail:
  struct seccomp_notif_resp resp;
  memset(&resp, 0, sizeof(resp));
  resp.id = req->id;
  resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
  ioctl(g_listener, SECCOMP_IOCTL_NOTIF_SEND, &resp);
}

static void handle_setaffinity(pid_t pid, const struct seccomp_notif *req) {
  size_t size = (size_t)req->data.args[1];
  unsigned long maskp = req->data.args[2];
  const char *v = env_on("SANDBOX_SPOOF_CPUID") ? env_val("SANDBOX_SPOOF_NPROCS") : NULL;
  int n = v ? atoi(v) : 0;
  if (n < 1 || n > 4096 || size == 0 || size > 1024 || !maskp) {
    goto fail;
  }
  unsigned char *mask = calloc(1, size);
  if (!mask) goto fail;
  for (int i = 0; i < n && (size_t)(i / 8) < size; i++) mask[i / 8] |= (unsigned char)(1u << (i % 8));
  if (notif_id_valid(req->id) && write_remote(pid, maskp, mask, size) > 0) {
    struct seccomp_notif_resp resp;
    memset(&resp, 0, sizeof(resp));
    resp.id = req->id;
    resp.val = size; /* kernel returns the bytes copied */
    ioctl(g_listener, SECCOMP_IOCTL_NOTIF_SEND, &resp);
    free(mask);
    return;
  }
  free(mask);
fail:
  struct seccomp_notif_resp resp;
  memset(&resp, 0, sizeof(resp));
  resp.id = req->id;
  resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
  ioctl(g_listener, SECCOMP_IOCTL_NOTIF_SEND, &resp);
}

/* ------------------------------------------------------------------ */
/* open redirection                                                    */
/* ------------------------------------------------------------------ */

static void respond_continue(const struct seccomp_notif *req) {
  struct seccomp_notif_resp resp;
  memset(&resp, 0, sizeof(resp));
  resp.id = req->id;
  resp.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
  ioctl(g_listener, SECCOMP_IOCTL_NOTIF_SEND, &resp);
}

static unsigned ffd_reopen(const char *repl);

static void handle_open(pid_t pid, const struct seccomp_notif *req, int is_openat2) {
  unsigned long dirfd_arg = is_openat2 ? req->data.args[0] : (req->data.nr == SYS_open ? 0 : req->data.args[0]);
  unsigned long pathp = is_openat2 ? req->data.args[1] : (req->data.nr == SYS_open ? req->data.args[0] : req->data.args[1]);
  unsigned long flags = is_openat2 ? req->data.args[2] /* open_how *; flags inside, but redirect only needs R/W intent */
                                   : (req->data.nr == SYS_open ? req->data.args[1] : req->data.args[2]);

  char path[4096];
  ssize_t n = read_remote(pid, pathp, path, sizeof(path) - 1);
  dbg("open pid=%d nr=%ld pathp=%lx read=%zd errno=%d", pid, req->data.nr, pathp, n, n < 0 ? errno : 0);
  if (n <= 0) return respond_continue(req);
  path[sizeof(path) - 1] = '\0';

  char resolved[4608];
  if (path[0] == '/') {
    snprintf(resolved, sizeof(resolved), "%s", path);
  } else {
    /* Resolve relative opens: cwd (AT_FDCWD or open dirfd). */
    char target[64];
    if (dirfd_arg == (unsigned long)-100 /* AT_FDCWD */) {
      snprintf(target, sizeof(target), "/proc/%d/cwd", pid);
    } else {
      int dup = target_getfd(pid, (int)dirfd_arg);
      if (dup < 0) return respond_continue(req);
      char link[4096];
      char selflink[64];
      snprintf(selflink, sizeof(selflink), "/proc/self/fd/%d", dup);
      ssize_t l = readlink(selflink, link, sizeof(link) - 1);
      close(dup);
      if (l <= 0) return respond_continue(req);
      link[l] = '\0';
      snprintf(target, sizeof(target), "%s", link);
    }
    char cwdbuf[4096];
    ssize_t l = readlink(target, cwdbuf, sizeof(cwdbuf) - 1);
    if (l <= 0) return respond_continue(req);
    cwdbuf[l] = '\0';
    snprintf(resolved, sizeof(resolved), "%s/%s", cwdbuf, path);
  }

  const struct Redirect *red = match_redirect(resolved);
  dbg("open resolved=%s red=%p flags=%lx", resolved, (const void *)red, flags);
  if (!red) return respond_continue(req);
  /* Writes go to the real file; redirect read-only intents only. */
  if ((flags & 0x3 /* O_ACCMODE */) != O_RDONLY) return respond_continue(req);

  int ffd = open(red->repl, O_RDONLY | O_CLOEXEC);
  dbg("open repl=%s fd=%d errno=%d", red->repl, ffd, ffd < 0 ? errno : 0);
  if (ffd < 0) return respond_continue(req);

  /* Deliver the fd and complete the notification atomically (SENV kernel),
   * falling back to ADDFD + SEND for older kernels. */
  struct seccomp_notif_addfd ad;
  memset(&ad, 0, sizeof(ad));
  ad.id = req->id;
  ad.flags = SECCOMP_ADDFD_FLAG_SEND;
  ad.srcfd = (unsigned)ffd;
  int newfd = (int)ioctl(g_listener, SECCOMP_IOCTL_NOTIF_ADDFD, &ad);
  close(ffd);
  dbg("ADDFD %s -> %d (errno=%d)", red->repl, newfd, newfd < 0 ? errno : 0);
  if (newfd >= 0) return;
  if (errno == EAGAIN || errno == EBUSY) {
    /* Notification already gone (target died) — nothing to answer. */
    return;
  }
  memset(&ad, 0, sizeof(ad));
  ad.id = req->id;
  ad.srcfd = (unsigned)ffd_reopen(red->repl);
  if (ad.srcfd != 0xffffffffu) {
    int installed = (int)ioctl(g_listener, SECCOMP_IOCTL_NOTIF_ADDFD, &ad);
    close((int)ad.srcfd);
    if (installed >= 0) {
      struct seccomp_notif_resp resp;
      memset(&resp, 0, sizeof(resp));
      resp.id = req->id;
      resp.val = installed;
      ioctl(g_listener, SECCOMP_IOCTL_NOTIF_SEND, &resp);
      return;
    }
  }
  respond_continue(req);
}

static unsigned ffd_reopen(const char *repl) {

  int fd = open(repl, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return 0xffffffffu;
  return (unsigned)fd;
}

static void handle_notification(const struct seccomp_notif *req) {
  switch (req->data.nr) {
    case SYS_open:
    case SYS_openat:
    case SYS_openat2:
      handle_open(req->pid, req, req->data.nr == SYS_openat2);
      return;
    case SYS_uname:
      handle_uname(req->pid, req);
      return;
    case SYS_sysinfo:
      handle_sysinfo(req->pid, req);
      return;
    case SYS_statfs:
      handle_statfs(req->pid, req, 0);
      return;
    case SYS_fstatfs:
      handle_statfs(req->pid, req, 1);
      return;
    case SYS_sched_getaffinity:
      handle_setaffinity(req->pid, req);
      return;
    default:
      respond_continue(req);
  }
}

/* ------------------------------------------------------------------ */
/* ptrace loop                                                         */
/* ------------------------------------------------------------------ */

struct Tracee {
  pid_t pid;
  int options_set;
  struct Tracee *next;
};
static struct Tracee *g_tracees = NULL;

static struct Tracee *tracee_get(pid_t pid) {
  for (struct Tracee *t = g_tracees; t; t = t->next) {
    if (t->pid == pid) return t;
  }
  struct Tracee *t = calloc(1, sizeof(*t));
  if (!t) return NULL;
  t->pid = pid;
  t->next = g_tracees;
  g_tracees = t;
  return t;
}

static void tracee_del(pid_t pid) {
  struct Tracee **pp = &g_tracees;
  while (*pp) {
    if ((*pp)->pid == pid) {
      struct Tracee *dead = *pp;
      *pp = dead->next;
      free(dead);
      return;
    }
    pp = &(*pp)->next;
  }
}

static int is_exec_stop(int status) {
  return WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP && (status >> 16) == PTRACE_EVENT_EXEC;
}

static int is_fork_stop(int status) {
  return WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP &&
         ((status >> 16) == PTRACE_EVENT_FORK || (status >> 16) == PTRACE_EVENT_VFORK ||
          (status >> 16) == PTRACE_EVENT_CLONE);
}

static void ensure_options(pid_t pid) {
  struct Tracee *t = tracee_get(pid);
  if (!t || t->options_set) return;
  ptrace(PTRACE_SETOPTIONS, pid, 0,
         (void *)(PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC |
                  PTRACE_O_EXITKILL));
  t->options_set = 1;
}

int main(int argc, char **argv) {
  const char *killswitch = env_val("SANDBOX_SECCOMP_NOTIF");
  if (killswitch && strcmp(killswitch, "0") == 0) {
    if (argc < 2) return 2;
    execvp(argv[1], argv + 1);
    return 127;
  }
  int i = 1;
  for (; i < argc; i++) {
    if (strcmp(argv[i], "--") == 0) { i++; break; }
    if (strcmp(argv[i], "--redirect") == 0) {
      if (i + 1 >= argc) return 2;
      if (add_redirect(argv[++i]) != 0) {
        fprintf(stderr, "sandbox-seccomp-run: invalid --redirect spec\n");
        return 2;
      }
      continue;
    }
    if (strcmp(argv[i], "--uid") == 0) {
      if (i + 1 >= argc) return 2;
      g_drop_uid = strtol(argv[++i], NULL, 10);
      continue;
    }
    if (strcmp(argv[i], "--gid") == 0) {
      if (i + 1 >= argc) return 2;
      g_drop_gid = strtol(argv[++i], NULL, 10);
      continue;
    }
    if (strcmp(argv[i], "--mem-mb") == 0) {
      if (i + 1 >= argc) return 2;
      g_mem_mb = strtol(argv[++i], NULL, 10);
      continue;
    }
    if (strcmp(argv[i], "--redirect-map") == 0) {
      if (i + 1 >= argc) return 2;
      FILE *f = fopen(argv[++i], "r");
      if (!f) {
        fprintf(stderr, "sandbox-seccomp-run: cannot open redirect map\n");
        return 2;
      }
      char line[560];
      while (fgets(line, sizeof(line), f)) {
        size_t l = strlen(line);
        while (l > 0 && (line[l - 1] == '\n' || line[l - 1] == '\r')) line[--l] = '\0';
        if (line[0] && line[0] != '#') add_redirect(line);
      }
      fclose(f);
      continue;
    }
    break;
  }
  if (i >= argc) {
    fprintf(stderr, "usage: sandbox-seccomp-run [--redirect PATH=REPL]... -- COMMAND [ARGS...]\n");
    return 2;
  }
  g_debug = env_val("SANDBOX_SECCOMP_DEBUG") != NULL;
  fill_redirects_from_env();
  cpuid_load_env();
  tsc_load_env();

  int sock[2];
  if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sock) != 0) die("socketpair");

  pid_t pid = fork();
  if (pid < 0) die("fork");
  if (pid == 0) {
    close(sock[0]);
    if (g_drop_gid >= 0 && geteuid() == 0) {
      setgroups(0, NULL);
      if (setgid((gid_t)g_drop_gid) != 0) _exit(126);
    }
    if (g_drop_uid >= 0 && geteuid() == 0) {
      if (setuid((uid_t)g_drop_uid) != 0) _exit(126);
    }
    if (g_mem_mb > 0) {
      struct rlimit rl;
      rl.rlim_cur = rl.rlim_max = (rlim_t)g_mem_mb * 1024 * 1024;
      setrlimit(RLIMIT_AS, &rl);
    }
    if (g_drop_uid < 0 && geteuid() == 0) {
      /* No uid drop requested: still clear every capability so the target
       * keeps nothing from the supervisor's CAP_SYS_PTRACE. */
      struct __user_cap_header_struct hdr = { .version = _LINUX_CAPABILITY_VERSION_3, .pid = 0 };
      struct __user_cap_data_struct data[2] = {{0}, {0}};
      capset(&hdr, data);
    }
    /* The LD_PRELOAD shim is pointless for the static target and harmful
     * under ptrace (double CPUID patching + SIGTRAP interposition). */
    unsetenv("LD_PRELOAD");
    if (g_tsc_active && prctl(PR_SET_TSC, PR_TSC_SIGSEGV, 0, 0, 0) != 0) {
      dbg("PR_SET_TSC failed: %s", strerror(errno));
    }
    if (ptrace(PTRACE_TRACEME, 0, 0, 0) != 0) _exit(126);
    /* The supervisor writes into our memory (uname/statfs results, CPUID
     * patches) — keep the process inspectable after the credential drop. */
    prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(126);
    struct sock_filter filter[2 * NR_NOTIFY_MAX + 2];
    size_t idx = 0;
    filter[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
    for (size_t k = 0; k < (size_t)NR_NOTIFY_MAX; k++) {
      filter[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (unsigned)notify_nrs[k], 0, 1);
      filter[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);
    }
    filter[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    struct sock_fprog prog = { .len = (unsigned short)idx, .filter = filter };
    long lfd = syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &prog);
    if (lfd < 0) {
      fprintf(stderr, "sandbox-seccomp-run: seccomp install failed: %s\n", strerror(errno));
      _exit(126);
    }
    /* Listener must not leak into the target. */
    fcntl((int)lfd, F_SETFD, FD_CLOEXEC);
    struct msghdr msg;
    struct iovec iov;
    char ch = 'L';
    char cmsgbuf[CMSG_SPACE(sizeof(int))];
    memset(&msg, 0, sizeof(msg));
    iov.iov_base = &ch;
    iov.iov_len = 1;
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsgbuf;
    msg.msg_controllen = sizeof(cmsgbuf);
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &lfd, sizeof(int));
    msg.msg_controllen = CMSG_SPACE(sizeof(int));
    if (sendmsg(sock[1], &msg, 0) != 1) _exit(126);
    execvp(argv[i], argv + i);
    _exit(127);
  }
  close(sock[1]);
  g_child = pid;

  /* Receive the seccomp listener fd. */
  struct msghdr msg;
  struct iovec iov;
  char ch;
  char cmsgbuf[CMSG_SPACE(sizeof(int))];
  memset(&msg, 0, sizeof(msg));
  iov.iov_base = &ch;
  iov.iov_len = 1;
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;
  msg.msg_control = cmsgbuf;
  msg.msg_controllen = sizeof(cmsgbuf);
  ssize_t rn;
  do { rn = recvmsg(sock[0], &msg, 0); } while (rn < 0 && errno == EINTR);
  if (rn != 1) {
    /* Child failed before installing the filter — propagate its exit code. */
    int st = 0;
    waitpid(pid, &st, 0);
    return WIFEXITED(st) ? WEXITSTATUS(st) : 126;
  }
  close(sock[0]);
  for (struct cmsghdr *c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
    if (c->cmsg_level == SOL_SOCKET && c->cmsg_type == SCM_RIGHTS) {
      memcpy(&g_listener, CMSG_DATA(c), sizeof(int));
      fcntl(g_listener, F_SETFD, FD_CLOEXEC);
    }
  }
  if (g_listener < 0) die("no listener");

  /* Wait for the exec stop, then patch CPUID and run. */
  int status = 0;
  if (waitpid(pid, &status, 0) < 0) die("waitpid");
  ensure_options(pid);
  if (WIFEXITED(status)) return WEXITSTATUS(status);
  if (WIFSIGNALED(status)) { raise(WTERMSIG(status)); return 128 + WTERMSIG(status); }
  if (is_exec_stop(status) || WSTOPSIG(status) == SIGTRAP) {
    patch_cpuid(pid);
    ptrace(PTRACE_CONT, pid, 0, 0);
  } else {
    ptrace(PTRACE_CONT, pid, 0, (void *)(long)WSTOPSIG(status));
  }

  int exit_code = -1;
  int exit_sig = 0;
  for (;;) {
    /* Drain ptrace stops (any tracee). */
    int drained;
    do {
      drained = 0;
      int st = 0;
      pid_t t = waitpid(-1, &st, WNOHANG | __WALL);
      if (t <= 0) break;
      drained = 1;
      if (WIFEXITED(st) || WIFSIGNALED(st)) {
        tracee_del(t);
        if (t == g_child) {
          if (WIFEXITED(st)) exit_code = WEXITSTATUS(st);
          else { exit_sig = WTERMSIG(st); exit_code = 128 + exit_sig; }
        }
        continue;
      }
      ensure_options(t);
      if (is_exec_stop(st)) {
        patch_cpuid(t);
        ptrace(PTRACE_CONT, t, 0, 0);
      } else if (is_fork_stop(st)) {
        pid_t npid = 0;
        ptrace(PTRACE_GETEVENTMSG, t, 0, &npid);
        if (npid > 0) tracee_get(npid);
        ptrace(PTRACE_CONT, t, 0, 0);
        if (npid > 0) ptrace(PTRACE_CONT, npid, 0, 0);
      } else if (WSTOPSIG(st) == SIGTRAP) {
        emulate_cpuid_stop(t);
      } else if (WSTOPSIG(st) == SIGSEGV) {
        emulate_rdtsc_stop(t);
      } else {
        ptrace(PTRACE_CONT, t, 0, (void *)(long)WSTOPSIG(st));
      }
    } while (drained);

    if (exit_code >= 0) break;

    /* Serve seccomp notifications while the target runs. */
    struct pollfd pfd = { .fd = g_listener, .events = POLLIN };
    /* Do not sleep between ptrace stops: vDSO clock_gettime retries its
     * rdtscp/seq loop if the vvar sequence changes while we are stopped. */
    int pr = poll(&pfd, 1, 0);
    if (pr > 0 && (pfd.revents & POLLIN)) {
      struct seccomp_notif req;
      memset(&req, 0, sizeof(req));
      if (ioctl(g_listener, SECCOMP_IOCTL_NOTIF_RECV, &req) == 0) {
        handle_notification(&req);
      } else if (errno == ENOENT) {
        continue;
      } else if (errno == EINTR) {
        continue;
      } else {
        /* Listener closed (all tracees gone) — the next waitpid finishes us. */
      }
    }
  }

  if (exit_sig > 0) {
    signal(exit_sig, SIG_DFL);
    raise(exit_sig);
  }
  return exit_code >= 0 ? exit_code : 0;
}
