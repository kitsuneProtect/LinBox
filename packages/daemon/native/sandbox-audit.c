#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <ifaddrs.h>
#include <limits.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <mntent.h>
#include <netdb.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <net/if_arp.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>

extern char **environ;
static __thread int in_hook = 0;
#ifndef PR_SET_TSC
#define PR_SET_TSC 26
#endif
#ifndef PR_TSC_ENABLE
#define PR_TSC_ENABLE 1
#endif
#ifndef PR_TSC_SIGSEGV
#define PR_TSC_SIGSEGV 2
#endif
static int tsc_active = 0;

static int raw_open(const char *path, int flags, mode_t mode) {
    return (int)syscall(SYS_openat, AT_FDCWD, path, flags, mode);
}

static ssize_t raw_read(int fd, void *buf, size_t count) {
    return syscall(SYS_read, fd, buf, count);
}

static int raw_write(int fd, const void *buf, size_t count) {
    return (int)syscall(SYS_write, fd, buf, count);
}

static int raw_close(int fd) {
    return (int)syscall(SYS_close, fd);
}

/* ------------------------------------------------------------------ */
/* Spoofing (SANDBOX_SPOOF_*)                                          */
/* ------------------------------------------------------------------ */

static int env_on(const char *name) {
    const char *v = getenv(name);
    return v && v[0] == '1';
}

/* Redirect /proc/mounts, /proc/self/mounts and /proc/self/mountinfo to the
 * generated spoof files bind-mounted under /tmp. */
static const char *spoof_redirect_path(const char *pathname) {
    if (!pathname || pathname[0] != '/') return pathname;
    static __thread char spoof_root_buf[PATH_MAX];
    const char *sroot = getenv("SANDBOX_SPOOF_ROOT");
    if (sroot && sroot[0]) {
        const char *rest = NULL;
        if (strncmp(pathname, "/proc/asound", 12) == 0 &&
            (pathname[12] == '\0' || pathname[12] == '/')) {
            rest = pathname + 12;
        } else if (strncmp(pathname, "/sys/class/sound", 16) == 0 &&
                   (pathname[16] == '\0' || pathname[16] == '/')) {
            rest = pathname + 16;
        }
        if (rest) {
            snprintf(spoof_root_buf, sizeof(spoof_root_buf), "%s%s", sroot, pathname);
            return spoof_root_buf;
        }
    }
    const char *gpu_dev = getenv("SANDBOX_SPOOF_GPU_DEVICE");
    if (gpu_dev && gpu_dev[0] &&
        (strcmp(pathname, "/dev/dri/renderD128") == 0 || strcmp(pathname, "/dev/dri/card0") == 0)) {
        return gpu_dev;
    }
    const char *mounts = getenv("SANDBOX_SPOOF_MOUNTS");
    if (mounts && mounts[0] && (strcmp(pathname, "/proc/mounts") == 0 ||
        strcmp(pathname, "/proc/self/mounts") == 0 || strcmp(pathname, "/etc/mtab") == 0)) {
        return mounts;
    }
    const char *mountinfo = getenv("SANDBOX_SPOOF_MOUNTINFO");
    if (mountinfo && mountinfo[0] && strcmp(pathname, "/proc/self/mountinfo") == 0) {
        return mountinfo;
    }
    return pathname;
}

static int spoof_is_root_path(const char *path) {
    if (!path) return 0;
    if (strcmp(path, "/") == 0) return 1;
    static const char *skip[] = { "/proc", "/sys", "/dev", "/run", "/tmp", NULL };
    for (int i = 0; skip[i]; i++) {
        size_t n = strlen(skip[i]);
        if (strncmp(path, skip[i], n) == 0 && (path[n] == '/' || path[n] == '\0')) return 0;
    }
    return 1;
}

static void spoof_fill_statfs(struct statfs *buf) {
    if (!buf) return;
    const char *kb = getenv("SANDBOX_SPOOF_DISK_TOTAL_KB");
    if (!kb || !kb[0]) return;
    unsigned long long total_kb = strtoull(kb, NULL, 10);
    if (total_kb < 1024) return;
    unsigned long long blocks = total_kb / 4;
    buf->f_type = 0xEF53; /* EXT4_SUPER_MAGIC */
    const char *fs_type = getenv("SANDBOX_SPOOF_FS_TYPE");
    if (fs_type && strcmp(fs_type, "ntfs") == 0) buf->f_type = 0x5346544e; /* NTFS_SUPER_MAGIC */
    buf->f_bsize = 4096;
    buf->f_blocks = (fsblkcnt_t)blocks;
    buf->f_bfree = (fsblkcnt_t)(blocks * 38 / 100);
    buf->f_bavail = buf->f_bfree;
    buf->f_files = (fsfilcnt_t)(blocks / 16);
    buf->f_ffree = (fsfilcnt_t)(buf->f_files * 85 / 100);
    buf->f_namelen = 255;
}

int statfs(const char *path, struct statfs *buf) {
    static int (*real_statfs)(const char *, struct statfs *) = NULL;
    if (!real_statfs) real_statfs = (int (*)(const char *, struct statfs *))dlsym(RTLD_NEXT, "statfs");
    if (!real_statfs) { errno = ENOSYS; return -1; }
    int rc = real_statfs(path, buf);
    if (rc == 0 && env_on("SANDBOX_SPOOF_STATFS") && spoof_is_root_path(path)) spoof_fill_statfs(buf);
    return rc;
}

int statfs64(const char *path, struct statfs64 *buf) {
    return statfs(path, (struct statfs *)buf);
}

int statvfs(const char *path, struct statvfs *buf) {
    static int (*real_statvfs)(const char *, struct statvfs *) = NULL;
    if (!real_statvfs) real_statvfs = (int (*)(const char *, struct statvfs *))dlsym(RTLD_NEXT, "statvfs");
    if (!real_statvfs) { errno = ENOSYS; return -1; }
    int rc = real_statvfs(path, buf);
    if (rc == 0 && env_on("SANDBOX_SPOOF_STATFS") && spoof_is_root_path(path)) {
        struct statfs tmp;
        memset(&tmp, 0, sizeof(tmp));
        tmp.f_bsize = 4096;
        spoof_fill_statfs(&tmp);
        buf->f_bsize = 4096;
        buf->f_frsize = 4096;
        buf->f_blocks = tmp.f_blocks;
        buf->f_bfree = tmp.f_bfree;
        buf->f_bavail = tmp.f_bavail;
        buf->f_files = tmp.f_files;
        buf->f_ffree = tmp.f_ffree;
        buf->f_favail = tmp.f_ffree;
        buf->f_namemax = 255;
    }
    return rc;
}

int statvfs64(const char *path, struct statvfs64 *buf) {
    return statvfs(path, (struct statvfs *)buf);
}

FILE *setmntent(const char *filename, const char *type) {
    static FILE *(*real_setmntent)(const char *, const char *) = NULL;
    if (!real_setmntent) real_setmntent = (FILE *(*)(const char *, const char *))dlsym(RTLD_NEXT, "setmntent");
    if (!real_setmntent) { errno = ENOSYS; return NULL; }
    return real_setmntent(spoof_redirect_path(filename), type);
}

int uname(struct utsname *buf) {
    static int (*real_uname)(struct utsname *) = NULL;
    if (!real_uname) real_uname = (int (*)(struct utsname *))dlsym(RTLD_NEXT, "uname");
    if (!real_uname) { errno = ENOSYS; return -1; }
    int rc = real_uname(buf);
    if (rc == 0 && env_on("SANDBOX_SPOOF_UNAME") && buf) {
        const char *v;
        if ((v = getenv("SANDBOX_SPOOF_SYSNAME")) && v[0]) snprintf(buf->sysname, sizeof(buf->sysname), "%s", v);
        if ((v = getenv("SANDBOX_SPOOF_RELEASE")) && v[0]) snprintf(buf->release, sizeof(buf->release), "%s", v);
        if ((v = getenv("SANDBOX_SPOOF_VERSION")) && v[0]) snprintf(buf->version, sizeof(buf->version), "%s", v);
        if ((v = getenv("SANDBOX_SPOOF_MACHINE")) && v[0]) snprintf(buf->machine, sizeof(buf->machine), "%s", v);
        if ((v = getenv("SANDBOX_SPOOF_NODENAME")) && v[0]) snprintf(buf->nodename, sizeof(buf->nodename), "%s", v);
    }
    return rc;
}

int sysinfo(struct sysinfo *info) {
    static int (*real_sysinfo)(struct sysinfo *) = NULL;
    if (!real_sysinfo) real_sysinfo = (int (*)(struct sysinfo *))dlsym(RTLD_NEXT, "sysinfo");
    if (!real_sysinfo) { errno = ENOSYS; return -1; }
    int rc = real_sysinfo(info);
    if (rc == 0 && env_on("SANDBOX_SPOOF_SYSINFO") && info) {
        const char *kb = getenv("SANDBOX_SPOOF_TOTALRAM_KB");
        if (kb && kb[0]) {
            unsigned long long bytes = strtoull(kb, NULL, 10) * 1024ULL;
            info->totalram = (unsigned long)bytes;
            info->freeram = (unsigned long)(bytes * 38 / 100);
            info->sharedram = (unsigned long)(bytes * 2 / 100);
            info->bufferram = (unsigned long)(bytes * 15 / 100);
        }
        const char *skb = getenv("SANDBOX_SPOOF_TOTALSWAP_KB");
        if (skb && skb[0]) {
            unsigned long long bytes = strtoull(skb, NULL, 10) * 1024ULL;
            info->totalswap = (unsigned long)bytes;
            info->freeswap = (unsigned long)bytes;
        }
        info->procs = 420;
    }
    return rc;
}

int get_nprocs(void) {
    static int (*real_get_nprocs)(void) = NULL;
    if (!real_get_nprocs) real_get_nprocs = (int (*)(void))dlsym(RTLD_NEXT, "get_nprocs");
    if (env_on("SANDBOX_SPOOF_CPUID")) {
        const char *v = getenv("SANDBOX_SPOOF_NPROCS");
        if (v && v[0]) return atoi(v);
    }
    return real_get_nprocs ? real_get_nprocs() : 1;
}

int get_nprocs_conf(void) {
    return get_nprocs();
}

int sched_getaffinity(pid_t pid, size_t cpusetsize, cpu_set_t *mask) {
    static int (*real_sched_getaffinity)(pid_t, size_t, cpu_set_t *) = NULL;
    if (!real_sched_getaffinity) real_sched_getaffinity = (int (*)(pid_t, size_t, cpu_set_t *))dlsym(RTLD_NEXT, "sched_getaffinity");
    if (!real_sched_getaffinity) { errno = ENOSYS; return -1; }
    const char *v = getenv("SANDBOX_SPOOF_NPROCS");
    if (env_on("SANDBOX_SPOOF_CPUID") && v && v[0] && cpusetsize > 0) {
        int n = atoi(v);
        if (n < 1) n = 1;
        if (n > CPU_SETSIZE) n = CPU_SETSIZE;
        if (mask) {
            memset(mask, 0, cpusetsize);
            for (int i = 0; i < n; i++) CPU_SET(i, mask);
        }
        return 0;
    }
    return real_sched_getaffinity(pid, cpusetsize, mask);
}

static void read_proc_comm(pid_t pid, char *out, size_t outsz) {
    char p[64];
    snprintf(p, sizeof(p), "/proc/%d/comm", (int)pid);
    int fd = raw_open(p, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) {
        snprintf(out, outsz, "?");
        return;
    }
    ssize_t n = raw_read(fd, out, outsz - 1);
    raw_close(fd);
    if (n <= 0) {
        snprintf(out, outsz, "?");
        return;
    }
    out[n] = '\0';
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r')) out[--n] = '\0';
}

static void json_escape(const char *in, char *out, size_t outsz) {
    size_t j = 0;
    if (!in) in = "";
    for (size_t i = 0; in[i] && j + 2 < outsz; i++) {
        unsigned char c = (unsigned char)in[i];
        if (c == '"' || c == '\\') {
            if (j + 3 >= outsz) break;
            out[j++] = '\\';
            out[j++] = (char)c;
        } else if (c == '\n') {
            if (j + 3 >= outsz) break;
            out[j++] = '\\';
            out[j++] = 'n';
        } else if (c == '\r') {
            if (j + 3 >= outsz) break;
            out[j++] = '\\';
            out[j++] = 'r';
        } else if (c == '\t') {
            if (j + 3 >= outsz) break;
            out[j++] = '\\';
            out[j++] = 't';
        } else if (c < 0x20) {
            if (j + 7 >= outsz) break;
            j += (size_t)snprintf(out + j, outsz - j, "\\u%04x", c);
        } else {
            out[j++] = (char)c;
        }
    }
    out[j] = '\0';
}

static void resolve_path(int dirfd, const char *path, char *out, size_t outsz) {
    if (!path || !path[0]) {
        out[0] = '\0';
        return;
    }
    if (path[0] == '/') {
        snprintf(out, outsz, "%s", path);
        return;
    }
    char base[PATH_MAX];
    base[0] = '\0';
    if (dirfd == AT_FDCWD) {
        if (!getcwd(base, sizeof(base))) base[0] = '\0';
    } else {
        char fdpath[64];
        snprintf(fdpath, sizeof(fdpath), "/proc/self/fd/%d", dirfd);
        ssize_t n = readlink(fdpath, base, sizeof(base) - 1);
        if (n > 0) {
            base[n] = '\0';
        } else {
            base[0] = '\0';
        }
    }
    if (base[0]) {
        size_t len = strlen(base);
        if (len > 0 && base[len - 1] == '/') base[len - 1] = '\0';
        snprintf(out, outsz, "%s/%s", base, path);
    } else {
        snprintf(out, outsz, "%s", path);
    }
}

static int trace_enabled(void) {
    const char *v = getenv("SANDBOX_TRACE");
    return v && v[0] == '1';
}

static void write_log_line(
    const char *logpath,
    const char *op,
    const char *path,
    const char *oldpath,
    int flags,
    const char *extra) {
    if (!logpath || !logpath[0]) return;
    char comm[128], pcomm[128];
    pid_t pid = getpid();
    pid_t ppid = getppid();
    read_proc_comm(pid, comm, sizeof(comm));
    read_proc_comm(ppid, pcomm, sizeof(pcomm));

    char epath[PATH_MAX * 2];
    char eold[PATH_MAX * 2];
    char ecomm[256];
    char epcomm[256];
    json_escape(path ? path : "", epath, sizeof(epath));
    json_escape(oldpath ? oldpath : "", eold, sizeof(eold));
    json_escape(comm, ecomm, sizeof(ecomm));
    json_escape(pcomm, epcomm, sizeof(epcomm));

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    long long ms = (long long)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;

    char line[PATH_MAX * 4 + 1024];
    int n = snprintf(
        line, sizeof(line),
        "{\"ts\":%lld,\"pid\":%d,\"ppid\":%d,\"comm\":\"%s\",\"pcomm\":\"%s\",\"op\":\"%s\",\"path\":\"%s\",\"old\":\"%s\",\"flags\":%d%s}\n",
        ms, (int)pid, (int)ppid, ecomm, epcomm, op, epath, eold, flags, extra ? extra : "");
    if (n > 0) {
        if ((size_t)n >= sizeof(line)) n = (int)sizeof(line) - 1;
        int fd = raw_open(logpath, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
        if (fd >= 0) {
            raw_write(fd, line, (size_t)n);
            raw_close(fd);
        }
    }
}

static void audit_log(const char *op, const char *path, const char *oldpath, int flags) {
    if (in_hook) return;
    in_hook = 1;
    write_log_line(getenv("SANDBOX_AUDIT_LOG"), op, path, oldpath, flags, NULL);
    in_hook = 0;
}

static void trace_log(const char *op, const char *path, const char *oldpath, int flags, const char *extra) {
    if (in_hook) return;
    if (!trace_enabled()) return;
    in_hook = 1;
    write_log_line(getenv("SANDBOX_TRACE_LOG"), op, path, oldpath, flags, extra);
    in_hook = 0;
}

static void format_sockaddr(const struct sockaddr *addr, socklen_t len, char *out, size_t outsz, const char **family) {
    if (!addr || len < (socklen_t)sizeof(sa_family_t)) {
        snprintf(out, outsz, "?");
        if (family) *family = "unknown";
        return;
    }
    if (addr->sa_family == AF_INET && len >= (socklen_t)sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)addr;
        char ip[INET_ADDRSTRLEN];
        if (!inet_ntop(AF_INET, &in->sin_addr, ip, sizeof(ip))) snprintf(ip, sizeof(ip), "?");
        snprintf(out, outsz, "%s:%u", ip, (unsigned)ntohs(in->sin_port));
        if (family) *family = "inet";
    } else if (addr->sa_family == AF_INET6 && len >= (socklen_t)sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)addr;
        char ip[INET6_ADDRSTRLEN];
        if (!inet_ntop(AF_INET6, &in6->sin6_addr, ip, sizeof(ip))) snprintf(ip, sizeof(ip), "?");
        snprintf(out, outsz, "[%s]:%u", ip, (unsigned)ntohs(in6->sin6_port));
        if (family) *family = "inet6";
    } else if (addr->sa_family == AF_UNIX) {
        const struct sockaddr_un *un = (const struct sockaddr_un *)addr;
        size_t max = len > (socklen_t)sizeof(*un) ? sizeof(*un) : (size_t)len;
        char name[sizeof(un->sun_path) + 1];
        size_t n = max > offsetof(struct sockaddr_un, sun_path) ? max - offsetof(struct sockaddr_un, sun_path) : 0;
        if (n >= sizeof(name)) n = sizeof(name) - 1;
        if (n > 0) memcpy(name, un->sun_path, n);
        name[n] = '\0';
        if (name[0] == '\0' && n > 1) {
            snprintf(out, outsz, "@%s", name + 1);
        } else {
            snprintf(out, outsz, "%s", name);
        }
        if (family) *family = "unix";
    } else {
        snprintf(out, outsz, "family=%d", (int)addr->sa_family);
        if (family) *family = "other";
    }
}


/* ---- CustomProcessCommandLine rules (LD_PRELOAD, dynamic binaries) ---- */
#define CMD_RULE_MAX 256
enum { CMD_ADD = 1, CMD_REMOVE = 2, CMD_REPLACE = 3, CMD_SET = 4, CMD_CLEAR = 5 };

typedef struct {
    char *exe;
    int action;
    int at_start;
    int if_empty;
    int if_not_empty;
    char *match;
    char *args;
    char *if_parent;
    char *skip_parent;
    char *if_arg;
    char *skip_arg;
} CmdRule;

static CmdRule cmd_rules[CMD_RULE_MAX];
static int cmd_rules_count = 0;
static int cmd_rules_loaded = 0;

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static char *hex_decode(const char *hex) {
    if (!hex) return strdup("");
    size_t len = strlen(hex);
    if (len % 2 != 0) return strdup("");
    char *out = malloc(len / 2 + 1);
    if (!out) return strdup("");
    for (size_t i = 0; i < len / 2; i++) {
        int hi = hex_val(hex[i * 2]);
        int lo = hex_val(hex[i * 2 + 1]);
        if (hi < 0 || lo < 0) {
            free(out);
            return strdup("");
        }
        out[i] = (char)((hi << 4) | lo);
    }
    out[len / 2] = '\0';
    return out;
}

static int split_tab(char *line, char **cols, int maxcols) {
    int n = 0;
    char *p = line;
    while (n < maxcols) {
        cols[n++] = p;
        char *tab = strchr(p, '\t');
        if (!tab) break;
        *tab = '\0';
        p = tab + 1;
    }
    return n;
}

static void load_cmdline_rules(void) {
    if (cmd_rules_loaded) return;
    cmd_rules_loaded = 1;
    const char *path = getenv("SANDBOX_CMDLINE_RULES");
    if (!path || !*path) return;
    int fd = raw_open(path, O_RDONLY | O_CLOEXEC, 0);
    if (fd < 0) return;
    size_t cap = 65536, len = 0;
    char *buf = malloc(cap);
    if (!buf) {
        raw_close(fd);
        return;
    }
    for (;;) {
        if (len + 4096 > cap) {
            cap *= 2;
            if (cap > 4 * 1024 * 1024) break;
            char *nb = realloc(buf, cap);
            if (!nb) break;
            buf = nb;
        }
        ssize_t n = raw_read(fd, buf + len, cap - len - 1);
        if (n <= 0) break;
        len += (size_t)n;
    }
    raw_close(fd);
    buf[len] = '\0';
    char *save = NULL;
    for (char *line = strtok_r(buf, "\n", &save); line && cmd_rules_count < CMD_RULE_MAX; line = strtok_r(NULL, "\n", &save)) {
        while (*line && (*line == '\r' || *line == ' ')) line++;
        if (!*line || *line == '#') continue;
        char *cols[12];
        int nc = split_tab(line, cols, 12);
        if (nc < 11) continue;
        CmdRule *r = &cmd_rules[cmd_rules_count];
        memset(r, 0, sizeof(*r));
        r->exe = hex_decode(cols[0]);
        if (!r->exe || !*r->exe) {
            free(r->exe);
            continue;
        }
        const char *act = cols[1];
        if (!strcmp(act, "add")) r->action = CMD_ADD;
        else if (!strcmp(act, "remove")) r->action = CMD_REMOVE;
        else if (!strcmp(act, "replace")) r->action = CMD_REPLACE;
        else if (!strcmp(act, "set")) r->action = CMD_SET;
        else if (!strcmp(act, "clear")) r->action = CMD_CLEAR;
        else { free(r->exe); continue; }
        r->at_start = !strcmp(cols[2], "start");
        int flags = atoi(cols[3]);
        r->if_empty = (flags & 1) != 0;
        r->if_not_empty = (flags & 2) != 0;
        r->match = hex_decode(cols[4]);
        r->args = hex_decode(cols[5]);
        r->if_parent = hex_decode(cols[6]);
        r->skip_parent = hex_decode(cols[7]);
        r->if_arg = hex_decode(cols[8]);
        r->skip_arg = hex_decode(cols[9]);
        /* cols[10] is order; TS already sorted the rules. */
        cmd_rules_count++;
    }
    free(buf);
}

static const char *path_basename(const char *path) {
    if (!path) return "";
    const char *slash = strrchr(path, '/');
    return slash ? slash + 1 : path;
}

static void get_parent_name(char *out, size_t outsz) {
    out[0] = '\0';
    char p[64];
    pid_t pp = getppid();
    snprintf(p, sizeof(p), "/proc/%d/exe", (int)pp);
    ssize_t n = readlink(p, out, outsz - 1);
    if (n > 0) {
        out[n] = '\0';
        const char *base = path_basename(out);
        if (base != out) memmove(out, base, strlen(base) + 1);
        return;
    }
    snprintf(p, sizeof(p), "/proc/%d/comm", (int)pp);
    int fd = raw_open(p, O_RDONLY | O_CLOEXEC, 0);
    if (fd >= 0) {
        ssize_t r = raw_read(fd, out, outsz - 1);
        raw_close(fd);
        if (r > 0) {
            out[r] = '\0';
            while (r > 0 && (out[r - 1] == '\n' || out[r - 1] == '\r')) out[--r] = '\0';
        }
    }
}

static char **argv_dup(char *const argv[], int *argc_out) {
    int argc = 0;
    if (argv) while (argv[argc]) argc++;
    char **out = calloc((size_t)argc + 1, sizeof(char *));
    if (!out) return NULL;
    for (int i = 0; i < argc; i++) out[i] = strdup(argv[i] ? argv[i] : "");
    out[argc] = NULL;
    *argc_out = argc;
    return out;
}

static void argv_free(char **argv) {
    if (!argv) return;
    for (int i = 0; argv[i]; i++) free(argv[i]);
    free(argv);
}

static int split_args(const char *s, char ***out) {
    char **arr = NULL;
    int count = 0, cap = 0;
    if (s) {
        const char *p = s;
        while (*p) {
            while (*p && isspace((unsigned char)*p)) p++;
            if (!*p) break;
            size_t tcap = 64, tlen = 0;
            char *tok = malloc(tcap);
            if (!tok) break;
            while (*p && !isspace((unsigned char)*p)) {
                char c = *p++;
                if (c == '\'' || c == '"') {
                    char q = c;
                    while (*p && *p != q) {
                        if (q == '"' && *p == '\\' && p[1]) p++;
                        if (tlen + 2 > tcap) {
                            tcap *= 2;
                            char *grown = realloc(tok, tcap);
                            if (!grown) { free(tok); tok = NULL; break; }
                            tok = grown;
                        }
                        tok[tlen++] = *p++;
                    }
                    if (*p == q) p++;
                } else if (c == '\\' && *p) {
                    if (tlen + 2 > tcap) {
                        tcap *= 2;
                        char *grown = realloc(tok, tcap);
                        if (!grown) { free(tok); tok = NULL; break; }
                        tok = grown;
                    }
                    tok[tlen++] = *p++;
                } else {
                    if (tlen + 2 > tcap) {
                        tcap *= 2;
                        char *grown = realloc(tok, tcap);
                        if (!grown) { free(tok); tok = NULL; break; }
                        tok = grown;
                    }
                    tok[tlen++] = c;
                }
            }
            if (!tok) break;
            tok[tlen] = '\0';
            if (count + 2 > cap) {
                cap = cap ? cap * 2 : 8;
                char **grown = realloc(arr, sizeof(char *) * (size_t)cap);
                if (!grown) { free(tok); break; }
                arr = grown;
            }
            arr[count++] = tok;
        }
    }
    if (!arr) arr = calloc(1, sizeof(char *));
    else arr[count] = NULL;
    *out = arr;
    return count;
}

static int rule_matches(const CmdRule *r, const char *pathname, char **argv, int argc) {
    if (fnmatch(r->exe, path_basename(pathname), 0) != 0) return 0;
    int nargs = argc > 0 ? argc - 1 : 0;
    if (r->if_empty && nargs != 0) return 0;
    if (r->if_not_empty && nargs == 0) return 0;
    if (r->if_arg && *r->if_arg) {
        int found = 0;
        for (int i = 1; i < argc; i++) if (fnmatch(r->if_arg, argv[i], 0) == 0) { found = 1; break; }
        if (!found) return 0;
    }
    if (r->skip_arg && *r->skip_arg) {
        for (int i = 1; i < argc; i++) if (fnmatch(r->skip_arg, argv[i], 0) == 0) return 0;
    }
    if ((r->if_parent && *r->if_parent) || (r->skip_parent && *r->skip_parent)) {
        char parent[512];
        get_parent_name(parent, sizeof(parent));
        if (r->if_parent && *r->if_parent && fnmatch(r->if_parent, parent, 0) != 0) return 0;
        if (r->skip_parent && *r->skip_parent && fnmatch(r->skip_parent, parent, 0) == 0) return 0;
    }
    return 1;
}

static char **argv_insert(char **cur, int *argc, char **tokens, int ntokens, int at_start) {
    int newc = *argc + ntokens;
    char **out = calloc((size_t)newc + 1, sizeof(char *));
    if (!out) return cur;
    int pos = 0;
    if (*argc > 0) out[pos++] = cur[0];
    if (at_start) {
        for (int i = 0; i < ntokens; i++) out[pos++] = tokens[i];
        for (int i = 1; i < *argc; i++) out[pos++] = cur[i];
    } else {
        for (int i = 1; i < *argc; i++) out[pos++] = cur[i];
        for (int i = 0; i < ntokens; i++) out[pos++] = tokens[i];
    }
    out[pos] = NULL;
    free(cur);
    *argc = newc;
    return out;
}

static int rewrite_argv(const char *pathname, char *const argv[], char ***out_argv) {
    load_cmdline_rules();
    if (cmd_rules_count == 0 || !argv) return 0;
    int argc = 0;
    char **cur = argv_dup(argv, &argc);
    if (!cur) return 0;
    int modified = 0;
    for (int ri = 0; ri < cmd_rules_count; ri++) {
        CmdRule *r = &cmd_rules[ri];
        if (!rule_matches(r, pathname, cur, argc)) continue;
        if (r->action == CMD_CLEAR) {
            for (int i = 1; i < argc; i++) free(cur[i]);
            if (argc > 1) modified = 1;
            argc = argc > 0 ? 1 : 0;
            cur[argc] = NULL;
        } else if (r->action == CMD_SET) {
            char **tokens = NULL;
            int nt = split_args(r->args ? r->args : "", &tokens);
            for (int i = 1; i < argc; i++) free(cur[i]);
            int newc = (argc > 0 ? 1 : 0) + nt;
            char **next = calloc((size_t)newc + 1, sizeof(char *));
            if (!next) { argv_free(tokens); continue; }
            int pos = 0;
            if (argc > 0) next[pos++] = cur[0];
            for (int i = 0; i < nt; i++) next[pos++] = tokens[i];
            next[pos] = NULL;
            free(tokens);
            free(cur);
            cur = next;
            argc = newc;
            modified = 1;
        } else if (r->action == CMD_ADD) {
            char **tokens = NULL;
            int nt = split_args(r->args ? r->args : "", &tokens);
            if (nt > 0) {
                cur = argv_insert(cur, &argc, tokens, nt, r->at_start);
                modified = 1;
            }
            free(tokens);
        } else if (r->action == CMD_REMOVE) {
            if (!r->match || !*r->match) continue;
            int w = 1;
            int removed = 0;
            for (int i = 1; i < argc; i++) {
                if (fnmatch(r->match, cur[i], 0) == 0) {
                    free(cur[i]);
                    removed = 1;
                } else {
                    cur[w++] = cur[i];
                }
            }
            if (removed) {
                argc = w;
                cur[argc] = NULL;
                modified = 1;
            }
        } else if (r->action == CMD_REPLACE) {
            if (!r->match || !*r->match) continue;
            char **tokens = NULL;
            int nt = split_args(r->args ? r->args : "", &tokens);
            int matches = 0;
            for (int i = 1; i < argc; i++) if (fnmatch(r->match, cur[i], 0) == 0) matches++;
            if (matches > 0) {
                int newc = (argc > 0 ? 1 : 0) + (argc - 1 - matches) + matches * nt;
                char **next = calloc((size_t)newc + 1, sizeof(char *));
                if (next) {
                    int pos = 0;
                    if (argc > 0) next[pos++] = cur[0];
                    for (int i = 1; i < argc; i++) {
                        if (fnmatch(r->match, cur[i], 0) == 0) {
                            free(cur[i]);
                            for (int k = 0; k < nt; k++) next[pos++] = strdup(tokens[k]);
                        } else {
                            next[pos++] = cur[i];
                        }
                    }
                    next[pos] = NULL;
                    free(cur);
                    cur = next;
                    argc = newc;
                    modified = 1;
                }
            }
            argv_free(tokens);
        }
    }
    if (modified) {
        *out_argv = cur;
        return 1;
    }
    argv_free(cur);
    return 0;
}

static void trace_exec_argv(const char *pathname, char **argv) {
    if (!trace_enabled()) return;
    char argbuf[512];
    size_t pos = 0;
    argbuf[0] = '\0';
    if (argv) {
        for (int i = 0; argv[i] && i < 12 && pos + 2 < sizeof(argbuf); i++) {
            if (i > 0 && pos + 1 < sizeof(argbuf)) argbuf[pos++] = ' ';
            size_t alen = strlen(argv[i]);
            if (pos + alen >= sizeof(argbuf) - 1) alen = sizeof(argbuf) - 1 - pos;
            memcpy(argbuf + pos, argv[i], alen);
            pos += alen;
            argbuf[pos] = '\0';
        }
    }
    char eargv[1024];
    json_escape(argbuf, eargv, sizeof(eargv));
    char extra[1100];
    snprintf(extra, sizeof(extra), ",\"argv\":\"%s\"", eargv);
    trace_log("exec", pathname, NULL, 0, extra);
}

static int do_execve(const char *pathname, char *const argv[], char *const envp[], int use_execveat, int dirfd, int flags) {
    char **newargv = NULL;
    int modified = rewrite_argv(pathname, argv, &newargv);
    char *const *use = modified ? newargv : argv;
    trace_exec_argv(pathname, (char **)use);
    /* TIF_NOTSC survives execve; clear it before the new image's dynamic
     * loader runs RDTSC (its constructors have not installed our handler yet). */
    int tsc_was = tsc_active;
    if (tsc_was) prctl(PR_SET_TSC, PR_TSC_ENABLE, 0, 0, 0);
    int rc;
    if (use_execveat) {
        rc = (int)syscall(SYS_execveat, dirfd, pathname, use, envp ? envp : environ, flags);
    } else {
        rc = (int)syscall(SYS_execve, pathname, use, envp ? envp : environ);
    }
    int saved = errno;
    if (tsc_was && rc != 0) prctl(PR_SET_TSC, PR_TSC_SIGSEGV, 0, 0, 0);
    if (modified) argv_free(newargv);
    errno = saved;
    return rc;
}

static int exec_search_path(const char *file, char *const argv[], char *const envp[]) {
    if (!file || !*file) { errno = ENOENT; return -1; }
    if (strchr(file, '/')) return do_execve(file, argv, envp, 0, AT_FDCWD, 0);
    const char *path = getenv("PATH");
    if (!path || !*path) path = "/usr/local/bin:/usr/bin:/bin";
    int saw_eacces = 0;
    const char *p = path;
    char candidate[PATH_MAX];
    while (1) {
        const char *colon = strchr(p, ':');
        size_t dlen = colon ? (size_t)(colon - p) : strlen(p);
        if (dlen == 0) {
            snprintf(candidate, sizeof(candidate), "%s", file);
        } else {
            snprintf(candidate, sizeof(candidate), "%.*s/%s", (int)dlen, p, file);
        }
        do_execve(candidate, argv, envp, 0, AT_FDCWD, 0);
        int saved = errno;
        if (saved == EACCES) saw_eacces = 1;
        if (saved != ENOENT && saved != ENOTDIR && saved != EACCES) return -1;
        if (!colon) break;
        p = colon + 1;
    }
    errno = saw_eacces ? EACCES : ENOENT;
    return -1;
}


#if defined(__x86_64__)
#ifndef ARCH_SET_CPUID
#define ARCH_SET_CPUID 0x1012
#endif
static int cpuid_active = 0;
static int tsc_installing = 0;
static unsigned long long tsc_start_ns = 0;
static unsigned long long tsc_fake_base = 0;
static unsigned long long tsc_offset = 0;
static unsigned long long tsc_freq_mhz = 0;
static unsigned long long tsc_aux = 0;
static unsigned long tsc_vdso_start = 0;
static unsigned long tsc_vdso_end = 0;
static int cpuid_hide_hv = 0;
static unsigned cpuid_family = 0, cpuid_model = 0, cpuid_stepping = 0;
static char cpuid_vendor[13] = "GenuineIntel";
static char cpuid_brand[49] = "";
static struct sigaction cpuid_prev_sigsegv;
static struct sigaction cpuid_app_sigsegv;
static int cpuid_app_sigsegv_set = 0;
static int cpuid_installing = 0;
/* CPUID faulting (ARCH_SET_CPUID) is Intel-only; on other CPUs we fall back
 * to patching CPUID instructions (0F A2 -> CC 90) in this process's private
 * executable mappings and emulating on SIGTRAP. */
static int cpuid_faulting = 0;
static int cpuid_trap_active = 0;
static struct sigaction cpuid_prev_sigtrap;
static struct sigaction cpuid_app_sigtrap;
static int cpuid_app_sigtrap_set = 0;
static char cpuid_own_path[512];
static int cpuid_own_path_set = 0;

static void cpuid_raw(unsigned leaf, unsigned sub, unsigned *a, unsigned *b, unsigned *c, unsigned *d) {
    __asm__ __volatile__("cpuid" : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d) : "a"(leaf), "c"(sub));
}

/* Shared CPUID emulation used by both the faulting (SIGSEGV) and trap
 * (SIGTRAP) paths. Returns 1 when the leaf was spoofed, 0 to pass through. */
static int cpuid_emulate(ucontext_t *uc) {
    unsigned leaf = (unsigned)uc->uc_mcontext.gregs[REG_RAX];
    unsigned sub = (unsigned)uc->uc_mcontext.gregs[REG_RCX];
    unsigned a = 0, b = 0, c = 0, d = 0;
    cpuid_raw(leaf, sub, &a, &b, &c, &d);
    if (leaf == 0) {
        a = 0x16;
        const char *v = cpuid_vendor;
        memcpy(&b, v, 4);
        memcpy(&d, v + 4, 4);
        memcpy(&c, v + 8, 4);
    } else if (leaf == 1) {
        unsigned base = cpuid_family & 0xf, ext = (cpuid_family >> 4) & 0xff;
        if (memcmp(cpuid_vendor, "AuthenticAMD", 12) == 0 && cpuid_family >= 16) {
            /* AMD convention: families >= 16 use base 0xF + extended family */
            base = 0xf;
            ext = cpuid_family - 15;
        }
        a = (cpuid_stepping & 0xf) | ((cpuid_model & 0xf) << 4) | (base << 8) |
            (3u << 12) | (((cpuid_model >> 4) & 0xf) << 16) | (ext << 20);
        if (cpuid_hide_hv) c &= ~(1u << 31);
    } else if (leaf >= 0x40000000u && leaf <= 0x400000ffu) {
        if (cpuid_hide_hv) { a = b = c = d = 0; }
    } else if (leaf == 0x80000000u) {
        if (a < 0x80000004u) a = 0x80000004u;
    } else if (leaf >= 0x80000002u && leaf <= 0x80000004u) {
        size_t off = (size_t)(leaf - 0x80000002u) * 16u;
        char tmp[64];
        memset(tmp, 0, sizeof(tmp));
        memcpy(tmp, cpuid_brand, sizeof(cpuid_brand) - 1);
        memcpy(&a, tmp + off, 4);
        memcpy(&b, tmp + off + 4, 4);
        memcpy(&c, tmp + off + 8, 4);
        memcpy(&d, tmp + off + 12, 4);
    }
    uc->uc_mcontext.gregs[REG_RAX] = a;
    uc->uc_mcontext.gregs[REG_RBX] = b;
    uc->uc_mcontext.gregs[REG_RCX] = c;
    uc->uc_mcontext.gregs[REG_RDX] = d;
    uc->uc_mcontext.gregs[REG_RIP] = (greg_t)((unsigned long)uc->uc_mcontext.gregs[REG_RIP] + 2);
    return 1;
}

static void cpuid_chain(int sig, siginfo_t *si, void *uctx) {
    if (cpuid_app_sigsegv_set) {
        if ((cpuid_app_sigsegv.sa_flags & SA_SIGINFO) && cpuid_app_sigsegv.sa_sigaction) {
            cpuid_app_sigsegv.sa_sigaction(sig, si, uctx);
            return;
        }
        if (cpuid_app_sigsegv.sa_handler && cpuid_app_sigsegv.sa_handler != SIG_DFL && cpuid_app_sigsegv.sa_handler != SIG_IGN) {
            cpuid_app_sigsegv.sa_handler(sig);
            return;
        }
        if (cpuid_app_sigsegv.sa_handler == SIG_IGN) return;
    }
    struct sigaction dfl;
    memset(&dfl, 0, sizeof(dfl));
    dfl.sa_handler = SIG_DFL;
    sigemptyset(&dfl.sa_mask);
    sigaction(sig, &dfl, NULL);
}

static unsigned long long tsc_read_real_raw(void) {
    unsigned lo = 0, hi = 0;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return ((unsigned long long)hi << 32) | lo;
}

static unsigned long long tsc_read_real(void) {
    prctl(PR_SET_TSC, PR_TSC_ENABLE, 0, 0, 0);
    unsigned long long v = tsc_read_real_raw();
    prctl(PR_SET_TSC, PR_TSC_SIGSEGV, 0, 0, 0);
    return v;
}

static unsigned long long tsc_now_ns(void) {
    struct timespec ts;
    if (syscall(SYS_clock_gettime, CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (unsigned long long)ts.tv_sec * 1000000000ULL + (unsigned long long)ts.tv_nsec;
}

static unsigned long long tsc_fake_value(void) {
    if (tsc_freq_mhz > 0 && tsc_start_ns > 0) {
        unsigned long long now = tsc_now_ns();
        if (now >= tsc_start_ns) {
            unsigned long long elapsed = now - tsc_start_ns;
            return tsc_fake_base + (unsigned long long)(((__uint128_t)elapsed * tsc_freq_mhz) / 1000ULL);
        }
    }
    return tsc_read_real() + tsc_offset;
}

static int tsc_in_vdso(unsigned long rip) {
    return tsc_vdso_start && rip >= tsc_vdso_start && rip < tsc_vdso_end;
}

static void tsc_detect_vdso(void) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        if (!strstr(line, "[vdso]")) continue;
        unsigned long a = 0, b = 0;
        if (sscanf(line, "%lx-%lx", &a, &b) == 2) {
            tsc_vdso_start = a;
            tsc_vdso_end = b;
            break;
        }
    }
    fclose(f);
}

static void cpuid_segv_handler(int sig, siginfo_t *si, void *uctx) {
    ucontext_t *uc = (ucontext_t *)uctx;
    if (!uc) { cpuid_chain(sig, si, uctx); return; }
    unsigned long rip = (unsigned long)uc->uc_mcontext.gregs[REG_RIP];
    /* PR_TSC_SIGSEGV and CPUID-faulting synthetic faults arrive with
     * si_code == SI_KERNEL (si_addr is not the instruction pointer); real
     * memory faults carry the fault address. Only emulate in the former
     * case or when the fault address is the instruction itself, otherwise
     * reading code[] here could fault again inside the handler. */
    const unsigned char *code = (const unsigned char *)rip;
    if (!si || !(si->si_code == SI_KERNEL || (unsigned long)si->si_addr == rip)) {
        cpuid_chain(sig, si, uctx);
        return;
    }
    if (tsc_active && code && code[0] == 0x0f && code[1] == 0x31 && (rip & 0xfff) <= 0xffe) {
        unsigned long long v = tsc_in_vdso(rip) ? tsc_read_real() : tsc_fake_value();
        uc->uc_mcontext.gregs[REG_RAX] = (greg_t)(unsigned)(v & 0xffffffffULL);
        uc->uc_mcontext.gregs[REG_RDX] = (greg_t)(unsigned)(v >> 32);
        uc->uc_mcontext.gregs[REG_RIP] = (greg_t)(rip + 2);
        return;
    }
    if (tsc_active && code && code[0] == 0x0f && code[1] == 0x01 && (rip & 0xfff) <= 0xffd && code[2] == 0xf9) {
        int vdso = tsc_in_vdso(rip);
        unsigned long long v = vdso ? tsc_read_real() : tsc_fake_value();
        uc->uc_mcontext.gregs[REG_RAX] = (greg_t)(unsigned)(v & 0xffffffffULL);
        uc->uc_mcontext.gregs[REG_RDX] = (greg_t)(unsigned)(v >> 32);
        uc->uc_mcontext.gregs[REG_RCX] = (greg_t)(unsigned)(vdso ? 0 : tsc_aux);
        uc->uc_mcontext.gregs[REG_RIP] = (greg_t)(rip + 3);
        return;
    }
    if (cpuid_active && code && code[0] == 0x0f && code[1] == 0xa2 && (rip & 0xfff) <= 0xffe) {
        if (cpuid_emulate(uc)) return;
    }
    cpuid_chain(sig, si, uctx);
}

static void cpuid_trap_chain(int sig, siginfo_t *si, void *uctx) {
    if (cpuid_app_sigtrap_set) {
        if ((cpuid_app_sigtrap.sa_flags & SA_SIGINFO) && cpuid_app_sigtrap.sa_sigaction) {
            cpuid_app_sigtrap.sa_sigaction(sig, si, uctx);
            return;
        }
        if (cpuid_app_sigtrap.sa_handler && cpuid_app_sigtrap.sa_handler != SIG_DFL && cpuid_app_sigtrap.sa_handler != SIG_IGN) {
            cpuid_app_sigtrap.sa_handler(sig);
            return;
        }
        if (cpuid_app_sigtrap.sa_handler == SIG_IGN) return;
    }
    struct sigaction dfl;
    memset(&dfl, 0, sizeof(dfl));
    dfl.sa_handler = SIG_DFL;
    sigemptyset(&dfl.sa_mask);
    sigaction(sig, &dfl, NULL);
}

/* SIGTRAP handler for the int3-patching fallback (no kernel CPUID faulting):
 * CPUID was replaced with CC 90 (int3 + nop, same 2-byte length). int3 is a
 * trap, so RIP already points one byte past the CC; rewind, emulate, resume. */
static void cpuid_sigtrap_handler(int sig, siginfo_t *si, void *uctx) {
    (void)sig; (void)si;
    ucontext_t *uc = (ucontext_t *)uctx;
    if (!uc) { cpuid_trap_chain(sig, si, uctx); return; }
    unsigned long rip = (unsigned long)uc->uc_mcontext.gregs[REG_RIP];
    unsigned lo = (unsigned)(rip & 0xfff);
    if (rip > 1 && lo >= 1 && lo <= 0xffd) {
        const unsigned char *code = (const unsigned char *)(rip - 1);
        if (code[0] == 0xcc && code[1] == 0x90) {
            uc->uc_mcontext.gregs[REG_RIP] = (greg_t)(rip - 1); /* rewind to CC */
            cpuid_emulate(uc); /* sets outputs and RIP = (rip-1)+2 */
            return;
        }
    }
    cpuid_trap_chain(sig, si, uctx);
}

static void cpuid_detect_own(void) {
    Dl_info info;
    if (dladdr((void *)&cpuid_raw, &info) && info.dli_fname) {
        snprintf(cpuid_own_path, sizeof(cpuid_own_path), "%s", info.dli_fname);
        cpuid_own_path_set = 1;
    }
}

#include "cpuid-decode.h"

/* Patch every decoded CPUID instruction (0F A2) in this process's private
 * executable mappings with CC 90 via /proc/self/mem. Writes to private
 * mappings trigger COW: files on disk are never touched. Our own text (which
 * contains the real CPUID read used for emulation) and kernel-provided pages
 * are skipped. */
static void cpuid_patch_region(int fd, unsigned long start, unsigned long end) {
    unsigned char buf[65536];
    unsigned long base = start;
    size_t have = 0, idx = 0;
    cpuid_init_tables();
    while (base + idx < end) {
        if (have - idx < 16 && base + have < end) {
            size_t want;
            ssize_t r;
            if (idx > 0) {
                memmove(buf, buf + idx, have - idx);
                base += idx;
                have -= idx;
                idx = 0;
            }
            want = sizeof(buf) - have;
            if (want > end - (base + have)) want = (size_t)(end - (base + have));
            if (want == 0) break;
            r = pread(fd, buf + have, want, (off_t)(base + have));
            if (r <= 0) break;
            have += (size_t)r;
            continue;
        }
        if (idx >= have) break;
        {
            int is_cpuid = 0;
            int len = cpuid_decode_insn(buf + idx, (int)(have - idx), &is_cpuid);
            if (len <= 0) break; /* unexpected data: stop rather than corrupt code */
            if (is_cpuid) {
                unsigned char nb[2] = { 0xcc, 0x90 };
                pwrite(fd, nb, 2, (off_t)(base + idx));
            }
            idx += (size_t)len;
        }
    }
}

static void cpuid_patch_all(void) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return;
    int fd = raw_open("/proc/self/mem", O_RDWR, 0);
    if (fd < 0) { fclose(f); return; }
    char line[1024];
    while (fgets(line, sizeof(line), f)) {
        unsigned long s = 0, e = 0;
        char perms[8] = "";
        char pathbuf[512] = "";
        char *path = pathbuf;
        if (sscanf(line, "%lx-%lx %7s %*s %*s %*s %511[^\n]", &s, &e, perms, pathbuf) < 3) continue;
        if (!strchr(perms, 'x')) continue;
        if (!strchr(perms, 'p')) continue; /* never touch shared mappings */
        while (*path == ' ' || *path == '\t') path++;
        if (*path != '/') continue; /* skip anonymous/JIT/vdso/vvar mappings */
        if (cpuid_own_path_set && strstr(path, cpuid_own_path)) continue;
        cpuid_patch_region(fd, s, e);
    }
    close(fd);
    fclose(f);
}

int sigaction(int signum, const struct sigaction *act, struct sigaction *oldact) {
    static int (*real_sigaction)(int, const struct sigaction *, struct sigaction *) = NULL;
    if (!real_sigaction) real_sigaction = (int (*)(int, const struct sigaction *, struct sigaction *))dlsym(RTLD_NEXT, "sigaction");
    if (!real_sigaction) { errno = ENOSYS; return -1; }
    if ((cpuid_active || tsc_active) && signum == SIGSEGV && !cpuid_installing && !tsc_installing) {
        if (act) {
            cpuid_app_sigsegv = *act;
            cpuid_app_sigsegv_set = 1;
            if (oldact) *oldact = cpuid_prev_sigsegv;
            return 0;
        }
        if (oldact) *oldact = cpuid_app_sigsegv_set ? cpuid_app_sigsegv : cpuid_prev_sigsegv;
        return 0;
    }
    if (cpuid_trap_active && signum == SIGTRAP && !cpuid_installing) {
        if (act) {
            cpuid_app_sigtrap = *act;
            cpuid_app_sigtrap_set = 1;
            if (oldact) *oldact = cpuid_prev_sigtrap;
            return 0;
        }
        if (oldact) *oldact = cpuid_app_sigtrap_set ? cpuid_app_sigtrap : cpuid_prev_sigtrap;
        return 0;
    }
    return real_sigaction(signum, act, oldact);
}

typedef void (*sighandler_t_alias)(int);
sighandler_t_alias signal(int signum, sighandler_t_alias handler) {
    if ((cpuid_active || tsc_active) && signum == SIGSEGV) {
        struct sigaction sa, old;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = handler;
        sigemptyset(&sa.sa_mask);
        if (sigaction(signum, &sa, &old) != 0) return SIG_ERR;
        return old.sa_handler;
    }
    if (cpuid_trap_active && signum == SIGTRAP) {
        struct sigaction sa, old;
        memset(&sa, 0, sizeof(sa));
        sa.sa_handler = handler;
        sigemptyset(&sa.sa_mask);
        if (sigaction(signum, &sa, &old) != 0) return SIG_ERR;
        return old.sa_handler;
    }
    static sighandler_t_alias (*real_signal)(int, sighandler_t_alias) = NULL;
    if (!real_signal) real_signal = (sighandler_t_alias (*)(int, sighandler_t_alias))dlsym(RTLD_NEXT, "signal");
    return real_signal ? real_signal(signum, handler) : SIG_ERR;
}

/* RDTSC (PR_SET_TSC) and CPUID-int3 emulation rely on synchronous SIGSEGV /
 * SIGTRAP delivery. Linux forces SIG_DFL for a synchronous fault whose signal
 * is blocked, so an application/library that blocks all signals (e.g. GLib/GIO
 * around thread creation) would crash the process on the next emulated fault.
 * Keep the emulated signals unblocked while emulation is active. */
static int spoof_emulation_active(void) {
    return cpuid_active || tsc_active || cpuid_trap_active;
}
static void spoof_strip_emulated_signals(sigset_t *set) {
    sigdelset(set, SIGSEGV);
    if (cpuid_trap_active) sigdelset(set, SIGTRAP);
}
int pthread_sigmask(int how, const sigset_t *set, sigset_t *oldset) {
    static int (*real_fn)(int, const sigset_t *, sigset_t *) = NULL;
    if (!real_fn) real_fn = (int (*)(int, const sigset_t *, sigset_t *))dlsym(RTLD_NEXT, "pthread_sigmask");
    if (!real_fn) { errno = ENOSYS; return ENOSYS; }
    if (spoof_emulation_active() && set && (how == SIG_BLOCK || how == SIG_SETMASK)) {
        sigset_t mod = *set;
        spoof_strip_emulated_signals(&mod);
        return real_fn(how, &mod, oldset);
    }
    return real_fn(how, set, oldset);
}
int sigprocmask(int how, const sigset_t *set, sigset_t *oldset) {
    static int (*real_fn)(int, const sigset_t *, sigset_t *) = NULL;
    if (!real_fn) real_fn = (int (*)(int, const sigset_t *, sigset_t *))dlsym(RTLD_NEXT, "sigprocmask");
    if (!real_fn) { errno = ENOSYS; return ENOSYS; }
    if (spoof_emulation_active() && set && (how == SIG_BLOCK || how == SIG_SETMASK)) {
        sigset_t mod = *set;
        spoof_strip_emulated_signals(&mod);
        return real_fn(how, &mod, oldset);
    }
    return real_fn(how, set, oldset);
}

/* Libraries loaded after startup (dlopen) contain CPUID instructions that the
 * initial scan could not see; re-patch on every successful dlopen. */
void *dlopen(const char *file, int flags) {
    static void *(*real_dlopen)(const char *, int) = NULL;
    if (!real_dlopen) real_dlopen = (void *(*)(const char *, int))dlsym(RTLD_NEXT, "dlopen");
    void *h = real_dlopen ? real_dlopen(file, flags) : NULL;
    if (h && cpuid_trap_active) cpuid_patch_all();
    return h;
}

static void spoof_cpuid_init(void) {
    if (!env_on("SANDBOX_SPOOF_CPUID")) return;
    const char *v = getenv("SANDBOX_SPOOF_CPUID_VENDOR");
    if (v && v[0]) {
        memset(cpuid_vendor, ' ', 12);
        cpuid_vendor[12] = '\0';
        memcpy(cpuid_vendor, v, strlen(v) < 12 ? strlen(v) : 12);
    }
    const char *b = getenv("SANDBOX_SPOOF_CPUID_BRAND");
    if (b) {
        memset(cpuid_brand, ' ', 48);
        cpuid_brand[48] = '\0';
        size_t n = strlen(b);
        if (n > 48) n = 48;
        memcpy(cpuid_brand, b, n);
    }
    const char *fam = getenv("SANDBOX_SPOOF_CPUID_FAMILY");
    const char *mod = getenv("SANDBOX_SPOOF_CPUID_MODEL");
    const char *stp = getenv("SANDBOX_SPOOF_CPUID_STEPPING");
    if (fam) cpuid_family = (unsigned)strtoul(fam, NULL, 10);
    if (mod) cpuid_model = (unsigned)strtoul(mod, NULL, 10);
    if (stp) cpuid_stepping = (unsigned)strtoul(stp, NULL, 10);
    const char *hv = getenv("SANDBOX_SPOOF_CPUID_HYPERVISOR");
    cpuid_hide_hv = hv && strcmp(hv, "0") == 0;

    static int (*real_sigaction)(int, const struct sigaction *, struct sigaction *) = NULL;
    if (!real_sigaction) real_sigaction = (int (*)(int, const struct sigaction *, struct sigaction *))dlsym(RTLD_NEXT, "sigaction");
    if (!real_sigaction) return;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = cpuid_segv_handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    if (real_sigaction(SIGSEGV, &sa, &cpuid_prev_sigsegv) != 0) return;
    /* A handler installed before our constructor (e.g. by a NEEDED library)
     * is only captured in cpuid_prev_sigsegv; chain to it so a genuine
     * non-CPUID SIGSEGV still reaches the application. */
    if (cpuid_prev_sigsegv.sa_handler != SIG_DFL && cpuid_prev_sigsegv.sa_handler != SIG_IGN) {
        cpuid_app_sigsegv = cpuid_prev_sigsegv;
        cpuid_app_sigsegv_set = 1;
    }
    cpuid_installing = 1;
    if (syscall(SYS_arch_prctl, ARCH_SET_CPUID, 0) == 0) {
        cpuid_installing = 0;
        cpuid_faulting = 1;
        cpuid_active = 1;
        return;
    }
    cpuid_installing = 0;
    /* No kernel CPUID faulting (e.g. AMD without CpuidUserDis): fall back to
     * patching CPUID instructions (0F A2 -> CC 90) in this process's private
     * executable mappings and emulating on SIGTRAP. Pages we cannot write
     * simply keep executing the real instruction. */
    const char *pv = getenv("SANDBOX_SPOOF_CPUID_PATCH");
    if (pv && strcmp(pv, "0") == 0) return;
    if (real_sigaction(SIGSEGV, &cpuid_prev_sigsegv, NULL) != 0) return;
    struct sigaction ts;
    memset(&ts, 0, sizeof(ts));
    ts.sa_sigaction = cpuid_sigtrap_handler;
    ts.sa_flags = SA_SIGINFO;
    sigemptyset(&ts.sa_mask);
    if (real_sigaction(SIGTRAP, &ts, &cpuid_prev_sigtrap) != 0) return;
    if (cpuid_prev_sigtrap.sa_handler != SIG_DFL && cpuid_prev_sigtrap.sa_handler != SIG_IGN) {
        cpuid_app_sigtrap = cpuid_prev_sigtrap;
        cpuid_app_sigtrap_set = 1;
    }
    cpuid_detect_own();
    cpuid_patch_all();
    cpuid_trap_active = 1;
    cpuid_active = 1;
}
static void tsc_apply_thread(void) {
    if (tsc_active) prctl(PR_SET_TSC, PR_TSC_SIGSEGV, 0, 0, 0);
}
static void spoof_unblock_signals(void) {
    if (!spoof_emulation_active()) return;
    sigset_t set;
    sigemptyset(&set);
    sigaddset(&set, SIGSEGV);
    if (cpuid_trap_active) sigaddset(&set, SIGTRAP);
    pthread_sigmask(SIG_UNBLOCK, &set, NULL);
}

static void tsc_atfork_child(void) {
    tsc_apply_thread();
}

typedef int (*pthread_create_real_t)(pthread_t *, const pthread_attr_t *, void *(*)(void *), void *);
static pthread_create_real_t pthread_create_real = NULL;
struct tsc_thread_start {
    void *(*fn)(void *);
    void *arg;
};
static void *tsc_thread_trampoline(void *p) {
    struct tsc_thread_start *st = (struct tsc_thread_start *)p;
    void *(*fn)(void *) = st->fn;
    void *arg = st->arg;
    free(st);
    tsc_apply_thread();
    spoof_unblock_signals();
    return fn(arg);
}
int pthread_create(pthread_t *thread, const pthread_attr_t *attr, void *(*start_routine)(void *), void *arg) {
    if (!pthread_create_real) pthread_create_real = (pthread_create_real_t)dlsym(RTLD_NEXT, "pthread_create");
    if (!pthread_create_real) { errno = ENOSYS; return ENOSYS; }
    if (!tsc_active) return pthread_create_real(thread, attr, start_routine, arg);
    struct tsc_thread_start *st = malloc(sizeof(*st));
    if (!st) return pthread_create_real(thread, attr, start_routine, arg);
    st->fn = start_routine;
    st->arg = arg;
    int rc = pthread_create_real(thread, attr, tsc_thread_trampoline, st);
    if (rc != 0) free(st);
    return rc;
}

static void spoof_tsc_init(void) {
    if (!env_on("SANDBOX_SPOOF_TSC")) return;
    const char *mhz = getenv("SANDBOX_SPOOF_TSC_MHZ");
    if (mhz && mhz[0]) tsc_freq_mhz = strtoull(mhz, NULL, 10);
    const char *off = getenv("SANDBOX_SPOOF_TSC_OFFSET");
    if (off && off[0]) tsc_offset = strtoull(off, NULL, 0);
    const char *aux = getenv("SANDBOX_SPOOF_TSC_AUX");
    if (aux && aux[0]) tsc_aux = strtoull(aux, NULL, 10);
    tsc_detect_vdso();
    tsc_start_ns = tsc_now_ns();
    tsc_fake_base = tsc_read_real_raw() + tsc_offset;
    static int (*real_sigaction)(int, const struct sigaction *, struct sigaction *) = NULL;
    if (!real_sigaction) real_sigaction = (int (*)(int, const struct sigaction *, struct sigaction *))dlsym(RTLD_NEXT, "sigaction");
    if (!real_sigaction) return;
    if (!cpuid_faulting) {
        struct sigaction sa;
        memset(&sa, 0, sizeof(sa));
        sa.sa_sigaction = cpuid_segv_handler;
        sa.sa_flags = SA_SIGINFO;
        sigemptyset(&sa.sa_mask);
        if (real_sigaction(SIGSEGV, &sa, &cpuid_prev_sigsegv) != 0) return;
        if (cpuid_prev_sigsegv.sa_handler != SIG_DFL && cpuid_prev_sigsegv.sa_handler != SIG_IGN) {
            cpuid_app_sigsegv = cpuid_prev_sigsegv;
            cpuid_app_sigsegv_set = 1;
        }
    }
    tsc_installing = 1;
    if (prctl(PR_SET_TSC, PR_TSC_SIGSEGV, 0, 0, 0) != 0) {
        tsc_installing = 0;
        if (!cpuid_faulting) real_sigaction(SIGSEGV, &cpuid_prev_sigsegv, NULL);
        return;
    }
    tsc_installing = 0;
    tsc_active = 1;
    pthread_atfork(NULL, NULL, tsc_atfork_child);
}
#else
static void spoof_cpuid_init(void) {}
static void spoof_tsc_init(void) {}
static void spoof_unblock_signals(void) {}
#endif

__attribute__((constructor)) static void audit_init(void) {
    const char *conf = getenv("SANDBOX_CONFIDENTIAL");
    if (conf && conf[0] == '1') prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    if (getenv("SANDBOX_CMDLINE_RULES")) load_cmdline_rules();
    spoof_cpuid_init();
    spoof_tsc_init();
    spoof_unblock_signals();
    audit_log("proc", NULL, NULL, 0);
    if (trace_enabled()) trace_log("proc", NULL, NULL, 0, NULL);
}

static int is_write_flags(int flags) {
    int acc = flags & O_ACCMODE;
    if (acc == O_WRONLY || acc == O_RDWR) return 1;
    if (flags & (O_CREAT | O_TRUNC | O_APPEND)) return 1;
    return 0;
}

int open(const char *pathname, int flags, ...) {
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    int ret = (int)syscall(SYS_openat, AT_FDCWD, spoof_redirect_path(pathname), flags, mode);
    if (ret >= 0) {
        char full[PATH_MAX];
        resolve_path(AT_FDCWD, pathname, full, sizeof(full));
        if (is_write_flags(flags)) audit_log("open", full, NULL, flags);
        if (trace_enabled()) trace_log("open", full, NULL, flags, NULL);
    }
    return ret;
}

int open64(const char *pathname, int flags, ...) {
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    int ret = (int)syscall(SYS_openat, AT_FDCWD, spoof_redirect_path(pathname), flags, mode);
    if (ret >= 0) {
        char full[PATH_MAX];
        resolve_path(AT_FDCWD, pathname, full, sizeof(full));
        if (is_write_flags(flags)) audit_log("open", full, NULL, flags);
        if (trace_enabled()) trace_log("open", full, NULL, flags, NULL);
    }
    return ret;
}

int openat(int dirfd, const char *pathname, int flags, ...) {
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    const char *eff = (dirfd == AT_FDCWD || (pathname && pathname[0] == '/')) ? spoof_redirect_path(pathname) : pathname;
    int ret = (int)syscall(SYS_openat, dirfd, eff, flags, mode);
    if (ret >= 0) {
        char full[PATH_MAX];
        resolve_path(dirfd, pathname, full, sizeof(full));
        if (is_write_flags(flags)) audit_log("open", full, NULL, flags);
        if (trace_enabled()) trace_log("open", full, NULL, flags, NULL);
    }
    return ret;
}

int openat64(int dirfd, const char *pathname, int flags, ...) {
    mode_t mode = 0;
    if (flags & (O_CREAT | O_TMPFILE)) {
        va_list ap;
        va_start(ap, flags);
        mode = (mode_t)va_arg(ap, int);
        va_end(ap);
    }
    const char *eff = (dirfd == AT_FDCWD || (pathname && pathname[0] == '/')) ? spoof_redirect_path(pathname) : pathname;
    int ret = (int)syscall(SYS_openat, dirfd, eff, flags, mode);
    if (ret >= 0) {
        char full[PATH_MAX];
        resolve_path(dirfd, pathname, full, sizeof(full));
        if (is_write_flags(flags)) audit_log("open", full, NULL, flags);
        if (trace_enabled()) trace_log("open", full, NULL, flags, NULL);
    }
    return ret;
}

int __open_2(const char *pathname, int flags) {
    return open(pathname, flags);
}

int __open64_2(const char *pathname, int flags) {
    return open64(pathname, flags);
}

int __openat_2(int dirfd, const char *pathname, int flags) {
    return openat(dirfd, pathname, flags);
}

int __openat64_2(int dirfd, const char *pathname, int flags) {
    return openat64(dirfd, pathname, flags);
}

int creat(const char *pathname, mode_t mode) {
    int ret = (int)syscall(SYS_openat, AT_FDCWD, pathname, O_CREAT | O_WRONLY | O_TRUNC, mode);
    if (ret >= 0) {
        char full[PATH_MAX];
        resolve_path(AT_FDCWD, pathname, full, sizeof(full));
        audit_log("create", full, NULL, O_CREAT);
        if (trace_enabled()) trace_log("create", full, NULL, O_CREAT, NULL);
    }
    return ret;
}

int creat64(const char *pathname, mode_t mode) {
    return creat(pathname, mode);
}

int rename(const char *oldpath, const char *newpath) {
    int ret = (int)syscall(SYS_renameat, AT_FDCWD, oldpath, AT_FDCWD, newpath);
    if (ret == 0) {
        char fullNew[PATH_MAX], fullOld[PATH_MAX];
        resolve_path(AT_FDCWD, newpath, fullNew, sizeof(fullNew));
        resolve_path(AT_FDCWD, oldpath, fullOld, sizeof(fullOld));
        audit_log("rename", fullNew, fullOld, 0);
        if (trace_enabled()) trace_log("rename", fullNew, fullOld, 0, NULL);
    }
    return ret;
}

int renameat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath) {
    int ret = (int)syscall(SYS_renameat, olddirfd, oldpath, newdirfd, newpath);
    if (ret == 0) {
        char fullNew[PATH_MAX], fullOld[PATH_MAX];
        resolve_path(newdirfd, newpath, fullNew, sizeof(fullNew));
        resolve_path(olddirfd, oldpath, fullOld, sizeof(fullOld));
        audit_log("rename", fullNew, fullOld, 0);
        if (trace_enabled()) trace_log("rename", fullNew, fullOld, 0, NULL);
    }
    return ret;
}

int renameat2(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, unsigned int flags) {
    int ret = (int)syscall(SYS_renameat2, olddirfd, oldpath, newdirfd, newpath, flags);
    if (ret == 0) {
        char fullNew[PATH_MAX], fullOld[PATH_MAX];
        resolve_path(newdirfd, newpath, fullNew, sizeof(fullNew));
        resolve_path(olddirfd, oldpath, fullOld, sizeof(fullOld));
        audit_log("rename", fullNew, fullOld, (int)flags);
        if (trace_enabled()) trace_log("rename", fullNew, fullOld, (int)flags, NULL);
    }
    return ret;
}

int unlink(const char *pathname) {
    int ret = (int)syscall(SYS_unlinkat, AT_FDCWD, pathname, 0);
    if (ret == 0) {
        char full[PATH_MAX];
        resolve_path(AT_FDCWD, pathname, full, sizeof(full));
        audit_log("delete", full, NULL, 0);
        if (trace_enabled()) trace_log("delete", full, NULL, 0, NULL);
    }
    return ret;
}

int unlinkat(int dirfd, const char *pathname, int flags) {
    int ret = (int)syscall(SYS_unlinkat, dirfd, pathname, flags);
    if (ret == 0) {
        char full[PATH_MAX];
        resolve_path(dirfd, pathname, full, sizeof(full));
        audit_log((flags & AT_REMOVEDIR) ? "rmdir" : "delete", full, NULL, flags);
        if (trace_enabled()) trace_log((flags & AT_REMOVEDIR) ? "rmdir" : "delete", full, NULL, flags, NULL);
    }
    return ret;
}

int mkdir(const char *pathname, mode_t mode) {
    int ret = (int)syscall(SYS_mkdirat, AT_FDCWD, pathname, mode);
    if (ret == 0) {
        char full[PATH_MAX];
        resolve_path(AT_FDCWD, pathname, full, sizeof(full));
        audit_log("mkdir", full, NULL, 0);
        if (trace_enabled()) trace_log("mkdir", full, NULL, 0, NULL);
    }
    return ret;
}

int mkdirat(int dirfd, const char *pathname, mode_t mode) {
    int ret = (int)syscall(SYS_mkdirat, dirfd, pathname, mode);
    if (ret == 0) {
        char full[PATH_MAX];
        resolve_path(dirfd, pathname, full, sizeof(full));
        audit_log("mkdir", full, NULL, 0);
        if (trace_enabled()) trace_log("mkdir", full, NULL, 0, NULL);
    }
    return ret;
}

int rmdir(const char *pathname) {
    int ret = (int)syscall(SYS_unlinkat, AT_FDCWD, pathname, AT_REMOVEDIR);
    if (ret == 0) {
        char full[PATH_MAX];
        resolve_path(AT_FDCWD, pathname, full, sizeof(full));
        audit_log("rmdir", full, NULL, 0);
        if (trace_enabled()) trace_log("rmdir", full, NULL, 0, NULL);
    }
    return ret;
}

int symlink(const char *target, const char *linkpath) {
    int ret = (int)syscall(SYS_symlinkat, target, AT_FDCWD, linkpath);
    if (ret == 0) {
        char full[PATH_MAX];
        resolve_path(AT_FDCWD, linkpath, full, sizeof(full));
        audit_log("symlink", full, target, 0);
        if (trace_enabled()) trace_log("symlink", full, target, 0, NULL);
    }
    return ret;
}

int symlinkat(const char *target, int newdirfd, const char *linkpath) {
    int ret = (int)syscall(SYS_symlinkat, target, newdirfd, linkpath);
    if (ret == 0) {
        char full[PATH_MAX];
        resolve_path(newdirfd, linkpath, full, sizeof(full));
        audit_log("symlink", full, target, 0);
        if (trace_enabled()) trace_log("symlink", full, target, 0, NULL);
    }
    return ret;
}

int link(const char *oldpath, const char *newpath) {
    int ret = (int)syscall(SYS_linkat, AT_FDCWD, oldpath, AT_FDCWD, newpath, 0);
    if (ret == 0) {
        char full[PATH_MAX];
        resolve_path(AT_FDCWD, newpath, full, sizeof(full));
        audit_log("link", full, oldpath, 0);
        if (trace_enabled()) trace_log("link", full, oldpath, 0, NULL);
    }
    return ret;
}

int linkat(int olddirfd, const char *oldpath, int newdirfd, const char *newpath, int flags) {
    int ret = (int)syscall(SYS_linkat, olddirfd, oldpath, newdirfd, newpath, flags);
    if (ret == 0) {
        char full[PATH_MAX];
        resolve_path(newdirfd, newpath, full, sizeof(full));
        audit_log("link", full, oldpath, flags);
        if (trace_enabled()) trace_log("link", full, oldpath, flags, NULL);
    }
    return ret;
}

FILE *fopen(const char *pathname, const char *mode) {
    static FILE *(*real_fopen)(const char *, const char *) = NULL;
    if (!real_fopen) real_fopen = (FILE *(*)(const char *, const char *))dlsym(RTLD_NEXT, "fopen");
    FILE *ret = real_fopen(spoof_redirect_path(pathname), mode);
    if (ret) {
        int write_mode = mode && (strchr(mode, 'w') || strchr(mode, 'a') || strchr(mode, '+'));
        if (write_mode || trace_enabled()) {
            char full[PATH_MAX];
            resolve_path(AT_FDCWD, pathname, full, sizeof(full));
            if (write_mode) audit_log("open", full, NULL, 0);
            if (trace_enabled()) {
                char emode[32];
                json_escape(mode ? mode : "", emode, sizeof(emode));
                char extra[128];
                snprintf(extra, sizeof(extra), ",\"mode\":\"%s\"", emode);
                trace_log("fopen", full, NULL, 0, extra);
            }
        }
    }
    return ret;
}

FILE *fopen64(const char *pathname, const char *mode) {
    static FILE *(*real_fopen64)(const char *, const char *) = NULL;
    if (!real_fopen64) real_fopen64 = (FILE *(*)(const char *, const char *))dlsym(RTLD_NEXT, "fopen64");
    FILE *ret = real_fopen64(spoof_redirect_path(pathname), mode);
    if (ret) {
        int write_mode = mode && (strchr(mode, 'w') || strchr(mode, 'a') || strchr(mode, '+'));
        if (write_mode || trace_enabled()) {
            char full[PATH_MAX];
            resolve_path(AT_FDCWD, pathname, full, sizeof(full));
            if (write_mode) audit_log("open", full, NULL, 0);
            if (trace_enabled()) {
                char emode[32];
                json_escape(mode ? mode : "", emode, sizeof(emode));
                char extra[128];
                snprintf(extra, sizeof(extra), ",\"mode\":\"%s\"", emode);
                trace_log("fopen", full, NULL, 0, extra);
            }
        }
    }
    return ret;
}

static void trace_sockaddr(const char *op, const struct sockaddr *addr, socklen_t len, int fd, int flags) {
    char addrStr[512];
    const char *family = "?";
    format_sockaddr(addr, len, addrStr, sizeof(addrStr), &family);
    char eaddr[1024];
    json_escape(addrStr, eaddr, sizeof(eaddr));
    char extra[1200];
    snprintf(extra, sizeof(extra), ",\"fd\":%d,\"addr\":\"%s\",\"family\":\"%s\"", fd, eaddr, family);
    trace_log(op, "", NULL, flags, extra);
}

int socket(int domain, int type, int protocol) {
    int ret = (int)syscall(SYS_socket, domain, type, protocol);
    int saved = errno;
    if (ret >= 0 && trace_enabled()) {
        char extra[128];
        snprintf(extra, sizeof(extra), ",\"fd\":%d,\"domain\":%d,\"type\":%d,\"proto\":%d", ret, domain, type, protocol);
        trace_log("socket", "", NULL, 0, extra);
    }
    errno = saved;
    return ret;
}

int connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    int ret = (int)syscall(SYS_connect, sockfd, addr, addrlen);
    int saved = errno;
    if (trace_enabled() && (ret == 0 || saved == EINPROGRESS)) {
        trace_sockaddr("connect", addr, addrlen, sockfd, ret == 0 ? 0 : saved);
    }
    errno = saved;
    return ret;
}

int bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    int ret = (int)syscall(SYS_bind, sockfd, addr, addrlen);
    int saved = errno;
    if (ret == 0 && trace_enabled()) trace_sockaddr("bind", addr, addrlen, sockfd, 0);
    errno = saved;
    return ret;
}

int listen(int sockfd, int backlog) {
    int ret = (int)syscall(SYS_listen, sockfd, backlog);
    int saved = errno;
    if (ret == 0 && trace_enabled()) {
        char extra[64];
        snprintf(extra, sizeof(extra), ",\"fd\":%d,\"backlog\":%d", sockfd, backlog);
        trace_log("listen", "", NULL, 0, extra);
    }
    errno = saved;
    return ret;
}

int accept(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    int ret = (int)syscall(SYS_accept, sockfd, addr, addrlen);
    int saved = errno;
    if (ret >= 0 && trace_enabled() && addr && addrlen) trace_sockaddr("accept", addr, *addrlen, ret, 0);
    errno = saved;
    return ret;
}

int accept4(int sockfd, struct sockaddr *addr, socklen_t *addrlen, int flags) {
    int ret = (int)syscall(SYS_accept4, sockfd, addr, addrlen, flags);
    int saved = errno;
    if (ret >= 0 && trace_enabled() && addr && addrlen) trace_sockaddr("accept", addr, *addrlen, ret, flags);
    errno = saved;
    return ret;
}

ssize_t sendto(
    int sockfd,
    const void *buf,
    size_t len,
    int flags,
    const struct sockaddr *dest_addr,
    socklen_t addrlen) {
    ssize_t ret = syscall(SYS_sendto, sockfd, buf, len, flags, dest_addr, addrlen);
    int saved = errno;
    if (ret >= 0 && trace_enabled() && dest_addr) trace_sockaddr("sendto", dest_addr, addrlen, sockfd, 0);
    errno = saved;
    return ret;
}

ssize_t recvfrom(
    int sockfd,
    void *buf,
    size_t len,
    int flags,
    struct sockaddr *src_addr,
    socklen_t *addrlen) {
    ssize_t ret = syscall(SYS_recvfrom, sockfd, buf, len, flags, src_addr, addrlen);
    int saved = errno;
    if (ret >= 0 && trace_enabled() && src_addr && addrlen && *addrlen > 0) {
        trace_sockaddr("recvfrom", src_addr, *addrlen, sockfd, 0);
    }
    errno = saved;
    return ret;
}

int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    static int (*real_getaddrinfo)(const char *, const char *, const struct addrinfo *, struct addrinfo **) = NULL;
    if (!real_getaddrinfo) {
        real_getaddrinfo = (int (*)(const char *, const char *, const struct addrinfo *, struct addrinfo **))
            dlsym(RTLD_NEXT, "getaddrinfo");
    }
    if (trace_enabled() && node) {
        char eservice[128];
        json_escape(service ? service : "", eservice, sizeof(eservice));
        char extra[256];
        snprintf(extra, sizeof(extra), ",\"service\":\"%s\"", eservice);
        trace_log("dns", node, NULL, 0, extra);
    }
    return real_getaddrinfo(node, service, hints, res);
}

int execve(const char *pathname, char *const argv[], char *const envp[]) {
    return do_execve(pathname, argv, envp, 0, AT_FDCWD, 0);
}

int execv(const char *pathname, char *const argv[]) {
    return do_execve(pathname, argv, environ, 0, AT_FDCWD, 0);
}

int execvp(const char *file, char *const argv[]) {
    return exec_search_path(file, argv, environ);
}

int execvpe(const char *file, char *const argv[], char *const envp[]) {
    return exec_search_path(file, argv, envp);
}

int execveat(int dirfd, const char *pathname, char *const argv[], char *const envp[], int flags) {
    return do_execve(pathname, argv, envp, 1, dirfd, flags);
}

int execl(const char *path, const char *arg, ...) {
    va_list ap;
    va_start(ap, arg);
    int n = 1;
    va_list ap2;
    va_copy(ap2, ap);
    while (va_arg(ap2, const char *)) n++;
    va_end(ap2);
    char **argv = calloc((size_t)n + 1, sizeof(char *));
    if (!argv) { va_end(ap); errno = ENOMEM; return -1; }
    argv[0] = (char *)arg;
    for (int i = 1; i < n; i++) argv[i] = va_arg(ap, char *);
    argv[n] = NULL;
    va_end(ap);
    int rc = execv(path, argv);
    int saved = errno;
    free(argv);
    errno = saved;
    return rc;
}

int execlp(const char *file, const char *arg, ...) {
    va_list ap;
    va_start(ap, arg);
    int n = 1;
    va_list ap2;
    va_copy(ap2, ap);
    while (va_arg(ap2, const char *)) n++;
    va_end(ap2);
    char **argv = calloc((size_t)n + 1, sizeof(char *));
    if (!argv) { va_end(ap); errno = ENOMEM; return -1; }
    argv[0] = (char *)arg;
    for (int i = 1; i < n; i++) argv[i] = va_arg(ap, char *);
    argv[n] = NULL;
    va_end(ap);
    int rc = execvp(file, argv);
    int saved = errno;
    free(argv);
    errno = saved;
    return rc;
}

int execle(const char *path, const char *arg, ...) {
    va_list ap;
    va_start(ap, arg);
    int n = 1;
    va_list ap2;
    va_copy(ap2, ap);
    while (va_arg(ap2, const char *)) n++;
    va_end(ap2);
    char **argv = calloc((size_t)n + 1, sizeof(char *));
    if (!argv) { va_end(ap); errno = ENOMEM; return -1; }
    argv[0] = (char *)arg;
    for (int i = 1; i < n; i++) argv[i] = va_arg(ap, char *);
    argv[n] = NULL;
    char *const *envp = va_arg(ap, char *const *);
    va_end(ap);
    int rc = do_execve(path, argv, envp, 0, AT_FDCWD, 0);
    int saved = errno;
    free(argv);
    errno = saved;
    return rc;
}

int posix_spawn(pid_t *pid, const char *path,
                const posix_spawn_file_actions_t *file_actions,
                const posix_spawnattr_t *attrp,
                char *const argv[], char *const envp[]) {
    static int (*real_spawn)(pid_t *, const char *, const posix_spawn_file_actions_t *, const posix_spawnattr_t *, char *const[], char *const[]) = NULL;
    if (!real_spawn) real_spawn = (int (*)(pid_t *, const char *, const posix_spawn_file_actions_t *, const posix_spawnattr_t *, char *const[], char *const[]))dlsym(RTLD_NEXT, "posix_spawn");
    if (!real_spawn) { errno = ENOSYS; return ENOSYS; }
    char **newargv = NULL;
    int modified = rewrite_argv(path, argv, &newargv);
    int tsc_was = tsc_active;
    if (tsc_was) prctl(PR_SET_TSC, PR_TSC_ENABLE, 0, 0, 0);
    int rc = real_spawn(pid, path, file_actions, attrp, modified ? newargv : argv, envp);
    if (tsc_was) prctl(PR_SET_TSC, PR_TSC_SIGSEGV, 0, 0, 0);
    if (modified) argv_free(newargv);
    return rc;
}

int posix_spawnp(pid_t *pid, const char *file,
                 const posix_spawn_file_actions_t *file_actions,
                 const posix_spawnattr_t *attrp,
                 char *const argv[], char *const envp[]) {
    static int (*real_spawnp)(pid_t *, const char *, const posix_spawn_file_actions_t *, const posix_spawnattr_t *, char *const[], char *const[]) = NULL;
    if (!real_spawnp) real_spawnp = (int (*)(pid_t *, const char *, const posix_spawn_file_actions_t *, const posix_spawnattr_t *, char *const[], char *const[]))dlsym(RTLD_NEXT, "posix_spawnp");
    if (!real_spawnp) { errno = ENOSYS; return ENOSYS; }
    char **newargv = NULL;
    int modified = rewrite_argv(file, argv, &newargv);
    int tsc_was = tsc_active;
    if (tsc_was) prctl(PR_SET_TSC, PR_TSC_ENABLE, 0, 0, 0);
    int rc = real_spawnp(pid, file, file_actions, attrp, modified ? newargv : argv, envp);
    if (tsc_was) prctl(PR_SET_TSC, PR_TSC_SIGSEGV, 0, 0, 0);
    if (modified) argv_free(newargv);
    return rc;
}


/* ------------------------------------------------------------------ */
/* Network identity spoofing (getifaddrs / SIOCGIF* ioctl)             */
/* ------------------------------------------------------------------ */

static int spoof_parse_ip(const char *env, struct in_addr *out) {
    const char *v = getenv(env);
    if (!v || !v[0]) return 0;
    return inet_pton(AF_INET, v, out) == 1;
}

static int spoof_parse_prefix(void) {
    const char *v = getenv("SANDBOX_SPOOF_PREFIX");
    int p = v && v[0] ? atoi(v) : 24;
    if (p < 0 || p > 32) p = 24;
    return p;
}

static uint32_t spoof_prefix_mask(int prefix) {
    if (prefix <= 0) return 0;
    if (prefix >= 32) return 0xffffffffu;
    return htonl(~((1u << (32 - prefix)) - 1u));
}

static int spoof_parse_mac(unsigned char out[6]) {
    const char *v = getenv("SANDBOX_SPOOF_MAC");
    if (!v) return 0;
    unsigned b[6];
    if (sscanf(v, "%x:%x:%x:%x:%x:%x", &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6) return 0;
    for (int i = 0; i < 6; i++) out[i] = (unsigned char)b[i];
    return 1;
}

int getifaddrs(struct ifaddrs **ifap) {
    static int (*real_getifaddrs)(struct ifaddrs **) = NULL;
    if (!real_getifaddrs) real_getifaddrs = (int (*)(struct ifaddrs **))dlsym(RTLD_NEXT, "getifaddrs");
    if (!real_getifaddrs) { errno = ENOSYS; return -1; }
    int rc = real_getifaddrs(ifap);
    if (rc != 0 || !ifap || !*ifap || !env_on("SANDBOX_SPOOF_NET")) return rc;
    struct in_addr ip, mask;
    int have_ip = spoof_parse_ip("SANDBOX_SPOOF_IP", &ip);
    int prefix = spoof_parse_prefix();
    mask.s_addr = spoof_prefix_mask(prefix);
    unsigned char mac[6];
    int have_mac = spoof_parse_mac(mac);
    const char *want_iface = getenv("SANDBOX_SPOOF_IFACE");
    for (struct ifaddrs *ifa = *ifap; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_name || strcmp(ifa->ifa_name, "lo") == 0) continue;
        if (want_iface && want_iface[0] && strcmp(ifa->ifa_name, want_iface) != 0) {
            /* keep real interface name for the kernel route; only spoof addresses */
        }
        if (!ifa->ifa_addr) continue;
        if (ifa->ifa_addr->sa_family == AF_INET && have_ip) {
            struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
            sin->sin_addr = ip;
            if (ifa->ifa_netmask) ((struct sockaddr_in *)ifa->ifa_netmask)->sin_addr = mask;
            if (ifa->ifa_broadaddr) {
                struct sockaddr_in *br = (struct sockaddr_in *)ifa->ifa_broadaddr;
                br->sin_addr.s_addr = ip.s_addr | ~mask.s_addr;
            }
        } else if (ifa->ifa_addr->sa_family == AF_PACKET && have_mac) {
            struct sockaddr_ll *sll = (struct sockaddr_ll *)ifa->ifa_addr;
            if (sll->sll_halen >= 6) memcpy(sll->sll_addr, mac, 6);
        }
    }
    return rc;
}

int ioctl(int fd, unsigned long request, ...) {
    static int (*real_ioctl)(int, unsigned long, void *) = NULL;
    if (!real_ioctl) real_ioctl = (int (*)(int, unsigned long, void *))dlsym(RTLD_NEXT, "ioctl");
    if (!real_ioctl) { errno = ENOSYS; return -1; }
    va_list ap;
    va_start(ap, request);
    void *arg = va_arg(ap, void *);
    va_end(ap);
    size_t drm_name_len = 0, drm_date_len = 0, drm_desc_len = 0;
    if (request == 0xc0406400UL && arg && env_on("SANDBOX_SPOOF_GPU")) {
        struct spoof_drm_len_probe {
            int a, b, c;
            size_t name_len;
            char *name;
            size_t date_len;
            char *date;
            size_t desc_len;
            char *desc;
        } *p = (struct spoof_drm_len_probe *)arg;
        drm_name_len = p->name_len;
        drm_date_len = p->date_len;
        drm_desc_len = p->desc_len;
    }
    int rc = real_ioctl(fd, request, arg);
    if (rc != 0 || !arg) return rc;
    if (env_on("SANDBOX_SPOOF_NET")) {
        struct ifreq *ifr = (struct ifreq *)arg;
        if (ifr->ifr_name[0] && strcmp(ifr->ifr_name, "lo") != 0) {
            struct in_addr ip, mask;
            int have_ip = spoof_parse_ip("SANDBOX_SPOOF_IP", &ip);
            int prefix = spoof_parse_prefix();
            mask.s_addr = spoof_prefix_mask(prefix);
            unsigned char mac[6];
            int have_mac = spoof_parse_mac(mac);
            if (request == SIOCGIFADDR && have_ip) {
                struct sockaddr_in *sin = (struct sockaddr_in *)&ifr->ifr_addr;
                sin->sin_family = AF_INET;
                sin->sin_addr = ip;
            } else if (request == SIOCGIFNETMASK && have_ip) {
                struct sockaddr_in *sin = (struct sockaddr_in *)&ifr->ifr_netmask;
                sin->sin_family = AF_INET;
                sin->sin_addr = mask;
            } else if (request == SIOCGIFBRDADDR && have_ip) {
                struct sockaddr_in *sin = (struct sockaddr_in *)&ifr->ifr_broadaddr;
                sin->sin_family = AF_INET;
                sin->sin_addr.s_addr = ip.s_addr | ~mask.s_addr;
            } else if (request == SIOCGIFHWADDR && have_mac) {
                ifr->ifr_hwaddr.sa_family = ARPHRD_ETHER;
                memcpy(ifr->ifr_hwaddr.sa_data, mac, 6);
            }
        }
    }
    if (request == 0xc0406400UL && env_on("SANDBOX_SPOOF_GPU")) {
        /* DRM_IOCTL_VERSION: struct drm_version { int major, minor, patch; size_t name_len; char *name; size_t date_len; char *date; size_t desc_len; char *desc; } */
        struct spoof_drm_version {
            int version_major;
            int version_minor;
            int version_patchlevel;
            size_t name_len;
            char *name;
            size_t date_len;
            char *date;
            size_t desc_len;
            char *desc;
        } *v = (struct spoof_drm_version *)arg;
        const char *driver = getenv("SANDBOX_SPOOF_GPU_DRIVER");
        const char *model = getenv("SANDBOX_SPOOF_GPU_MODEL");
        if (v && v->name && drm_name_len > 0 && driver && driver[0]) {
            snprintf(v->name, drm_name_len, "%s", driver);
            /* Kernel contract: *_len is the actual string length on return. */
            v->name_len = strlen(v->name);
        }
        if (v && v->date && drm_date_len > 0) {
            snprintf(v->date, drm_date_len, "%s", "20240101");
            v->date_len = strlen(v->date);
        }
        if (v && v->desc && drm_desc_len > 0 && model && model[0]) {
            snprintf(v->desc, drm_desc_len, "%s", model);
            v->desc_len = strlen(v->desc);
        }
    }
    return rc;
}


DIR *opendir(const char *name) {
    static DIR *(*real_opendir)(const char *) = NULL;
    if (!real_opendir) real_opendir = (DIR *(*)(const char *))dlsym(RTLD_NEXT, "opendir");
    if (!real_opendir) { errno = ENOSYS; return NULL; }
    return real_opendir(spoof_redirect_path(name));
}

int stat(const char *pathname, struct stat *statbuf) {
    static int (*real_stat)(const char *, struct stat *) = NULL;
    if (!real_stat) real_stat = (int (*)(const char *, struct stat *))dlsym(RTLD_NEXT, "stat");
    if (!real_stat) { errno = ENOSYS; return -1; }
    return real_stat(spoof_redirect_path(pathname), statbuf);
}

int lstat(const char *pathname, struct stat *statbuf) {
    static int (*real_lstat)(const char *, struct stat *) = NULL;
    if (!real_lstat) real_lstat = (int (*)(const char *, struct stat *))dlsym(RTLD_NEXT, "lstat");
    if (!real_lstat) { errno = ENOSYS; return -1; }
    return real_lstat(spoof_redirect_path(pathname), statbuf);
}


int fstatat(int dirfd, const char *pathname, struct stat *statbuf, int flags) {
    static int (*real_fstatat)(int, const char *, struct stat *, int) = NULL;
    if (!real_fstatat) real_fstatat = (int (*)(int, const char *, struct stat *, int))dlsym(RTLD_NEXT, "fstatat");
    if (!real_fstatat) { errno = ENOSYS; return -1; }
    const char *p = (dirfd == AT_FDCWD || (pathname && pathname[0] == '/')) ? spoof_redirect_path(pathname) : pathname;
    return real_fstatat(dirfd, p, statbuf, flags);
}

int statx(int dirfd, const char *pathname, int flags, unsigned int mask, struct statx *statxbuf) {
    static int (*real_statx)(int, const char *, int, unsigned int, struct statx *) = NULL;
    if (!real_statx) real_statx = (int (*)(int, const char *, int, unsigned int, struct statx *))dlsym(RTLD_NEXT, "statx");
    if (!real_statx) { errno = ENOSYS; return -1; }
    const char *p = (dirfd == AT_FDCWD || (pathname && pathname[0] == '/')) ? spoof_redirect_path(pathname) : pathname;
    return real_statx(dirfd, p, flags, mask, statxbuf);
}
