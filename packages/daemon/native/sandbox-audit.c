#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <fnmatch.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

extern char **environ;
static __thread int in_hook = 0;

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
                        if (tlen + 2 > tcap) { tcap *= 2; tok = realloc(tok, tcap); }
                        tok[tlen++] = *p++;
                    }
                    if (*p == q) p++;
                } else if (c == '\\' && *p) {
                    if (tlen + 2 > tcap) { tcap *= 2; tok = realloc(tok, tcap); }
                    tok[tlen++] = *p++;
                } else {
                    if (tlen + 2 > tcap) { tcap *= 2; tok = realloc(tok, tcap); }
                    tok[tlen++] = c;
                }
            }
            tok[tlen] = '\0';
            if (count + 2 > cap) {
                cap = cap ? cap * 2 : 8;
                arr = realloc(arr, sizeof(char *) * (size_t)cap);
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
    int rc;
    if (use_execveat) {
        rc = (int)syscall(SYS_execveat, dirfd, pathname, use, envp ? envp : environ, flags);
    } else {
        rc = (int)syscall(SYS_execve, pathname, use, envp ? envp : environ);
    }
    int saved = errno;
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

__attribute__((constructor)) static void audit_init(void) {
    const char *conf = getenv("SANDBOX_CONFIDENTIAL");
    if (conf && conf[0] == '1') prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    if (getenv("SANDBOX_CMDLINE_RULES")) load_cmdline_rules();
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
    int ret = (int)syscall(SYS_openat, AT_FDCWD, pathname, flags, mode);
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
    int ret = (int)syscall(SYS_openat, AT_FDCWD, pathname, flags, mode);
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
    int ret = (int)syscall(SYS_openat, dirfd, pathname, flags, mode);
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
    int ret = (int)syscall(SYS_openat, dirfd, pathname, flags, mode);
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
    FILE *ret = real_fopen(pathname, mode);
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
    FILE *ret = real_fopen64(pathname, mode);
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
    int rc = real_spawn(pid, path, file_actions, attrp, modified ? newargv : argv, envp);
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
    int rc = real_spawnp(pid, file, file_actions, attrp, modified ? newargv : argv, envp);
    if (modified) argv_free(newargv);
    return rc;
}
