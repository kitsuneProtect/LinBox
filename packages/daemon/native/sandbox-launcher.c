/*
 * sandbox-launcher — applies per-process memory limit (RLIMIT_AS) and optional
 * Landlock filesystem/network rules before exec'ing the sandboxed command.
 *
 * Usage: sandbox-launcher [--mem-mb N] [--drop-caps] [--landlock CONF] [--seccomp BPF] -- command [args...]
 *
 * Landlock config is a line-oriented file:
 *   mode allowlist|denylist
 *   access read|write|full
 *   allow /path
 *   deny /path
 *   net_restrict 0|1
 *   net_connect <port>
 *   net_bind <port>
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <linux/capability.h>
#include <linux/landlock.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef SYS_landlock_create_ruleset
#define SYS_landlock_create_ruleset 444
#endif
#ifndef SYS_landlock_add_rule
#define SYS_landlock_add_rule 445
#endif
#ifndef SYS_landlock_restrict_self
#define SYS_landlock_restrict_self 446
#endif
#ifndef LANDLOCK_ACCESS_FS_RESOLVE_UNIX
#define LANDLOCK_ACCESS_FS_RESOLVE_UNIX (1ULL << 16)
#endif
#ifndef LANDLOCK_ACCESS_FS_IOCTL_DEV
#define LANDLOCK_ACCESS_FS_IOCTL_DEV (1ULL << 15)
#endif
#ifndef LANDLOCK_ACCESS_NET_BIND_TCP
#define LANDLOCK_ACCESS_NET_BIND_TCP (1ULL << 0)
#define LANDLOCK_ACCESS_NET_CONNECT_TCP (1ULL << 1)
#endif

#define MAX_PATHS 1024
#define MAX_PORTS 512

static char *allow_paths[MAX_PATHS];
static int allow_count = 0;
static char *deny_paths[MAX_PATHS];
static int deny_count = 0;
static int mode_allowlist = 0;
static int access_level = 2; /* 0 read, 1 write, 2 full */
static int net_restrict = 0;
static int connect_ports[MAX_PORTS];
static int connect_count = 0;
static int bind_ports[MAX_PORTS];
static int bind_count = 0;

static void die(const char *msg) {
  fprintf(stderr, "sandbox-launcher: %s\n", msg);
  exit(126);
}

static char *trim(char *s) {
  while (*s && isspace((unsigned char)*s)) s++;
  char *end = s + strlen(s);
  while (end > s && isspace((unsigned char)end[-1])) *--end = '\0';
  return s;
}

static void add_path(char **list, int *count, const char *p) {
  if (*count >= MAX_PATHS) die("too many Landlock paths");
  list[(*count)++] = strdup(p);
}

static void add_port(int *list, int *count, int port) {
  if (*count >= MAX_PORTS) die("too many Landlock ports");
  list[(*count)++] = port;
}

static void load_config(const char *file) {
  FILE *f = fopen(file, "r");
  if (!f) {
    fprintf(stderr, "sandbox-launcher: cannot open %s: %s\n", file, strerror(errno));
    exit(126);
  }
  char line[PATH_MAX * 2 + 128];
  while (fgets(line, sizeof(line), f)) {
    char *s = trim(line);
    if (!*s || *s == '#') continue;
    char *sp = s;
    while (*sp && !isspace((unsigned char)*sp)) sp++;
    char *rest = sp;
    while (*rest && isspace((unsigned char)*rest)) rest++;
    *sp = '\0';
    if (!strcmp(s, "mode")) {
      if (!strcmp(rest, "allowlist")) mode_allowlist = 1;
      else if (!strcmp(rest, "denylist")) mode_allowlist = 0;
      else die("invalid Landlock mode");
    } else if (!strcmp(s, "access")) {
      if (!strcmp(rest, "read")) access_level = 0;
      else if (!strcmp(rest, "write")) access_level = 1;
      else if (!strcmp(rest, "full")) access_level = 2;
      else die("invalid Landlock access");
    } else if (!strcmp(s, "allow")) {
      if (*rest) add_path(allow_paths, &allow_count, rest);
    } else if (!strcmp(s, "deny")) {
      if (*rest) add_path(deny_paths, &deny_count, rest);
    } else if (!strcmp(s, "net_restrict")) {
      net_restrict = atoi(rest) ? 1 : 0;
    } else if (!strcmp(s, "net_connect")) {
      int p = atoi(rest);
      if (p < 1 || p > 65535) die("invalid net_connect port");
      add_port(connect_ports, &connect_count, p);
    } else if (!strcmp(s, "net_bind")) {
      int p = atoi(rest);
      if (p < 0 || p > 65535) die("invalid net_bind port");
      add_port(bind_ports, &bind_count, p);
    }
  }
  fclose(f);
}

static uint64_t fs_access_for(int level, uint64_t abi_all) {
  uint64_t read_mask = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
  if (level == 0) return read_mask & abi_all;
  uint64_t write_mask = read_mask | LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_REMOVE_DIR |
                        LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_MAKE_REG |
                        LANDLOCK_ACCESS_FS_MAKE_SYM | LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_SOCK |
                        LANDLOCK_ACCESS_FS_TRUNCATE | LANDLOCK_ACCESS_FS_REFER;
  if (level == 1) return write_mask & abi_all;
  return abi_all;
}

static int add_path_rule(int ruleset_fd, const char *path, uint64_t access) {
  if (!access) return 0;
  int fd = open(path, O_PATH | O_CLOEXEC);
  if (fd < 0) {
    if (errno != ENOENT && errno != ENOTDIR) {
      fprintf(stderr, "sandbox-launcher: open %s: %s\n", path, strerror(errno));
    }
    return 0;
  }
  struct stat st;
  if (fstat(fd, &st) == 0 && !S_ISDIR(st.st_mode)) {
    uint64_t file_mask = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE |
                         LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_TRUNCATE |
                         LANDLOCK_ACCESS_FS_IOCTL_DEV;
    access &= file_mask;
  }
  if (!access) {
    close(fd);
    return 0;
  }
  struct landlock_path_beneath_attr attr;
  memset(&attr, 0, sizeof(attr));
  attr.allowed_access = access;
  attr.parent_fd = fd;
  int rc = (int)syscall(SYS_landlock_add_rule, ruleset_fd, LANDLOCK_RULE_PATH_BENEATH, &attr, 0);
  int saved = errno;
  close(fd);
  if (rc != 0) {
    fprintf(stderr, "sandbox-launcher: landlock_add_rule %s: %s\n", path, strerror(saved));
    return -1;
  }
  return 0;
}

typedef struct {
  char *path;
  char **excluded;
  int excluded_count;
} Ancestor;

static Ancestor *ancestors = NULL;
static int ancestor_count = 0;

static Ancestor *get_ancestor(const char *path) {
  for (int i = 0; i < ancestor_count; i++) {
    if (!strcmp(ancestors[i].path, path)) return &ancestors[i];
  }
  ancestors = realloc(ancestors, sizeof(Ancestor) * (size_t)(ancestor_count + 1));
  if (!ancestors) die("out of memory");
  Ancestor *a = &ancestors[ancestor_count++];
  memset(a, 0, sizeof(*a));
  a->path = strdup(path);
  return a;
}

static void exclude_child(Ancestor *a, const char *name) {
  for (int i = 0; i < a->excluded_count; i++) {
    if (!strcmp(a->excluded[i], name)) return;
  }
  a->excluded = realloc(a->excluded, sizeof(char *) * (size_t)(a->excluded_count + 1));
  if (!a->excluded) die("out of memory");
  a->excluded[a->excluded_count++] = strdup(name);
}

static int is_excluded(Ancestor *a, const char *name) {
  for (int i = 0; i < a->excluded_count; i++) {
    if (!strcmp(a->excluded[i], name)) return 1;
  }
  return 0;
}

static void add_deny_path_ancestors(const char *deny_path) {
  char *copy = strdup(deny_path);
  if (!copy) die("out of memory");
  /* Normalize: absolute path, no trailing slash. */
  size_t len = strlen(copy);
  while (len > 1 && copy[len - 1] == '/') copy[--len] = '\0';
  if (copy[0] != '/' || len <= 1) {
    free(copy);
    return;
  }
  char *save = NULL;
  char *token = strtok_r(copy, "/", &save);
  char current[PATH_MAX] = "/";
  char prev_component[NAME_MAX + 1] = "";
  while (token) {
    char *next = strtok_r(NULL, "/", &save);
    if (next == NULL) {
      /* token is the denied leaf: exclude it from current ancestor */
      Ancestor *a = get_ancestor(current);
      exclude_child(a, token);
      break;
    }
    /* current is an ancestor; its child on the way to deny_path is excluded */
    Ancestor *a = get_ancestor(current);
    exclude_child(a, token);
    if (!strcmp(current, "/")) snprintf(current, sizeof(current), "/%s", token);
    else {
      size_t cur_len = strlen(current);
      snprintf(current + cur_len, sizeof(current) - cur_len, "/%s", token);
    }
    snprintf(prev_component, sizeof(prev_component), "%s", token);
    token = next;
  }
  (void)prev_component;
  free(copy);
}

static int apply_denylist_fs(int ruleset_fd, uint64_t full_access) {
  if (deny_count == 0) {
    return add_path_rule(ruleset_fd, "/", full_access);
  }
  for (int i = 0; i < deny_count; i++) add_deny_path_ancestors(deny_paths[i]);
  for (int i = 0; i < ancestor_count; i++) {
    Ancestor *a = &ancestors[i];
    DIR *dir = opendir(a->path);
    if (!dir) continue;
    int excluded_present = 0;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
      if (!strcmp(ent->d_name, ".") || !strcmp(ent->d_name, "..")) continue;
      if (is_excluded(a, ent->d_name)) {
        excluded_present = 1;
        break;
      }
    }
    if (!excluded_present) {
      /* The denied leaf/child does not exist yet: grant normal access to the
       * ancestor so applications can create new files (e.g. ~/.cache). */
      rewinddir(dir);
      add_path_rule(ruleset_fd, a->path, full_access);
      closedir(dir);
      continue;
    }
    rewinddir(dir);
    /* Allow listing the ancestor directory itself, but not full access to its subtree. */
    add_path_rule(ruleset_fd, a->path, LANDLOCK_ACCESS_FS_READ_DIR & full_access);
    while ((ent = readdir(dir)) != NULL) {
      if (!strcmp(ent->d_name, ".") || !strcmp(ent->d_name, "..")) continue;
      if (is_excluded(a, ent->d_name)) continue;
      char child[PATH_MAX];
      if (!strcmp(a->path, "/")) snprintf(child, sizeof(child), "/%s", ent->d_name);
      else snprintf(child, sizeof(child), "%s/%s", a->path, ent->d_name);
      add_path_rule(ruleset_fd, child, full_access);
    }
    closedir(dir);
  }
  return 0;
}

static int apply_landlock(void) {
  long abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
  if (abi < 1) {
    fprintf(stderr, "sandbox-launcher: Landlock is not supported by this kernel\n");
    return -1;
  }
  uint64_t full_access = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_WRITE_FILE |
                         LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR |
                         LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE |
                         LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_DIR |
                         LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_MAKE_SOCK |
                         LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK |
                         LANDLOCK_ACCESS_FS_MAKE_SYM;
  if (abi >= 2) full_access |= LANDLOCK_ACCESS_FS_REFER;
  if (abi >= 3) full_access |= LANDLOCK_ACCESS_FS_TRUNCATE;
  if (abi >= 5) full_access |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
  if (abi >= 9) full_access |= LANDLOCK_ACCESS_FS_RESOLVE_UNIX;

  struct landlock_ruleset_attr attr;
  memset(&attr, 0, sizeof(attr));
  attr.handled_access_fs = full_access;
  if (net_restrict) {
    if (abi < 4) {
      fprintf(stderr, "sandbox-launcher: Landlock network restrictions require ABI >= 4 (kernel has %ld)\n", abi);
      return -1;
    }
    attr.handled_access_net = LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP;
  }
  int ruleset_fd = (int)syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0);
  if (ruleset_fd < 0) {
    fprintf(stderr, "sandbox-launcher: landlock_create_ruleset: %s\n", strerror(errno));
    return -1;
  }

  int rc = 0;
  if (mode_allowlist) {
    if (allow_count == 0) {
      fprintf(stderr, "sandbox-launcher: Landlock allowlist mode requires at least one allow path\n");
      close(ruleset_fd);
      return -1;
    }
    uint64_t access = fs_access_for(access_level, full_access);
    for (int i = 0; i < allow_count; i++) {
      if (add_path_rule(ruleset_fd, allow_paths[i], access) != 0) rc = -1;
    }
  } else {
    rc = apply_denylist_fs(ruleset_fd, full_access);
  }

  if (rc == 0 && net_restrict) {
    /* Combine connect/bind rights per port. */
    int ports[MAX_PORTS * 2];
    uint64_t masks[MAX_PORTS * 2];
    int n = 0;
    for (int i = 0; i < connect_count; i++) {
      int port = connect_ports[i];
      int idx = -1;
      for (int j = 0; j < n; j++) if (ports[j] == port) idx = j;
      if (idx < 0) { idx = n++; ports[idx] = port; masks[idx] = 0; }
      masks[idx] |= LANDLOCK_ACCESS_NET_CONNECT_TCP;
    }
    for (int i = 0; i < bind_count; i++) {
      int port = bind_ports[i];
      int idx = -1;
      for (int j = 0; j < n; j++) if (ports[j] == port) idx = j;
      if (idx < 0) { idx = n++; ports[idx] = port; masks[idx] = 0; }
      masks[idx] |= LANDLOCK_ACCESS_NET_BIND_TCP;
    }
    for (int i = 0; i < n; i++) {
      struct landlock_net_port_attr na;
      memset(&na, 0, sizeof(na));
      na.allowed_access = masks[i];
      na.port = (uint64_t)ports[i];
      if (syscall(SYS_landlock_add_rule, ruleset_fd, LANDLOCK_RULE_NET_PORT, &na, 0) != 0) {
        fprintf(stderr, "sandbox-launcher: landlock net rule port %d: %s\n", ports[i], strerror(errno));
        rc = -1;
        break;
      }
    }
  }

  if (rc == 0) {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
      fprintf(stderr, "sandbox-launcher: prctl(NO_NEW_PRIVS): %s\n", strerror(errno));
      rc = -1;
    } else if (syscall(SYS_landlock_restrict_self, ruleset_fd, 0) != 0) {
      fprintf(stderr, "sandbox-launcher: landlock_restrict_self: %s\n", strerror(errno));
      rc = -1;
    }
  }
  close(ruleset_fd);
  return rc;
}

#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT 47
#endif
#ifndef PR_CAP_AMBIENT_CLEAR_ALL
#define PR_CAP_AMBIENT_CLEAR_ALL 4
#endif
#ifndef CAP_LAST_CAP
#define CAP_LAST_CAP 40
#endif

static void drop_bounding_and_ambient(void) {
  prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
  for (int cap = 0; cap <= CAP_LAST_CAP; cap++) {
    prctl(PR_CAPBSET_DROP, cap, 0, 0, 0);
  }
}

static void clear_caps_after_drop(void) {
  struct __user_cap_header_struct hdr;
  struct __user_cap_data_struct data[2];
  memset(&hdr, 0, sizeof(hdr));
  memset(data, 0, sizeof(data));
  hdr.version = _LINUX_CAPABILITY_VERSION_3;
  hdr.pid = 0;
  syscall(SYS_capset, &hdr, data);
  prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
  prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);
}

#ifndef PR_SET_KEEPCAPS
#define PR_SET_KEEPCAPS 8
#endif

/* Keep CAP_SETGID/CAP_SETUID (in-box sudo/su shims) and CAP_NET_RAW
 * (ping in userns-owned network namespaces) as ambient caps. */
static void trim_bounding_for_sudo(void) {
  prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0);
  for (int cap = 0; cap <= CAP_LAST_CAP; cap++) {
    if (cap == 6 || cap == 7 || cap == 13) continue;
    prctl(PR_CAPBSET_DROP, cap, 0, 0, 0);
  }
}

static int setup_sudo_caps(void) {
  struct __user_cap_header_struct hdr;
  struct __user_cap_data_struct data[2];
  memset(&hdr, 0, sizeof(hdr));
  memset(data, 0, sizeof(data));
  hdr.version = _LINUX_CAPABILITY_VERSION_3;
  hdr.pid = 0;
  unsigned long long mask = (1ULL << 6) | (1ULL << 7) | (1ULL << 13);
  data[0].effective = data[0].permitted = data[0].inheritable = (unsigned int)(mask & 0xffffffffULL);
  data[1].effective = data[1].permitted = data[1].inheritable = (unsigned int)(mask >> 32);
  if (syscall(SYS_capset, &hdr, data) != 0) return -1;
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, 6, 0, 0) != 0) return -1;
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, 7, 0, 0) != 0) return -1;
  if (prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_RAISE, 13, 0, 0) != 0) return -1;
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
  return 0;
}

/* Best-effort capability drop for nsenter-spawned commands (not children of bwrap). */
static void drop_caps(void) {
  clear_caps_after_drop();
  drop_bounding_and_ambient();
}

static int apply_seccomp_file(const char *file) {
  int fd = open(file, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    fprintf(stderr, "sandbox-launcher: cannot open seccomp filter %s: %s\n", file, strerror(errno));
    return -1;
  }
  struct stat st;
  if (fstat(fd, &st) != 0 || st.st_size <= 0 || st.st_size % (off_t)sizeof(struct sock_filter) != 0) {
    fprintf(stderr, "sandbox-launcher: invalid seccomp filter %s\n", file);
    close(fd);
    return -1;
  }
  size_t size = (size_t)st.st_size;
  struct sock_filter *filter = malloc(size);
  if (!filter) {
    close(fd);
    return -1;
  }
  size_t off = 0;
  while (off < size) {
    ssize_t n = read(fd, (char *)filter + off, size - off);
    if (n <= 0) {
      if (n < 0 && errno == EINTR) continue;
      free(filter);
      close(fd);
      return -1;
    }
    off += (size_t)n;
  }
  close(fd);
  struct sock_fprog prog;
  prog.len = (unsigned short)(size / sizeof(struct sock_filter));
  prog.filter = filter;
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
    fprintf(stderr, "sandbox-launcher: prctl(NO_NEW_PRIVS): %s\n", strerror(errno));
    free(filter);
    return -1;
  }
  if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
    fprintf(stderr, "sandbox-launcher: prctl(PR_SET_SECCOMP): %s\n", strerror(errno));
    free(filter);
    return -1;
  }
  free(filter);
  return 0;
}

int main(int argc, char **argv) {
  long mem_mb = 0;
  const char *landlock_conf = NULL;
  const char *seccomp_file = NULL;
  int drop_caps_flag = 0;
  int pkg_sudo_flag = 0;
  long target_uid = -1;
  long target_gid = -1;
  const char *own_runtime = NULL;
  int cmd_idx = -1;
  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "--")) {
      cmd_idx = i + 1;
      break;
    } else if (!strcmp(argv[i], "--mem-mb") && i + 1 < argc) {
      mem_mb = atol(argv[++i]);
    } else if (!strcmp(argv[i], "--landlock") && i + 1 < argc) {
      landlock_conf = argv[++i];
    } else if (!strcmp(argv[i], "--seccomp") && i + 1 < argc) {
      seccomp_file = argv[++i];
    } else if (!strcmp(argv[i], "--drop-caps")) {
      drop_caps_flag = 1;
    } else if (!strcmp(argv[i], "--pkg-sudo")) {
      pkg_sudo_flag = 1;
    } else if (!strcmp(argv[i], "--uid") && i + 1 < argc) {
      target_uid = atol(argv[++i]);
    } else if (!strcmp(argv[i], "--gid") && i + 1 < argc) {
      target_gid = atol(argv[++i]);
    } else if (!strcmp(argv[i], "--own-runtime") && i + 1 < argc) {
      own_runtime = argv[++i];
    } else {
      fprintf(stderr, "sandbox-launcher: unknown argument: %s\n", argv[i]);
      return 126;
    }
  }
  if (cmd_idx < 0 || cmd_idx >= argc) die("missing command after --");

  if (mem_mb > 0) {
    unsigned long long bytes = (unsigned long long)mem_mb * 1024ULL * 1024ULL;
    struct rlimit rl;
    rl.rlim_cur = (rlim_t)bytes;
    rl.rlim_max = (rlim_t)bytes;
    if (setrlimit(RLIMIT_AS, &rl) != 0) {
      fprintf(stderr, "sandbox-launcher: setrlimit(RLIMIT_AS=%llu): %s\n", bytes, strerror(errno));
      return 126;
    }
  }

  if (own_runtime && geteuid() == 0) {
    uid_t owner_uid = target_uid >= 0 ? (uid_t)target_uid : (uid_t)-1;
    gid_t owner_gid = target_gid >= 0 ? (gid_t)target_gid : (gid_t)-1;
    if (chown(own_runtime, owner_uid, owner_gid) != 0) {
      /* directory may not exist in minimal GUI configs */
    }
    if (chmod(own_runtime, 0700) != 0) {
      /* best effort */
    }
  }

  int dropping = target_uid >= 0 || target_gid >= 0;
  if (dropping) {
    if (geteuid() == 0) {
      if (pkg_sudo_flag) {
        trim_bounding_for_sudo();
        if (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0) {
          fprintf(stderr, "sandbox-launcher: prctl(KEEPCAPS): %s\n", strerror(errno));
          return 126;
        }
        if (setgroups(0, NULL) != 0) {
          /* Keeping root's supplementary groups through the uid drop would
           * leak credentials (wheel/disk/video); refuse to continue. */
          fprintf(stderr, "sandbox-launcher: setgroups: %s\n", strerror(errno));
          return 126;
        }
        if (target_gid >= 0 && setgid((gid_t)target_gid) != 0) {
          fprintf(stderr, "sandbox-launcher: setgid(%ld): %s\n", target_gid, strerror(errno));
          return 126;
        }
        if (target_uid >= 0 && setuid((uid_t)target_uid) != 0) {
          fprintf(stderr, "sandbox-launcher: setuid(%ld): %s\n", target_uid, strerror(errno));
          return 126;
        }
        if (setup_sudo_caps() != 0) {
          fprintf(stderr, "sandbox-launcher: sudo caps: %s\n", strerror(errno));
          return 126;
        }
      } else {
        drop_bounding_and_ambient();
        if (setgroups(0, NULL) != 0) {
          fprintf(stderr, "sandbox-launcher: setgroups: %s\n", strerror(errno));
          return 126;
        }
        if (target_gid >= 0 && setgid((gid_t)target_gid) != 0) {
          fprintf(stderr, "sandbox-launcher: setgid(%ld): %s\n", target_gid, strerror(errno));
          return 126;
        }
        if (target_uid >= 0 && setuid((uid_t)target_uid) != 0) {
          fprintf(stderr, "sandbox-launcher: setuid(%ld): %s\n", target_uid, strerror(errno));
          return 126;
        }
        clear_caps_after_drop();
      }
    } else {
      clear_caps_after_drop();
    }
  } else if (pkg_sudo_flag) {
    trim_bounding_for_sudo();
    if (setup_sudo_caps() != 0) {
      fprintf(stderr, "sandbox-launcher: sudo caps: %s\n", strerror(errno));
      return 126;
    }
  } else if (drop_caps_flag) {
    drop_caps();
  }

  if (landlock_conf) {
    load_config(landlock_conf);
    if (apply_landlock() != 0) return 126;
  }

  if (seccomp_file) {
    if (apply_seccomp_file(seccomp_file) != 0) return 126;
  }

  execvp(argv[cmd_idx], &argv[cmd_idx]);
  fprintf(stderr, "sandbox-launcher: exec %s: %s\n", argv[cmd_idx], strerror(errno));
  return 127;
}
