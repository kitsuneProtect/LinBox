/*
 * sandbox-fuse — PID-filtered FUSE passthrough mount backed by a private tmpfs.
 *
 * Used for encryption.rootProtection: the plaintext upper/work tree never lives
 * on the host filesystem. The helper mounts FUSE in the host mount namespace at
 * the box's overlay mountpoint, then unshares a user+mount namespace, mounts a
 * private tmpfs, decrypts the encrypted container upper (SBXENC1 tar.gz) into
 * it, and serves FUSE requests from allowed processes only (the daemon and its
 * descendants, i.e. the box and daemon-managed tools). The helper itself is
 * non-dumpable so host processes of the same UID cannot inspect its private
 * mount namespace via /proc/<pid>/root.
 *
 * Protocol: stdin lines from daemon ("KEY <hex>", "SHUTDOWN"), stdout JSON
 * events ({"event":"ready"} / {"event":"error","message":"..."}), stderr log.
 */
#define FUSE_USE_VERSION 31
#define _GNU_SOURCE
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <fuse3/fuse.h>
#include <limits.h>
#include <linux/fs.h>
#include <openssl/evp.h>
#include <pthread.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <unistd.h>

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE (1 << 0)
#endif
#ifndef RENAME_EXCHANGE
#define RENAME_EXCHANGE (1 << 1)
#endif

static char backing_root[PATH_MAX] = "/tmp/backing";
static char mount_point[PATH_MAX];
static pid_t daemon_pid = 0;
static uid_t host_uid = 0;
static gid_t host_gid = 0;
static uid_t alt_uid = 0;
static gid_t alt_gid = 0;
static char alt_prefix[PATH_MAX] = "";
static struct fuse *g_fuse = NULL;
static volatile int shutting_down = 0;
static pthread_t g_main_thread;
static pid_t g_child_pid = 0;
static int g_enc_fd = -1;
static char *g_key_line = NULL;
static size_t g_key_len = 0;
static pthread_mutex_t stdout_lock = PTHREAD_MUTEX_INITIALIZER;

static void log_msg(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc('\n', stderr);
  fflush(stderr);
}

static void emit_event(const char *json) {
  pthread_mutex_lock(&stdout_lock);
  fputs(json, stdout);
  fputc('\n', stdout);
  fflush(stdout);
  pthread_mutex_unlock(&stdout_lock);
}

static void emit_error(const char *msg) {
  char buf[1024];
  char esc[2048];
  size_t j = 0;
  for (size_t i = 0; msg && msg[i] && j + 2 < sizeof(esc); i++) {
    unsigned char c = (unsigned char)msg[i];
    if (c == '"' || c == '\\') {
      if (j + 3 >= sizeof(esc)) break;
      esc[j++] = '\\';
      esc[j++] = (char)c;
    } else if (c == '\n' || c == '\r' || c == '\t') {
      if (j + 3 >= sizeof(esc)) break;
      esc[j++] = '\\';
      esc[j++] = c == '\n' ? 'n' : (c == '\r' ? 'r' : 't');
    } else if (c < 0x20) {
      if (j + 7 >= sizeof(esc)) break;
      j += (size_t)snprintf(esc + j, sizeof(esc) - j, "\\u%04x", c);
    } else {
      esc[j++] = (char)c;
    }
  }
  esc[j] = '\0';
  snprintf(buf, sizeof(buf), "{\"event\":\"error\",\"message\":\"%s\"}", esc);
  emit_event(buf);
}

static int write_all_fd(int fd, const void *buf, size_t len) {
  const char *p = (const char *)buf;
  while (len > 0) {
    ssize_t n = write(fd, p, len);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    p += n;
    len -= (size_t)n;
  }
  return 0;
}

static int write_file_str(const char *path, const char *s) {
  int fd = open(path, O_WRONLY | O_CLOEXEC);
  if (fd < 0) return -1;
  int rc = write_all_fd(fd, s, strlen(s));
  close(fd);
  return rc;
}

static int read_proc_ppid(pid_t pid, pid_t *ppid) {
  char path[64];
  char buf[1024];
  snprintf(path, sizeof(path), "/proc/%d/stat", (int)pid);
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return -1;
  ssize_t n = read(fd, buf, sizeof(buf) - 1);
  close(fd);
  if (n <= 0) return -1;
  buf[n] = '\0';
  char *rparen = strrchr(buf, ')');
  if (!rparen) return -1;
  char state = 0;
  int pp = 0;
  if (sscanf(rparen + 1, " %c %d", &state, &pp) != 2) return -1;
  *ppid = (pid_t)pp;
  return 0;
}

static int is_descendant(pid_t pid, pid_t ancestor) {
  if (pid <= 0 || ancestor <= 0) return 0;
  pid_t cur = pid;
  for (int depth = 0; depth < 128; depth++) {
    if (cur == ancestor) return 1;
    if (cur <= 1) return 0;
    pid_t pp = 0;
    if (read_proc_ppid(cur, &pp) != 0 || pp <= 0) return 0;
    if (pp == cur) return 0;
    cur = pp;
  }
  return 0;
}

static int pid_allowed(pid_t pid) {
  if (pid <= 0) return 1; /* kernel internal requests */
  if (pid == daemon_pid || pid == getpid()) return 1;
  return is_descendant(pid, daemon_pid);
}

static int check_pid(void) {
  struct fuse_context *ctx = fuse_get_context();
  if (!ctx) return 1;
  if (!pid_allowed(ctx->pid)) {
    return 0;
  }
  return 1;
}

static int map_path(const char *path, char *out, size_t outsz) {
  if (!path || path[0] != '/') return -EINVAL;
  const char *p = path;
  while (*p) {
    if (p[0] == '/' && p[1] == '.' && p[2] == '.' && (p[3] == '/' || p[3] == '\0')) return -EINVAL;
    p++;
  }
  int n = snprintf(out, outsz, "%s%s", backing_root, path);
  if (n < 0 || (size_t)n >= outsz) return -ENAMETOOLONG;
  return 0;
}

static int path_uses_alt(const char *path) {
  if (!alt_prefix[0] || alt_uid == 0) return 0;
  size_t n = strlen(alt_prefix);
  return strncmp(path, alt_prefix, n) == 0 && (path[n] == '\0' || path[n] == '/');
}

static void fix_stat_ownership_path(const char *path, struct stat *st) {
  if (path_uses_alt(path)) {
    st->st_uid = alt_uid;
    st->st_gid = alt_gid;
  } else {
    st->st_uid = host_uid;
    st->st_gid = host_gid;
  }
}

static void child_fuse_path(const char *parent, const char *name, char *out, size_t outsz) {
  if (!strcmp(parent, "/")) snprintf(out, outsz, "/%s", name);
  else snprintf(out, outsz, "%s/%s", parent, name);
}

static int sf_getattr(const char *path, struct stat *st, struct fuse_file_info *fi) {
  (void)fi;
  if (!check_pid()) return -EACCES;
  char full[PATH_MAX];
  int rc = map_path(path, full, sizeof(full));
  if (rc) return rc;
  if (lstat(full, st) != 0) return -errno;
  fix_stat_ownership_path(path, st);
  return 0;
}

static int sf_readlink(const char *path, char *buf, size_t size) {
  if (!check_pid()) return -EACCES;
  char full[PATH_MAX];
  int rc = map_path(path, full, sizeof(full));
  if (rc) return rc;
  ssize_t n = readlink(full, buf, size - 1);
  if (n < 0) return -errno;
  buf[n] = '\0';
  return 0;
}

static int sf_mknod(const char *path, mode_t mode, dev_t rdev) {
  if (!check_pid()) return -EACCES;
  char full[PATH_MAX];
  int rc = map_path(path, full, sizeof(full));
  if (rc) return rc;
  if (S_ISREG(mode)) {
    int fd = open(full, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, mode);
    if (fd < 0) return -errno;
    close(fd);
    return 0;
  }
  if (mknod(full, mode, rdev) != 0) return -errno;
  return 0;
}

static int sf_mkdir(const char *path, mode_t mode) {
  if (!check_pid()) return -EACCES;
  char full[PATH_MAX];
  int rc = map_path(path, full, sizeof(full));
  if (rc) return rc;
  if (mkdir(full, mode) != 0) return -errno;
  return 0;
}

static int sf_unlink(const char *path) {
  if (!check_pid()) return -EACCES;
  char full[PATH_MAX];
  int rc = map_path(path, full, sizeof(full));
  if (rc) return rc;
  if (unlink(full) != 0) return -errno;
  return 0;
}

static int sf_rmdir(const char *path) {
  if (!check_pid()) return -EACCES;
  char full[PATH_MAX];
  int rc = map_path(path, full, sizeof(full));
  if (rc) return rc;
  if (rmdir(full) != 0) return -errno;
  return 0;
}

static int sf_symlink(const char *target, const char *linkpath) {
  if (!check_pid()) return -EACCES;
  char full[PATH_MAX];
  int rc = map_path(linkpath, full, sizeof(full));
  if (rc) return rc;
  if (symlink(target, full) != 0) return -errno;
  return 0;
}

static int sf_rename(const char *from, const char *to, unsigned int flags) {
  if (!check_pid()) return -EACCES;
  char a[PATH_MAX], b[PATH_MAX];
  int rc = map_path(from, a, sizeof(a));
  if (rc) return rc;
  rc = map_path(to, b, sizeof(b));
  if (rc) return rc;
  if (flags) {
    if (syscall(SYS_renameat2, AT_FDCWD, a, AT_FDCWD, b, flags) != 0) return -errno;
  } else if (rename(a, b) != 0) {
    return -errno;
  }
  return 0;
}

static int sf_link(const char *from, const char *to) {
  if (!check_pid()) return -EACCES;
  char a[PATH_MAX], b[PATH_MAX];
  int rc = map_path(from, a, sizeof(a));
  if (rc) return rc;
  rc = map_path(to, b, sizeof(b));
  if (rc) return rc;
  if (link(a, b) != 0) return -errno;
  return 0;
}

static int sf_chmod(const char *path, mode_t mode, struct fuse_file_info *fi) {
  if (!check_pid()) return -EACCES;
  char full[PATH_MAX];
  int rc = map_path(path, full, sizeof(full));
  if (rc) return rc;
  if (fi && fi->fh) {
    if (fchmod((int)fi->fh, mode) != 0) return -errno;
    return 0;
  }
  if (chmod(full, mode) != 0) return -errno;
  return 0;
}

static int sf_chown(const char *path, uid_t uid, gid_t gid, struct fuse_file_info *fi) {
  (void)uid;
  (void)gid;
  if (!check_pid()) return -EACCES;
  char full[PATH_MAX];
  int rc = map_path(path, full, sizeof(full));
  if (rc) return rc;
  /* All box files are owned by the host user; backing tmpfs maps it to uid 0. */
  if (fi && fi->fh) {
    if (fchown((int)fi->fh, 0, 0) != 0) return -errno;
    return 0;
  }
  if (lchown(full, 0, 0) != 0) return -errno;
  return 0;
}

static int sf_truncate(const char *path, off_t size, struct fuse_file_info *fi) {
  if (!check_pid()) return -EACCES;
  char full[PATH_MAX];
  int rc = map_path(path, full, sizeof(full));
  if (rc) return rc;
  if (fi && fi->fh) {
    if (ftruncate((int)fi->fh, size) != 0) return -errno;
    return 0;
  }
  if (truncate(full, size) != 0) return -errno;
  return 0;
}

static int sf_open(const char *path, struct fuse_file_info *fi) {
  if (!check_pid()) return -EACCES;
  char full[PATH_MAX];
  int rc = map_path(path, full, sizeof(full));
  if (rc) return rc;
  int fd = open(full, fi->flags | O_CLOEXEC);
  if (fd < 0) return -errno;
  fi->fh = (uint64_t)fd;
  return 0;
}

static int sf_create(const char *path, mode_t mode, struct fuse_file_info *fi) {
  if (!check_pid()) return -EACCES;
  char full[PATH_MAX];
  int rc = map_path(path, full, sizeof(full));
  if (rc) return rc;
  int fd = open(full, (fi->flags & ~O_CLOEXEC) | O_CREAT | O_CLOEXEC, mode);
  if (fd < 0) return -errno;
  fi->fh = (uint64_t)fd;
  return 0;
}

static int sf_read(const char *path, char *buf, size_t size, off_t off, struct fuse_file_info *fi) {
  (void)path;
  if (!check_pid()) return -EACCES;
  int fd = (int)fi->fh;
  ssize_t n = pread(fd, buf, size, off);
  if (n < 0) return -errno;
  return (int)n;
}

static int sf_write(const char *path, const char *buf, size_t size, off_t off, struct fuse_file_info *fi) {
  (void)path;
  if (!check_pid()) return -EACCES;
  int fd = (int)fi->fh;
  ssize_t n = pwrite(fd, buf, size, off);
  if (n < 0) return -errno;
  return (int)n;
}

static int sf_statfs(const char *path, struct statvfs *st) {
  (void)path;
  if (!check_pid()) return -EACCES;
  if (statvfs(backing_root, st) != 0) return -errno;
  return 0;
}

static int sf_flush(const char *path, struct fuse_file_info *fi) {
  (void)path;
  (void)fi;
  return 0;
}

static int sf_release(const char *path, struct fuse_file_info *fi) {
  (void)path;
  if (fi && fi->fh) {
    close((int)fi->fh);
    fi->fh = 0;
  }
  return 0;
}

static int sf_fsync(const char *path, int datasync, struct fuse_file_info *fi) {
  (void)path;
  if (!check_pid()) return -EACCES;
  int fd = fi ? (int)fi->fh : -1;
  if (fd < 0) return 0;
  if (datasync) {
    if (fdatasync(fd) != 0) return -errno;
  } else if (fsync(fd) != 0) {
    return -errno;
  }
  return 0;
}

static int sf_setxattr(const char *path, const char *name, const char *value, size_t size, int flags) {
  if (!check_pid()) return -EACCES;
  char full[PATH_MAX];
  int rc = map_path(path, full, sizeof(full));
  if (rc) return rc;
  if (lsetxattr(full, name, value, size, flags) != 0) return -errno;
  return 0;
}

static int sf_getxattr(const char *path, const char *name, char *value, size_t size) {
  if (!check_pid()) return -EACCES;
  char full[PATH_MAX];
  int rc = map_path(path, full, sizeof(full));
  if (rc) return rc;
  ssize_t n = lgetxattr(full, name, value, size);
  if (n < 0) return -errno;
  return (int)n;
}

static int sf_listxattr(const char *path, char *list, size_t size) {
  if (!check_pid()) return -EACCES;
  char full[PATH_MAX];
  int rc = map_path(path, full, sizeof(full));
  if (rc) return rc;
  ssize_t n = llistxattr(full, list, size);
  if (n < 0) return -errno;
  return (int)n;
}

static int sf_removexattr(const char *path, const char *name) {
  if (!check_pid()) return -EACCES;
  char full[PATH_MAX];
  int rc = map_path(path, full, sizeof(full));
  if (rc) return rc;
  if (lremovexattr(full, name) != 0) return -errno;
  return 0;
}

static int sf_opendir(const char *path, struct fuse_file_info *fi) {
  if (!check_pid()) return -EACCES;
  char full[PATH_MAX];
  int rc = map_path(path, full, sizeof(full));
  if (rc) return rc;
  DIR *d = opendir(full);
  if (!d) return -errno;
  fi->fh = (uint64_t)(uintptr_t)d;
  return 0;
}

static int sf_readdir(const char *path, void *buf, fuse_fill_dir_t filler, off_t off, struct fuse_file_info *fi, enum fuse_readdir_flags flags) {
  (void)off;
  (void)flags;
  if (!check_pid()) return -EACCES;
  char full[PATH_MAX];
  int rc = map_path(path, full, sizeof(full));
  if (rc) return rc;
  DIR *d = (DIR *)(uintptr_t)fi->fh;
  if (!d) return -EBADF;
  if (off > 0) seekdir(d, off);
  else rewinddir(d);
  struct dirent *ent;
  while ((ent = readdir(d)) != NULL) {
    struct stat st;
    memset(&st, 0, sizeof(st));
    char child[PATH_MAX];
    char child_path[PATH_MAX];
    int n = snprintf(child, sizeof(child), "%s/%s", full, ent->d_name);
    child_fuse_path(path, ent->d_name, child_path, sizeof(child_path));
    if (n > 0 && (size_t)n < sizeof(child)) {
      if (lstat(child, &st) == 0) {
        fix_stat_ownership_path(child_path, &st);
      } else if (ent->d_type != DT_UNKNOWN) {
        memset(&st, 0, sizeof(st));
        st.st_mode = (mode_t)ent->d_type << 12;
        fix_stat_ownership_path(child_path, &st);
      } else {
        /* Unknown d_type: report no stat rather than a zero-mode entry
         * that default_permissions would treat as inaccessible. */
        memset(&st, 0, sizeof(st));
        st.st_mode = S_IFREG | 0644;
        fix_stat_ownership_path(child_path, &st);
      }
    }
    off_t next_off = telldir(d);
    if (filler(buf, ent->d_name, &st, next_off, 0) != 0) break;
  }
  return 0;
}

static int sf_releasedir(const char *path, struct fuse_file_info *fi) {
  (void)path;
  if (fi && fi->fh) {
    closedir((DIR *)(uintptr_t)fi->fh);
    fi->fh = 0;
  }
  return 0;
}

static int sf_access(const char *path, int mask) {
  if (!check_pid()) return -EACCES;
  char full[PATH_MAX];
  int rc = map_path(path, full, sizeof(full));
  if (rc) return rc;
  struct stat st;
  if (lstat(full, &st) != 0) return -errno;
  struct fuse_context *ctx = fuse_get_context();
  uid_t uid = ctx ? ctx->uid : host_uid;
  gid_t gid = ctx ? ctx->gid : host_gid;
  if (uid == 0) return 0;
  /* Alt-prefix files are reported as alt_uid/alt_gid by getattr; evaluate
   * the owner/group classes against the same mapped ids here. */
  uid_t owner_uid = host_uid;
  gid_t owner_gid = host_gid;
  if (path_uses_alt(full) && alt_uid != 0) {
    owner_uid = alt_uid;
    owner_gid = alt_gid;
  }
  mode_t mode = st.st_mode;
  int ok = 1;
  if (uid == owner_uid) {
    if ((mask & R_OK) && !(mode & S_IRUSR)) ok = 0;
    if ((mask & W_OK) && !(mode & S_IWUSR)) ok = 0;
    if ((mask & X_OK) && !(mode & S_IXUSR)) ok = 0;
  } else if (gid == owner_gid) {
    if ((mask & R_OK) && !(mode & S_IRGRP)) ok = 0;
    if ((mask & W_OK) && !(mode & S_IWGRP)) ok = 0;
    if ((mask & X_OK) && !(mode & S_IXGRP)) ok = 0;
  } else {
    if ((mask & R_OK) && !(mode & S_IROTH)) ok = 0;
    if ((mask & W_OK) && !(mode & S_IWOTH)) ok = 0;
    if ((mask & X_OK) && !(mode & S_IXOTH)) ok = 0;
  }
  return ok ? 0 : -EACCES;
}

static int sf_utimens(const char *path, const struct timespec tv[2], struct fuse_file_info *fi) {
  (void)fi;
  if (!check_pid()) return -EACCES;
  char full[PATH_MAX];
  int rc = map_path(path, full, sizeof(full));
  if (rc) return rc;
  if (utimensat(AT_FDCWD, full, tv, AT_SYMLINK_NOFOLLOW) != 0) return -errno;
  return 0;
}

static int sf_fallocate(const char *path, int mode, off_t off, off_t len, struct fuse_file_info *fi) {
  (void)path;
  if (!check_pid()) return -EACCES;
  int fd = fi ? (int)fi->fh : -1;
  if (fd < 0) return -EBADF;
  int rc = fallocate(fd, mode, off, len);
  if (rc != 0) return -errno;
  return 0;
}

static off_t sf_lseek(const char *path, off_t off, int whence, struct fuse_file_info *fi) {
  (void)path;
  if (!check_pid()) return -EACCES;
  int fd = fi ? (int)fi->fh : -1;
  if (fd < 0) return -EBADF;
  off_t rc = lseek(fd, off, whence);
  if (rc == (off_t)-1) return -errno;
  return rc;
}

static void *sf_init(struct fuse_conn_info *conn, struct fuse_config *cfg) {
  (void)cfg;
  if (conn->capable & FUSE_CAP_POSIX_ACL) conn->want |= FUSE_CAP_POSIX_ACL;
  return NULL;
}

static const struct fuse_operations sf_ops = {
    .init = sf_init,
    .getattr = sf_getattr,
    .readlink = sf_readlink,
    .mknod = sf_mknod,
    .mkdir = sf_mkdir,
    .unlink = sf_unlink,
    .rmdir = sf_rmdir,
    .symlink = sf_symlink,
    .rename = sf_rename,
    .link = sf_link,
    .chmod = sf_chmod,
    .chown = sf_chown,
    .truncate = sf_truncate,
    .open = sf_open,
    .create = sf_create,
    .read = sf_read,
    .write = sf_write,
    .statfs = sf_statfs,
    .flush = sf_flush,
    .release = sf_release,
    .fsync = sf_fsync,
    .setxattr = sf_setxattr,
    .getxattr = sf_getxattr,
    .listxattr = sf_listxattr,
    .removexattr = sf_removexattr,
    .opendir = sf_opendir,
    .readdir = sf_readdir,
    .releasedir = sf_releasedir,
    .access = sf_access,
    .utimens = sf_utimens,
    .fallocate = sf_fallocate,
    .lseek = sf_lseek,
};

static int hex_val(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}

static int parse_hex_key(const char *hex, unsigned char out[32]) {
  if (strlen(hex) != 64) return -1;
  for (int i = 0; i < 32; i++) {
    int hi = hex_val(hex[i * 2]);
    int lo = hex_val(hex[i * 2 + 1]);
    if (hi < 0 || lo < 0) return -1;
    out[i] = (unsigned char)((hi << 4) | lo);
  }
  return 0;
}

static int decrypt_container_to_backing(int fd, const unsigned char key[32]) {
  struct stat st;
  if (fstat(fd, &st) != 0) return -1;
  unsigned char magic[8];
  if (pread(fd, magic, 8, 0) != 8 || memcmp(magic, "SBXENC1\n", 8) != 0) {
    log_msg("sandbox-fuse: container data is not an SBXENC1 file");
    return -1;
  }
  unsigned char lenbuf[4];
  if (pread(fd, lenbuf, 4, 8) != 4) {
    return -1;
  }
  uint32_t hlen = ((uint32_t)lenbuf[0] << 24) | ((uint32_t)lenbuf[1] << 16) | ((uint32_t)lenbuf[2] << 8) | (uint32_t)lenbuf[3];
  if (hlen == 0 || hlen > 1024 * 1024) {
    return -1;
  }
  unsigned char *header = malloc(hlen);
  if (!header) {
    return -1;
  }
  if (pread(fd, header, hlen, 12) != (ssize_t)hlen) {
    free(header);
    return -1;
  }
  off_t iv_off = 12 + (off_t)hlen;
  unsigned char iv[12];
  if (pread(fd, iv, 12, iv_off) != 12) {
    free(header);
    return -1;
  }
  off_t data_off = iv_off + 12;
  off_t tag_off = st.st_size - 16;
  if (tag_off < data_off) {
    free(header);
    return -1;
  }
  unsigned char tag[16];
  if (pread(fd, tag, 16, tag_off) != 16) {
    free(header);
    return -1;
  }
  size_t aad_len = 8 + 4 + hlen;
  unsigned char *aad = malloc(aad_len);
  if (!aad) {
    free(header);
    return -1;
  }
  memcpy(aad, magic, 8);
  memcpy(aad + 8, lenbuf, 4);
  memcpy(aad + 12, header, hlen);
  free(header);

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx) {
    free(aad);
    return -1;
  }
  int ok = 0;
  if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1) goto done;
  if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1) goto done;
  if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv) != 1) goto done;
  int outl = 0;
  if (EVP_DecryptUpdate(ctx, NULL, &outl, aad, (int)aad_len) != 1) goto done;

  int pfd[2];
  if (pipe(pfd) != 0) goto done;
  pid_t tar_pid = fork();
  if (tar_pid < 0) {
    close(pfd[0]);
    close(pfd[1]);
    goto done;
  }
  if (tar_pid == 0) {
    dup2(pfd[0], STDIN_FILENO);
    close(pfd[0]);
    close(pfd[1]);
    int devnull = open("/dev/null", O_WRONLY);
    if (devnull >= 0) dup2(devnull, STDOUT_FILENO);
    execlp("tar", "tar", "--no-same-owner", "-xzf", "-", "-C", backing_root, (char *)NULL);
    _exit(127);
  }
  close(pfd[0]);
  unsigned char inbuf[65536];
  unsigned char outbuf[65536 + 32];
  off_t pos = data_off;
  off_t remaining = tag_off - data_off;
  int write_failed = 0;
  while (remaining > 0) {
    size_t want = remaining > (off_t)sizeof(inbuf) ? sizeof(inbuf) : (size_t)remaining;
    ssize_t n = pread(fd, inbuf, want, pos);
    if (n <= 0) {
      write_failed = 1;
      break;
    }
    pos += n;
    remaining -= n;
    int nout = 0;
    if (EVP_DecryptUpdate(ctx, outbuf, &nout, inbuf, (int)n) != 1) {
      write_failed = 1;
      break;
    }
    if (nout > 0 && write_all_fd(pfd[1], outbuf, (size_t)nout) != 0) {
      write_failed = 1;
      break;
    }
  }
  if (!write_failed) {
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag) != 1) {
      write_failed = 1;
    } else {
      int nout = 0;
      if (EVP_DecryptFinal_ex(ctx, outbuf, &nout) != 1) {
        log_msg("sandbox-fuse: container authentication failed");
        write_failed = 1;
      } else if (nout > 0 && write_all_fd(pfd[1], outbuf, (size_t)nout) != 0) {
        write_failed = 1;
      }
    }
  }
  close(pfd[1]);
  int status = 0;
  waitpid(tar_pid, &status, 0);
  if (!write_failed && (!WIFEXITED(status) || WEXITSTATUS(status) != 0)) {
    log_msg("sandbox-fuse: tar extraction failed (status %d)", status);
    write_failed = 1;
  }
  ok = !write_failed;
done:
  EVP_CIPHER_CTX_free(ctx);
  free(aad);
  return ok ? 0 : -1;
}

static void *control_thread(void *arg);

static int setup_private_namespaces(const char *enc_path, const char *key_hex, long size_mb) {
  if (unshare(CLONE_NEWNS) != 0) {
    log_msg("sandbox-fuse: unshare mount: %s", strerror(errno));
    return -1;
  }
  mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);
  /* The host namespace owns the visible FUSE mount; drop our private copy so an
     unmount by the daemon terminates the FUSE connection and ends this loop. */
  umount2(mount_point, MNT_DETACH);
  char opts[64];
  if (size_mb > 0) snprintf(opts, sizeof(opts), "size=%ldm", size_mb);
  else snprintf(opts, sizeof(opts), "size=50%%");
  if (mount("tmpfs", "/tmp", "tmpfs", 0, opts) != 0) {
    log_msg("sandbox-fuse: mount tmpfs /tmp: %s", strerror(errno));
    return -1;
  }
  snprintf(backing_root, sizeof(backing_root), "/tmp/backing");
  if (mkdir(backing_root, 0700) != 0 && errno != EEXIST) {
    log_msg("sandbox-fuse: mkdir backing: %s", strerror(errno));
    return -1;
  }
  if (g_enc_fd >= 0) {
    unsigned char key[32];
    if (!key_hex || parse_hex_key(key_hex, key) != 0) {
      log_msg("sandbox-fuse: container data exists but no valid key supplied");
      return -1;
    }
    int rc = decrypt_container_to_backing(g_enc_fd, key);
    memset(key, 0, sizeof(key));
    if (rc != 0) return -1;
  }
  char up[PATH_MAX], wk[PATH_MAX];
  snprintf(up, sizeof(up), "%s/upper", backing_root);
  snprintf(wk, sizeof(wk), "%s/work", backing_root);
  mkdir(up, 0755);
  mkdir(wk, 0755);
  return 0;
}

static int do_unshare_and_backing(const char *enc_path, const char *key_hex, long size_mb) {
  int ready[2], go[2];
  if (pipe(ready) != 0 || pipe(go) != 0) {
    log_msg("sandbox-fuse: pipe: %s", strerror(errno));
    return -1;
  }
  pid_t pid = fork();
  if (pid < 0) {
    log_msg("sandbox-fuse: fork: %s", strerror(errno));
    return -1;
  }
  if (pid == 0) {
    g_child_pid = 0;
    close(ready[0]);
    close(go[1]);
    prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0);
    if (unshare(CLONE_NEWUSER) != 0) {
      log_msg("sandbox-fuse: unshare user: %s", strerror(errno));
      _exit(1);
    }
    char b = 'r';
    if (write(ready[1], &b, 1) != 1) _exit(1);
    if (read(go[0], &b, 1) != 1) _exit(1);
    close(ready[1]);
    close(go[0]);
    if (setresgid(0, 0, 0) != 0 || setresuid(0, 0, 0) != 0) {
      log_msg("sandbox-fuse: setresuid/gid: %s", strerror(errno));
      _exit(1);
    }
    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    if (setup_private_namespaces(enc_path, key_hex, size_mb) != 0) {
      emit_error("failed to prepare private backing storage");
      _exit(1);
    }
    if (g_key_line && g_key_len > 0) {
      memset(g_key_line, 0, g_key_len);
      free(g_key_line);
      g_key_line = NULL;
    }
    emit_event("{\"event\":\"ready\"}");
    pthread_t ctl;
    if (pthread_create(&ctl, NULL, control_thread, NULL) != 0) {
      emit_error("pthread_create failed");
      _exit(1);
    }
    int loop_rc = fuse_loop_mt(g_fuse, 0);
    if (loop_rc != 0) log_msg("sandbox-fuse: fuse_loop rc=%d", loop_rc);
    shutting_down = 1;
    fuse_destroy(g_fuse);
    _exit(0);
  }
  g_child_pid = pid;
  close(ready[1]);
  close(go[0]);
  char b;
  if (read(ready[0], &b, 1) != 1) {
    log_msg("sandbox-fuse: child failed before userns setup");
    waitpid(pid, NULL, 0);
    return -1;
  }
  char map[64];
  char path[64];
  snprintf(path, sizeof(path), "/proc/%d/setgroups", (int)pid);
  if (write_file_str(path, "deny") != 0 && errno != ENOENT) {
    log_msg("sandbox-fuse: setgroups: %s", strerror(errno));
  }
  snprintf(path, sizeof(path), "/proc/%d/uid_map", (int)pid);
  snprintf(map, sizeof(map), "0 %u 1\n", (unsigned)host_uid);
  if (write_file_str(path, map) != 0) {
    log_msg("sandbox-fuse: uid_map: %s", strerror(errno));
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    return -1;
  }
  snprintf(path, sizeof(path), "/proc/%d/gid_map", (int)pid);
  snprintf(map, sizeof(map), "0 %u 1\n", (unsigned)host_gid);
  if (write_file_str(path, map) != 0) {
    log_msg("sandbox-fuse: gid_map: %s", strerror(errno));
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    return -1;
  }
  close(ready[0]);
  b = 'g';
  if (write(go[1], &b, 1) != 1) {
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    return -1;
  }
  close(go[1]);
  for (int fd = 3; fd < 1024; fd++) close(fd);
  prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
  if (g_key_line && g_key_len > 0) {
    memset(g_key_line, 0, g_key_len);
    free(g_key_line);
    g_key_line = NULL;
  }
  /* Parent stays alive as a tiny supervisor so the daemon's child handle stays valid. */
  int status = 0;
  waitpid(pid, &status, 0);
  _exit(0); /* child owned the FUSE loop; parent only stays alive as its supervisor */
}

static void wake_fuse_loop(void) {
  if (g_fuse) fuse_exit(g_fuse);
  if (!pthread_equal(pthread_self(), g_main_thread)) {
    pthread_kill(g_main_thread, SIGTERM);
  }
}

static void *control_thread(void *arg) {
  (void)arg;
  char *line = NULL;
  size_t cap = 0;
  ssize_t n;
  while ((n = getline(&line, &cap, stdin)) >= 0) {
    while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) line[--n] = '\0';
    if (strcmp(line, "SHUTDOWN") == 0) {
      shutting_down = 1;
      wake_fuse_loop();
      break;
    }
  }
  if (!shutting_down) {
    shutting_down = 1;
    wake_fuse_loop();
  }
  free(line);
  return NULL;
}

static void on_term(int sig) {
  (void)sig;
  shutting_down = 1;
  if (g_child_pid > 0) {
    kill(g_child_pid, SIGTERM);
  } else if (g_fuse) {
    fuse_exit(g_fuse);
  }
}

int main(int argc, char **argv) {
  const char *enc_path = NULL;
  long size_mb = 0;
  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "--mount") && i + 1 < argc) {
      snprintf(mount_point, sizeof(mount_point), "%s", argv[++i]);
    } else if (!strcmp(argv[i], "--daemon-pid") && i + 1 < argc) {
      daemon_pid = (pid_t)atoi(argv[++i]);
    } else if (!strcmp(argv[i], "--uid") && i + 1 < argc) {
      host_uid = (uid_t)atoi(argv[++i]);
    } else if (!strcmp(argv[i], "--gid") && i + 1 < argc) {
      host_gid = (gid_t)atoi(argv[++i]);
    } else if (!strcmp(argv[i], "--alt-prefix") && i + 1 < argc) {
      snprintf(alt_prefix, sizeof(alt_prefix), "%s", argv[++i]);
    } else if (!strcmp(argv[i], "--alt-uid") && i + 1 < argc) {
      alt_uid = (uid_t)atoi(argv[++i]);
    } else if (!strcmp(argv[i], "--alt-gid") && i + 1 < argc) {
      alt_gid = (gid_t)atoi(argv[++i]);
    } else if (!strcmp(argv[i], "--data") && i + 1 < argc) {
      enc_path = argv[++i];
    } else if (!strcmp(argv[i], "--size-mb") && i + 1 < argc) {
      size_mb = atol(argv[++i]);
    } else {
      log_msg("sandbox-fuse: unknown argument %s", argv[i]);
      return 2;
    }
  }
  if (!mount_point[0] || daemon_pid <= 0) {
    log_msg("sandbox-fuse: --mount and --daemon-pid are required");
    return 2;
  }
  if (host_uid == 0) host_uid = getuid();
  if (host_gid == 0) host_gid = getgid();

  prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0);
  signal(SIGTERM, on_term);
  signal(SIGINT, on_term);
  signal(SIGPIPE, SIG_IGN);

  mkdir(mount_point, 0755);
  struct fuse_args args = FUSE_ARGS_INIT(0, NULL);
  fuse_opt_add_arg(&args, "sandbox-fuse");
  fuse_opt_add_arg(&args, "-o");
  fuse_opt_add_arg(&args, "default_permissions");
  fuse_opt_add_arg(&args, "-o");
  fuse_opt_add_arg(&args, "fsname=sandbox-fuse");
  fuse_opt_add_arg(&args, "-o");
  fuse_opt_add_arg(&args, "subtype=sandbox");
  g_fuse = fuse_new(&args, &sf_ops, sizeof(sf_ops), NULL);
  if (!g_fuse) {
    emit_error("fuse_new failed");
    return 1;
  }
  if (fuse_mount(g_fuse, mount_point) != 0) {
    char msg[512];
    snprintf(msg, sizeof(msg), "fuse_mount %s failed: %s", mount_point, strerror(errno));
    emit_error(msg);
    fuse_destroy(g_fuse);
    return 1;
  }

  char *key_line = NULL;
  size_t cap = 0;
  ssize_t n = getline(&key_line, &cap, stdin);
  if (n <= 0) {
    emit_error("missing initial KEY command");
    fuse_unmount(g_fuse);
    fuse_destroy(g_fuse);
    return 1;
  }
  while (n > 0 && (key_line[n - 1] == '\n' || key_line[n - 1] == '\r')) key_line[--n] = '\0';
  const char *key_hex = NULL;
  if (strncmp(key_line, "KEY ", 4) == 0) key_hex = key_line + 4;
  else if (strcmp(key_line, "NODATA") != 0) {
    emit_error("invalid initial command");
    free(key_line);
    fuse_unmount(g_fuse);
    fuse_destroy(g_fuse);
    return 1;
  }
  if (enc_path && enc_path[0] && access(enc_path, F_OK) == 0) {
    g_enc_fd = open(enc_path, O_RDONLY | O_CLOEXEC);
    if (g_enc_fd < 0) {
      char msg[512];
      snprintf(msg, sizeof(msg), "open %s failed: %s", enc_path, strerror(errno));
      emit_error(msg);
      free(key_line);
      fuse_unmount(g_fuse);
      fuse_destroy(g_fuse);
      return 1;
    }
  }
  g_key_line = key_line;
  g_key_len = (size_t)n;
  g_main_thread = pthread_self();
  /* Fork + parent writes uid/gid map; the child owns the FUSE loop and backing tmpfs. */
  if (do_unshare_and_backing(enc_path, key_hex, size_mb) != 0) {
    /* do_unshare_and_backing returns only in the supervisor parent (child exited) or on setup failure. */
    fuse_unmount(g_fuse);
    fuse_destroy(g_fuse);
    return 1;
  }
  return 0;
}
